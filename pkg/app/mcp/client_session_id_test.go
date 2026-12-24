// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/trustguard"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

const (
	testSession      = "00000000-0000-4000-8000-000000000001"
	testChildSession = "00000000-0000-4000-8000-000000000002"
)

func TestClientSessionID(t *testing.T) {
	t.Parallel()
	const (
		codexTurn   = `"x-codex-turn-metadata":{"session_id":"` + testSession + `","thread_id":"` + testChildSession + `","turn_id":"t1"}`
		antigravity = `"antigravity.google/conversation_id":"` + testChildSession + `","antigravity.google/root_conversation_id":"` + testSession + `"`
	)
	header := func(values ...string) map[string][]string { return map[string][]string{"X-Session-Id": values} }
	longest := strings.Repeat("x", maxClientSessionIDLen)

	tests := []struct {
		name    string
		meta    string
		headers map[string][]string
		want    string
	}{
		{name: "nothing sent"},
		{name: "empty meta", meta: `{}`},
		{name: "null meta", meta: `null`},
		{name: "meta that is not an object", meta: `["ai.neuraltrust/sessionId"]`},
		{name: "claude code, which names no conversation", meta: `{"claudecode/toolUseId":"toolu_1","progressToken":2}`},

		{name: "the gateway's own key", meta: `{"ai.neuraltrust/sessionId":"s-1"}`, want: "s-1"},
		{name: "the header", headers: header("s-1"), want: "s-1"},
		{name: "the header in any case", headers: map[string][]string{"x-session-id": {" s-1 "}}, want: "s-1"},
		{name: "chatgpt", meta: `{"openai/session":"v1/AbC+d_e=","openai/subject":"v1/user"}`, want: "v1/AbC+d_e="},
		{name: "codex", meta: `{"callId":"exec-1",` + codexTurn + `,"threadId":"` + testChildSession + `"}`, want: testSession},
		{name: "antigravity", meta: `{` + antigravity + `,"progressToken":"t:4"}`, want: testSession},
		{
			name: "antigravity without a root",
			meta: `{"antigravity.google/conversation_id":"` + testSession + `"}`,
			want: testSession,
		},

		{
			name:    "the gateway's own key before the header",
			meta:    `{"ai.neuraltrust/sessionId":"own","openai/session":"client"}`,
			headers: header("header"),
			want:    "own",
		},
		{name: "the header before a client's key", meta: `{"openai/session":"client"}`, headers: header("header"), want: "header"},
		{
			name:    "an unusable value falls through to the next source",
			meta:    `{"ai.neuraltrust/sessionId":"not usable","openai/session":"client"}`,
			headers: header("not usable"),
			want:    "client",
		},
		{
			name: "an unusable root falls through to the conversation",
			meta: `{"antigravity.google/conversation_id":"c1","antigravity.google/root_conversation_id":""}`,
			want: "c1",
		},
		{name: "a meta that is not an object leaves the header", meta: `7`, headers: header("header"), want: "header"},

		{name: "the longest id", meta: `{"ai.neuraltrust/sessionId":"` + longest + `"}`, want: longest},
		{name: "every accepted character", meta: `{"ai.neuraltrust/sessionId":"azAZ09._:-/+="}`, want: "azAZ09._:-/+="},
		{name: "one character too long", meta: `{"ai.neuraltrust/sessionId":"` + longest + `x"}`},
		{name: "empty id", meta: `{"ai.neuraltrust/sessionId":""}`},
		{name: "null id", meta: `{"ai.neuraltrust/sessionId":null}`},
		{name: "numeric id", meta: `{"ai.neuraltrust/sessionId":7}`},
		{name: "object id", meta: `{"openai/session":{"id":"s-1"}}`},
		{name: "space", meta: `{"ai.neuraltrust/sessionId":"s 1"}`},
		{name: "line break", meta: `{"ai.neuraltrust/sessionId":"s\n1"}`},
		{name: "null byte", meta: `{"ai.neuraltrust/sessionId":"s\u00001"}`},
		{name: "not ascii", meta: `{"ai.neuraltrust/sessionId":"sesión"}`},
		{name: "quotes and braces", meta: `{"ai.neuraltrust/sessionId":"{\"s\"}"}`},
		{name: "codex metadata that is not an object", meta: `{"x-codex-turn-metadata":"s-1"}`},
		{name: "codex metadata without a session", meta: `{"x-codex-turn-metadata":{"turn_id":"t1"}}`},
		{name: "repeated header", headers: header("s-1", "s-2")},
		{name: "header with a space inside", headers: header("s 1")},

		{name: "the transport's session is no conversation", headers: map[string][]string{"Mcp-Session-Id": {"s-1"}}},
		{name: "nor is a trace", headers: map[string][]string{"Sentry-Trace": {"s-1"}, "Traceparent": {"s-1"}}},
		{name: "nor is a key no known client sends", meta: `{"sessionId":"s-1","threadId":"s-1"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := infracontext.WithInboundHeaders(t.Context(), tt.headers)
			assert.Equal(t, tt.want, clientSessionID(ctx, json.RawMessage(tt.meta)))
		})
	}
}

func TestResolveClientSessionID_NamesTheSourceItSkipped(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		meta        string
		header      []string
		id, refused string
	}{
		"nothing sent":            {meta: `{"claudecode/toolUseId":"toolu_1"}`},
		"usable":                  {meta: `{"ai.neuraltrust/sessionId":"s-1"}`, id: "s-1"},
		"the gateway's own key":   {meta: `{"ai.neuraltrust/sessionId":"{s-1}"}`, refused: "ai.neuraltrust/sessionId"},
		"the header":              {header: []string{"{s-1}"}, refused: "X-Session-Id"},
		"a repeated header":       {header: []string{"s-1", "s-2"}, refused: "X-Session-Id"},
		"a client's key":          {meta: `{"openai/session":7}`, refused: "openai/session"},
		"an object with no id":    {meta: `{"x-codex-turn-metadata":{}}`, refused: "x-codex-turn-metadata"},
		"the first of several":    {meta: `{"ai.neuraltrust/sessionId":"","openai/session":""}`, header: []string{""}, refused: "ai.neuraltrust/sessionId"},
		"skipped for the next":    {meta: `{"openai/session":"s-1"}`, header: []string{"{s-1}"}, id: "s-1", refused: "X-Session-Id"},
		"not reached, not judged": {meta: `{"ai.neuraltrust/sessionId":"s-1","openai/session":""}`, id: "s-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			if tt.header != nil {
				ctx = infracontext.WithInboundHeaders(ctx, map[string][]string{"X-Session-Id": tt.header})
			}
			id, refused := resolveClientSessionID(ctx, json.RawMessage(tt.meta))
			assert.Equal(t, tt.id, id)
			assert.Equal(t, tt.refused, refused)
		})
	}
}

func TestClientSessionID_FollowsTheGatewaysSwitch(t *testing.T) {
	t.Parallel()
	meta := json.RawMessage(`{"ai.neuraltrust/sessionId":"s-1"}`)
	for name, tt := range map[string]struct {
		gateway *gatewaydomain.Gateway
		want    string
	}{
		"no gateway":          {want: "s-1"},
		"not configured":      {gateway: &gatewaydomain.Gateway{}, want: "s-1"},
		"on":                  {gateway: &gatewaydomain.Gateway{SessionConfig: &gatewaydomain.SessionConfig{Enabled: new(true)}}, want: "s-1"},
		"off for the gateway": {gateway: &gatewaydomain.Gateway{SessionConfig: &gatewaydomain.SessionConfig{Enabled: new(false)}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := infracontext.WithInboundHeaders(t.Context(), map[string][]string{"X-Session-Id": {"s-1"}})
			assert.Equal(t, tt.want, clientSessionID(appgateway.WithGateway(ctx, tt.gateway), meta))
		})
	}
}

// evaluation is what a TrustGuard evaluate request said of its session.
type evaluation struct {
	direction string
	session   any
	sent      bool
}

type guardServer struct {
	*httptest.Server
	mu   sync.Mutex
	seen []evaluation
}

func newGuardServer(t *testing.T) *guardServer {
	t.Helper()
	g := &guardServer{}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/token") {
			_, _ = w.Write([]byte(`{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`))
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		direction, _ := body["direction"].(string)
		session, sent := body["session_id"]
		g.mu.Lock()
		g.seen = append(g.seen, evaluation{direction: direction, session: session, sent: sent})
		g.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"allow"}`))
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *guardServer) evaluations() []evaluation {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]evaluation(nil), g.seen...)
}

// A tools/call reaches TrustGuard with the client's conversation on both legs,
// however it names the tool, and the gateway records the same one.
func TestToolsCall_TellsTrustGuardTheClientsSession(t *testing.T) {
	t.Parallel()
	const (
		input  = "input"
		output = "output"
	)
	engines := map[string]struct {
		plugin func(baseURL string) *trustguard.Plugin
		// none is what the engine is sent for a call without a session.
		none evaluation
	}{
		"v1": {
			plugin: func(baseURL string) *trustguard.Plugin {
				return trustguard.New(adapter.NewRegistry(), baseURL, 5*time.Second, "test-client", "test-secret", discardLogger())
			},
			none: evaluation{session: "", sent: true},
		},
		"v2": {
			plugin: func(baseURL string) *trustguard.Plugin {
				return trustguard.NewV2(adapter.NewRegistry(), baseURL, 5*time.Second, "test-client", "test-secret", discardLogger())
			},
		},
	}
	calls := map[string]struct {
		params func(w codeWorld) map[string]any
		legs   []string
	}{
		"direct": {
			params: func(w codeWorld) map[string]any {
				return map[string]any{"name": w.n("list_issues"), "arguments": map[string]any{"q": "open"}}
			},
			legs: []string{input, output},
		},
		"by name through the gateway's tool": {
			params: func(w codeWorld) map[string]any {
				return map[string]any{"name": GatewayCallToolName, "arguments": map[string]any{
					"tool": w.n("list_issues"), "arguments": map[string]any{"q": "open"},
				}}
			},
			legs: []string{input, output},
		},
		"by name through the catalog's tool": {
			params: func(w codeWorld) map[string]any {
				return map[string]any{"name": CallToolName, "arguments": map[string]any{
					"name": w.n("list_issues"), "arguments": map[string]any{"q": "open"},
				}}
			},
			legs: []string{input, output},
		},
		"from a program run by name": {
			params: func(w codeWorld) map[string]any {
				return map[string]any{"name": CallToolName, "arguments": map[string]any{
					"name": ExecuteToolName, "arguments": map[string]any{
						"code": `return await tools.` + w.n("list_issues") + `({q: "open"});`,
					},
				}}
			},
			legs: []string{input, output, output},
		},
		"from a program, whose answer is checked too": {
			params: func(w codeWorld) map[string]any {
				return map[string]any{"name": ExecuteToolName, "arguments": map[string]any{
					"code": `return await tools.` + w.n("list_issues") + `({q: "open"});`,
				}}
			},
			legs: []string{input, output, output},
		},
	}
	sessions := map[string]struct {
		meta    map[string]any
		headers map[string][]string
		want    string
	}{
		"named in _meta": {
			meta: map[string]any{"x-codex-turn-metadata": map[string]any{"session_id": testSession, "thread_id": testChildSession}},
			want: testSession,
		},
		"named in the header": {headers: map[string][]string{"X-Session-Id": {testSession}}, want: testSession},
		"not named": {
			meta:    map[string]any{"claudecode/toolUseId": "toolu_1"},
			headers: map[string][]string{"Mcp-Session-Id": {testSession}},
		},
		"named with an unusable id": {meta: map[string]any{"openai/session": "not usable"}},
	}

	for engineName, engine := range engines {
		for callName, call := range calls {
			for sessionName, session := range sessions {
				t.Run(engineName+"/"+callName+"/"+sessionName, func(t *testing.T) {
					t.Parallel()
					guard := newGuardServer(t)
					plugin := engine.plugin(guard.URL)
					registry := appplugins.NewRegistry()
					require.NoError(t, registry.Register(plugin))
					w := newCodeWorld(t, appplugins.NewExecutor(registry, discardLogger()))
					w.rc.Policies = []*policy.Policy{{
						ID:      ids.New[ids.PolicyKind](),
						Name:    "guard",
						Slug:    plugin.Name(),
						Enabled: true,
						Mode:    policy.ModeEnforce,
						Settings: map[string]any{
							"collector_id": "11111111-1111-4111-8111-111111111111",
							"direction":    "request_response",
						},
					}}
					w.rc.PolicyPlan = appplugins.NewStagePlan(registry, w.rc.Policies, discardLogger())

					params := call.params(w)
					params["_meta"] = session.meta
					dispatchToolsCall(t, w, session.headers, params)

					want := make([]evaluation, 0, len(call.legs))
					for _, leg := range call.legs {
						e := engine.none
						if session.want != "" {
							e = evaluation{session: session.want, sent: true}
						}
						e.direction = leg
						want = append(want, e)
					}
					assert.Equal(t, want, guard.evaluations())
					assert.Equal(t, session.want, w.rt.Metadata().SessionID, "the request's trace")
				})
			}
		}
	}
}

// refusingLimiter refuses every call as over the gateway's limit.
type refusingLimiter struct{}

func (refusingLimiter) Check(context.Context, ids.GatewayID) error { return &ratelimitapp.Exceeded{} }

// The gateway records the session of every call it takes, whoever answers it
// and even when a policy blocks it, but not of one the rate limit refuses.
func TestToolsCall_RecordsTheSessionWhateverTheOutcome(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		blocked   bool
		limiter   ratelimitapp.Checker
		tool      func(w codeWorld) string
		arguments string
		wantCode  int64
		want      string
	}{
		"blocked by a policy": {
			blocked:   true,
			tool:      func(w codeWorld) string { return w.n("list_issues") },
			arguments: `{"q":"open"}`,
			wantCode:  CodePolicyBlocked,
			want:      testSession,
		},
		"the gateway's own tool": {
			tool:      func(codeWorld) string { return SearchToolName },
			arguments: `{"query":"issues"}`,
			want:      testSession,
		},
		"refused by the rate limit": {
			limiter:   refusingLimiter{},
			tool:      func(w codeWorld) string { return w.n("list_issues") },
			arguments: `{"q":"open"}`,
			wantCode:  CodeRateLimited,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodeWorld(t, stageExecutor{block: tt.blocked})
			if tt.limiter != nil {
				w.d.limiter = tt.limiter
			}

			_, err := w.d.Dispatch(w.ctx(gatewaydomain.MCPCodeModeOn), w.rc, "", "tools/call", sessionCall(tt.tool(w), tt.arguments))

			if tt.wantCode == 0 {
				require.NoError(t, err)
			} else {
				var rpcErr *RPCError
				require.ErrorAs(t, err, &rpcErr)
				require.Equal(t, tt.wantCode, rpcErr.Code)
			}
			assert.Equal(t, tt.want, w.rt.Metadata().SessionID)
		})
	}
}

func TestToolsCall_RecordsTheSessionOfACallToAnAgent(t *testing.T) {
	t.Parallel()
	w := newAgentWorld(t)
	composer := newTestComposer(&fakeDialer{})
	inventory, err := NewInventoryTool(composer.(SurfaceInventory), nil)
	require.NoError(t, err)
	d := NewRPCDispatcher(composer, NewPluginRunner(nil, nil), nil, nil, nil).
		WithInventoryTool(inventory).
		WithAgentTools(w.tools(t, stageExecutor{}, 0))
	store := &appconsumer.RoutableConsumer{Consumer: consumerdomain.BuildStoreConsumer(w.gw)}

	for _, tool := range []string{CallAgentToolName, GatewayCallToolName} {
		t.Run(tool, func(t *testing.T) {
			rt := trace.New("agent-call", trace.Metadata{Kind: events.KindMCP})

			result, err := d.Dispatch(trace.NewContext(w.ctx("ana"), rt), store, "", "tools/call",
				sessionCall(tool, `{"agent":"Research","message":"hi"}`))

			require.NoError(t, err)
			require.Contains(t, string(result.(json.RawMessage)), "Hello from the agent")
			assert.Equal(t, testSession, rt.Metadata().SessionID)
		})
	}
}

func sessionCall(tool, arguments string) json.RawMessage {
	return json.RawMessage(`{"name":"` + tool + `","arguments":` + arguments + `,"_meta":{"ai.neuraltrust/sessionId":"` + testSession + `"}}`)
}

func dispatchToolsCall(t *testing.T, w codeWorld, headers map[string][]string, params map[string]any) {
	t.Helper()
	raw, err := json.Marshal(params)
	require.NoError(t, err)
	ctx := infracontext.WithInboundHeaders(w.ctx(gatewaydomain.MCPCodeModeOn), headers)
	result, err := w.d.Dispatch(ctx, w.rc, "", "tools/call", raw)
	require.NoError(t, err)
	answer, err := json.Marshal(result)
	require.NoError(t, err)
	require.NotContains(t, string(answer), `"isError":true`)
}
