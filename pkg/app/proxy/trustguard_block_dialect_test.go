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

package proxy_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/trustguard"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

const runawayText = "Runaway stopped this: run was called 5 times in a row with the same arguments."

// blockingGuard answers a block by control, with reason in its evidence, on
// direction, and allow on the other one.
func blockingGuard(t *testing.T, direction, control, reason string) *httptest.Server {
	t.Helper()
	block := trustguard.GuardResponse{Status: "block", Findings: []trustguard.GuardFinding{{
		Source:   &trustguard.GuardFindingSource{Kind: "control", Plugin: control},
		Signal:   &trustguard.GuardFindingSignal{Type: control, Confidence: 1},
		Outcome:  &trustguard.GuardFindingOutcome{Action: "block"},
		Evidence: map[string]any{"reason": reason},
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/token" {
			_, _ = w.Write([]byte(`{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`))
			return
		}
		var req struct {
			Direction string `json:"direction"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		answer := trustguard.GuardResponse{Status: "allow"}
		if req.Direction == direction {
			answer = block
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type blockDialect struct {
	name, request, response string
	source                  adapter.Format
}

var blockDialects = []blockDialect{
	{name: "openai chat", source: adapter.FormatOpenAI,
		request:  `{"model":"m","messages":[{"role":"user","content":"go"}]}`,
		response: `{"choices":[{"message":{"role":"assistant","content":"hi"}}]}`},
	{name: "openai responses", source: adapter.FormatOpenAIResponses,
		request:  `{"model":"m","input":"go"}`,
		response: `{"id":"r","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"}]}]}`},
	{name: "anthropic", source: adapter.FormatAnthropic,
		request:  `{"model":"m","max_tokens":9,"messages":[{"role":"user","content":"go"}]}`,
		response: `{"type":"message","role":"assistant","content":[{"type":"text","text":"hi"}]}`},
	{name: "gemini", source: adapter.FormatGemini,
		request:  `{"contents":[{"role":"user","parts":[{"text":"go"}]}]}`,
		response: `{"candidates":[{"content":{"role":"model","parts":[{"text":"hi"}]}}]}`},
	{name: "cohere", source: adapter.FormatCohere,
		request:  `{"model":"m","messages":[{"role":"user","content":"go"}]}`,
		response: `{"message":{"role":"assistant","content":[{"type":"text","text":"hi"}]}}`},
	{name: "bedrock", source: adapter.FormatBedrock,
		request:  `{"messages":[{"role":"user","content":[{"text":"go"}]}]}`,
		response: `{"output":{"message":{"role":"assistant","content":[{"text":"hi"}]}}}`},
}

// forwardBlocked sends d's request through a policy that calls the guard at
// guardURL. The provider is only called when the block is on the response.
func forwardBlocked(t *testing.T, guardURL, direction string, d blockDialect) *appproxy.ForwardResult {
	t.Helper()
	plugin := trustguard.NewV2(adapter.NewRegistry(), guardURL, 5*time.Second, "test-client", "test-secret", newTestLogger())
	gatewayID := ids.New[ids.GatewayKind]()
	rc := routableConsumerWith(gatewayID, backendFor(gatewayID, "openai"))
	rc.Policies = []*policy.Policy{{
		ID: ids.New[ids.PolicyKind](), Name: plugin.Name(), Slug: plugin.Name(), Enabled: true, Mode: policy.ModeEnforce,
		Settings: map[string]any{"collector_id": "11111111-1111-4111-8111-111111111111"},
	}}
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(plugin))
	rc.PolicyPlan = appplugins.NewStagePlan(reg, rc.Policies, newTestLogger())
	invoker := proxymocks.NewProviderInvoker(t)
	if direction == appplugins.BlockDirectionOutput {
		invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
			Return(&appproxy.ProviderResponse{StatusCode: http.StatusOK, Body: []byte(d.response)}, nil).Once()
	}

	res, err := forwarderWithPlugin(t, invoker, plugin).Forward(t.Context(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc,
		Request: &infracontext.RequestContext{SourceFormat: string(d.source), ProxyCapability: "chat", Body: []byte(d.request)},
	})
	require.NoError(t, err)
	return res
}

// TestForward_ExplainedBlockAnswersInTheClientsDialect: a block TrustGuard
// explains is a 403, never a 429, whose text the client's SDK can read, on the
// request leg and on the response leg.
func TestForward_ExplainedBlockAnswersInTheClientsDialect(t *testing.T) {
	t.Parallel()

	nested := func(body map[string]any) any {
		inner, _ := body["error"].(map[string]any)
		return inner["message"]
	}
	top := func(body map[string]any) any { return body["message"] }
	want := map[string]struct {
		message func(map[string]any) any
		member  string
		value   any
	}{
		"openai chat":      {message: nested, member: "type", value: "trustguard_blocked"},
		"openai responses": {message: nested, member: "type", value: "trustguard_blocked"},
		"anthropic":        {message: nested, member: "type", value: "error"},
		"gemini":           {message: nested, member: "type", value: "trustguard_blocked"},
		"cohere":           {message: top, member: "type", value: "trustguard_blocked"},
		"bedrock":          {message: top, member: "__type", value: "AccessDeniedException"},
	}
	for _, direction := range []string{appplugins.BlockDirectionInput, appplugins.BlockDirectionOutput} {
		srv := blockingGuard(t, direction, "runaway_execution", runawayText)
		for _, tt := range blockDialects {
			t.Run(direction+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				res := forwardBlocked(t, srv.URL, direction, tt)
				require.Equal(t, http.StatusForbidden, res.StatusCode)
				assert.Equal(t, errcode.PolicyBlocked, res.ErrorCode)
				assert.Equal(t, []string{direction}, res.Headers[appplugins.BlockDirectionHeader])
				var body map[string]any
				require.NoError(t, json.Unmarshal(res.Body, &body))
				assert.Equal(t, runawayText, want[tt.name].message(body))
				assert.Equal(t, want[tt.name].value, body[want[tt.name].member])
				assert.Equal(t, "runaway_execution", body["reason"])
				assert.Equal(t, direction, body["direction"])
			})
		}
	}
}

// TestForward_OtherBlocksKeepTheFlatBody: the consumers of the flat body read
// its exact members, and the reason of these controls can name internal assets.
func TestForward_OtherBlocksKeepTheFlatBody(t *testing.T) {
	t.Parallel()

	for _, direction := range []string{appplugins.BlockDirectionInput, appplugins.BlockDirectionOutput} {
		srv := blockingGuard(t, direction, "jailbreak", "asset Payroll")
		for _, tt := range blockDialects {
			t.Run(direction+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				res := forwardBlocked(t, srv.URL, direction, tt)
				require.Equal(t, http.StatusForbidden, res.StatusCode)
				assert.Equal(t, errcode.PromptInjection, res.ErrorCode)
				assert.JSONEq(t, `{"status":"block","message":"Request blocked by security policy: jailbreak.","type":"trustguard_blocked",
					"direction":"`+direction+`","reason":"jailbreak","plugin":"jailbreak"}`, string(res.Body))
			})
		}
	}
}
