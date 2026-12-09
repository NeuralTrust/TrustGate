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

package metrics

import (
	"context"
	"net/http"
	"testing"
	"time"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mcpSpan(name string, attrs *trace.MCPAttrs, latency time.Duration) *trace.Span {
	span := &trace.Span{Type: trace.SpanMCP, Name: name, MCP: attrs}
	span.SetLatency(latency)
	return span
}

func TestBuilder_MCPFoldsUpstreamAndLatency(t *testing.T) {
	rt := trace.New("trace-mcp", trace.Metadata{
		GatewayID:        "gw-1",
		TenantID:         "team-9",
		ConsumerID:       "c-1",
		ConsumerName:     "agent",
		PrincipalSubject: "alice",
		PrincipalMethod:  "jwt",
		PrincipalEmail:   "alice@example.com",
		Kind:             events.KindMCP,
	})
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method:         "tools/call",
		Operation:      "tool",
		Tool:           "search",
		UpstreamTool:   "search",
		ServerName:     "asana",
		RegistryID:     "reg-7",
		Host:           "mcp.asana.com",
		CatalogCode:    "com.asana/mcp",
		Transport:      "streamable-http",
		UpstreamStatus: http.StatusOK,
		AccountRef:     "ada@asana.com",
	}, 120*time.Millisecond))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp", Body: []byte(`{"jsonrpc":"2.0"}`)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"result":{}}`)}
	start := time.UnixMilli(2_000_000)
	end := start.Add(200 * time.Millisecond)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	assert.Equal(t, events.KindMCP, evt.Kind)
	assert.Equal(t, "team-9", evt.TenantID)
	assert.Equal(t, "c-1", evt.Consumer.ID)
	assert.Equal(t, "alice", evt.PrincipalSubject)
	assert.Equal(t, "jwt", evt.PrincipalMethod)
	assert.Equal(t, "alice@example.com", evt.PrincipalEmail)
	require.NotNil(t, evt.MCP)
	assert.Equal(t, "tools/call", evt.MCP.Method)
	assert.Equal(t, "tool", evt.MCP.Operation)
	assert.Equal(t, "search", evt.MCP.Tool)
	assert.Equal(t, "mcp.asana.com", evt.MCP.Host)
	assert.Equal(t, "asana", evt.MCP.ServerName)
	assert.Equal(t, "com.asana/mcp", evt.MCP.CatalogCode)
	assert.Equal(t, http.StatusOK, evt.MCP.UpstreamStatus)
	assert.Equal(t, "ada@asana.com", evt.MCP.AccountRef)
	assert.Equal(t, int64(120), evt.MCP.UpstreamLatencyMs)

	assert.Equal(t, int64(200), evt.Latency.TotalMs)
	require.NotNil(t, evt.Latency.ProviderMs)
	assert.Equal(t, int64(120), *evt.Latency.ProviderMs)
	assert.Equal(t, int64(0), evt.Latency.PoliciesMs)
	assert.Equal(t, int64(80), evt.Latency.GatewayMs)

	assert.Nil(t, evt.Usage)
	assert.Nil(t, evt.Cost)
	assert.Empty(t, evt.Attempts)
	assert.Empty(t, evt.PolicyChain)
	assert.False(t, evt.IsFlagged)
	assert.Empty(t, evt.Security)
}

func TestBuilder_MCPCopiesAccountRefToPrincipalEmail(t *testing.T) {
	rt := trace.New("trace-mcp-email", trace.Metadata{
		GatewayID:        "gw-1",
		PrincipalSubject: "my-api-key",
		PrincipalMethod:  "api_key",
		Kind:             events.KindMCP,
	})
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method:     "tools/call",
		Operation:  "tool",
		Tool:       "search",
		ServerName: "gmail",
		AccountRef: "ada@gmail.com",
	}, 10*time.Millisecond))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp"}
	resp := &infracontext.ResponseContext{StatusCode: 200}
	start := time.UnixMilli(2_000_000)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

	assert.Equal(t, "my-api-key", evt.PrincipalSubject)
	assert.Equal(t, "api_key", evt.PrincipalMethod)
	assert.Equal(t, "ada@gmail.com", evt.PrincipalEmail)
	require.NotNil(t, evt.MCP)
	assert.Equal(t, "gmail", evt.MCP.ServerName)
	assert.Equal(t, "search", evt.MCP.Tool)
	assert.Equal(t, "ada@gmail.com", evt.MCP.AccountRef)
}

func TestBuilder_MCPFoldsPolicyChain(t *testing.T) {
	rt := trace.New("trace-mcp-policy", trace.Metadata{
		GatewayID:  "gw-1",
		TenantID:   "team-9",
		ConsumerID: "c-1",
		Kind:       events.KindMCP,
	})
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "block", ScoreLabel: "jailbreak"},
		403, 31*time.Millisecond, ""))
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method:         "tools/call",
		Operation:      "tool",
		Tool:           "list_projects",
		UpstreamStatus: http.StatusForbidden,
		RPCErrorCode:   -32001,
	}, 3*time.Millisecond))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp"}
	resp := &infracontext.ResponseContext{StatusCode: 200}
	start := time.UnixMilli(2_000_000)
	end := start.Add(34 * time.Millisecond)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	assert.Equal(t, events.KindMCP, evt.Kind)
	require.NotNil(t, evt.MCP)
	assert.Equal(t, http.StatusForbidden, evt.MCP.UpstreamStatus)
	assert.Equal(t, -32001, evt.MCP.RPCErrorCode)
	assert.Equal(t, http.StatusForbidden, evt.Response.StatusCode)
	assert.Equal(t, http.StatusForbidden, evt.Status.Code)

	require.Len(t, evt.PolicyChain, 1)
	assert.Equal(t, "trustguard", evt.PolicyChain[0].Name)
	assert.Equal(t, "pre_request", evt.PolicyChain[0].Stage)
	assert.Equal(t, "block", evt.PolicyChain[0].Decision)
	assert.True(t, evt.PolicyChain[0].Flagged)
	assert.True(t, evt.IsFlagged)
	assert.Equal(t, []string{"jailbreak"}, evt.Security)

	assert.Equal(t, int64(34), evt.Latency.TotalMs)
	require.NotNil(t, evt.Latency.ProviderMs)
	assert.Equal(t, int64(3), *evt.Latency.ProviderMs)
	assert.Equal(t, int64(31), evt.Latency.PoliciesMs)
	assert.Equal(t, int64(0), evt.Latency.GatewayMs)
}

func TestBuilder_LLMKindDefault(t *testing.T) {
	rt := trace.New("trace-llm", trace.Metadata{GatewayID: "gw-1"})
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

	assert.Equal(t, events.KindLLM, evt.Kind)
	assert.Nil(t, evt.MCP)
}

func mcpRequest() (*infracontext.RequestContext, *infracontext.ResponseContext, time.Time, time.Time) {
	start := time.UnixMilli(3_000_000)
	return &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp"},
		&infracontext.ResponseContext{StatusCode: 200},
		start, start.Add(20 * time.Millisecond)
}

// A policy the scope left out is visible in mcp.policy_scope and nowhere else:
// policies[] keeps listing only the plugins that ran.
func TestBuilder_MCPCopiesPolicyScopeAndKeepsSkippedOutOfTheChain(t *testing.T) {
	rt := trace.New("trace-mcp-scope", trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "allow"}, 200, 5*time.Millisecond, ""))
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method:         "tools/call",
		Operation:      "tool",
		Tool:           "run_query",
		ServerName:     "snowflake",
		UpstreamStatus: http.StatusOK,
		PolicyScope: &trace.MCPPolicyScope{
			Evaluated: 2,
			Matched:   []string{"pol-a"},
			Skipped:   []trace.MCPSkippedPolicy{{ID: "pol-d", Name: "finance-dlp", Reason: "principal"}},
		},
	}, 10*time.Millisecond))
	req, resp, start, end := mcpRequest()

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	require.NotNil(t, evt.MCP)
	require.NotNil(t, evt.MCP.PolicyScope)
	assert.Equal(t, 2, evt.MCP.PolicyScope.Evaluated)
	assert.Equal(t, []string{"pol-a"}, evt.MCP.PolicyScope.Matched)
	assert.Equal(t, []events.MCPSkippedPolicy{{ID: "pol-d", Name: "finance-dlp", Reason: "principal"}},
		evt.MCP.PolicyScope.Skipped)
	assert.Equal(t, "snowflake", evt.MCP.ServerName, "the upstream still travels next to the decision")

	require.Len(t, evt.PolicyChain, 1)
	assert.Equal(t, "trustguard", evt.PolicyChain[0].Name)
	for _, entry := range evt.PolicyChain {
		assert.NotEqual(t, "finance-dlp", entry.Name, "a skipped policy never enters policies[]")
	}
	assert.Equal(t, int64(5), evt.Latency.PoliciesMs, "policies_ms only counts what ran")
}

// G3: the consumer's unscoped trustguard and a global scoped trustguard both
// run. policies[] shows both executions; policy_scope says the scoped one was
// there by a match, which is how a reader tells the two apart.
func TestBuilder_MCPDoubleTrustGuardListsBothAndTheGlobalInMatched(t *testing.T) {
	rt := trace.New("trace-mcp-double-tg", trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "allow"}, 200, 4*time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "allow"}, 200, 6*time.Millisecond, ""))
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method:         "tools/call",
		Operation:      "tool",
		Tool:           "run_query",
		UpstreamStatus: http.StatusOK,
		PolicyScope:    &trace.MCPPolicyScope{Evaluated: 1, Matched: []string{"pol-global-tg"}},
	}, 3*time.Millisecond))
	req, resp, start, end := mcpRequest()

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	require.Len(t, evt.PolicyChain, 2)
	assert.Equal(t, "trustguard", evt.PolicyChain[0].Name)
	assert.Equal(t, "trustguard", evt.PolicyChain[1].Name)
	require.NotNil(t, evt.MCP.PolicyScope)
	assert.Equal(t, []string{"pol-global-tg"}, evt.MCP.PolicyScope.Matched)
	assert.Empty(t, evt.MCP.PolicyScope.Skipped)
	assert.Equal(t, int64(10), evt.Latency.PoliciesMs)
}

// RUN-1675: PluginRunner stamps decision=failed_open directly onto the MCP
// span (via Span.SetMCPDecision) when a plugin stage failed on a non-block
// error before any per-plugin span existed to carry it. Build must fold that
// straight through to evt.MCP.Decision, next to (not instead of) the
// per-plugin decisions already in policy_chain[].
func TestBuilder_MCPFoldsFailedOpenDecision(t *testing.T) {
	rt := trace.New("trace-mcp-failopen", trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method:         "tools/call",
		Operation:      "tool",
		Tool:           "search",
		UpstreamStatus: http.StatusOK,
		Decision:       "failed_open",
	}, 5*time.Millisecond))
	req, resp, start, end := mcpRequest()

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	require.NotNil(t, evt.MCP)
	assert.Equal(t, "failed_open", evt.MCP.Decision)
}

// A normal call, where nothing failed open, must carry an empty Decision —
// the zero value, not some other sentinel — so a reader can tell the two
// cases apart and appendStr in the OTLP mapper correctly omits the attribute.
func TestBuilder_MCPDecisionEmptyWhenNothingFailedOpen(t *testing.T) {
	rt := trace.New("trace-mcp-ok", trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method:         "tools/call",
		Operation:      "tool",
		Tool:           "search",
		UpstreamStatus: http.StatusOK,
	}, 5*time.Millisecond))
	req, resp, start, end := mcpRequest()

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	require.NotNil(t, evt.MCP)
	assert.Empty(t, evt.MCP.Decision)
}

func TestBuilder_MCPDiscoveryCarriesNoPolicyScope(t *testing.T) {
	rt := trace.New("trace-mcp-discovery", trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
	_ = rt.AddSpan(mcpSpan("tools/list", &trace.MCPAttrs{
		Method:         "tools/list",
		Operation:      "discovery",
		Targets:        2,
		UpstreamStatus: http.StatusOK,
	}, 8*time.Millisecond))
	req, resp, start, end := mcpRequest()

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	require.NotNil(t, evt.MCP)
	assert.Equal(t, "discovery", evt.MCP.Operation)
	assert.Nil(t, evt.MCP.PolicyScope)
	assert.Empty(t, evt.PolicyChain)
}

// A Code Mode program's request is one event: its own span describes the
// program, and each call the program made is listed under it.
func TestBuilder_MCPListsAProgramsCalls(t *testing.T) {
	rt := trace.New("trace-program", trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method: "tools/call", Operation: "tool", Tool: "trustgate_query", UpstreamStatus: http.StatusOK,
		ProgramBytesRead: 48_000, ProgramBytesReturned: 120,
	}, 300*time.Millisecond))
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method: "tools/call", Operation: "tool", Tool: "linear_list_issues", UpstreamTool: "list_issues",
		ServerName: "linear", RegistryID: "reg-1", UpstreamStatus: http.StatusOK, ToolRisk: "read_only", Program: "trustgate_query",
	}, 80*time.Millisecond))
	refused := mcpSpan("tools/call", &trace.MCPAttrs{
		Method: "tools/call", Operation: "tool", Tool: "linear_save_comment", RegistryID: "reg-1",
		UpstreamStatus: http.StatusForbidden, RPCErrorCode: -32001, Program: "trustgate_query",
	}, time.Millisecond)
	refused.SetError("NotAllowedError: linear_save_comment may change something, the issue ENG-9 is private")
	_ = rt.AddSpan(refused)

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp", Body: []byte(`{}`)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{}`)}
	start := time.UnixMilli(2_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(400*time.Millisecond))

	require.NotNil(t, evt.MCP)
	assert.Equal(t, "trustgate_query", evt.MCP.Tool, "the event is the program's request")
	assert.Equal(t, int64(300), evt.MCP.UpstreamLatencyMs, "the calls' time is inside the program's")
	assert.Equal(t, int64(48_000), evt.MCP.ProgramBytesRead)
	assert.Equal(t, int64(120), evt.MCP.ProgramBytesReturned)
	require.Len(t, evt.MCP.Calls, 2)
	assert.Equal(t, events.MCPCall{
		Tool: "linear_list_issues", UpstreamTool: "list_issues", ServerName: "linear", RegistryID: "reg-1",
		UpstreamStatus: http.StatusOK, LatencyMs: 80, ToolRisk: "read_only",
	}, evt.MCP.Calls[0])
	assert.Equal(t, "NotAllowedError", evt.MCP.Calls[1].Error, "only the error's name, never what its message quoted")
}

func TestBuilder_MCPMarksTheGatewaysOwnTool(t *testing.T) {
	tests := []struct {
		name string
		tool string
		meta bool
	}{
		{name: "a gateway tool", tool: "trustgate_search", meta: true},
		{name: "a catalog tool", tool: "microsoft_docs_search", meta: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := trace.New("trace-"+tt.tool, trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
			_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{Method: "tools/call", Operation: "tool", Tool: tt.tool}, time.Millisecond))
			if tt.meta {
				rt.MarkMetaTool()
			}
			req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp"}
			resp := &infracontext.ResponseContext{StatusCode: http.StatusOK}
			start := time.UnixMilli(3_000_000)

			evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

			require.NotNil(t, evt.MCP)
			assert.Equal(t, tt.meta, evt.MCP.MetaTool)
		})
	}
}

func TestBuilder_MCPMarksAProgramNotTheToolsItCalled(t *testing.T) {
	rt := trace.New("trace-program-meta", trace.Metadata{GatewayID: "gw-1", Kind: events.KindMCP})
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{Method: "tools/call", Operation: "tool", Tool: "trustgate_query"}, 300*time.Millisecond))
	_ = rt.AddSpan(mcpSpan("tools/call", &trace.MCPAttrs{
		Method: "tools/call", Operation: "tool", Tool: "linear_list_issues", RegistryID: "reg-1", Program: "trustgate_query",
	}, 80*time.Millisecond))
	rt.MarkMetaTool()
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp"}
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK}
	start := time.UnixMilli(4_000_000)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(400*time.Millisecond))

	require.NotNil(t, evt.MCP)
	assert.Equal(t, "trustgate_query", evt.MCP.Tool, "the flag names the program's own tool")
	assert.True(t, evt.MCP.MetaTool)
	require.Len(t, evt.MCP.Calls, 1, "the tools the program called stay apart, and carry no flag")
}
