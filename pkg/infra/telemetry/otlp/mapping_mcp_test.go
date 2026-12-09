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

package otlp

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/stretchr/testify/assert"
)

func TestEventToRecord_MCPAttributes(t *testing.T) {
	t.Parallel()
	evt := &events.Event{
		SchemaVersion:    events.SchemaVersion,
		Kind:             events.KindMCP,
		TraceID:          "trace-mcp",
		GatewayID:        "gw-1",
		TenantID:         "team-1",
		Consumer:         events.Consumer{ID: "c-1", Name: "agent"},
		PrincipalSubject: "my-api-key",
		PrincipalMethod:  "api_key",
		PrincipalEmail:   "ada@asana.com",
		Status:           events.Status{Code: 200},
		Request:          events.Request{Method: "POST", Path: "/mcp"},
		Response:         events.Response{StatusCode: 200},
		Latency:          events.Latency{TotalMs: 200, ProviderMs: i64ptr(120), GatewayMs: 80},
		MCP: &events.MCP{
			Method:            "tools/call",
			Operation:         "tool",
			ServerName:        "asana",
			RegistryID:        "reg-7",
			Host:              "mcp.asana.com",
			CatalogCode:       "com.asana/mcp",
			Transport:         "streamable-http",
			Tool:              "search",
			UpstreamTool:      "search",
			Targets:           3,
			UpstreamStatus:    http.StatusOK,
			UpstreamLatencyMs: 120,
			AccountRef:        "ada@asana.com",
			Decision:          "failed_open",
			ToolRisk:          "destructive",
			ToolOpenWorld:     new(false),
		},
	}

	rec := eventToRecord(evt)
	attrs := attrsOf(rec)

	assert.Equal(t, events.KindMCP, attrs[attrKind].AsString())
	assert.Equal(t, "my-api-key", attrs[attrPrincipalSubject].AsString())
	assert.Equal(t, "api_key", attrs[attrPrincipalMethod].AsString())
	assert.Equal(t, "ada@asana.com", attrs[attrPrincipalEmail].AsString())
	assert.Equal(t, "tools/call", attrs[attrMCPMethod].AsString())
	assert.Equal(t, "tool", attrs[attrMCPOperation].AsString())
	assert.Equal(t, "asana", attrs[attrMCPServerName].AsString())
	assert.Equal(t, "mcp.asana.com", attrs[attrMCPHost].AsString())
	assert.Equal(t, "com.asana/mcp", attrs[attrMCPCatalogCode].AsString())
	assert.Equal(t, "streamable-http", attrs[attrMCPTransport].AsString())
	assert.Equal(t, "search", attrs[attrMCPTool].AsString())
	assert.Equal(t, int64(http.StatusOK), attrs[attrMCPUpstreamStatus].AsInt64())
	assert.Equal(t, int64(3), attrs[attrMCPTargets].AsInt64())
	assert.Equal(t, int64(120), attrs[attrMCPUpstreamLatencyMs].AsInt64())
	assert.Equal(t, "ada@asana.com", attrs[attrMCPAccountRef].AsString())
	assert.Equal(t, "failed_open", attrs[attrMCPDecision].AsString())
	assert.Equal(t, "destructive", attrs[attrMCPToolRisk].AsString())
	assert.False(t, attrs[attrMCPToolOpenWorld].AsBool())
}

// TestEventToRecord_MCPDecisionEmptyWhenNothingFailed proves the new
// decision attribute is additive: a normal MCP call (nothing failed open)
// never emits trustgate.mcp.decision at all, rather than an empty string.
func TestEventToRecord_MCPDecisionEmptyWhenNothingFailed(t *testing.T) {
	t.Parallel()
	evt := &events.Event{
		SchemaVersion: events.SchemaVersion,
		Kind:          events.KindMCP,
		Status:        events.Status{Code: 200},
		Request:       events.Request{Method: "POST", Path: "/mcp"},
		Response:      events.Response{StatusCode: 200},
		MCP:           &events.MCP{Method: "tools/call"},
	}

	rec := eventToRecord(evt)
	attrs := attrsOf(rec)

	_, hasDecision := attrs[attrMCPDecision]
	assert.False(t, hasDecision, "an unset decision must not appear as an empty attribute")
	_, hasRisk := attrs[attrMCPToolRisk]
	_, hasOpenWorld := attrs[attrMCPToolOpenWorld]
	assert.False(t, hasRisk || hasOpenWorld, "an unannotated tool must emit neither risk attribute")
}

func TestEventToRecord_LLMKindNoMCP(t *testing.T) {
	t.Parallel()
	evt := fullEvent()
	evt.Kind = events.KindLLM

	rec := eventToRecord(evt)
	attrs := attrsOf(rec)

	assert.Equal(t, events.KindLLM, attrs[attrKind].AsString())
	_, hasMethod := attrs[attrMCPMethod]
	assert.False(t, hasMethod)
}

// A Code Mode program's request carries how many calls it made and the
// distinct tools it called, in the order it first called them.
func TestEventToRecord_MCPProgramCalls(t *testing.T) {
	t.Parallel()
	evt := &events.Event{
		SchemaVersion: events.SchemaVersion,
		Kind:          events.KindMCP,
		Status:        events.Status{Code: 200},
		Request:       events.Request{Method: "POST", Path: "/mcp"},
		Response:      events.Response{StatusCode: 200},
		MCP: &events.MCP{Method: "tools/call", Tool: "trustgate_query", Calls: []events.MCPCall{
			{Tool: "linear_list_issues"}, {Tool: "linear_list_comments"}, {Tool: "linear_list_comments"},
		}, ProgramBytesRead: 48_000, ProgramBytesReturned: 120},
	}
	attrs := attrsOf(eventToRecord(evt))
	assert.Equal(t, int64(3), attrs[attrMCPProgramCalls].AsInt64())
	assert.Equal(t, []string{"linear_list_issues", "linear_list_comments"}, attrs[attrMCPProgramTools].AsStringSlice())
	assert.Equal(t, int64(48_000), attrs[attrMCPProgramBytesRead].AsInt64())
	assert.Equal(t, int64(120), attrs[attrMCPProgramBytesRet].AsInt64())

	evt.MCP.Calls, evt.MCP.ProgramBytesRead, evt.MCP.ProgramBytesReturned = nil, 0, 0
	attrs = attrsOf(eventToRecord(evt))
	for _, key := range []string{attrMCPProgramCalls, attrMCPProgramBytesRead, attrMCPProgramBytesRet} {
		_, has := attrs[key]
		assert.False(t, has, "a request that is not a program carries no %s", key)
	}
}

// A program that made no call still returned something: what it returned is
// recorded, with nothing read.
func TestEventToRecord_MCPProgramWithoutCalls(t *testing.T) {
	t.Parallel()
	evt := &events.Event{
		SchemaVersion: events.SchemaVersion,
		Kind:          events.KindMCP,
		Status:        events.Status{Code: 200},
		Request:       events.Request{Method: "POST", Path: "/mcp"},
		Response:      events.Response{StatusCode: 200},
		MCP:           &events.MCP{Method: "tools/call", Tool: "trustgate_query", ProgramBytesReturned: 2},
	}
	attrs := attrsOf(eventToRecord(evt))
	assert.Equal(t, int64(0), attrs[attrMCPProgramBytesRead].AsInt64())
	assert.Equal(t, int64(2), attrs[attrMCPProgramBytesRet].AsInt64())
}

func TestEventToRecord_MCPMetaTool(t *testing.T) {
	t.Parallel()
	for _, meta := range []bool{true, false} {
		evt := &events.Event{
			SchemaVersion: events.SchemaVersion,
			Kind:          events.KindMCP,
			TraceID:       "trace-meta",
			Status:        events.Status{Code: 200},
			Response:      events.Response{StatusCode: 200},
			MCP:           &events.MCP{Method: "tools/call", Tool: "trustgate_search", MetaTool: meta},
		}

		attrs := attrsOf(eventToRecord(evt))

		v, ok := attrs[attrMCPMetaTool]
		assert.Equal(t, meta, ok, "meta_tool is emitted only when set")
		if meta {
			assert.True(t, v.AsBool())
		}
	}
}
