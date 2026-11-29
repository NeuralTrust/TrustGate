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
	"errors"
	"net/http"
	"strings"
	"testing"

	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func TestUpstreamStatusError_NamesTheServerAndTheStatus(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  *UpstreamStatusError
		want string
	}{
		{&UpstreamStatusError{Server: "ClickHouse", Status: http.StatusForbidden}, "ClickHouse refused the call (HTTP 403 Forbidden)"},
		{&UpstreamStatusError{Server: "ClickHouse", Status: http.StatusBadGateway}, "ClickHouse failed the call (HTTP 502 Bad Gateway)"},
		{&UpstreamStatusError{Server: "ClickHouse", Status: http.StatusTooManyRequests}, "ClickHouse is limiting calls (HTTP 429 Too Many Requests); try again later"},
		{&UpstreamStatusError{Status: http.StatusNotFound}, "the upstream MCP server refused the call (HTTP 404 Not Found)"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("Error() = %q, want %q", got, tc.want)
		}
	}
}

// The client knows the status, not the server; the composer, which routed the
// call, names it.
func TestComposer_InvokeNamesTheServerThatRefusedTheCall(t *testing.T) {
	t.Parallel()
	reg := mcpRegistry(t, "ClickHouse", "https://mcp.clickhouse.example/mcp")
	up := &fakeUpstream{
		tools:   tools("run_select_query"),
		callErr: &UpstreamStatusError{Status: http.StatusForbidden, Err: errors.New("sending tools/call: Forbidden")},
	}
	c := newTestComposer(&fakeDialer{upstreams: map[string]*fakeUpstream{"https://mcp.clickhouse.example/mcp": up}})
	rc := routable(&consumerdomain.Consumer{Type: consumerdomain.TypeMCP, MCP: &consumerdomain.MCPPolicy{FailMode: consumerdomain.FailModeOpen}}, reg)
	ctx := context.Background()

	target, err := c.Resolve(ctx, rc, namedFor(reg, "run_select_query"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	_, err = c.Invoke(ctx, rc, target, json.RawMessage(`{"query":"SELECT 1"}`))
	var refused *UpstreamStatusError
	if !errors.As(err, &refused) {
		t.Fatalf("Invoke error = %v, want UpstreamStatusError", err)
	}
	if want := "ClickHouse refused the call (HTTP 403 Forbidden)"; refused.Error() != want {
		t.Fatalf("Invoke error = %q, want %q", refused.Error(), want)
	}
}

// A program is told what a direct caller is told, even for a 5xx the SDK
// reports as a JSON-RPC "rejected by transport".
func TestCodeMode_AnHTTPErrorIsNamedToTheProgram(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		&UpstreamStatusError{Server: "ClickHouse", Status: http.StatusForbidden, Err: errors.New(`sending "tools/call": Forbidden`)},
		&UpstreamStatusError{Server: "ClickHouse", Status: http.StatusBadGateway, Err: &RPCError{Code: CodeUpstreamError, Message: "rejected by transport"}},
	} {
		var refused *UpstreamStatusError
		errors.As(err, &refused)
		res, fatal := invokeFailure(err, "clickhouse_run_select_query")
		if fatal != nil || res.Err == nil || res.Err.Name != "ToolError" || res.Err.Message != refused.Error() {
			t.Fatalf("invokeFailure(%v) = %+v, %v; want a ToolError saying %q", err, res.Err, fatal, refused.Error())
		}
		if strings.Contains(res.Err.Message, "rejected by transport") {
			t.Fatalf("the program was told %q", res.Err.Message)
		}
	}
}

// The program's span for a refused call carries the upstream's status, as a
// direct call's does, not the 200 of a tool that answered with an error.
func TestCodeMode_ARefusedCallsSpanCarriesTheUpstreamStatus(t *testing.T) {
	t.Parallel()
	refused := &UpstreamStatusError{Server: "ClickHouse", Status: http.StatusForbidden}
	res, _ := invokeFailure(refused, "clickhouse_run_select_query")

	span := &trace.Span{}
	finishProgramSpan(span, res, nil, refused.Status)
	attrs, ok := span.MCPAttrsCopy()
	if !ok || attrs.UpstreamStatus != http.StatusForbidden {
		t.Fatalf("span = %+v, want upstream status 403", attrs)
	}

	answered := &trace.Span{}
	finishProgramSpan(answered, callError("ToolError", "no such table"), nil, 0)
	if attrs, _ := answered.MCPAttrsCopy(); attrs.UpstreamStatus != http.StatusOK {
		t.Fatalf("a tool that answered with an error: span = %+v, want 200", attrs)
	}
}
