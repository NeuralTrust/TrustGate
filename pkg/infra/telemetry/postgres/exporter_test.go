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

package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDataClassIsRaw(t *testing.T) {
	t.Parallel()
	assert.Equal(t, metrics.Raw, (&Exporter{}).DataClass())
}

func TestBuildInsertSQL(t *testing.T) {
	t.Parallel()
	want := "INSERT INTO " + metrics.TableName + " (trace_id, gateway_id, tenant_id, occurred_on, schema_version, request_body, response_body, client_trace_id, mcp_session_id, " +
		"gateway_mcp_host, url_path, consumer_id, consumer_name, principal_method, key_kind, http_status, mcp_meta_tool) " +
		"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) ON CONFLICT (trace_id) DO NOTHING"
	assert.Equal(t, want, buildInsertSQL(metrics.TableName))
}

func TestToRecordMapsSensibleViewAndStampsSchemaVersion(t *testing.T) {
	t.Parallel()

	resp := "resp-body"
	evt := events.Event{
		SchemaVersion: events.SchemaVersion,
		TraceID:       "t1",
		GatewayID:     "g1",
		TenantID:      "team1",
		OccurredOn:    42,
		IP:            "1.2.3.4",
		ClientTraceID: "4bf92f3577b34da6a3ce929d0e0e4736",
		MCPSessionID:  "mcp-sess-1",
		Request:       events.Request{Body: "req-body", Headers: map[string][]string{"h": {"v"}}},
		Response:      events.Response{Body: &resp, StatusCode: 200},
	}

	rec := toRecord(evt.SensibleView())

	assert.Equal(t, "t1", rec.TraceID)
	assert.Equal(t, "g1", rec.GatewayID)
	require.NotNil(t, rec.TenantID)
	assert.Equal(t, "team1", *rec.TenantID)
	assert.Equal(t, int64(42), rec.OccurredOn)
	assert.Equal(t, metrics.SchemaVersion, rec.SchemaVersion)
	assert.Equal(t, "req-body", rec.RequestBody)
	require.NotNil(t, rec.ResponseBody)
	assert.Equal(t, "resp-body", *rec.ResponseBody)
	require.NotNil(t, rec.ClientTraceID)
	assert.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", *rec.ClientTraceID)
	require.NotNil(t, rec.MCPSessionID)
	assert.Equal(t, "mcp-sess-1", *rec.MCPSessionID)
}

func TestInsertFieldsFollowInsertColumns(t *testing.T) {
	t.Parallel()
	cols := make([]string, len(insertFields))
	for i, f := range insertFields {
		cols[i] = f.column
	}
	assert.Equal(t, metrics.InsertColumns(), cols, "insert args must bind in the order of the insert columns")
}

func TestToRecordMapsTheRequestMetadata(t *testing.T) {
	t.Parallel()

	evt := events.Event{
		TraceID:         "t3",
		GatewayID:       "g3",
		GatewayMCPHost:  "default-70293662.mcp.dev.neuraltrust.ai",
		Consumer:        events.Consumer{ID: "c-1", Name: "billing"},
		PrincipalMethod: "api_key",
		AuthKind:        "application",
		Request:         events.Request{Body: "{}", Path: "/billing/mcp"},
		Response:        events.Response{StatusCode: 403},
	}

	rec := toRecord(evt.SensibleView())

	assert.Equal(t, "default-70293662.mcp.dev.neuraltrust.ai", rec.GatewayMCPHost)
	assert.Equal(t, "/billing/mcp", rec.URLPath)
	assert.Equal(t, "c-1", rec.ConsumerID)
	assert.Equal(t, "billing", rec.ConsumerName)
	assert.Equal(t, "api_key", rec.PrincipalMethod)
	assert.Equal(t, "application", rec.KeyKind)
	assert.Equal(t, int32(403), rec.HTTPStatus)

	args := insertArgs(rec)
	require.Len(t, args, len(metrics.InsertColumns()))
	for i, col := range metrics.InsertColumns() {
		if col == metrics.ColumnHTTPStatus {
			assert.Equal(t, int32(403), args[i])
		}
		if col == metrics.ColumnGatewayMCPHost {
			assert.Equal(t, "default-70293662.mcp.dev.neuraltrust.ai", args[i])
		}
	}
}

func TestToRecordMarksTheGatewaysOwnTool(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		mcp  *events.MCP
		want bool
	}{
		"gateway tool": {mcp: &events.MCP{Method: "tools/call", Tool: "trustgate_search", MetaTool: true}, want: true},
		"catalog tool": {mcp: &events.MCP{Method: "tools/call", Tool: "microsoft_learn_microsoft_docs_search"}},
		"not MCP":      {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			evt := events.Event{TraceID: "t4", GatewayID: "g4", MCP: tc.mcp, Request: events.Request{Body: "{}"}}

			rec := toRecord(evt.SensibleView())

			assert.Equal(t, tc.want, rec.MCPMetaTool)
			args := insertArgs(rec)
			require.Len(t, args, len(metrics.InsertColumns()))
			assert.Equal(t, tc.want, args[slices.Index(metrics.InsertColumns(), metrics.ColumnMCPMetaTool)])
		})
	}
}

func TestHTTPStatusKeepsOnlyARealStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   int
		want int32
	}{
		{in: 0, want: 0},
		{in: 99, want: 0},
		{in: 100, want: 100},
		{in: 200, want: 200},
		{in: 403, want: 403},
		{in: 599, want: 599},
		{in: 600, want: 0},
		{in: -1, want: 0},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, httpStatus(tt.in), "status %d", tt.in)
	}
}

func TestToRecordNilTeamAndResponse(t *testing.T) {
	t.Parallel()

	evt := events.Event{TraceID: "t2", GatewayID: "g2", Request: events.Request{Body: ""}}

	rec := toRecord(evt.SensibleView())

	assert.Nil(t, rec.TenantID)
	assert.Nil(t, rec.ResponseBody)
	assert.Empty(t, rec.RequestBody)
	assert.Nil(t, rec.ClientTraceID)
	assert.Nil(t, rec.MCPSessionID)
	assert.Empty(t, rec.GatewayMCPHost)
	assert.Empty(t, rec.URLPath)
	assert.Empty(t, rec.ConsumerID)
	assert.Empty(t, rec.PrincipalMethod)
	assert.Empty(t, rec.KeyKind)
	assert.Zero(t, rec.HTTPStatus)
}

func TestPublishOnClosedExporterFails(t *testing.T) {
	t.Parallel()

	e := &Exporter{}
	e.closed.Store(true)

	err := e.Publish(context.Background(), &events.Event{TraceID: "x"})
	require.ErrorIs(t, err, errExporterClosed)
}

func TestPublishNilEventIsNoop(t *testing.T) {
	t.Parallel()
	require.NoError(t, (&Exporter{}).Publish(context.Background(), nil))
}

func TestCloseWithoutPoolIsSafe(t *testing.T) {
	t.Parallel()
	(&Exporter{}).Close()
}
