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

import "github.com/NeuralTrust/TrustGate/pkg/metrics/migrations"

const TableName = "trustgate_data"

const (
	ColumnTraceID       = "trace_id"
	ColumnGatewayID     = "gateway_id"
	ColumnTenantID      = "tenant_id"
	ColumnOccurredOn    = "occurred_on"
	ColumnSchemaVersion = "schema_version"
	ColumnRequestBody   = "request_body"
	ColumnResponseBody  = "response_body"
	ColumnCreatedAt     = "created_at"
	// ColumnClientTraceID is the trace-id field of the W3C traceparent the
	// client sent, stored as received. It joins the gateway requests of one
	// client flow, which TrustGate's own trace_id cannot do.
	ColumnClientTraceID = "client_trace_id"
	// ColumnMCPSessionID is the Mcp-Session-Id header of an MCP request.
	ColumnMCPSessionID = "mcp_session_id"

	// ColumnGatewayMCPHost is the host the gateway's MCP plane is published on.
	ColumnGatewayMCPHost = "gateway_mcp_host"
	// ColumnURLPath is the request path, e.g. /<consumer slug>/mcp.
	ColumnURLPath = "url_path"
	// ColumnConsumerID is the consumer that served the request.
	ColumnConsumerID = "consumer_id"
	// ColumnConsumerName is the name of the consumer that served the request.
	ColumnConsumerName = "consumer_name"
	// ColumnPrincipalMethod is how the gateway authenticated the caller.
	ColumnPrincipalMethod = "principal_method"
	// ColumnKeyKind is "personal" or "application" for an api key, empty for
	// any other credential.
	ColumnKeyKind = "key_kind"
	// ColumnHTTPStatus is the status the client got, 0 when unknown.
	ColumnHTTPStatus = "http_status"
	// ColumnMCPMetaTool marks a tools/call the gateway answered with its own
	// tool, such as trustgate_search: meta_tool in the mcp JSON of
	// trustgate_events.
	ColumnMCPMetaTool = "mcp_meta_tool"
)

type Migration = migrations.Migration

const MigrationVersionTable = migrations.VersionTableName

const MigrationVersionTableDDL = migrations.VersionTableDDL

func Migrations() []Migration {
	return migrations.All()
}

func InsertColumns() []string {
	return []string{
		ColumnTraceID,
		ColumnGatewayID,
		ColumnTenantID,
		ColumnOccurredOn,
		ColumnSchemaVersion,
		ColumnRequestBody,
		ColumnResponseBody,
		ColumnClientTraceID,
		ColumnMCPSessionID,
		ColumnGatewayMCPHost,
		ColumnURLPath,
		ColumnConsumerID,
		ColumnConsumerName,
		ColumnPrincipalMethod,
		ColumnKeyKind,
		ColumnHTTPStatus,
		ColumnMCPMetaTool,
	}
}

// MetadataColumns are the request metadata columns of the table, filled like
// the trustgate_events fields they mirror so a Data Plane reader derives the
// same facts from either store: a column of the same name, or for
// ColumnMCPMetaTool the meta_tool key of its mcp JSON. They stay out of
// ReadColumns and RawColumns: the SaaS raw record does not carry them, and a
// reader selects them only once the table has them. Rows written before
// SchemaVersion 4 read empty strings and 0, which means unknown. Rows written
// before SchemaVersion 5 read false for mcp_meta_tool, which marks nothing: the
// mark only ever turns a tool on, so a reader never takes false as proof.
func MetadataColumns() []string {
	return []string{
		ColumnGatewayMCPHost,
		ColumnURLPath,
		ColumnConsumerID,
		ColumnConsumerName,
		ColumnPrincipalMethod,
		ColumnKeyKind,
		ColumnHTTPStatus,
		ColumnMCPMetaTool,
	}
}
