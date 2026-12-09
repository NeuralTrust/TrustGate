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

type SensibleRecord struct {
	TraceID       string  `db:"trace_id" json:"trace_id"`
	GatewayID     string  `db:"gateway_id" json:"gateway_id"`
	TenantID      *string `db:"tenant_id" json:"tenant_id,omitempty"`
	OccurredOn    int64   `db:"occurred_on" json:"occurred_on"`
	SchemaVersion int     `db:"schema_version" json:"schema_version"`
	RequestBody   string  `db:"request_body" json:"request_body"`
	ResponseBody  *string `db:"response_body" json:"response_body,omitempty"`
	ClientTraceID *string `db:"client_trace_id" json:"client_trace_id,omitempty"`
	MCPSessionID  *string `db:"mcp_session_id" json:"mcp_session_id,omitempty"`

	GatewayMCPHost  string `db:"gateway_mcp_host" json:"gateway_mcp_host"`
	URLPath         string `db:"url_path" json:"url_path"`
	ConsumerID      string `db:"consumer_id" json:"consumer_id"`
	ConsumerName    string `db:"consumer_name" json:"consumer_name"`
	PrincipalMethod string `db:"principal_method" json:"principal_method"`
	KeyKind         string `db:"key_kind" json:"key_kind"`
	HTTPStatus      int32  `db:"http_status" json:"http_status"`
	MCPMetaTool     bool   `db:"mcp_meta_tool" json:"mcp_meta_tool"`
}
