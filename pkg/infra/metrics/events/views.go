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

package events

func (e Event) MetadataView() Event {
	e.Request.Body = ""
	e.Request.Preview = ""
	e.Response.Body = nil
	e.ClientTraceID = ""
	e.MCPSessionID = ""
	return e
}

func (e Event) SensibleView() Event {
	v := Event{
		SchemaVersion: e.SchemaVersion,
		TraceID:       e.TraceID,
		GatewayID:     e.GatewayID,
		TenantID:      e.TenantID,
		OccurredOn:    e.OccurredOn,
		Retention:     e.Retention,
		ClientTraceID: e.ClientTraceID,
		MCPSessionID:  e.MCPSessionID,
		// A Data Plane raw store has no metadata stream to join, so its reader
		// needs these on the row. They are metadata, not payload, and the raw
		// OTLP record does not emit them.
		GatewayMCPHost:  e.GatewayMCPHost,
		Consumer:        e.Consumer,
		PrincipalMethod: e.PrincipalMethod,
		AuthKind:        e.AuthKind,
		Request:         Request{Body: e.Request.Body, Preview: e.Request.Preview, Path: e.Request.Path},
		Response:        Response{Body: e.Response.Body, StatusCode: e.Response.StatusCode},
	}
	// Only the meta-tool mark leaves the MCP block: the Data Plane reader needs
	// it on the row to tell the gateway's own tools apart.
	if e.MCP != nil && e.MCP.MetaTool {
		v.MCP = &MCP{MetaTool: true}
	}
	return v
}
