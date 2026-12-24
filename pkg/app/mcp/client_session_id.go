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
	"strings"

	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

const (
	gatewaySessionMetaKey         = "ai.neuraltrust/sessionId"
	clientSessionHeader           = "X-Session-Id"
	antigravityRootConversationID = "antigravity.google/root_conversation_id"

	maxClientSessionIDLen = 256
)

// sessionMetaSource is a params._meta key that holds a conversation id, or,
// with a field set, an object that holds it under that field.
type sessionMetaSource struct {
	key   string
	field string
}

// clientSessionMetaSources are the keys MCP clients already send. The root
// conversation goes first: a subagent's calls belong to the agent that started it.
var clientSessionMetaSources = []sessionMetaSource{
	{key: "openai/session"},
	{key: "x-codex-turn-metadata", field: "session_id"},
	{key: antigravityRootConversationID},
	{key: antigravityConversationMetaKey},
}

// clientSessionID returns the conversation the client named, "" when it named
// none. Mcp-Session-Id is not read: it names a connection, not a conversation.
func clientSessionID(ctx context.Context, meta json.RawMessage) string {
	if gw, ok := appgateway.FromContext(ctx); ok && gw != nil && !gw.SessionConfig.IsEnabled() {
		return ""
	}
	var fields map[string]json.RawMessage
	if len(meta) > 0 && json.Unmarshal(meta, &fields) != nil {
		fields = nil
	}
	if id := (sessionMetaSource{key: gatewaySessionMetaKey}).read(fields); id != "" {
		return id
	}
	if id := sessionHeader(ctx); id != "" {
		return id
	}
	for _, source := range clientSessionMetaSources {
		if id := source.read(fields); id != "" {
			return id
		}
	}
	return ""
}

func (s sessionMetaSource) read(fields map[string]json.RawMessage) string {
	raw, ok := fields[s.key]
	if !ok {
		return ""
	}
	if s.field != "" {
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil {
			return ""
		}
		raw = object[s.field]
	}
	var id string
	if json.Unmarshal(raw, &id) != nil || !isClientSessionID(id) {
		return ""
	}
	return id
}

func sessionHeader(ctx context.Context) string {
	var values []string
	for name, sent := range infracontext.InboundHeadersFromContext(ctx) {
		if strings.EqualFold(name, clientSessionHeader) {
			values = append(values, sent...)
		}
	}
	if len(values) != 1 {
		return ""
	}
	id := strings.TrimSpace(values[0])
	if !isClientSessionID(id) {
		return ""
	}
	return id
}

func isClientSessionID(id string) bool {
	if id == "" || len(id) > maxClientSessionIDLen {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("._:-/+=", r):
		default:
			return false
		}
	}
	return true
}
