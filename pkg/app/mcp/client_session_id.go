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
	"log/slog"
	"strings"

	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

const (
	gatewaySessionMetaKey              = "ai.neuraltrust/sessionId"
	clientSessionHeader                = "X-Session-Id"
	antigravityRootConversationMetaKey = "antigravity.google/root_conversation_id"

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
	{key: antigravityRootConversationMetaKey},
	{key: antigravityConversationMetaKey},
}

// clientSessionID returns the conversation the client named, "" when it named
// none. Mcp-Session-Id is not read: it names a connection, not a conversation.
func clientSessionID(ctx context.Context, meta json.RawMessage) string {
	id, refused := resolveClientSessionID(ctx, meta)
	if refused != "" {
		slog.DebugContext(ctx, "mcp: a client's session id is not usable and was skipped",
			slog.String("source", refused), slog.Bool("other_source_used", id != ""))
	}
	return id
}

// resolveClientSessionID also names the first source whose id was sent but is
// not usable, so that a skipped id does not look like one never sent.
func resolveClientSessionID(ctx context.Context, meta json.RawMessage) (id, refused string) {
	if gw, ok := appgateway.FromContext(ctx); ok && gw != nil && !gw.SessionConfig.IsEnabled() {
		return "", ""
	}
	var fields map[string]json.RawMessage
	if len(meta) > 0 && json.Unmarshal(meta, &fields) != nil {
		fields = nil
	}
	id, sent := (sessionMetaSource{key: gatewaySessionMetaKey}).read(fields)
	if id != "" {
		return id, ""
	}
	if sent {
		refused = gatewaySessionMetaKey
	}
	id, sent = sessionHeader(ctx)
	if id != "" {
		return id, refused
	}
	if sent && refused == "" {
		refused = clientSessionHeader
	}
	for _, source := range clientSessionMetaSources {
		id, sent = source.read(fields)
		if id != "" {
			return id, refused
		}
		if sent && refused == "" {
			refused = source.key
		}
	}
	return "", refused
}

// read returns the id under the source's key, "" when there is no usable one,
// and whether the client sent the key at all.
func (s sessionMetaSource) read(fields map[string]json.RawMessage) (id string, sent bool) {
	raw, sent := fields[s.key]
	if !sent {
		return "", false
	}
	if s.field != "" {
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil {
			return "", true
		}
		raw = object[s.field]
	}
	if json.Unmarshal(raw, &id) != nil || !isClientSessionID(id) {
		return "", true
	}
	return id, true
}

func sessionHeader(ctx context.Context) (id string, sent bool) {
	var values []string
	for name, sent := range infracontext.InboundHeadersFromContext(ctx) {
		if strings.EqualFold(name, clientSessionHeader) {
			values = append(values, sent...)
		}
	}
	if len(values) != 1 {
		return "", len(values) > 0
	}
	id = strings.TrimSpace(values[0])
	if !isClientSessionID(id) {
		return "", true
	}
	return id, true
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
