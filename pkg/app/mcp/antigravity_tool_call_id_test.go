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
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAntigravityToolCallID(t *testing.T) {
	t.Parallel()
	const conversation = "00000000-0000-4000-8000-000000000001"
	const longestConversation = maxToolCallIDLen - len(antigravityToolCallIDPrefix) - len("_1")
	tests := []struct {
		name        string
		meta        string
		wantDerived string
		wantClient  string
	}{
		{
			name: "as agy 1.5.25 sends it",
			meta: `{"antigravity.google/conversation_id":"` + conversation + `","antigravity.google/root_conversation_id":"` +
				conversation + `","progressToken":"00000000-0000-4000-8000-000000000002:4"}`,
			wantDerived: "ag_" + conversation + "_4",
		},
		{
			name:        "step with leading zeros",
			meta:        `{"antigravity.google/conversation_id":"c1","progressToken":"t:04"}`,
			wantDerived: "ag_c1_04",
		},
		{
			name:        "step after the last colon",
			meta:        `{"antigravity.google/conversation_id":"c1","progressToken":"a:b:7"}`,
			wantDerived: "ag_c1_7",
		},
		{
			name:        "step of nine digits",
			meta:        `{"antigravity.google/conversation_id":"c1","progressToken":"t:123456789"}`,
			wantDerived: "ag_c1_123456789",
		},
		{
			name: "the conversation, not its root",
			meta: `{"antigravity.google/conversation_id":"child","antigravity.google/root_conversation_id":"root",` +
				`"progressToken":"t:4"}`,
			wantDerived: "ag_child_4",
		},
		{
			name: "id of the longest length",
			meta: `{"antigravity.google/conversation_id":"` + strings.Repeat("x", longestConversation) +
				`","progressToken":"t:1"}`,
			wantDerived: "ag_" + strings.Repeat("x", longestConversation) + "_1",
		},
		{name: "no conversation", meta: `{"progressToken":"fixture:4"}`},
		{name: "no progress token", meta: `{"antigravity.google/conversation_id":"` + conversation + `"}`},
		{name: "numeric progress token", meta: `{"antigravity.google/conversation_id":"c1","progressToken":4}`},
		{name: "token without a step", meta: `{"antigravity.google/conversation_id":"c1","progressToken":"fixture"}`},
		{name: "empty step", meta: `{"antigravity.google/conversation_id":"c1","progressToken":"fixture:"}`},
		{name: "step not a number", meta: `{"antigravity.google/conversation_id":"c1","progressToken":"fixture:x4"}`},
		{name: "step too long", meta: `{"antigravity.google/conversation_id":"c1","progressToken":"t:1234567890"}`},
		{
			name: "conversation not a token",
			meta: `{"antigravity.google/conversation_id":"c 1","progressToken":"fixture:4"}`,
		},
		{
			name: "id one character too long",
			meta: `{"antigravity.google/conversation_id":"` + strings.Repeat("x", longestConversation+1) +
				`","progressToken":"t:1"}`,
		},
		{
			name:       "an id of the gateway's own key wins",
			meta:       `{"ai.neuraltrust/toolCallId":"call_own","antigravity.google/conversation_id":"c1","progressToken":"t:4"}`,
			wantClient: "call_own",
		},
		{
			name:       "an id of codex's key wins",
			meta:       `{"callId":"call_codex","antigravity.google/conversation_id":"c1","progressToken":"t:4"}`,
			wantClient: "call_codex",
		},
		{
			name:       "an id of claude code's key wins",
			meta:       `{"claudecode/toolUseId":"toolu_claude","antigravity.google/conversation_id":"c1","progressToken":"t:4"}`,
			wantClient: "toolu_claude",
		},
		{
			name:        "an unusable id of the gateway's key falls through",
			meta:        `{"ai.neuraltrust/toolCallId":"call own","antigravity.google/conversation_id":"c1","progressToken":"t:4"}`,
			wantDerived: "ag_c1_4",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			clientID, derivedID := toolCallIDs(json.RawMessage(tt.meta))
			assert.Equal(t, tt.wantClient, clientID)
			assert.Equal(t, tt.wantDerived, derivedID)
		})
	}
}
