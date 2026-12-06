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
)

// Antigravity sends no id of its own for the tool call it is executing, but
// two things that name it together: the conversation
// (antigravityConversationMetaKey) and the step of that conversation making
// the call, which it writes after the last ":" of its progress token
// ("<uuid>:<step>"; read live with agy 1.5.25, for tools called through
// call_mcp_tool and for tools it loads up front). Its hook is given the same
// two (conversationId, stepIdx), so TrustGuard (from the hook's event) and the
// gateway each build the same id from them and nothing has to be added to the
// call.
const (
	antigravityConversationMetaKey = "antigravity.google/conversation_id"
	progressTokenMetaKey           = "progressToken"
	antigravityToolCallIDPrefix    = "ag_"
	maxAntigravityStepDigits       = 9
)

// antigravityToolCallID is the id of an Antigravity tool call,
// "ag_<conversation>_<step>", or "" when the meta names no conversation or its
// progress token does not end in ":<step>": one to nine decimal digits after
// the last ":", whatever comes before it (a progress token is opaque by the MCP
// specification). The step is kept as written, leading zeros included, and the
// whole id must be a valid call id (isToolCallIDToken, maxToolCallIDLen). TrustGuard
// reads the hook's event by the same rule.
func antigravityToolCallID(fields map[string]json.RawMessage) string {
	var conversation, token string
	if json.Unmarshal(fields[antigravityConversationMetaKey], &conversation) != nil || conversation == "" {
		return ""
	}
	if json.Unmarshal(fields[progressTokenMetaKey], &token) != nil {
		return ""
	}
	i := strings.LastIndexByte(token, ':')
	if i < 0 {
		return ""
	}
	step := token[i+1:]
	if step == "" || len(step) > maxAntigravityStepDigits || strings.Trim(step, "0123456789") != "" {
		return ""
	}
	id := antigravityToolCallIDPrefix + conversation + "_" + step
	if len(id) > maxToolCallIDLen || !isToolCallIDToken(id) {
		return ""
	}
	return id
}
