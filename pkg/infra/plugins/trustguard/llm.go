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

package trustguard

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// llmRequestPayload builds a protocol=llm evaluate payload that preserves chat
// roles (including role=tool responses and assistant tool_calls) and forwards
// tool definitions so IPI can score descriptions.
func llmRequestPayload(creq *adapter.CanonicalRequest) (json.RawMessage, error) {
	return llmRequestPayloadWithAttachments(creq, nil)
}

func llmRequestPayloadWithAttachments(creq *adapter.CanonicalRequest, attachments []GuardAttachment) (json.RawMessage, error) {
	payload := map[string]any{
		"messages": guardChatMessages(creq),
	}
	if tools := guardTools(creq); len(tools) > 0 {
		payload["tools"] = tools
	}
	if len(attachments) > 0 {
		payload["attachments"] = attachments
	}
	return marshalNoEscape(payload)
}

// llmResponsePayload builds a protocol=llm evaluate payload for response-direction
// inspect. Uses messages[] with role=assistant so Activity and detectors do not
// treat the completion as a user turn. Includes tool_calls and request-side tool
// definitions when present so IPI can score tool descriptions on the response leg.
func llmResponsePayload(cresp *adapter.CanonicalResponse, reqTools []adapter.CanonicalTool) (json.RawMessage, error) {
	msg := map[string]any{
		"role":    "assistant",
		"content": "",
	}
	if cresp != nil {
		content := cresp.Content
		// Private reasoning must not be scored as assistant output (Firewall skips thinking).
		if cresp.Reasoning != nil && strings.TrimSpace(content) == strings.TrimSpace(cresp.Reasoning.ThinkingText) {
			content = ""
		}
		msg["content"] = content
		if cresp.Reasoning != nil {
			if thinking := strings.TrimSpace(cresp.Reasoning.ThinkingText); thinking != "" {
				msg["reasoning_content"] = thinking
			}
		}
		if len(cresp.ToolCalls) > 0 {
			calls := make([]map[string]any, 0, len(cresp.ToolCalls))
			for _, tc := range cresp.ToolCalls {
				calls = append(calls, map[string]any{
					"id":   tc.ID,
					"type": "function",
					"function": map[string]any{
						"name":      tc.Name,
						"arguments": tc.Arguments,
					},
				})
			}
			msg["tool_calls"] = calls
			if strings.TrimSpace(content) == "" {
				msg["content"] = nil
			}
		}
	}
	payload := map[string]any{
		"messages": []map[string]any{msg},
	}
	if tools := guardToolsFromCanonical(reqTools); len(tools) > 0 {
		payload["tools"] = tools
	}
	return marshalNoEscape(payload)
}

func guardChatMessages(creq *adapter.CanonicalRequest) []map[string]any {
	if creq == nil {
		return nil
	}
	out := make([]map[string]any, 0, len(creq.Messages)+1)
	if s := strings.TrimSpace(creq.System); s != "" {
		out = append(out, map[string]any{
			"role":    "system",
			"content": s,
		})
	}
	for _, msg := range creq.Messages {
		out = append(out, guardChatMessage(msg))
	}
	return out
}

func guardChatMessage(msg adapter.CanonicalMessage) map[string]any {
	m := map[string]any{
		"role": msg.Role,
	}
	if len(msg.ToolCalls) > 0 {
		calls := make([]map[string]any, 0, len(msg.ToolCalls))
		for _, tc := range msg.ToolCalls {
			calls = append(calls, map[string]any{
				"id":   tc.ID,
				"type": "function",
				"function": map[string]any{
					"name":      tc.Name,
					"arguments": tc.Arguments,
				},
			})
		}
		m["tool_calls"] = calls
		if strings.TrimSpace(msg.Content) == "" {
			m["content"] = nil
		} else {
			m["content"] = msg.Content
		}
	} else {
		m["content"] = msg.Content
	}
	if msg.ToolCallID != "" {
		m["tool_call_id"] = msg.ToolCallID
	}
	if msg.ToolError {
		m["is_error"] = true
	}
	if msg.AddedByGateway {
		m["added_by"] = "gateway"
	}
	return m
}

func guardTools(creq *adapter.CanonicalRequest) []map[string]any {
	if creq == nil {
		return nil
	}
	return guardToolsFromCanonical(creq.Tools)
}

func guardToolsFromCanonical(tools []adapter.CanonicalTool) []map[string]any {
	if len(tools) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		fn := map[string]any{
			"name": t.Name,
		}
		if s := strings.TrimSpace(t.Description); s != "" {
			fn["description"] = s
		}
		if t.Schema != nil {
			fn["parameters"] = t.Schema
		}
		out = append(out, map[string]any{
			"type":     "function",
			"function": fn,
		})
	}
	return out
}

// joinedTransformedMessages rebuilds the newline-joined text TrustGate uses for
// request rewrite from a Guard transformed_payload that carries messages[].
// Order matches requestParts: system (as role=system) then each non-empty content.
func joinedTransformedMessages(payload map[string]any) (string, bool) {
	raw, ok := payload["messages"]
	if !ok || raw == nil {
		return "", false
	}
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		content, ok := m["content"].(string)
		if !ok || strings.TrimSpace(content) == "" {
			continue
		}
		parts = append(parts, content)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "\n"), true
}

// requestHasInspectableContent reports whether a request carries text or tool
// calls: a history whose calls returned nothing still has the calls to inspect.
func requestHasInspectableContent(creq *adapter.CanonicalRequest) bool {
	return strings.TrimSpace(creq.System) != "" ||
		slices.ContainsFunc(creq.Messages, func(m adapter.CanonicalMessage) bool {
			return len(m.ToolCalls) > 0 || strings.TrimSpace(m.Content) != ""
		})
}

func responseHasInspectableContent(cresp *adapter.CanonicalResponse) bool {
	if cresp == nil {
		return false
	}
	content := cresp.Content
	if cresp.Reasoning != nil && strings.TrimSpace(content) == strings.TrimSpace(cresp.Reasoning.ThinkingText) {
		content = ""
	}
	if strings.TrimSpace(content) != "" {
		return true
	}
	if cresp.Reasoning != nil && strings.TrimSpace(cresp.Reasoning.ThinkingText) != "" {
		return true
	}
	return len(cresp.ToolCalls) > 0
}
