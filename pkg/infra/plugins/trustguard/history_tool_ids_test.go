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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

type sentToolCall struct {
	ID       string `json:"id"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// sentCalls are the ids of the tool calls and of the tool results in the
// messages an evaluate carried, in order.
func sentCalls(t *testing.T, payload json.RawMessage) (calls, results []string) {
	t.Helper()
	var doc struct {
		Messages []struct {
			ToolCalls  []sentToolCall `json:"tool_calls"`
			ToolCallID string         `json:"tool_call_id"`
		} `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(payload, &doc))
	for _, m := range doc.Messages {
		for _, call := range m.ToolCalls {
			assert.Equal(t, "run", call.Function.Name)
			assert.JSONEq(t, `{"cmd":"ls"}`, call.Function.Arguments)
			calls = append(calls, call.ID)
		}
		if m.ToolCallID != "" {
			results = append(results, m.ToolCallID)
		}
	}
	return calls, results
}

// TestHistoryToolCallIDsReachTrustGuard: a control that counts the calls in a
// history matches each one with what the agent's hook saw by its id.
func TestHistoryToolCallIDsReachTrustGuard(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		source adapter.Format
		body   string
		want   []string
	}{
		{name: "openai chat", source: adapter.FormatOpenAI, want: []string{"c1", "c2"}, body: `{"model":"m","messages":[{"role":"user","content":"go"},
			{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}}]},
			{"role":"tool","tool_call_id":"c1","content":"a"},
			{"role":"assistant","tool_calls":[{"id":"c2","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}}]},
			{"role":"tool","tool_call_id":"c2","content":"a"}]}`},
		{name: "openai chat without any text", source: adapter.FormatOpenAI, want: []string{"c1"}, body: `{"model":"m","messages":[
			{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}}]},
			{"role":"tool","tool_call_id":"c1","content":""}]}`},
		{name: "openai responses", source: adapter.FormatOpenAIResponses, want: []string{"c1", "c2"}, body: `{"model":"m","input":[{"role":"user","content":"go"},
			{"type":"function_call","id":"fc1","call_id":"c1","name":"run","arguments":"{\"cmd\":\"ls\"}"},
			{"type":"function_call_output","call_id":"c1","output":"a"},
			{"type":"function_call","id":"fc2","call_id":"c2","name":"run","arguments":"{\"cmd\":\"ls\"}"},
			{"type":"function_call_output","call_id":"c2","output":"a"}]}`},
		{name: "anthropic", source: adapter.FormatAnthropic, want: []string{"c1", "c2"}, body: `{"model":"m","max_tokens":9,"messages":[{"role":"user","content":"go"},
			{"role":"assistant","content":[{"type":"tool_use","id":"c1","name":"run","input":{"cmd":"ls"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"a"}]},
			{"role":"assistant","content":[{"type":"tool_use","id":"c2","name":"run","input":{"cmd":"ls"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"c2","content":"a","is_error":true}]}]}`},
		{name: "gemini", source: adapter.FormatGemini, want: []string{"c1", "c2"}, body: `{"contents":[{"role":"user","parts":[{"text":"go"}]},
			{"role":"model","parts":[{"functionCall":{"id":"c1","name":"run","args":{"cmd":"ls"}}}]},
			{"role":"user","parts":[{"functionResponse":{"id":"c1","name":"run","response":{"o":"a"}}}]},
			{"role":"model","parts":[{"functionCall":{"id":"c2","name":"run","args":{"cmd":"ls"}}}]},
			{"role":"user","parts":[{"functionResponse":{"id":"c2","name":"run","response":{"o":"a"}}}]}]}`},
		{name: "gemini without ids", source: adapter.FormatGemini, want: []string{"run", "run_2"}, body: `{"contents":[{"role":"user","parts":[{"text":"go"}]},
			{"role":"model","parts":[{"functionCall":{"name":"run","args":{"cmd":"ls"}}}]},
			{"role":"user","parts":[{"functionResponse":{"name":"run","response":{"o":"a"}}}]},
			{"role":"model","parts":[{"functionCall":{"name":"run","args":{"cmd":"ls"}}}]},
			{"role":"user","parts":[{"functionResponse":{"name":"run","response":{"o":"a"}}}]}]}`},
		{name: "bedrock converse", source: adapter.FormatBedrock, want: []string{"c1", "c2"}, body: `{"messages":[{"role":"user","content":[{"text":"go"}]},
			{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{"cmd":"ls"}}}]},
			{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"a"}]}}]},
			{"role":"assistant","content":[{"toolUse":{"toolUseId":"c2","name":"run","input":{"cmd":"ls"}}}]},
			{"role":"user","content":[{"toolResult":{"toolUseId":"c2","content":[{"text":"a"}]}}]}]}`},
		{name: "cohere", source: adapter.FormatCohere, want: []string{"c1", "c2"}, body: `{"model":"m","messages":[{"role":"user","content":"go"},
			{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}}]},
			{"role":"tool","tool_call_id":"c1","content":"a"},
			{"role":"assistant","tool_calls":[{"id":"c2","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}}]},
			{"role":"tool","tool_call_id":"c2","content":"a"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeGuard{response: GuardResponse{Status: statusAllow}}
			p := newTestPlugin(t, adapter.NewRegistry(), newServer(t, f).URL)
			req := requestContext()
			req.SourceFormat, req.Body = string(tt.source), []byte(tt.body)

			_, err := p.Execute(t.Context(), execInput(policy.StagePreRequest, policy.ModeEnforce, settings(""), req, nil))
			require.NoError(t, err)
			require.Equal(t, 1, f.count())
			calls, results := sentCalls(t, f.captured().Payload)
			assert.Equal(t, tt.want, calls)
			assert.Equal(t, tt.want, results)
		})
	}
}

// TestFailedToolResultsReachTrustGuard: a control that stops a call failing
// again and again needs to know which results the client reported as failed.
// OpenAI's and Cohere's dialects cannot report it, and the text of a result is
// no sign of it.
func TestFailedToolResultsReachTrustGuard(t *testing.T) {
	t.Parallel()

	const (
		openAIFailure = `{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"run","arguments":"{}"}}]},
			{"role":"tool","tool_call_id":"c1","content":"error: boom"}]}`
		anthropicResults = `"messages":[
			{"role":"assistant","content":[{"type":"tool_use","id":"c1","name":"run","input":{}},{"type":"tool_use","id":"c2","name":"run","input":{}},{"type":"tool_use","id":"c3","name":"run","input":{}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"boom","is_error":true},{"type":"tool_result","tool_use_id":"c2","content":"error: 0"},{"type":"tool_result","tool_use_id":"c3","is_error":true}]}]}`
		converseResults = `{"messages":[
			{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{}}},{"toolUse":{"toolUseId":"c2","name":"run","input":{}}},{"toolUse":{"toolUseId":"c3","name":"run","input":{}}}]},
			{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"boom"}],"status":"error"}},{"toolResult":{"toolUseId":"c2","content":[{"text":"ok"}],"status":"success"}},{"toolResult":{"toolUseId":"c3","content":[],"status":"error"}}]}]}`
	)
	tests := []struct {
		name   string
		source adapter.Format
		native bool
		body   string
		want   []string
	}{
		{name: "anthropic", source: adapter.FormatAnthropic, want: []string{"c1", "c3"}, body: `{"model":"m","max_tokens":9,` + anthropicResults},
		{name: "bedrock converse", source: adapter.FormatBedrock, want: []string{"c1", "c3"}, body: converseResults},
		{name: "native bedrock converse", source: adapter.FormatBedrockNative, native: true, want: []string{"c1", "c3"}, body: converseResults},
		{name: "native bedrock anthropic", source: adapter.FormatBedrockNative, native: true, want: []string{"c1", "c3"},
			body: `{"anthropic_version":"bedrock-2023-05-31","max_tokens":9,` + anthropicResults},
		{name: "gemini", source: adapter.FormatGemini, want: []string{"c1"}, body: `{"contents":[
			{"role":"model","parts":[{"functionCall":{"id":"c1","name":"run","args":{}}},{"functionCall":{"id":"c2","name":"run","args":{}}}]},
			{"role":"user","parts":[{"functionResponse":{"id":"c1","name":"run","response":{"error":"boom"}}},{"functionResponse":{"id":"c2","name":"run","response":{"output":"ok","error":null}}}]}]}`},
		{name: "openai chat", source: adapter.FormatOpenAI, body: openAIFailure},
		{name: "openai responses", source: adapter.FormatOpenAIResponses, body: `{"model":"m","input":[
			{"type":"function_call","id":"fc1","call_id":"c1","name":"run","arguments":"{}"},
			{"type":"function_call_output","call_id":"c1","output":"error: boom"}]}`},
		{name: "cohere", source: adapter.FormatCohere, body: openAIFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeGuard{response: GuardResponse{Status: statusAllow}}
			p := newTestPlugin(t, adapter.NewRegistry(), newServer(t, f).URL)
			req := requestContext()
			req.SourceFormat, req.Body = string(tt.source), []byte(tt.body)
			if tt.native {
				req.BedrockNative = &infracontext.BedrockNativeTarget{}
			}

			_, err := p.Execute(t.Context(), execInput(policy.StagePreRequest, policy.ModeEnforce, settings(""), req, nil))
			require.NoError(t, err)
			require.Equal(t, 1, f.count())
			var doc struct {
				Messages []struct {
					Role       string `json:"role"`
					ToolCallID string `json:"tool_call_id"`
					IsError    *bool  `json:"is_error"`
					AddedBy    string `json:"added_by"`
				} `json:"messages"`
			}
			require.NoError(t, json.Unmarshal(f.captured().Payload, &doc))
			var failed []string
			for _, m := range doc.Messages {
				if m.IsError != nil {
					assert.True(t, *m.IsError)
					assert.Equal(t, "tool", m.Role)
					failed = append(failed, m.ToolCallID)
				}
			}
			assert.Equal(t, tt.want, failed)
			last := doc.Messages[len(doc.Messages)-1]
			assert.True(t, last.Role == "tool" || last.AddedBy == "gateway", "an unmarked message after the results reads as the user's answer")
		})
	}
}

func TestRequestHasInspectableContent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		req  adapter.CanonicalRequest
		want bool
	}{
		{name: "empty"},
		{name: "system only", req: adapter.CanonicalRequest{System: "be brief"}, want: true},
		{name: "message text", req: adapter.CanonicalRequest{Messages: []adapter.CanonicalMessage{{}, {Content: "go"}}}, want: true},
		{name: "tool calls only", req: adapter.CanonicalRequest{Messages: []adapter.CanonicalMessage{{ToolCalls: []adapter.CanonicalToolCall{{ID: "c1"}}}}}, want: true},
		{name: "blank text", req: adapter.CanonicalRequest{System: " ", Messages: []adapter.CanonicalMessage{{Content: "\n\t"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, requestHasInspectableContent(&tt.req))
		})
	}
}

// TestParallelResponseToolCallsReachTrustGuardTogether: a control that counts
// identical parallel calls needs all the calls of a response in one evaluate.
func TestParallelResponseToolCallsReachTrustGuardTogether(t *testing.T) {
	t.Parallel()

	f := &fakeGuard{response: GuardResponse{Status: statusAllow}}
	p := newTestPlugin(t, adapter.NewRegistry(), newServer(t, f).URL)
	resp := &infracontext.ResponseContext{Body: []byte(`{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[
		{"id":"c1","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}},
		{"id":"c2","type":"function","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}}]},"finish_reason":"tool_calls"}]}`)}

	_, err := p.Execute(t.Context(), execInput(policy.StagePreResponse, policy.ModeEnforce, settings(""), requestContext(), resp))
	require.NoError(t, err)
	require.Equal(t, 1, f.count())
	calls, _ := sentCalls(t, f.captured().Payload)
	assert.Equal(t, []string{"c1", "c2"}, calls)
}

func TestAUsersAnswerFollowsTheFailedResultOfItsTurn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		source adapter.Format
		body   string
	}{
		{source: adapter.FormatAnthropic, body: `{"model":"m","max_tokens":9,"messages":[
			{"role":"assistant","content":[{"type":"tool_use","id":"c1","name":"run","input":{}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"boom","is_error":true},{"type":"text","text":"try again"}]}]}`},
		{source: adapter.FormatBedrock, body: `{"messages":[
			{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{}}}]},
			{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"boom"}],"status":"error"}},{"text":"try again"}]}]}`},
		{source: adapter.FormatGemini, body: `{"contents":[
			{"role":"model","parts":[{"functionCall":{"id":"c1","name":"run","args":{}}}]},
			{"role":"user","parts":[{"functionResponse":{"id":"c1","name":"run","response":{"error":"boom"}}},{"text":"try again"}]}]}`},
	}
	for _, tt := range tests {
		t.Run(string(tt.source), func(t *testing.T) {
			t.Parallel()
			f := &fakeGuard{response: GuardResponse{Status: statusAllow}}
			p := newTestPlugin(t, adapter.NewRegistry(), newServer(t, f).URL)
			req := requestContext()
			req.SourceFormat, req.Body = string(tt.source), []byte(tt.body)

			_, err := p.Execute(t.Context(), execInput(policy.StagePreRequest, policy.ModeEnforce, settings(""), req, nil))
			require.NoError(t, err)
			var doc struct {
				Messages []struct {
					Role string `json:"role"`
				} `json:"messages"`
			}
			require.NoError(t, json.Unmarshal(f.captured().Payload, &doc))
			var roles []string
			for _, m := range doc.Messages {
				roles = append(roles, m.Role)
			}
			assert.Equal(t, []string{"assistant", "tool", "user"}, roles)
		})
	}
}
