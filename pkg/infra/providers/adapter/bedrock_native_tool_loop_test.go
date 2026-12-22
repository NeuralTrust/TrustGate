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

package adapter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	nativeToolLoop = `{"additionalModelRequestFields":{"note":"keep calm"},"toolConfig":{"tools":[{"toolSpec":{"name":"run","description":"runs a command","inputSchema":{"json":{"type":"object"}}}}]},"messages":[` +
		`{"role":"user","content":[{"text":"go"}]},` +
		`{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{}}}]},` +
		`{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"token is hunter22"}],"status":"error"}}]}]}`
	nativeToolLoopAnthropic = `{"anthropic_version":"bedrock-2023-05-31","max_tokens":9,"metadata":{"note":"keep calm"},"tools":[{"name":"run","description":"runs a command","input_schema":{"type":"object"}}],"messages":[` +
		`{"role":"user","content":"go"},` +
		`{"role":"assistant","content":[{"type":"thinking","thinking":"try it","signature":"s"},{"type":"tool_use","id":"c1","name":"run","input":{}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"token is hunter22","is_error":true}]}]}`
	nativeOrphanResult = `{"additionalModelRequestFields":{"note":"keep calm and go"},"toolConfig":{"tools":[{"toolSpec":{"name":"run","description":"runs a command","inputSchema":{"json":{"type":"object"}}}}]},"messages":[` +
		`{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"token is hunter22"}],"status":"error"}}]}]}`
)

// TestNativeRequestEndsInItsToolResults: a leftover string after the results
// reads as the user's answer to them.
func TestNativeRequestEndsInItsToolResults(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want []string
	}{
		{name: "converse", body: nativeToolLoop,
			want: []string{"user: go", "user: keep calm\nruns a command", "assistant: ", "tool: error: token is hunter22"}},
		{name: "anthropic with thinking", body: nativeToolLoopAnthropic,
			want: []string{"user: go", "user: try it\nkeep calm\nruns a command", "assistant: ", "tool: error: token is hunter22"}},
		{name: "failed result and nothing left over",
			body: `{"messages":[{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{}}}]},{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"nope"}],"status":"error"}}]}]}`,
			want: []string{"assistant: ", "tool: error: nope"}},
		{name: "parallel results",
			body: `{"system":[{"text":"s"}],"additionalModelRequestFields":{"k":"extra"},"messages":[{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{}}},{"toolUse":{"toolUseId":"c2","name":"run","input":{}}}]},{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"a"}]}},{"toolResult":{"toolUseId":"c2","content":[{"text":"b"}]}}]}]}`,
			want: []string{"user: extra", "assistant: ", "tool: a", "tool: b"}},
		{name: "results without their call",
			body: `{"additionalModelRequestFields":{"k":"extra"},"messages":[{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"a"}]}}]}]}`,
			want: []string{"tool: a", "user: extra"}},
		{name: "the user answers the results",
			body: `{"additionalModelRequestFields":{"k":"extra"},"messages":[{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{}}}]},{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"a"}]}},{"text":"again"}]}]}`,
			want: []string{"assistant: ", "tool: a", "user: again", "user: extra"}},
		{name: "ends in an assistant turn",
			body: `{"additionalModelRequestFields":{"k":"extra"},"messages":[{"role":"user","content":[{"text":"go"}]},{"role":"assistant","content":[{"text":"so"}]}]}`,
			want: []string{"user: go", "assistant: so", "user: extra"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cr, err := (&BedrockNativeAdapter{}).DecodeRequest([]byte(tt.body))
			require.NoError(t, err)
			got := make([]string, len(cr.Messages))
			for i, m := range cr.Messages {
				got[i] = m.Role + ": " + m.Content
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestNativeMaskAroundAFailedToolResult: a mask of the user's text, a
// failed result or an extra field lands on the client's bytes, wherever the
// view put the leftover strings.
func TestNativeMaskAroundAFailedToolResult(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{"converse": nativeToolLoop, "anthropic": nativeToolLoopAnthropic, "result without its call": nativeOrphanResult} {
		for _, secret := range []string{"hunter22", "go", "calm"} {
			t.Run(name+"/"+secret, func(t *testing.T) {
				t.Parallel()
				a := &BedrockNativeAdapter{}
				cr, err := a.DecodeRequest([]byte(body))
				require.NoError(t, err)
				for i := range cr.Messages {
					cr.Messages[i].Content = strings.ReplaceAll(cr.Messages[i].Content, secret, "[X]")
				}
				modified, err := a.EncodeRequest(cr)
				require.NoError(t, err)

				masked, cause := NativeMasker{}.MaskRequestWhy([]byte(body), modified)
				require.Empty(t, cause)
				assert.Equal(t, strings.ReplaceAll(body, secret, "[X]"), string(masked))
			})
		}
	}
}
