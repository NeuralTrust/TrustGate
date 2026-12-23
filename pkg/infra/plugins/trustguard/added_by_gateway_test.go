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
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	converseTurns = `"messages":[
		{"role":"user","content":[{"text":"go"}]},
		{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"run","input":{}}}]},
		{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"ok"}]}},{"text":"a note"}]}]`
	invokeTurns = `"anthropic_version":"bedrock-2023-05-31","max_tokens":9,"messages":[
		{"role":"user","content":"go"},
		{"role":"assistant","content":[{"type":"tool_use","id":"c1","name":"run","input":{}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"ok"},{"type":"text","text":"a note"}]}]`
	converseTools = `"toolConfig":{"tools":[{"toolSpec":{"name":"run","description":"runs a command","inputSchema":{"json":{"type":"object"}}}}]},`
	invokeTools   = `"tools":[{"name":"run","description":"runs a command","input_schema":{"type":"object"}}],`
)

type sentMessage struct {
	Role    string  `json:"role"`
	Content string  `json:"content"`
	AddedBy *string `json:"added_by"`
}

// sentMessages runs body through the plugin on its native route and returns the
// messages TrustGuard got and the body the plugin answers with.
func sentMessages(t *testing.T, f *fakeGuard, source adapter.Format, body string) ([]sentMessage, []byte) {
	t.Helper()
	p := newTestPlugin(t, adapter.NewRegistry(), newServer(t, f).URL)
	req := requestContext()
	req.SourceFormat, req.Body = string(source), []byte(body)
	if source == adapter.FormatBedrockNative {
		req.BedrockNative = &infracontext.BedrockNativeTarget{}
	}
	res, err := p.Execute(t.Context(), execInput(policy.StagePreRequest, policy.ModeEnforce, settings(""), req, nil))
	require.NoError(t, err)
	var doc struct {
		Messages []sentMessage `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(f.captured().Payload, &doc))
	return doc.Messages, res.RequestBody
}

func markedTexts(messages []sentMessage) []string {
	var out []string
	for _, m := range messages {
		if m.AddedBy != nil {
			out = append(out, m.Role+" "+*m.AddedBy+": "+m.Content)
		}
	}
	return out
}

// TestTheMessageTheGatewayAddsIsMarked: a control that asks whether the user has
// written something must be able to tell the gateway's own message apart.
func TestTheMessageTheGatewayAddsIsMarked(t *testing.T) {
	t.Parallel()

	reasoning := func(turns, block string) string {
		return "{" + strings.Replace(turns, `"role":"assistant","content":[`, `"role":"assistant","content":[`+block+`,`, 1) + "}"
	}
	tests := []struct {
		name   string
		source adapter.Format
		body   string
		want   []string
	}{
		{name: "converse with descriptions", source: adapter.FormatBedrockNative, body: "{" + converseTools + converseTurns + "}",
			want: []string{"user gateway: runs a command"}},
		{name: "converse with reasoning", source: adapter.FormatBedrockNative,
			body: reasoning(converseTurns, `{"reasoningContent":{"reasoningText":{"text":"think","signature":"s"}}}`),
			want: []string{"user gateway: think"}},
		{name: "converse with nothing to add", source: adapter.FormatBedrockNative, body: "{" + converseTurns + "}"},
		{name: "invoke with descriptions", source: adapter.FormatBedrockNative, body: "{" + invokeTools + invokeTurns + "}",
			want: []string{"user gateway: runs a command"}},
		{name: "invoke with reasoning", source: adapter.FormatBedrockNative,
			body: reasoning(invokeTurns, `{"type":"thinking","thinking":"think","signature":"s"}`),
			want: []string{"user gateway: think"}},
		{name: "invoke with nothing to add", source: adapter.FormatBedrockNative, body: "{" + invokeTurns + "}"},
		{name: "converse with a client's own field is text to inspect", source: adapter.FormatBedrockNative,
			body: `{"messages":[{"role":"user","added_by":"client","content":[{"text":"go"}]}]}`,
			want: []string{"user gateway: client"}},
		{name: "translated converse", source: adapter.FormatBedrock, body: "{" + converseTools + converseTurns + "}"},
		{name: "anthropic", source: adapter.FormatAnthropic, body: `{"model":"m",` + invokeTools + invokeTurns + "}"},
		{name: "openai", source: adapter.FormatOpenAI, body: `{"model":"m","messages":[{"role":"user","added_by":"gateway","content":"go"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			messages, _ := sentMessages(t, &fakeGuard{response: GuardResponse{Status: statusAllow}}, tt.source, tt.body)
			assert.Equal(t, tt.want, markedTexts(messages))
		})
	}
}

// TestAPossibleAnswerOfTheUserIsNotMarked: the strings of a block no decoder
// models travel in the message the gateway adds. When the block follows the last
// calls, they may be what the user answered.
func TestAPossibleAnswerOfTheUserIsNotMarked(t *testing.T) {
	t.Parallel()

	const (
		guardContent = `{"guardContent":{"text":{"text":"try something else"}}}`
		searchResult = `{"searchResult":{"source":"s","title":"try something else","content":[{"text":"try something else"}]}}`
		searchInvoke = `{"type":"search_result","source":"s","title":"try something else","content":[{"type":"text","text":"try something else"}]}`
	)
	note := func(turns, note, block string) string {
		return "{" + strings.Replace(turns, note, block, 1) + "}"
	}
	const (
		document       = `{"document":{"format":"txt","name":"d","source":{"text":"try something else"}}}`
		image          = `{"image":{"format":"png","source":{"bytes":"iVBORw0KGgo="}}}`
		documentInvoke = `{"type":"document","source":{"type":"text","media_type":"text/plain","data":"try something else"}}`
		imageInvoke    = `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}`
	)
	const converseNote, invokeNote = `{"text":"a note"}`, `{"type":"text","text":"a note"}`
	tests := []struct {
		name, body string
		marked     bool
		noText     bool
	}{
		{name: "guardContent beside the result", body: note(converseTools+converseTurns, converseNote, guardContent)},
		{name: "guardContent beside a text", body: note(converseTools+converseTurns, converseNote, converseNote+","+guardContent)},
		{name: "guardContent in a turn of its own", body: note(converseTools+converseTurns, ","+converseNote+"]}", `]},{"role":"user","content":[`+guardContent+"]}")},
		{name: "searchResult beside the result", body: note(converseTools+converseTurns, converseNote, searchResult)},
		{name: "search_result beside the result", body: note(invokeTools+invokeTurns, invokeNote, searchInvoke)},
		{name: "document beside the result", body: note(converseTools+converseTurns, converseNote, document)},
		{name: "image beside the result", noText: true, body: note(converseTools+converseTurns, converseNote, image)},
		{name: "anthropic document beside the result", body: note(invokeTools+invokeTurns, invokeNote, documentInvoke)},
		{name: "anthropic image beside the result", noText: true, body: note(invokeTools+invokeTurns, invokeNote, imageInvoke)},
		{name: "guardContent before the last calls", marked: true,
			body: note(converseTools+converseTurns, `{"text":"go"}`, guardContent)},
		{name: "a cache point after the text", marked: true,
			body: note(converseTools+converseTurns, converseNote, converseNote+`,{"cachePoint":{"type":"default"}}`)},
		{name: "an answer in a string", marked: true,
			body: note(invokeTools+invokeTurns, ","+invokeNote+"]}", `]},{"role":"user","content":"a note"}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			messages, _ := sentMessages(t, &fakeGuard{response: GuardResponse{Status: statusAllow}}, adapter.FormatBedrockNative, tt.body)
			assert.Equal(t, tt.marked, len(markedTexts(messages)) == 1)
			last := messages[len(messages)-1]
			assert.Equal(t, "user", last.Role)
			assert.Contains(t, last.Content, "runs a command", "the added message keeps its place")
			assert.Equal(t, !tt.marked, last.AddedBy == nil)
			if !tt.marked && !tt.noText {
				assert.Contains(t, last.Content, "try something else")
			}
		})
	}
}

// TestAMaskKeepsTheGatewaysMarkOutOfTheRequest: the mark goes to TrustGuard
// only, and the masked request still gets it on its next reading.
func TestAMaskKeepsTheGatewaysMarkOutOfTheRequest(t *testing.T) {
	t.Parallel()

	mask := func(s string) string { return strings.ReplaceAll(s, "s3cret", "[MASKED]") }
	for name, body := range map[string]string{
		"converse": `{"additionalModelRequestFields":{"note":"keep s3cret"},` + converseTools + converseTurns + "}",
		"invoke":   `{"metadata":{"note":"keep s3cret"},` + invokeTools + invokeTurns + "}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, modified := sentMessages(t, &fakeGuard{echoMask: mask}, adapter.FormatBedrockNative, body)
			require.NotEmpty(t, modified)
			assert.NotContains(t, string(modified), "added_by")

			relayed, cause := adapter.NativeMasker{}.MaskRequestWhy([]byte(body), modified)
			require.Empty(t, cause)
			assert.Equal(t, mask(body), string(relayed))

			messages, _ := sentMessages(t, &fakeGuard{response: GuardResponse{Status: statusAllow}}, adapter.FormatBedrockNative, string(relayed))
			assert.Equal(t, []string{"user gateway: keep [MASKED]\nruns a command"}, markedTexts(messages))
		})
	}
}
