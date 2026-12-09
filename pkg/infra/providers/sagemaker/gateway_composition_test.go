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

package sagemaker

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/aws/aws-sdk-go-v2/service/sagemakerruntime"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests compose the client with the gateway's format adapters the way
// the proxy does: a request in the caller's format is adapted to the
// registry's wire format, sent to the endpoint, and the answer is adapted
// back to the caller's format.

const (
	anthropicRequest = `{"model":"org/example-model","max_tokens":32,"system":"Answer briefly.","messages":[{"role":"user","content":"hi"}]}`
	geminiRequest    = `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":32}}`
)

type sentChat struct {
	Model    string `json:"model"`
	Messages []struct {
		Role    string `json:"role"`
		Content any    `json:"content"`
	} `json:"messages"`
	MaxTokens       *int `json:"max_tokens"`
	MaxCompletion   *int `json:"max_completion_tokens"`
	ContentsPresent any  `json:"contents"`
}

func TestComposition_SageMakerSpeaksOpenAIChat(t *testing.T) {
	assert.Equal(t, adapter.FormatOpenAI, adapter.ResolveTargetFormat(provider.SageMaker, nil))
}

func TestComposition_AnthropicCallerNonStreaming(t *testing.T) {
	reg := adapter.NewRegistry()
	body, err := reg.AdaptRequestForProvider([]byte(anthropicRequest), adapter.FormatAnthropic, adapter.FormatOpenAI, provider.SageMaker, "")
	require.NoError(t, err)

	rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}}
	answer, err := newTestClient(rt).Completions(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), body)
	require.NoError(t, err)

	var sent sentChat
	require.NoError(t, json.Unmarshal(rt.in.Body, &sent), "body: %s", rt.in.Body)
	require.Len(t, sent.Messages, 2, "the system prompt becomes a system message")
	assert.Equal(t, "system", sent.Messages[0].Role)
	assert.Equal(t, "user", sent.Messages[1].Role)
	assert.True(t, sent.MaxTokens != nil || sent.MaxCompletion != nil, "the token limit reaches the container")

	out, err := reg.AdaptResponseWithModel(answer, adapter.FormatAnthropic, adapter.FormatOpenAI, "org/example-model")
	require.NoError(t, err)
	var msg struct {
		Type    string `json:"type"`
		Role    string `json:"role"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	require.NoError(t, json.Unmarshal(out, &msg), "answer: %s", out)
	assert.Equal(t, "message", msg.Type)
	assert.Equal(t, "assistant", msg.Role)
	require.Len(t, msg.Content, 1)
	assert.Equal(t, "hi", msg.Content[0].Text)
	assert.Equal(t, "end_turn", msg.StopReason)
	assert.Equal(t, 3, msg.Usage.InputTokens)
	assert.Equal(t, 1, msg.Usage.OutputTokens)
}

func TestComposition_GeminiCallerNonStreaming(t *testing.T) {
	reg := adapter.NewRegistry()
	body, err := reg.AdaptRequestForProvider([]byte(geminiRequest), adapter.FormatGemini, adapter.FormatOpenAI, provider.SageMaker, "org/example-model")
	require.NoError(t, err)

	rt := &fakeRuntime{out: &sagemakerruntime.InvokeEndpointOutput{Body: []byte(chatCompletion)}}
	answer, err := newTestClient(rt).Completions(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), body)
	require.NoError(t, err)

	var sent sentChat
	require.NoError(t, json.Unmarshal(rt.in.Body, &sent), "body: %s", rt.in.Body)
	require.Len(t, sent.Messages, 1)
	assert.Equal(t, "user", sent.Messages[0].Role)
	assert.Nil(t, sent.ContentsPresent, "no Gemini field reaches the container")

	out, err := reg.AdaptResponseWithModel(answer, adapter.FormatGemini, adapter.FormatOpenAI, "org/example-model")
	require.NoError(t, err)
	var resp struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}
	require.NoError(t, json.Unmarshal(out, &resp), "answer: %s", out)
	require.Len(t, resp.Candidates, 1)
	require.Len(t, resp.Candidates[0].Content.Parts, 1)
	assert.Equal(t, "hi", resp.Candidates[0].Content.Parts[0].Text)
	assert.Equal(t, 3, resp.UsageMetadata.PromptTokenCount)
	assert.Equal(t, 1, resp.UsageMetadata.CandidatesTokenCount)
}

func TestComposition_AnthropicCallerStreaming(t *testing.T) {
	reg := adapter.NewRegistry()
	req := strings.Replace(anthropicRequest, `"max_tokens":32`, `"max_tokens":32,"stream":true`, 1)
	body, err := reg.AdaptRequestForProvider([]byte(req), adapter.FormatAnthropic, adapter.FormatOpenAI, provider.SageMaker, "")
	require.NoError(t, err)

	rt := &fakeRuntime{stream: newFakeStream(nil, "data: "+firstChunk+"\n\ndata: "+lastChunk+"\n\n")}
	seq, err := newTestClient(rt).CompletionsStream(context.Background(), testConfig(map[string]any{"endpoint_name": "example-chat-endpoint"}), body)
	require.NoError(t, err)
	require.NotNil(t, rt.streamIn)

	var out bytes.Buffer
	for line, err := range seq {
		require.NoError(t, err)
		data, ok := bytes.CutPrefix(line, []byte("data: "))
		if !ok || bytes.Equal(data, []byte("[DONE]")) {
			continue
		}
		adapted, err := reg.AdaptStreamChunk(data, adapter.FormatAnthropic, adapter.FormatOpenAI)
		require.NoError(t, err, "chunk: %s", data)
		for _, l := range adapted {
			out.Write(l)
			out.WriteByte('\n')
		}
	}
	got := out.String()
	assert.Contains(t, got, "content_block_delta", "OpenAI deltas become Anthropic content deltas")
	assert.Contains(t, got, `"text":"hello"`)
	assert.NotContains(t, got, "chat.completion.chunk", "no OpenAI chunk reaches an Anthropic caller")
}
