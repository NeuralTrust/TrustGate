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
	"encoding/json"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsVertexAnthropicModel(t *testing.T) {
	for model, want := range map[string]bool{
		"claude-sonnet-4-5":                 true,
		"claude-sonnet-4-5@default":         true,
		"claude-opus-4-1@20250805":          true,
		"Claude-Haiku-4-5":                  true,
		" claude-sonnet-4-5 ":               true,
		"gemini-2.5-flash":                  false,
		"anthropic.claude-sonnet-4-5":       false,
		"us.anthropic.claude-opus-4-1-v1:0": false,
		"claude":                            false,
		"":                                  false,
	} {
		assert.Equal(t, want, IsVertexAnthropicModel(model), model)
	}
}

func TestResolveTargetFormatForModel(t *testing.T) {
	tests := []struct {
		name       string
		provider   string
		capability string
		source     Format
		model      string
		want       Format
	}{
		{"vertex claude from chat completions", "vertex", "chat", FormatOpenAI, "claude-sonnet-4-5", FormatAnthropic},
		{"vertex claude from messages", "vertex", "chat", FormatAnthropic, "claude-sonnet-4-5@default", FormatAnthropic},
		{"vertex claude from responses", "vertex", "chat", FormatOpenAIResponses, "claude-sonnet-4-5", FormatAnthropic},
		{"vertex claude from a gemini path", "vertex", "chat", FormatGemini, "claude-sonnet-4-5", FormatAnthropic},
		{"vertex gemini", "vertex", "chat", FormatOpenAI, "gemini-2.5-flash", FormatVertex},
		{"vertex without a model", "vertex", "chat", FormatOpenAI, "", FormatVertex},
		{"vertex embeddings", "vertex", "embeddings", FormatOpenAIEmbeddings, "claude-sonnet-4-5", FormatVertexPredictEmbed},
		{"anthropic is not affected", "anthropic", "chat", FormatOpenAI, "claude-sonnet-4-5", FormatAnthropic},
		{"bedrock is not affected", "bedrock", "chat", FormatOpenAI, "claude-sonnet-4-5", FormatBedrock},
		{"openai is not affected", "openai", "chat", FormatOpenAI, "claude-sonnet-4-5", FormatOpenAI},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ResolveTargetFormatForModel(tc.provider, tc.capability, tc.source, nil, func() string { return tc.model }))
		})
	}
}

func TestParseVertexAnthropicPath(t *testing.T) {
	const base = "/v1/projects/p/locations/global/publishers/anthropic/models/"
	for path, want := range map[string][2]string{
		base + "claude-sonnet-4-5:rawPredict": {"claude-sonnet-4-5", "rawPredict"},
		"/slug/v1/projects/p/locations/us-east5/publishers/anthropic/models/claude-sonnet-4-5:streamRawPredict": {"claude-sonnet-4-5", "streamRawPredict"},
		"/slug/v1beta1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5:rawPredict":    {"claude-sonnet-4-5", "rawPredict"},
		base + "claude-opus-4-1@20250805:rawPredict":                                                            {"claude-opus-4-1@20250805", "rawPredict"},
		base + "claude-sonnet-4-5:streamRawPredict/":                                                            {"claude-sonnet-4-5", "streamRawPredict"},
		base + "claude-sonnet-4-5:generateContent":                                                              {},
		base + "claude-sonnet-4-5":                                                                              {},
		base + ":rawPredict":                                                                                    {},
		base + "count-tokens:rawPredict":                                                                        {},
		base + "claude3-haiku:rawPredict":                                                                       {},
		base + "gpt-4o:rawPredict":                                                                              {},
		base + "claude-haiku-4-5:countTokens:rawPredict":                                                        {},
		base + "claude-sonnet-4-5:rawPredict/extra":                                                             {},
		"/v1/projects/p/locations/global/publishers/google/models/gemini-2.5-flash:rawPredict":                  {},
		"/v2/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5:rawPredict":              {},
		"/v1/projects//locations/global/publishers/anthropic/models/claude-sonnet-4-5:rawPredict":               {},
		"/v1/publishers/anthropic/models/claude-sonnet-4-5:rawPredict":                                          {},
		"/v1/messages": {},
	} {
		model, action, ok := ParseVertexAnthropicPath(path)
		assert.Equal(t, want[0], model, path)
		assert.Equal(t, want[1], action, path)
		assert.Equal(t, want[0] != "", ok, path)
	}
}

func TestURLRequestsStream_VertexAnthropic(t *testing.T) {
	const base = "/slug/v1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5"
	assert.True(t, URLRequestsStream(base+":streamRawPredict", url.Values{}))
	assert.True(t, URLRequestsStream(base+":streamRawPredict/", url.Values{}))
	assert.False(t, URLRequestsStream(base+":rawPredict", url.Values{}))
	assert.False(t, URLRequestsStream("/slug/v1/messages", url.Values{}))
}

func TestNormalizeRequestForProvider_AnthropicVersionStaysOnVertex(t *testing.T) {
	body := []byte(`{"anthropic_version":"vertex-2023-10-16","max_tokens":16,"messages":[]}`)

	for _, provider := range []string{"anthropic", "azure", "openai"} {
		out := NormalizeRequestForProvider(provider, FormatAnthropic, body)
		var got map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(out, &got), provider)
		assert.NotContains(t, got, "anthropic_version", provider)
		assert.Contains(t, got, "messages", provider)
	}

	assert.Equal(t, body, NormalizeRequestForProvider("vertex", FormatAnthropic, body))

	plain := []byte(`{"max_tokens":16,"messages":[]}`)
	assert.Equal(t, plain, NormalizeRequestForProvider("anthropic", FormatAnthropic, plain),
		"a body without the field is not re-encoded")
}

// A native Vertex AI Claude body has anthropic_version and no model; it must
// still decode as Anthropic Messages when it is translated for another target.
func TestVertexAnthropicBodyTranslatesToChatCompletions(t *testing.T) {
	body := []byte(`{"anthropic_version":"vertex-2023-10-16","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`)

	assert.Equal(t, FormatAnthropic, DetectFormat(body))
	out, err := NewRegistry().AdaptRequest(body, FormatAnthropic, FormatOpenAI)
	require.NoError(t, err)

	var got map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(out, &got))
	assert.Contains(t, got, "messages")
	assert.NotContains(t, got, "anthropic_version")
}

func TestResolveTargetFormatForModel_ResolvesTheModelOnlyForVertexChat(t *testing.T) {
	calls := 0
	model := func() string { calls++; return "claude-sonnet-4-5" }

	ResolveTargetFormatForModel("openai", "chat", FormatOpenAI, nil, model)
	ResolveTargetFormatForModel("anthropic", "chat", FormatAnthropic, nil, model)
	ResolveTargetFormatForModel("vertex", "embeddings", FormatOpenAIEmbeddings, nil, model)
	assert.Zero(t, calls, "only a Vertex chat request needs the model")

	assert.Equal(t, FormatAnthropic, ResolveTargetFormatForModel("vertex", "chat", FormatOpenAI, nil, model))
	assert.Equal(t, 1, calls)
}
