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

package vertex

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const claudeMessagesBody = `{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`

func claudeConfig(model, location string) *providers.Config {
	return &providers.Config{
		Credentials: providers.Credentials{ApiKey: "tok"},
		Model:       model,
		Options:     map[string]any{"project": "p", "location": location},
	}
}

func decodeBody(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var out map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &out))
	return out
}

func TestResolveCompletionTarget_ClaudeGoesToTheAnthropicPublisher(t *testing.T) {
	tests := []struct {
		name     string
		model    string
		location string
		stream   bool
		wantURL  string
	}{
		{
			name:     "global buffered",
			model:    "claude-sonnet-4-5",
			location: "global",
			wantURL:  "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5:rawPredict",
		},
		{
			name:     "regional streamed",
			model:    "claude-sonnet-4-5",
			location: "us-east5",
			stream:   true,
			wantURL:  "https://us-east5-aiplatform.googleapis.com/v1/projects/p/locations/us-east5/publishers/anthropic/models/claude-sonnet-4-5:streamRawPredict",
		},
		{
			name:     "the catalog's @default suffix is not sent",
			model:    "claude-sonnet-4-5@default",
			location: "global",
			wantURL:  "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5:rawPredict",
		},
		{
			name:     "a dated version is kept",
			model:    "claude-opus-4-1@20250805",
			location: "global",
			stream:   true,
			wantURL:  "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/anthropic/models/claude-opus-4-1@20250805:streamRawPredict",
		},
		{
			name:     "case does not hide a Claude model",
			model:    "Claude-Sonnet-4-5",
			location: "global",
			wantURL:  "https://aiplatform.googleapis.com/v1/projects/p/locations/global/publishers/anthropic/models/Claude-Sonnet-4-5:rawPredict",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, err := resolveCompletionTarget(claudeConfig(tc.model, tc.location), []byte(claudeMessagesBody), tc.stream)
			require.NoError(t, err)
			assert.True(t, target.anthropic)
			assert.Equal(t, tc.wantURL, target.url)
		})
	}
}

func TestResolveCompletionTarget_RefusesModelsThatLeaveTheModelSegment(t *testing.T) {
	for _, model := range []string{
		"claude-haiku-4-5/../claude-opus-4-1",
		"gemini-2.5-flash/../../endpoints/1",
		"claude-sonnet-4-5?alt=x",
		"claude-sonnet-4-5#x",
		"claude-sonnet-4-5%2F..",
		`claude-sonnet-4-5\..`,
		"claude sonnet",
		"gemini-2.5-flash:countTokens",
		"claude-haiku-4-5:countTokens",
	} {
		cfg := claudeConfig(model, "global")
		cfg.AllowedModels = []string{"claude-*", "gemini-*"}
		_, err := resolveCompletionTarget(cfg, []byte(claudeMessagesBody), false)
		require.Error(t, err, model)
		assert.Contains(t, err.Error(), "not a valid Vertex AI model id", model)
	}
}

func TestResolveCompletionTarget_ClaudeIgnoresTheActionOption(t *testing.T) {
	cfg := claudeConfig("claude-sonnet-4-5", "global")
	cfg.Options["action"] = "generateContent"

	target, err := resolveCompletionTarget(cfg, []byte(claudeMessagesBody), true)
	require.NoError(t, err)
	assert.Contains(t, target.url, ":streamRawPredict")
	assert.NotContains(t, target.url, "alt=sse")
}

func TestResolveCompletionTarget_GeminiIsUnchanged(t *testing.T) {
	body := []byte(`{"model":"gemini-2.5-flash","contents":[{"role":"user","parts":[{"text":"hi"}]}]}`)

	target, err := resolveCompletionTarget(claudeConfig("gemini-2.5-flash", "us-central1"), body, true)
	require.NoError(t, err)
	assert.False(t, target.anthropic)
	assert.Equal(t,
		"https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
		target.url)
	assert.Equal(t, body, target.body)
}

func TestAnthropicRequestBody(t *testing.T) {
	t.Run("buffered", func(t *testing.T) {
		out, err := anthropicRequestBody([]byte(`{"model":"claude-sonnet-4-5","stream":false,"max_tokens":16,"messages":[]}`), false)
		require.NoError(t, err)
		got := decodeBody(t, out)
		assert.NotContains(t, got, "model")
		assert.NotContains(t, got, "stream")
		assert.JSONEq(t, `"vertex-2023-10-16"`, string(got["anthropic_version"]))
		assert.JSONEq(t, `16`, string(got["max_tokens"]))
	})

	t.Run("streamed", func(t *testing.T) {
		out, err := anthropicRequestBody([]byte(claudeMessagesBody), true)
		require.NoError(t, err)
		got := decodeBody(t, out)
		assert.JSONEq(t, `true`, string(got["stream"]))
		assert.NotContains(t, got, "model")
	})

	t.Run("a caller's anthropic_version is kept", func(t *testing.T) {
		out, err := anthropicRequestBody([]byte(`{"anthropic_version":"vertex-2099-01-01","messages":[]}`), false)
		require.NoError(t, err)
		assert.JSONEq(t, `"vertex-2099-01-01"`, string(decodeBody(t, out)["anthropic_version"]))
	})

	t.Run("only the exact top-level fields change", func(t *testing.T) {
		body := []byte(` {"model":"claude-sonnet-4-5","stream":false,"messages": [ {"role":"user", "content":"hello <world>"} ],"metadata": {"model":"example","stream":false}} `)
		original := append([]byte(nil), body...)
		out, err := anthropicRequestBody(body, true)
		require.NoError(t, err)
		got := decodeBody(t, out)
		assert.NotContains(t, got, "model")
		assert.Equal(t, `true`, string(got["stream"]))
		assert.Equal(t, `[ {"role":"user", "content":"hello <world>"} ]`, string(got["messages"]))
		assert.Equal(t, `{"model":"example","stream":false}`, string(got["metadata"]))
		assert.Equal(t, original, body)
	})

	t.Run("not a JSON object", func(t *testing.T) {
		for _, body := range []string{`[]`, `null`, `not json`} {
			_, err := anthropicRequestBody([]byte(body), false)
			require.Error(t, err, body)
			assert.True(t, adapter.IsRequestDecodeError(err), body)
		}
	})
}

func BenchmarkAnthropicRequestBody(b *testing.B) {
	body := []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"` + strings.Repeat("a", 1<<20) + `"}]}`)
	b.Run("patch", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, err := anthropicRequestBody(body, true)
			require.NoError(b, err)
		}
	})
	b.Run("reencode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, err := reencodeAnthropicRequestBody(body, true)
			require.NoError(b, err)
		}
	})
}

func TestCompletionRequest_ClaudeCarriesBetasAndTheVertexBody(t *testing.T) {
	c := &client{}
	cfg := claudeConfig("claude-sonnet-4-5", "global")
	cfg.AnthropicBeta = "context-management-2025-06-27"

	req, err := c.completionRequest(context.Background(), cfg, []byte(claudeMessagesBody), true)
	require.NoError(t, err)

	assert.Equal(t, "Bearer tok", req.Header.Get("Authorization"))
	assert.Equal(t, "context-management-2025-06-27", req.Header.Get("anthropic-beta"))
	assert.Empty(t, req.Header.Get("anthropic-version"), "Vertex takes the version in the body")
	assert.Equal(t, "/v1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-4-5:streamRawPredict", req.URL.Path)

	raw, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	got := decodeBody(t, raw)
	assert.NotContains(t, got, "model")
	assert.JSONEq(t, `true`, string(got["stream"]))
}

func TestCompletionRequest_GeminiSendsNoBetas(t *testing.T) {
	c := &client{}
	cfg := claudeConfig("gemini-2.5-flash", "global")
	cfg.AnthropicBeta = "context-management-2025-06-27"

	req, err := c.completionRequest(context.Background(), cfg, []byte(`{"contents":[]}`), false)
	require.NoError(t, err)
	assert.Empty(t, req.Header.Get("anthropic-beta"))
}
