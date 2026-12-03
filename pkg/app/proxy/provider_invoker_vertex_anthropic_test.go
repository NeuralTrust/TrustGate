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

package proxy_test

import (
	"context"
	"encoding/json"
	"testing"

	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	factorymocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/factory/mocks"
	providermocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	vertexClaudeOpenAIBody    = `{"model":"claude-sonnet-4-5@default","messages":[{"role":"user","content":"hi"}],"max_tokens":16}`
	vertexClaudeAnthropicBody = `{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
	vertexGeminiResponseBody  = `{"candidates":[{"content":{"role":"model","parts":[{"text":"hi"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2}}`
)

type capturedCall struct {
	cfg  *providers.Config
	body []byte
}

func capturingInvoker(t *testing.T, providerName, response string) (appproxy.ProviderInvoker, *capturedCall) {
	t.Helper()
	got := &capturedCall{}
	client := providermocks.NewClient(t)
	client.EXPECT().
		Completions(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, cfg *providers.Config, body []byte) ([]byte, error) {
			got.cfg = cfg
			got.body = body
			return []byte(response), nil
		}).
		Once()
	locator := factorymocks.NewProviderLocator(t)
	locator.EXPECT().Get(providerName).Return(client, nil).Once()
	return appproxy.NewProviderInvoker(locator, adapter.NewRegistry(), newTestLogger()), got
}

func TestProviderInvoke_VertexClaudeTranslatesChatCompletionsToMessages(t *testing.T) {
	inv, got := capturingInvoker(t, providers.ProviderVertex, anthropicResponseBody)

	req := &infracontext.RequestContext{Body: []byte(vertexClaudeOpenAIBody)}
	resp, err := inv.Invoke(context.Background(), apiKeyTarget(providers.ProviderVertex), req)

	require.NoError(t, err)
	assert.Equal(t, string(adapter.FormatAnthropic), req.TargetFormat)

	var sent map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(got.body, &sent))
	assert.Contains(t, sent, "messages")
	assert.NotContains(t, sent, "contents", "a Claude model on Vertex is not sent the Gemini wire")
	assert.Equal(t, "claude-sonnet-4-5@default", got.cfg.Model)

	var out map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(resp.Body, &out))
	assert.Contains(t, out, "choices", "the Anthropic answer is translated back to Chat Completions")
	require.NotNil(t, resp.Usage)
	assert.Equal(t, 30, resp.Usage.InputTokens)
	assert.Equal(t, 15, resp.Usage.OutputTokens)
}

func TestProviderInvoke_VertexClaudeMessagesPassthroughCarriesBetas(t *testing.T) {
	inv, got := capturingInvoker(t, providers.ProviderVertex, anthropicResponseBody)

	req := &infracontext.RequestContext{
		Body:         []byte(vertexClaudeAnthropicBody),
		SourceFormat: string(adapter.FormatAnthropic),
		Headers:      map[string][]string{"anthropic-beta": {"context-management-2025-06-27"}},
	}
	resp, err := inv.Invoke(context.Background(), apiKeyTarget(providers.ProviderVertex), req)

	require.NoError(t, err)
	assert.Equal(t, string(adapter.FormatAnthropic), req.TargetFormat)
	assert.JSONEq(t, vertexClaudeAnthropicBody, string(got.body), "a same-format request reaches the client as sent")
	assert.Equal(t, "context-management-2025-06-27", got.cfg.AnthropicBeta)
	assert.JSONEq(t, anthropicResponseBody, string(resp.Body))
}

// Claude Code sends flags only the Anthropic API knows; Vertex AI refuses a
// request naming one, so only the flags Vertex enables travel.
func TestProviderInvoke_VertexClaudeDropsBetasVertexRefuses(t *testing.T) {
	inv, got := capturingInvoker(t, providers.ProviderVertex, anthropicResponseBody)

	req := &infracontext.RequestContext{
		Body:         []byte(vertexClaudeAnthropicBody),
		SourceFormat: string(adapter.FormatAnthropic),
		Headers: map[string][]string{"anthropic-beta": {
			"claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,context-management-2025-06-27",
		}},
	}
	_, err := inv.Invoke(context.Background(), apiKeyTarget(providers.ProviderVertex), req)

	require.NoError(t, err)
	assert.Equal(t, "interleaved-thinking-2025-05-14,context-management-2025-06-27", got.cfg.AnthropicBeta)
}

func TestProviderInvoke_VertexClaudeWithOnlyRefusedBetasSendsNone(t *testing.T) {
	inv, got := capturingInvoker(t, providers.ProviderVertex, anthropicResponseBody)

	req := &infracontext.RequestContext{
		Body:         []byte(vertexClaudeAnthropicBody),
		SourceFormat: string(adapter.FormatAnthropic),
		Headers:      map[string][]string{"anthropic-beta": {"claude-code-20250219"}},
	}
	_, err := inv.Invoke(context.Background(), apiKeyTarget(providers.ProviderVertex), req)

	require.NoError(t, err)
	assert.Empty(t, got.cfg.AnthropicBeta)
}

func TestProviderInvoke_VertexGeminiKeepsTheGeminiWire(t *testing.T) {
	inv, got := capturingInvoker(t, providers.ProviderVertex, vertexGeminiResponseBody)

	req := &infracontext.RequestContext{
		Body:    []byte(`{"model":"gemini-2.5-flash","messages":[{"role":"user","content":"hi"}]}`),
		Headers: map[string][]string{"anthropic-beta": {"context-management-2025-06-27"}},
	}
	_, err := inv.Invoke(context.Background(), apiKeyTarget(providers.ProviderVertex), req)

	require.NoError(t, err)
	assert.Equal(t, string(adapter.FormatVertex), req.TargetFormat)
	var sent map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(got.body, &sent))
	assert.Contains(t, sent, "contents")
	assert.Empty(t, got.cfg.AnthropicBeta)
}

func TestProviderInvoke_VertexClaudeUsesTheDefaultModelWhenTheBodyHasNone(t *testing.T) {
	inv, got := capturingInvoker(t, providers.ProviderVertex, anthropicResponseBody)

	req := &infracontext.RequestContext{
		Body:         []byte(`{"messages":[{"role":"user","content":"hi"}],"max_tokens":16}`),
		DefaultModel: "claude-sonnet-4-5",
	}
	_, err := inv.Invoke(context.Background(), apiKeyTarget(providers.ProviderVertex), req)

	require.NoError(t, err)
	assert.Equal(t, string(adapter.FormatAnthropic), req.TargetFormat)
	assert.Equal(t, "claude-sonnet-4-5", got.cfg.Model)
}

// A native Vertex AI Claude body carries anthropic_version, which only Vertex
// accepts; routed to Anthropic itself it must not reach the upstream.
func TestProviderInvoke_AnthropicVersionDoesNotLeaveVertex(t *testing.T) {
	inv, got := capturingInvoker(t, providers.ProviderAnthropic, anthropicResponseBody)

	req := &infracontext.RequestContext{
		Body:         []byte(`{"model":"claude-sonnet-4-5","anthropic_version":"vertex-2023-10-16","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`),
		SourceFormat: string(adapter.FormatAnthropic),
	}
	_, err := inv.Invoke(context.Background(), apiKeyTarget(providers.ProviderAnthropic), req)

	require.NoError(t, err)
	var sent map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(got.body, &sent))
	assert.NotContains(t, sent, "anthropic_version")
	assert.Contains(t, sent, "messages")
}
