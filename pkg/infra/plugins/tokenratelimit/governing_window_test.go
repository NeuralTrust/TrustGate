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

package tokenratelimit

import (
	"context"
	"fmt"
	"testing"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func modelRequest(model string) *infracontext.RequestContext {
	return &infracontext.RequestContext{Provider: "openai", SourceFormat: "openai", Body: []byte(`{"model":"` + model + `"}`)}
}

func chargeModel(t *testing.T, p *Plugin, settings map[string]any, model string, tokens int) {
	t.Helper()
	body := fmt.Appendf(nil, `{"id":"x","model":%q,"choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":0,"total_tokens":%d}}`, model, tokens, tokens)
	_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, modelRequest(model), &infracontext.ResponseContext{StatusCode: 200, Body: body}))
	require.NoError(t, err)
}

func admittedHeaders(t *testing.T, p *Plugin, settings map[string]any, model string) map[string][]string {
	t.Helper()
	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, modelRequest(model), &infracontext.ResponseContext{}))
	require.NoError(t, err)
	return res.Headers
}

func TestPlugin_HeadersReportTheGoverningModelBucket(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{
		"aggregate": map[string]any{"max": 200, "time_window": "5m"},
		"rules": []map[string]any{
			{"model": "*", "max": 100, "time_window": "5m"},
			{"model": "gpt-4o*", "max": 60, "time_window": "5m"},
			{"model": "gpt-4o-mini", "max": 30, "time_window": "5m"},
		},
	}

	chargeModel(t, p, settings, "gpt-4o-mini", 15)

	mini := admittedHeaders(t, p, settings, "gpt-4o-mini")
	assert.Equal(t, []string{"30"}, mini["X-Ratelimit-Limit-Tokens"], "gpt-4o-mini is governed by its own 30-token bucket")
	assert.Equal(t, []string{"15"}, mini["X-Ratelimit-Remaining-Tokens"])

	gpt4o := admittedHeaders(t, p, settings, "gpt-4o")
	assert.Equal(t, []string{"60"}, gpt4o["X-Ratelimit-Limit-Tokens"])
	assert.Equal(t, []string{"60"}, gpt4o["X-Ratelimit-Remaining-Tokens"])

	other := admittedHeaders(t, p, settings, "claude-3-haiku")
	assert.Equal(t, []string{"100"}, other["X-Ratelimit-Limit-Tokens"])
	assert.Equal(t, []string{"100"}, other["X-Ratelimit-Remaining-Tokens"])

	chargeModel(t, p, settings, "gpt-4o-mini", 15)
	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, modelRequest("gpt-4o-mini"), &infracontext.ResponseContext{}))
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, []string{"30"}, pe.Headers["X-Ratelimit-Limit-Tokens"], "the 429 names the bucket the 200s reported")
}

func TestPlugin_HeadersReportTheAggregateWhenItHasLessLeft(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{
		"aggregate": map[string]any{"max": 50, "time_window": "5m"},
		"rules":     []map[string]any{{"model": "model-a", "max": 100, "time_window": "5m"}},
	}

	chargeModel(t, p, settings, "model-b", 40)

	got := admittedHeaders(t, p, settings, "model-a")
	assert.Equal(t, []string{"50"}, got["X-Ratelimit-Limit-Tokens"])
	assert.Equal(t, []string{"10"}, got["X-Ratelimit-Remaining-Tokens"])
}
