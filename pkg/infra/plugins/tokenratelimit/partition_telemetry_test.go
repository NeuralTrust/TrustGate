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
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func runWithSpan(t *testing.T, p *Plugin, stage policy.Stage, mode policy.Mode, settings map[string]any, req *infracontext.RequestContext, resp *infracontext.ResponseContext) (TokenRateLimiterData, *trace.Span, error) {
	t.Helper()
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	in := input(stage, settings, req, resp)
	in.Mode = mode
	in.Event = metrics.NewEventContext(span)
	_, err := p.Execute(context.Background(), in)
	data, ok := span.Plugin.Extras.(TokenRateLimiterData)
	require.True(t, ok, "extras should carry token rate limiter data")
	return data, span, err
}

func exportedExtras(t *testing.T, data TokenRateLimiterData) string {
	t.Helper()
	raw, err := json.Marshal(events.SanitizeExtras(data))
	require.NoError(t, err)
	return string(raw)
}

func TestPlugin_RecordsTheHeaderTheBudgetCountedUnder(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{
		"aggregate":       map[string]any{"max": 1000, "time_window": "1h"},
		"limit_per":       "header",
		"group_by_header": "X-QA-Tenant",
	}
	req := llmRequest(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`, map[string][]string{
		"X-Qa-Tenant":   {"acme"},
		"X-Other":       {"not-recorded"},
		"Authorization": {"Bearer sk-live-123"},
	})

	data, _, err := runWithSpan(t, p, policy.StagePreRequest, policy.ModeObserve, settings, req, &infracontext.ResponseContext{})
	require.NoError(t, err)

	assert.Equal(t, "header", data.GroupBy)
	assert.Equal(t, "X-QA-Tenant", data.GroupByHeader)
	assert.Equal(t, "acme", data.GroupByValue)
	assert.False(t, data.GroupByValueWithheld)
	assert.Contains(t, data.CounterKey, ":hdr:acme")
	exported := exportedExtras(t, data)
	assert.NotContains(t, exported, "not-recorded", "only the configured header is recorded")
	assert.NotContains(t, exported, "sk-live-123")
}

func TestPlugin_RecordsTheHeaderOnTheAccrualToo(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{
		"window":          map[string]any{"unit": "minute", "max": 100},
		"group_by_header": "X-QA-Tenant",
	}
	req := llmRequest("", map[string][]string{"X-QA-Tenant": {"acme"}})
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: usageResponseBody()}

	data, _, err := runWithSpan(t, p, policy.StagePostResponse, policy.ModeEnforce, settings, req, resp)
	require.NoError(t, err)

	assert.Equal(t, "X-QA-Tenant", data.GroupByHeader)
	assert.Equal(t, "acme", data.GroupByValue)
}

func TestPlugin_NeverRecordsACredentialHeaderValue(t *testing.T) {
	for _, header := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Session-Token", "X-Client-Secret"} {
		t.Run(header, func(t *testing.T) {
			p := newTestPlugin(t)
			settings := map[string]any{
				"window":          map[string]any{"unit": "minute", "max": 100},
				"group_by_header": header,
			}
			secret := "Bearer sk-live-a1b2c3"
			req := llmRequest("", map[string][]string{header: {secret}})
			resp := &infracontext.ResponseContext{StatusCode: 200, Body: usageResponseBody()}

			data, _, err := runWithSpan(t, p, policy.StagePostResponse, policy.ModeEnforce, settings, req, resp)
			require.NoError(t, err)

			assert.Equal(t, header, data.GroupByHeader, "the header is still named")
			assert.Empty(t, data.GroupByValue)
			assert.True(t, data.GroupByValueWithheld)
			assert.Contains(t, data.CounterKey, ":hdr:[REDACTED]")
			assert.NotContains(t, exportedExtras(t, data), "sk-live-a1b2c3", "the counter key must not carry the credential either")
		})
	}
}

func TestPlugin_CredentialHeaderStaysOutOfAnExceededBudget(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{
		"window":          map[string]any{"unit": "minute", "max": 10},
		"group_by_header": "Authorization",
	}
	req := llmRequest("", map[string][]string{"Authorization": {"Bearer sk-live-a1b2c3"}})
	spend(t, p, settings, appplugins.RuntimeScope{ConsumerID: "c-1", GatewayID: "gw-1"}, req, 50)

	data, span, err := runWithSpan(t, p, policy.StagePreRequest, policy.ModeObserve, settings, req, &infracontext.ResponseContext{})
	require.NoError(t, err)

	assert.Equal(t, "observe", span.Plugin.Decision, "an observe budget records what it would have done")
	assert.True(t, data.LimitExceeded)
	assert.True(t, data.GroupByValueWithheld)
	assert.NotContains(t, exportedExtras(t, data), "sk-live-a1b2c3")
}

func TestPlugin_CapsTheRecordedPartitionValue(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{
		"window":          map[string]any{"unit": "minute", "max": 100},
		"group_by_header": "X-QA-Tenant",
	}
	req := llmRequest("", map[string][]string{"X-QA-Tenant": {strings.Repeat("t", 300)}})
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: usageResponseBody()}

	data, _, err := runWithSpan(t, p, policy.StagePostResponse, policy.ModeEnforce, settings, req, resp)
	require.NoError(t, err)

	assert.Equal(t, strings.Repeat("t", 256)+"…", data.GroupByValue)
}

func TestPlugin_RecordsTheCallerABudgetCountedUnder(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{
		"window":   map[string]any{"unit": "minute", "max": 100},
		"group_by": "subject",
	}
	req := llmRequest("", nil)
	req.CallerSubject = "ana@example.com"
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: usageResponseBody()}

	data, _, err := runWithSpan(t, p, policy.StagePostResponse, policy.ModeEnforce, settings, req, resp)
	require.NoError(t, err)

	assert.Equal(t, "subject", data.GroupBy)
	assert.Empty(t, data.GroupByHeader)
	assert.Equal(t, "ana@example.com", data.GroupByValue)
}

func TestPlugin_SharedBudgetRecordsNoPartition(t *testing.T) {
	p := newTestPlugin(t)
	settings := map[string]any{"window": map[string]any{"unit": "minute", "max": 100}}
	req := llmRequest("", map[string][]string{"X-QA-Tenant": {"acme"}})
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: usageResponseBody()}

	data, _, err := runWithSpan(t, p, policy.StagePostResponse, policy.ModeEnforce, settings, req, resp)
	require.NoError(t, err)

	assert.NotContains(t, exportedExtras(t, data), "group_by")
}
