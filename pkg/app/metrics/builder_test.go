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

package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubPricing struct {
	price appcatalog.Pricing
	byKey map[string]appcatalog.Pricing
}

func (s stubPricing) Resolve(_ context.Context, providerCode, slug string) appcatalog.Pricing {
	if s.byKey != nil {
		if p, ok := s.byKey[providerCode+":"+slug]; ok {
			return p
		}
	}
	return s.price
}

func (stubPricing) InvalidateCache() {}

func newBuilder(price appcatalog.Pricing) *Builder {
	return NewBuilder(adapter.NewRegistry(), stubPricing{price: price})
}

func newBuilderWithPricing(byKey map[string]appcatalog.Pricing) *Builder {
	return NewBuilder(adapter.NewRegistry(), stubPricing{byKey: byKey})
}

func llmSpan(name string, attrs *trace.LLMAttrs, statusCode int, latency time.Duration, errMsg string) *trace.Span {
	span := &trace.Span{Type: trace.SpanLLM, Name: name, LLM: attrs}
	span.SetStatusCode(statusCode)
	span.SetLatency(latency)
	if errMsg != "" {
		span.SetError(errMsg)
	}
	return span
}

func pluginSpan(name string, attrs *trace.PluginAttrs, statusCode int, latency time.Duration, errMsg string) *trace.Span {
	span := &trace.Span{Type: trace.SpanPlugin, Name: name, Plugin: attrs}
	span.SetStatusCode(statusCode)
	span.SetLatency(latency)
	if errMsg != "" {
		span.SetError(errMsg)
	}
	return span
}

const openAIRequestBody = `{"model":"gpt-4o","temperature":0.7,"max_tokens":100,"stream":false,` +
	`"messages":[{"role":"user","content":"hello"}]}`

func TestBuilder_SetsTenantIDFromMetadata(t *testing.T) {
	rt := trace.New("trace-team", trace.Metadata{GatewayID: "gw-1", TenantID: "team-123"})

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

	assert.Equal(t, "team-123", evt.TenantID)
}

// The hybrid raw table is filled from the sensible view of the built event, so
// what the gateway resolved and how the caller authenticated has to survive it
// on every plane.
func TestBuilder_RequestMetadataReachesTheSensibleView(t *testing.T) {
	for _, kind := range []string{events.KindLLM, events.KindMCP} {
		t.Run(kind, func(t *testing.T) {
			rt := trace.New("trace-"+kind, trace.Metadata{
				GatewayID:      "gw-1",
				GatewayMCPHost: "default-70293662.mcp.dev.neuraltrust.ai",
				Kind:           kind,
			})
			rt.SetConsumer("570e570e-5701-4570-8570-e570e570e570", "MCP Store")
			rt.SetAuthKey(trace.AuthKindPersonal, "")
			rt.SetPrincipalIdentity("user-1", "api_key", "")
			req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/store/mcp"}
			resp := &infracontext.ResponseContext{StatusCode: 403}
			start := time.UnixMilli(1_000_000)

			evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))
			view := evt.SensibleView()

			assert.Equal(t, "default-70293662.mcp.dev.neuraltrust.ai", evt.GatewayMCPHost)
			assert.Equal(t, "default-70293662.mcp.dev.neuraltrust.ai", view.GatewayMCPHost)
			assert.Equal(t, "/store/mcp", view.Request.Path)
			assert.Equal(t, events.Consumer{ID: "570e570e-5701-4570-8570-e570e570e570", Name: "MCP Store"}, view.Consumer)
			assert.Equal(t, "api_key", view.PrincipalMethod)
			assert.Equal(t, "personal", view.AuthKind)
			assert.Equal(t, 403, view.Response.StatusCode)
		})
	}
}

func TestBuilder_CarriesTheKeyKindAndGroup(t *testing.T) {
	rt := trace.New("trace-group-key", trace.Metadata{GatewayID: "gw-1"})
	rt.SetAuthID("auth-1")
	rt.SetAuthKey(trace.AuthKindPersonal, "g-eng")
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/store/v1/chat/completions", OwnerID: "alice"}
	resp := &infracontext.ResponseContext{StatusCode: 200}
	start := time.UnixMilli(1_000_000)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

	assert.Equal(t, "personal", evt.AuthKind)
	assert.Equal(t, "g-eng", evt.AuthGroupID)
	raw, err := json.Marshal(evt)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"auth_kind":"personal","auth_group_id":"g-eng"`)
}

func TestBuilder_CarriesTheAuthIDOnlyWhenStamped(t *testing.T) {
	cases := map[string]struct {
		authID string
	}{
		"application key on a consumer": {authID: "auth-1"},
		"no auth id":                    {authID: ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rt := trace.New("trace-auth", trace.Metadata{GatewayID: "gw-1"})
			rt.SetAuthID(tc.authID)
			rt.SetPrincipalIdentity("billing-service", string(identity.MethodAPIKey), "")
			req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/billing/v1/chat/completions"}
			resp := &infracontext.ResponseContext{StatusCode: 200}
			start := time.UnixMilli(1_000_000)

			evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

			assert.Equal(t, tc.authID, evt.AuthID)
			assert.Equal(t, "billing-service", evt.PrincipalSubject)
			assert.Equal(t, string(identity.MethodAPIKey), evt.PrincipalMethod)
			raw, err := json.Marshal(evt)
			require.NoError(t, err)
			var fields map[string]any
			require.NoError(t, json.Unmarshal(raw, &fields))
			got, present := fields["auth_id"]
			assert.Equal(t, tc.authID != "", present)
			if present {
				assert.Equal(t, tc.authID, got)
			}
		})
	}
}

func TestBuilder_SyncSuccessFoldsCostAndLatency(t *testing.T) {
	rt := trace.New("trace-1", trace.Metadata{
		GatewayID:    "gw-1",
		ConsumerID:   "c-1",
		ConsumerName: "support-bot",
		SessionID:    "sess-1",
		IP:           "10.0.0.1",
	})
	_ = rt.AddSpan(pluginSpan("rate_limiter",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "allow"}, 200, 6*time.Millisecond, ""))
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			RegistryID:   "reg-1",
			Provider:     "openai",
			Model:        "gpt-4o-2024-08-06",
			FinishReason: "stop",
			TurnID:       "chatcmpl-abc",
			Attempt:      1,
			Outcome:      "success",
			Usage:        &adapter.CanonicalUsage{InputTokens: 10, OutputTokens: 20, TotalTokens: 30},
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:    "gw-1",
		Method:       "POST",
		Path:         "/v1/chat/completions",
		Body:         []byte(openAIRequestBody),
		SourceFormat: string(adapter.FormatOpenAI),
	}
	respBody := `{"id":"x","choices":[]}`
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(respBody)}

	start := time.UnixMilli(1_000_000)
	end := start.Add(320 * time.Millisecond)

	b := newBuilder(appcatalog.Pricing{
		ModelLabel:  "GPT-4o",
		InputPrice:  0.0000025,
		OutputPrice: 0.00001,
		Found:       true,
	})
	evt := b.Build(context.Background(), rt, req, resp, start, end)

	assert.Equal(t, 3, evt.SchemaVersion)
	assert.Equal(t, "trace-1", evt.TraceID)
	assert.Equal(t, "gw-1", evt.GatewayID)
	assert.Equal(t, "c-1", evt.Consumer.ID)
	assert.Equal(t, "support-bot", evt.Consumer.Name)
	assert.Equal(t, "sess-1", evt.SessionID)
	assert.Equal(t, "chatcmpl-abc", evt.TurnID)

	assert.Equal(t, "openai", evt.Request.Provider)
	assert.Equal(t, "reg-1", evt.Request.RegistryID)
	assert.Equal(t, "gpt-4o-2024-08-06", evt.Request.Model)
	assert.Equal(t, "GPT-4o", evt.Request.ModelLabel)
	require.NotNil(t, evt.Request.Temperature)
	assert.InDelta(t, 0.7, *evt.Request.Temperature, 1e-9)
	assert.Equal(t, 100, evt.Request.MaxTokens)
	assert.False(t, evt.Request.Stream)
	assert.Equal(t, 10, evt.Request.PromptTokens)

	assert.Equal(t, 200, evt.Response.StatusCode)
	assert.Equal(t, "stop", evt.Response.FinishReason)
	assert.Equal(t, 20, evt.Response.CompletionTokens)
	require.NotNil(t, evt.Response.Body)
	assert.Equal(t, respBody, *evt.Response.Body)

	require.NotNil(t, evt.Usage)
	assert.Equal(t, 30, evt.Usage.TotalTokens)

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 10*0.0000025, float64(evt.Cost.PromptUsd), 1e-12)
	assert.InDelta(t, 20*0.00001, float64(evt.Cost.CompletionUsd), 1e-12)
	assert.InDelta(t, 10*0.0000025+20*0.00001, float64(evt.Cost.TotalUsd), 1e-12)
	assert.Equal(t, "USD", evt.Cost.Currency)

	assert.Equal(t, int64(320), evt.Latency.TotalMs)
	require.NotNil(t, evt.Latency.ProviderMs)
	assert.Equal(t, int64(300), *evt.Latency.ProviderMs)
	assert.Equal(t, int64(6), evt.Latency.PoliciesMs)
	assert.Equal(t, int64(14), evt.Latency.GatewayMs)

	require.Len(t, evt.Attempts, 1)
	assert.Equal(t, "openai", evt.Attempts[0].Provider)
	require.Len(t, evt.PolicyChain, 1)
	assert.Equal(t, "rate_limiter", evt.PolicyChain[0].Name)
	assert.False(t, evt.PolicyChain[0].Flagged)
	assert.False(t, evt.IsFlagged)
}

func routingSpan(name string, latency time.Duration) *trace.Span {
	span := &trace.Span{Type: trace.SpanRouting, Name: name}
	span.SetLatency(latency)
	return span
}

func TestBuilder_RouteSelectionCountsAsRoutingNotGateway(t *testing.T) {
	req := &infracontext.RequestContext{
		GatewayID:    "gw-1",
		Method:       "POST",
		Path:         "/v1/chat/completions",
		Body:         []byte(openAIRequestBody),
		SourceFormat: string(adapter.FormatOpenAI),
	}
	start := time.UnixMilli(1_000_000)

	t.Run("refused before the provider", func(t *testing.T) {
		rt := trace.New("trace-routing-block", trace.Metadata{GatewayID: "gw-1"})
		_ = rt.AddSpan(routingSpan("smart-routing", 1310*time.Millisecond))
		_ = rt.AddSpan(pluginSpan("trustguard",
			&trace.PluginAttrs{Stage: "pre_request", Decision: "block"}, 403, 869*time.Millisecond, "blocked"))
		resp := &infracontext.ResponseContext{StatusCode: 403, Body: []byte(`{"error":"blocked"}`)}

		got := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(2186*time.Millisecond)).Latency

		assert.Nil(t, got.ProviderMs)
		assert.Equal(t, int64(1310), got.RoutingMs)
		assert.Equal(t, int64(7), got.GatewayMs, "the scoring call is routing time, not gateway overhead")
		assert.Equal(t, got.TotalMs, got.PoliciesMs+got.RoutingMs+got.GatewayMs)
	})

	t.Run("re-routed between attempts", func(t *testing.T) {
		rt := trace.New("trace-routing-failover", trace.Metadata{GatewayID: "gw-1"})
		_ = rt.AddSpan(routingSpan("smart-routing", 40*time.Millisecond))
		_ = rt.AddSpan(llmSpan("openai",
			&trace.LLMAttrs{Provider: "openai", Model: "gpt-4o", Attempt: 1, Outcome: "error"},
			503, 100*time.Millisecond, "unavailable"))
		_ = rt.AddSpan(routingSpan("smart-routing", 30*time.Millisecond))
		_ = rt.AddSpan(llmSpan("openai",
			&trace.LLMAttrs{Provider: "openai", Model: "gpt-4o", Attempt: 2, Outcome: "success"},
			200, 200*time.Millisecond, ""))
		resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

		got := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(380*time.Millisecond)).Latency

		require.NotNil(t, got.ProviderMs)
		assert.Equal(t, int64(300), *got.ProviderMs)
		assert.Equal(t, int64(70), got.RoutingMs, "every route selection of the request is summed")
		assert.Equal(t, int64(10), got.GatewayMs)
	})
}

func TestBuilder_PostResponsePoliciesCountAsPoliciesButNotAgainstGateway(t *testing.T) {
	rt := trace.New("trace-async", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(pluginSpan("rate_limiter",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "allow"}, 200, 6*time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan("moderation",
		&trace.PluginAttrs{Stage: "pre_response", Decision: "allow"}, 200, 4*time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan("semantic_cache",
		&trace.PluginAttrs{Stage: "post_response", Decision: "allow"}, 200, 100*time.Millisecond, ""))
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			Provider: "openai",
			Model:    "gpt-4o",
			Attempt:  1,
			Outcome:  "success",
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:    "gw-1",
		Method:       "POST",
		Path:         "/v1/chat/completions",
		Body:         []byte(openAIRequestBody),
		SourceFormat: string(adapter.FormatOpenAI),
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	start := time.UnixMilli(1_000_000)
	end := start.Add(320 * time.Millisecond)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	assert.Equal(t, int64(110), evt.Latency.PoliciesMs, "policies_ms must cover every stage, post_response included")
	assert.Equal(t, int64(10), evt.Latency.GatewayMs,
		"gateway_ms is the wall clock left after the provider and the blocking policies (6+4), not clamped to zero")

	stageLatency := make(map[string]int64, len(evt.PolicyChain))
	for _, entry := range evt.PolicyChain {
		stageLatency[entry.Stage] = entry.LatencyMs
	}
	assert.Equal(t, map[string]int64{"pre_request": 6, "pre_response": 4, "post_response": 100}, stageLatency,
		"the per-stage split must stay derivable from the policy chain")
}

func TestBuilder_CostUsesRequestedModelForPricingLookup(t *testing.T) {
	rt := trace.New("trace-pricing", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			Provider:       "openai",
			Model:          "gpt-4o-mini-2024-07-18",
			RequestedModel: "gpt-4o-mini",
			FinishReason:   "stop",
			Attempt:        1,
			Outcome:        "success",
			Usage:          &adapter.CanonicalUsage{InputTokens: 11, OutputTokens: 12, TotalTokens: 23},
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:      "gw-1",
		Method:         "POST",
		Path:           "/v1/chat/completions",
		RequestedModel: "gpt-4o-mini",
		Body:           []byte(openAIRequestBody),
		SourceFormat:   string(adapter.FormatOpenAI),
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	start := time.UnixMilli(1_000_000)
	end := start.Add(320 * time.Millisecond)

	b := newBuilder(appcatalog.Pricing{
		InputPrice:  0.00000015,
		OutputPrice: 0.0000006,
		Found:       true,
	})
	evt := b.Build(context.Background(), rt, req, resp, start, end)

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 11*0.00000015, float64(evt.Cost.PromptUsd), 1e-12)
	assert.InDelta(t, 12*0.0000006, float64(evt.Cost.CompletionUsd), 1e-12)
	assert.Equal(t, "gpt-4o-mini-2024-07-18", evt.Request.Model)
	assert.Equal(t, "gpt-4o-mini", evt.Request.RequestedModel)
}

func TestBuilder_CostPrefersSentModelOverResponseModel(t *testing.T) {
	rt := trace.New("trace-sent", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			Provider:       "openai",
			SentModel:      "gpt-4o-mini",
			Model:          "gpt-4o-mini-2024-07-18",
			RequestedModel: "pool:fast-chat",
			FinishReason:   "stop",
			Attempt:        1,
			Outcome:        "success",
			Usage:          &adapter.CanonicalUsage{InputTokens: 11, OutputTokens: 12, TotalTokens: 23},
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:      "gw-1",
		RequestedModel: "pool:fast-chat",
		Body:           []byte(openAIRequestBody),
		SourceFormat:   string(adapter.FormatOpenAI),
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	b := newBuilderWithPricing(map[string]appcatalog.Pricing{
		"openai:gpt-4o-mini": {
			Found:       true,
			InputPrice:  0.00000015,
			OutputPrice: 0.0000006,
		},
		"openai:gpt-4o-mini-2024-07-18": {
			Found:       true,
			InputPrice:  9,
			OutputPrice: 9,
		},
	})
	evt := b.Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 11*0.00000015, float64(evt.Cost.PromptUsd), 1e-12)
	assert.InDelta(t, 12*0.0000006, float64(evt.Cost.CompletionUsd), 1e-12)
}

func TestBuilder_CostUsesServedModelWhenLBChangesModel(t *testing.T) {
	rt := trace.New("trace-lb", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			Provider:       "openai",
			Model:          "gpt-4o-2024-08-06",
			RequestedModel: "gpt-4o-mini",
			FinishReason:   "stop",
			Attempt:        1,
			Outcome:        "success",
			Usage:          &adapter.CanonicalUsage{InputTokens: 10, OutputTokens: 20, TotalTokens: 30},
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:      "gw-1",
		RequestedModel: "gpt-4o-mini",
		Body:           []byte(openAIRequestBody),
		SourceFormat:   string(adapter.FormatOpenAI),
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	b := newBuilderWithPricing(map[string]appcatalog.Pricing{
		"openai:gpt-4o-mini": {Found: false},
		"openai:gpt-4o-2024-08-06": {
			Found:       true,
			InputPrice:  0.0000025,
			OutputPrice: 0.00001,
		},
	})
	evt := b.Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 10*0.0000025, float64(evt.Cost.PromptUsd), 1e-12)
	assert.InDelta(t, 20*0.00001, float64(evt.Cost.CompletionUsd), 1e-12)
}

func TestBuilder_CostUsesServedModelForPoolRouting(t *testing.T) {
	rt := trace.New("trace-pool", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			Provider:       "openai",
			Model:          "gpt-4o-mini-2024-07-18",
			RequestedModel: "pool:fast-chat",
			FinishReason:   "stop",
			Attempt:        1,
			Outcome:        "success",
			Usage:          &adapter.CanonicalUsage{InputTokens: 11, OutputTokens: 12, TotalTokens: 23},
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:      "gw-1",
		RequestedModel: "pool:fast-chat",
		Body:           []byte(openAIRequestBody),
		SourceFormat:   string(adapter.FormatOpenAI),
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	b := newBuilderWithPricing(map[string]appcatalog.Pricing{
		"openai:pool:fast-chat":         {Found: false},
		"openai:gpt-4o-mini-2024-07-18": {Found: false},
		"openai:gpt-4o-mini": {
			Found:       true,
			InputPrice:  0.00000015,
			OutputPrice: 0.0000006,
		},
	})
	evt := b.Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 11*0.00000015, float64(evt.Cost.PromptUsd), 1e-12)
}

func TestBuilder_CostUsesRegistryOverride(t *testing.T) {
	rt := trace.New("trace-reg-override", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			Provider: "openai",
			Model:    "gpt-4o",
			Attempt:  1,
			Outcome:  "success",
			Usage:    &adapter.CanonicalUsage{InputTokens: 10, OutputTokens: 20, TotalTokens: 30},
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:    "gw-1",
		Body:         []byte(openAIRequestBody),
		SourceFormat: string(adapter.FormatOpenAI),
		RegistryPricing: &domain.Pricing{
			Discount: 0.2,
			Overrides: map[string]domain.PriceOverride{
				"gpt-4o": {Input: 0.0000015, Output: 0.000006},
			},
		},
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	evt := newBuilder(appcatalog.Pricing{
		Found:       true,
		InputPrice:  0.0000025,
		OutputPrice: 0.00001,
	}).Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 10*0.0000015, float64(evt.Cost.PromptUsd), 1e-12)
	assert.InDelta(t, 20*0.000006, float64(evt.Cost.CompletionUsd), 1e-12)
}

func TestBuilder_CostAppliesRegistryDiscount(t *testing.T) {
	rt := trace.New("trace-reg-discount", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{
			Provider: "openai",
			Model:    "gpt-4o-mini",
			Attempt:  1,
			Outcome:  "success",
			Usage:    &adapter.CanonicalUsage{InputTokens: 10, OutputTokens: 20, TotalTokens: 30},
		}, 200, 300*time.Millisecond, ""))

	req := &infracontext.RequestContext{
		GatewayID:       "gw-1",
		Body:            []byte(openAIRequestBody),
		SourceFormat:    string(adapter.FormatOpenAI),
		RegistryPricing: &domain.Pricing{Discount: 0.2},
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	evt := newBuilder(appcatalog.Pricing{
		Found:       true,
		InputPrice:  0.0000025,
		OutputPrice: 0.00001,
	}).Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 10*0.0000025*0.8, float64(evt.Cost.PromptUsd), 1e-12)
	assert.InDelta(t, 20*0.00001*0.8, float64(evt.Cost.CompletionUsd), 1e-12)
}

func TestBuilder_BodyOmittedIsCarried(t *testing.T) {
	rt := trace.New("trace-omit", trace.Metadata{GatewayID: "gw-1"})
	req := &infracontext.RequestContext{GatewayID: "gw-1", BodyOmitted: true}
	resp := &infracontext.ResponseContext{StatusCode: 200}
	start := time.UnixMilli(2_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Second))
	assert.True(t, evt.Request.BodyOmitted)
	assert.Empty(t, evt.Request.Body)
	assert.True(t, evt.MetadataView().Request.BodyOmitted, "the metadata view keeps the mark")
}

func TestBuilder_TimeoutHasNilBody(t *testing.T) {
	rt := trace.New("trace-2", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{Provider: "openai", Attempt: 1, Outcome: "timeout"},
		408, 30*time.Second, "deadline exceeded"))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 408, Body: nil}

	start := time.UnixMilli(2_000_000)
	end := start.Add(30 * time.Second)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	assert.Nil(t, evt.Response.Body)
	assert.True(t, evt.Status.IsTimeout)
	assert.Equal(t, 408, evt.Status.Code)
	assert.Nil(t, evt.Usage)
	assert.Nil(t, evt.Cost)
}

func TestBuilder_FailoverAttemptsAndFlaggedPlugin(t *testing.T) {
	rt := trace.New("trace-3", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{Provider: "openai", RegistryID: "reg-1", Attempt: 1, Fallback: false, Outcome: "error"},
		500, 100*time.Millisecond, "upstream 500"))
	_ = rt.AddSpan(llmSpan("anthropic",
		&trace.LLMAttrs{
			Provider: "anthropic", RegistryID: "reg-2", Model: "claude", Attempt: 2, Fallback: true, Outcome: "success",
			Usage: &adapter.CanonicalUsage{InputTokens: 5, OutputTokens: 5, TotalTokens: 10},
		}, 200, 200*time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan("toxicity_guard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "block", ScoreLabel: "toxicity"}, 200, 8*time.Millisecond, ""))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"ok":true}`)}

	start := time.UnixMilli(3_000_000)
	end := start.Add(330 * time.Millisecond)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end)

	require.Len(t, evt.Attempts, 2)
	assert.True(t, evt.Attempts[1].Fallback)
	require.NotNil(t, evt.Latency.ProviderMs)
	assert.Equal(t, int64(300), *evt.Latency.ProviderMs)

	require.Len(t, evt.PolicyChain, 1)
	assert.True(t, evt.PolicyChain[0].Flagged)
	assert.True(t, evt.IsFlagged)
	assert.Equal(t, []string{"toxicity"}, evt.Security)

	assert.Equal(t, "anthropic", evt.Request.Provider)
	assert.Equal(t, "claude", evt.Request.Model)
}

func TestBuilder_PinnedAttemptIsVisible(t *testing.T) {
	rt := trace.New("trace-4", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("anthropic",
		&trace.LLMAttrs{Provider: "anthropic", RegistryID: "reg-1", Attempt: 1, Pinned: true, Outcome: "success"},
		200, 50*time.Millisecond, ""))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"ok":true}`)}

	start := time.UnixMilli(4_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(60*time.Millisecond))

	require.Len(t, evt.Attempts, 1)
	assert.True(t, evt.Attempts[0].Pinned)
}

func TestBuilder_StatusReasonFromTrace(t *testing.T) {
	rt := trace.New("trace-5", trace.Metadata{GatewayID: "gw-1"})
	rt.SetStatusReason("model_not_allowed")

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 403}

	start := time.UnixMilli(5_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(5*time.Millisecond))

	assert.Equal(t, 403, evt.Status.Code)
	assert.Equal(t, "model_not_allowed", evt.Status.Reason)
}

func TestBuilder_TrustGuardAllowedNotFlagged(t *testing.T) {
	rt := trace.New("trace-tg-allowed", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "allowed"}, 200, 250*time.Millisecond, ""))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"ok":true}`)}

	start := time.UnixMilli(6_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(260*time.Millisecond))

	require.Len(t, evt.PolicyChain, 1)
	assert.Equal(t, "allowed", evt.PolicyChain[0].Decision)
	assert.False(t, evt.PolicyChain[0].Flagged)
	assert.False(t, evt.IsFlagged)
}

func TestBuilder_TrustGuardReportedIsFlagged(t *testing.T) {
	rt := trace.New("trace-tg-reported", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "reported"}, 200, 250*time.Millisecond, ""))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"ok":true}`)}

	start := time.UnixMilli(7_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(260*time.Millisecond))

	require.Len(t, evt.PolicyChain, 1)
	assert.Equal(t, "reported", evt.PolicyChain[0].Decision)
	assert.True(t, evt.PolicyChain[0].Flagged)
	assert.True(t, evt.IsFlagged)
}

// TrustGuard refusing the call for the tenant's TrustGuard plan is a 429 with an
// error on the span, but it is not a detection, so it does not flag the request.
func TestBuilder_TrustGuardRateLimitedNotFlagged(t *testing.T) {
	rt := trace.New("trace-tg-rate-limited", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "rate_limited"}, 429, 5*time.Millisecond, "trustguard: rate limit exceeded"))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 429}

	start := time.UnixMilli(7_500_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(10*time.Millisecond))

	require.Len(t, evt.PolicyChain, 1)
	assert.Equal(t, "rate_limited", evt.PolicyChain[0].Decision)
	assert.Equal(t, 429, evt.PolicyChain[0].StatusCode)
	assert.False(t, evt.PolicyChain[0].Flagged)
	assert.False(t, evt.IsFlagged)
	assert.Empty(t, evt.Security)
}

func TestBuilder_SkipsNoOpPluginSpan(t *testing.T) {
	rt := trace.New("trace-tg-noop", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_request", Decision: "allowed", Extras: map[string]any{"trace_id": "tg-1"}},
		200, 250*time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan("trustguard",
		&trace.PluginAttrs{Stage: "pre_response"}, 200, 0, ""))

	req := &infracontext.RequestContext{GatewayID: "gw-1", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"ok":true}`)}

	start := time.UnixMilli(8_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(260*time.Millisecond))

	require.Len(t, evt.PolicyChain, 1)
	assert.Equal(t, "pre_request", evt.PolicyChain[0].Stage)
	assert.Equal(t, "allowed", evt.PolicyChain[0].Decision)
}

func savingsTrace(mutate func(*trace.LLMAttrs)) *trace.RequestTrace {
	attrs := &trace.LLMAttrs{
		Provider:       "openai",
		SentModel:      "gpt-4o-mini",
		Model:          "gpt-4o-mini",
		RequestedModel: "auto",
		FinishReason:   "stop",
		Attempt:        1,
		Outcome:        "success",
		TierApplied:    true,
		Baseline:       &trace.RouteBaseline{Provider: "openai", Model: "gpt-4o"},
		Usage:          &adapter.CanonicalUsage{InputTokens: 10, OutputTokens: 20, TotalTokens: 30},
	}
	if mutate != nil {
		mutate(attrs)
	}
	rt := trace.New("trace-savings", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", attrs, 200, 300*time.Millisecond, ""))
	return rt
}

func savingsRequest() *infracontext.RequestContext {
	return &infracontext.RequestContext{
		GatewayID:      "gw-1",
		RequestedModel: "auto",
		Body:           []byte(openAIRequestBody),
		SourceFormat:   string(adapter.FormatOpenAI),
	}
}

func savingsResponse() *infracontext.ResponseContext {
	return &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}
}

func savingsPricing() map[string]appcatalog.Pricing {
	return map[string]appcatalog.Pricing{
		"openai:gpt-4o-mini": {Found: true, InputPrice: 0.00000015, OutputPrice: 0.0000006},
		"openai:gpt-4o":      {Found: true, InputPrice: 0.0000025, OutputPrice: 0.00001},
	}
}

func TestBuilder_SavingsUsesHighestTierBaseline(t *testing.T) {
	b := newBuilderWithPricing(savingsPricing())

	evt := b.Build(context.Background(), savingsTrace(nil), savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	require.NotNil(t, evt.Cost.SavingsUsd)
	baseline := 10*0.0000025 + 20*0.00001
	assert.InDelta(t, 10*0.00000015+20*0.0000006, float64(evt.Cost.TotalUsd), 1e-12)
	assert.InDelta(t, baseline-(10*0.00000015+20*0.0000006), float64(*evt.Cost.SavingsUsd), 1e-12)
}

func TestBuilder_SavingsIsZeroWhenServedIsHighestTier(t *testing.T) {
	b := newBuilderWithPricing(savingsPricing())
	rt := savingsTrace(func(a *trace.LLMAttrs) { a.Baseline.Model = "gpt-4o-mini" })

	evt := b.Build(context.Background(), rt, savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost.SavingsUsd)
	assert.InDelta(t, 0, float64(*evt.Cost.SavingsUsd), 1e-12)
}

// A fail-open round-robin pick is not a tier decision, so it must not be
// credited with savings the tier table never produced.
func TestBuilder_SavingsAbsentWhenTierNotApplied(t *testing.T) {
	b := newBuilderWithPricing(savingsPricing())
	rt := savingsTrace(func(a *trace.LLMAttrs) { a.TierApplied = false })

	evt := b.Build(context.Background(), rt, savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.Nil(t, evt.Cost.SavingsUsd)
}

func TestBuilder_SavingsAbsentWithoutBaseline(t *testing.T) {
	b := newBuilderWithPricing(savingsPricing())
	rt := savingsTrace(func(a *trace.LLMAttrs) { a.Baseline = nil })

	evt := b.Build(context.Background(), rt, savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.Nil(t, evt.Cost.SavingsUsd)
}

// An unpriceable baseline omits savings rather than reporting zero, which would
// be indistinguishable from "the top tier was already served".
func TestBuilder_SavingsAbsentWhenBaselineUnpriced(t *testing.T) {
	b := newBuilderWithPricing(map[string]appcatalog.Pricing{
		"openai:gpt-4o-mini": {Found: true, InputPrice: 0.00000015, OutputPrice: 0.0000006},
	})

	evt := b.Build(context.Background(), savingsTrace(nil), savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.Nil(t, evt.Cost.SavingsUsd)
}

func TestBuilder_SavingsAbsentWhenActualUnpriced(t *testing.T) {
	b := newBuilderWithPricing(map[string]appcatalog.Pricing{
		"openai:gpt-4o": {Found: true, InputPrice: 0.0000025, OutputPrice: 0.00001},
	})

	evt := b.Build(context.Background(), savingsTrace(nil), savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	assert.Nil(t, evt.Cost)
}

// The baseline is priced with its own registry's overlay: the tier may live on a
// different registry than the one that served the request.
func TestBuilder_SavingsAppliesBaselineRegistryOverlay(t *testing.T) {
	b := newBuilderWithPricing(savingsPricing())
	rt := savingsTrace(func(a *trace.LLMAttrs) {
		a.Baseline.Pricing = &domain.Pricing{Discount: 0.25}
	})

	evt := b.Build(context.Background(), rt, savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	require.NotNil(t, evt.Cost.SavingsUsd)
	assert.InDelta(t,
		0.75*(10*0.0000025+20*0.00001)-float64(evt.Cost.TotalUsd),
		float64(*evt.Cost.SavingsUsd), 1e-12)
	assert.InDelta(t, 10*0.00000015, float64(evt.Cost.PromptUsd), 1e-12)
}

// Cached and reasoning tokens are sub-counts with no rate of their own, so both
// legs must multiply the same full input/output counts or the delta is not a
// like-for-like comparison.
// The baseline deliberately prices the whole prompt at the plain input rate while
// the served leg honours the cache rates. A route that was never taken had no
// warm cache to read from, so the counterfactual cannot inherit the served
// request's cache discount. This asymmetry is the largest single lever on the
// reported figure — on a mostly-cached prompt it is the difference between a ~10x
// and a ~1x saving — so it is pinned here rather than left to be "tidied up" by a
// later reader who notices the two legs disagree.
func TestBuilder_SavingsBaselineDoesNotInheritTheServedCacheDiscount(t *testing.T) {
	pricing := savingsPricing()
	cheap := pricing["openai:gpt-4o-mini"]
	cheap.CacheReadPrice = 0.000000015
	pricing["openai:gpt-4o-mini"] = cheap
	top := pricing["openai:gpt-4o"]
	top.CacheReadPrice = 0.00000025
	pricing["openai:gpt-4o"] = top

	b := newBuilderWithPricing(pricing)
	rt := savingsTrace(func(a *trace.LLMAttrs) { a.Usage.CachedInputTokens = 8 })

	evt := b.Build(context.Background(), rt, savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	require.NotNil(t, evt.Cost.SavingsUsd)

	served := 2*0.00000015 + 8*0.000000015 + 20*0.0000006
	assert.InDelta(t, served, float64(evt.Cost.TotalUsd), 1e-15,
		"the served leg must bill its cached share at the cache read rate")

	baseline := 10*0.0000025 + 20*0.00001
	assert.InDelta(t, baseline-served, float64(*evt.Cost.SavingsUsd), 1e-15,
		"the baseline must price all 10 prompt tokens at the plain input rate")

	warm := (2*0.0000025 + 8*0.00000025 + 20*0.00001) - served
	assert.InDelta(t, 8*(0.0000025-0.00000025), float64(*evt.Cost.SavingsUsd)-warm, 1e-15,
		"the gap to a cache-aware baseline is exactly the cached share repriced "+
			"from the plain input rate down to the cache read rate; how far that "+
			"moves the total depends on the prompt-to-completion mix")
}

func TestBuilder_SavingsUsesSameTokenCountsAsCost(t *testing.T) {
	b := newBuilderWithPricing(savingsPricing())
	rt := savingsTrace(func(a *trace.LLMAttrs) {
		a.Usage.CachedInputTokens = 8
		a.Usage.ReasoningOutputTokens = 15
	})

	evt := b.Build(context.Background(), rt, savingsRequest(), savingsResponse(),
		time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost.SavingsUsd)
	assert.InDelta(t, 10*0.00000015+20*0.0000006, float64(evt.Cost.TotalUsd), 1e-12,
		"the served leg prices the full counts, not net of cache")
	assert.InDelta(t,
		(10*0.0000025+20*0.00001)-(10*0.00000015+20*0.0000006),
		float64(*evt.Cost.SavingsUsd), 1e-12)
}

// The buffered path reaches the builder with a request context the metrics
// middleware built, which carries no pricing. Reading the overlay off the span
// is what keeps registry discounts applied to non-streamed requests.
func TestBuilder_CostUsesServedPricingFromSpan(t *testing.T) {
	b := newBuilderWithPricing(savingsPricing())
	rt := savingsTrace(func(a *trace.LLMAttrs) {
		a.ServedPricing = &domain.Pricing{Discount: 0.2}
	})
	req := savingsRequest()
	require.Nil(t, req.RegistryPricing)

	evt := b.Build(context.Background(), rt, req, savingsResponse(), time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	assert.InDelta(t, 0.8*10*0.00000015, float64(evt.Cost.PromptUsd), 1e-12)
	assert.InDelta(t, 0.8*20*0.0000006, float64(evt.Cost.CompletionUsd), 1e-12)
}

func TestBuilder_StampsRetentionExpiryFromTheEventTimestamp(t *testing.T) {
	rt := trace.New("trace-retention", trace.Metadata{
		GatewayID:       "gw-1",
		RetentionWindow: 30 * 24 * time.Hour,
		RetentionPlan:   "standard",
	})

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

	require.NotNil(t, evt.Retention)
	assert.Equal(t, "standard", evt.Retention.Plan)
	// Measured from occurredOn, not from wall-clock now: the two must agree or the
	// TTL and the row's timestamp drift apart.
	assert.Equal(t, evt.OccurredOn+(30*24*time.Hour).Milliseconds(), evt.Retention.ExpiresAt)
}

func TestBuilder_OmitsRetentionWhenTheGatewayCarriesNoStamp(t *testing.T) {
	rt := trace.New("trace-no-retention", trace.Metadata{GatewayID: "gw-1"})

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

	assert.Nil(t, evt.Retention)
}

func TestBuilder_StampsRetentionOnMCPTracesToo(t *testing.T) {
	rt := trace.New("trace-mcp-retention", trace.Metadata{
		GatewayID:       "gw-1",
		Kind:            events.KindMCP,
		RetentionWindow: 7 * 24 * time.Hour,
		RetentionPlan:   "free",
	})

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/mcp"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

	require.NotNil(t, evt.Retention)
	assert.Equal(t, "free", evt.Retention.Plan)
	assert.Equal(t, evt.OccurredOn+(7*24*time.Hour).Milliseconds(), evt.Retention.ExpiresAt)
}

// streamingChainTrace is a paced streamed request: a 1s wall clock of which the
// provider took 900ms, inspected by len(holds) streaming policies whose spans
// carry the latency each was charged rather than the span's own wall clock.
func streamingChainTrace(holds ...time.Duration) *trace.RequestTrace {
	rt := trace.New("trace-stream", trace.Metadata{GatewayID: "gw-1"})
	for i, hold := range holds {
		_ = rt.AddSpan(pluginSpan(fmt.Sprintf("trustguard_%d", i),
			&trace.PluginAttrs{
				Stage:    "pre_response",
				Decision: "allow",
				Extras:   map[string]any{"streaming": map[string]any{"enabled": true}},
			}, 200, hold, ""))
	}
	_ = rt.AddSpan(llmSpan("openai",
		&trace.LLMAttrs{Provider: "openai", Model: "gpt-4o", Attempt: 1, Outcome: "success"},
		200, 900*time.Millisecond, ""))
	return rt
}

// TestBuilder_StreamingChainChargesTheHoldOnce is the other half of the
// per-entry split in pkg/app/plugins: it proves the shares actually arrive in
// blocking_policies_ms, and that a chain-wide figure repeated on every entry is
// summed once per streaming policy. The provider share here is deliberately
// small, so the fold's arithmetic is what the two cases differ on and nothing
// else.
func TestBuilder_StreamingChainChargesTheHoldOnce(t *testing.T) {
	req := &infracontext.RequestContext{
		GatewayID:    "gw-1",
		Method:       "POST",
		Path:         "/v1/chat/completions",
		Body:         []byte(openAIRequestBody),
		SourceFormat: string(adapter.FormatOpenAI),
	}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}
	start := time.UnixMilli(1_000_000)
	end := start.Add(time.Second)

	shared := newBuilder(appcatalog.Pricing{}).Build(context.Background(),
		streamingChainTrace(40*time.Millisecond, 20*time.Millisecond), req, resp, start, end)

	assert.Equal(t, int64(60), shared.Latency.PoliciesMs,
		"two streaming policies sum to the one hold the guard measured")
	assert.Equal(t, int64(40), shared.Latency.GatewayMs,
		"gateway_ms is what is left of the wall clock once the provider and the hold are removed")
	require.Len(t, shared.PolicyChain, 2, "a streamed leg emits one entry per streaming policy")

	// The regression this pins: the guard's chain-wide 60ms written unchanged
	// onto both spans is summed twice, so the remainder goes negative and the
	// gateway's own time disappears.
	duplicated := newBuilder(appcatalog.Pricing{}).Build(context.Background(),
		streamingChainTrace(60*time.Millisecond, 60*time.Millisecond), req, resp, start, end)
	assert.Equal(t, int64(120), duplicated.Latency.PoliciesMs)
	assert.Zero(t, duplicated.Latency.GatewayMs,
		"a per-chain aggregate on every span is what clamps gateway_ms; the split is what prevents it")
}

// TestBuilder_StreamedPoliciesLeaveProviderMs pins the streamed-leg
// reconciliation. A policy that inspects the response block by block runs while
// the response drains, so its latency elapses inside the LLM span and the raw
// attempt sum already contains it. Counted in both buckets the remainder goes
// negative and gateway_ms clamps to zero, which is what shipped before: the
// second half of this test is that regression, held in place as the control.
func TestBuilder_StreamedPoliciesLeaveProviderMs(t *testing.T) {
	build := func(streamed bool) events.Latency {
		rt := trace.New("trace-stream", trace.Metadata{GatewayID: "gw-1"})
		_ = rt.AddSpan(pluginSpan("rate_limiter",
			&trace.PluginAttrs{Stage: "pre_request", Decision: "allow"}, 200, 6*time.Millisecond, ""))
		_ = rt.AddSpan(pluginSpan("trustguard",
			&trace.PluginAttrs{Stage: "pre_response", Decision: "allow", Streamed: streamed},
			200, 120*time.Millisecond, ""))
		_ = rt.AddSpan(llmSpan("openai",
			&trace.LLMAttrs{Provider: "openai", Model: "gpt-4o", Attempt: 1, Outcome: "success"},
			200, 500*time.Millisecond, ""))

		req := &infracontext.RequestContext{
			GatewayID:    "gw-1",
			Method:       "POST",
			Path:         "/v1/chat/completions",
			Body:         []byte(openAIRequestBody),
			SourceFormat: string(adapter.FormatOpenAI),
		}
		resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

		start := time.UnixMilli(1_000_000)
		end := start.Add(530 * time.Millisecond)
		return newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, end).Latency
	}

	got := build(true)
	require.NotNil(t, got.ProviderMs)
	assert.Equal(t, int64(380), *got.ProviderMs,
		"the 120ms the guard held bytes elapsed inside the 500ms drain, so it is not the provider's")
	assert.Equal(t, int64(126), got.PoliciesMs, "policies_ms still reports the full chain cost")
	assert.Equal(t, int64(24), got.GatewayMs)
	assert.Equal(t, got.TotalMs, *got.ProviderMs+got.PoliciesMs+got.GatewayMs,
		"the three buckets must reconcile against total_ms on a streamed leg")

	unmarked := build(false)
	require.NotNil(t, unmarked.ProviderMs)
	assert.Equal(t, int64(500), *unmarked.ProviderMs)
	assert.Zero(t, unmarked.GatewayMs,
		"without the marker the guard's hold is counted twice and the remainder clamps to zero")
}

// A native Bedrock call names its model by ARN, or by a profile ARN that only the
// control plane can resolve. Both must reach the catalog price, or the call is
// recorded with usage and no cost.
func TestBuilder_CostForNativeBedrockARNs(t *testing.T) {
	const base = "anthropic.claude-sonnet-4-5-20250929-v1:0"
	systemARN := "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us." + base
	appARN := "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123xyz"
	pricing := map[string]appcatalog.Pricing{
		"bedrock:" + base: {Found: true, InputPrice: 0.000003, OutputPrice: 0.000015},
	}
	cases := []struct {
		name      string
		sent      string
		spanModel string
		wantCost  bool
	}{
		{"system profile ARN", systemARN, systemARN, true},
		{"foundation model ARN", "arn:aws:bedrock:us-east-1::foundation-model/" + base, "arn:aws:bedrock:us-east-1::foundation-model/" + base, true},
		{"global system profile ARN", "arn:aws:bedrock:us-east-1:123456789012:inference-profile/global." + base, "", true},
		{"application profile resolved: span model is the resolved model", appARN, base, true},
		{"application profile unresolved: usage without a cost", appARN, appARN, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := trace.New("trace-native", trace.Metadata{GatewayID: "gw-1"})
			_ = rt.AddSpan(llmSpan("bedrock", &trace.LLMAttrs{
				Provider: "bedrock", SentModel: tc.sent, Model: tc.spanModel, RequestedModel: tc.sent,
				Attempt: 1, Outcome: "success",
				Usage: &adapter.CanonicalUsage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15},
			}, 200, 300*time.Millisecond, ""))
			req := &infracontext.RequestContext{
				GatewayID: "gw-1", RequestedModel: tc.sent, SourceFormat: string(adapter.FormatBedrockNative),
				Body: []byte(`{"messages":[{"role":"user","content":[{"text":"hi"}]}]}`),
			}
			resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{}`)}

			evt := newBuilderWithPricing(pricing).Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))
			if !tc.wantCost {
				assert.Nil(t, evt.Cost)
				return
			}
			require.NotNil(t, evt.Cost)
			assert.InDelta(t, 10*0.000003, float64(evt.Cost.PromptUsd), 1e-12)
			assert.InDelta(t, 5*0.000015, float64(evt.Cost.CompletionUsd), 1e-12)
		})
	}
}

// A mask a native Bedrock call could not have applied reaches the product event as
// a policy-chain entry named native_bedrock_passthrough with decision block and
// a failure_reason; docs/telemetry/otlp-metadata-contract.md documents it, so the
// shape is pinned here.
func TestBuilder_NativeBedrockMaskNotApplicableIsAPolicyChainEntry(t *testing.T) {
	rt := trace.New("trace-native-mask", trace.Metadata{GatewayID: "gw-1"})
	appplugins.RecordNativeMaskBlocked(trace.NewContext(context.Background(), rt), nil, policy.StagePreRequest, "leak_remaining", false)

	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/acme/model/m/converse"}
	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, &infracontext.ResponseContext{StatusCode: 200}, start, start.Add(time.Millisecond))

	require.Len(t, evt.PolicyChain, 1)
	entry := evt.PolicyChain[0]
	assert.Equal(t, "native_bedrock_passthrough", entry.Name)
	assert.Equal(t, "pre_request", entry.Stage)
	assert.Equal(t, "block", entry.Decision)
	raw, err := json.Marshal(entry.Extras)
	require.NoError(t, err)
	assert.JSONEq(t, `{"decision":"blocked","stage":"pre_request","mode":"enforce","failure_reason":"mask_not_applicable:leak_remaining","failure_detail":"anonymize_no_output","failure_class":"input","degraded":true,"degraded_reason":"leak_remaining"}`, string(raw))
}

// ENG-1811: a request sent with "auto" that fails upstream echoes no model, so
// the event fell through to the request body and was recorded as "auto".
func TestBuilder_FailedAttemptIsRecordedUnderTheModelItWentOutWith(t *testing.T) {
	autoBody := []byte(`{"model":"auto","messages":[{"role":"user","content":"hello"}]}`)
	req := &infracontext.RequestContext{
		GatewayID:      "gw-1",
		RequestedModel: "auto",
		Body:           autoBody,
		SourceFormat:   string(adapter.FormatOpenAI),
	}
	resp := &infracontext.ResponseContext{StatusCode: 401, Body: []byte(`{"error":{"message":"Unauthorized"}}`)}

	cases := []struct {
		name  string
		attrs trace.LLMAttrs
		want  string
	}{
		{
			name:  "the model the gateway sent",
			attrs: trace.LLMAttrs{Provider: "mistral", SentModel: "mistral-small-latest", RouteModel: "mistral-large-latest", RequestedModel: "auto", Attempt: 1, Outcome: "error"},
			want:  "mistral-small-latest",
		},
		{
			name:  "the route's model when nothing was sent",
			attrs: trace.LLMAttrs{Provider: "mistral", RouteModel: "mistral-large-latest", RequestedModel: "auto", Attempt: 1, Outcome: "error"},
			want:  "mistral-large-latest",
		},
		{
			name:  "the request's model as a last resort",
			attrs: trace.LLMAttrs{Provider: "mistral", RequestedModel: "auto", Attempt: 1, Outcome: "error"},
			want:  "auto",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			attrs := tc.attrs
			rt := trace.New("trace-failed", trace.Metadata{GatewayID: "gw-1"})
			_ = rt.AddSpan(llmSpan("mistral", &attrs, 401, 50*time.Millisecond, ""))

			evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))

			assert.Equal(t, tc.want, evt.Request.Model)
			assert.Equal(t, "auto", evt.Request.RequestedModel)
			assert.Equal(t, "mistral", evt.Request.Provider)
		})
	}
}

func TestBuilder_SucceededAttemptKeepsTheModelTheProviderEchoed(t *testing.T) {
	rt := trace.New("trace-ok", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		Provider:       "openai",
		Model:          "gpt-4o-mini-2024-07-18",
		SentModel:      "gpt-4o-mini",
		RouteModel:     "gpt-4o-mini",
		RequestedModel: "auto",
		Attempt:        1,
		Outcome:        "success",
	}, 200, 50*time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", RequestedModel: "auto", Body: []byte(openAIRequestBody), SourceFormat: string(adapter.FormatOpenAI)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, time.UnixMilli(1), time.UnixMilli(2))

	assert.Equal(t, "gpt-4o-mini-2024-07-18", evt.Request.Model)
}

// ENG-1836: a pre-request refusal never called the provider, so provider_ms is
// omitted. A real attempt that finished in under a millisecond still emits 0.
func TestBuilder_ProviderMsOmittedWithoutAttempt(t *testing.T) {
	req := &infracontext.RequestContext{
		GatewayID:    "gw-1",
		Method:       "POST",
		Path:         "/v1/chat/completions",
		Body:         []byte(openAIRequestBody),
		SourceFormat: string(adapter.FormatOpenAI),
	}
	start := time.UnixMilli(1_000_000)

	t.Run("pre-request refusal", func(t *testing.T) {
		rt := trace.New("trace-blocked", trace.Metadata{GatewayID: "gw-1"})
		_ = rt.AddSpan(pluginSpan("request_size_limiter",
			&trace.PluginAttrs{Stage: "pre_request", Decision: "block"}, 413, time.Millisecond, ""))
		resp := &infracontext.ResponseContext{StatusCode: 413, Body: []byte(`{"error":"plugin_rejected"}`)}

		evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

		assert.Empty(t, evt.Attempts)
		assert.Nil(t, evt.Latency.ProviderMs)
		raw, err := json.Marshal(evt.Latency)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "provider_ms")
	})

	t.Run("attempt under 1ms", func(t *testing.T) {
		rt := trace.New("trace-fast", trace.Metadata{GatewayID: "gw-1"})
		_ = rt.AddSpan(llmSpan("openai",
			&trace.LLMAttrs{Provider: "openai", Model: "gpt-4o", Attempt: 1, Outcome: "success"},
			200, 500*time.Microsecond, ""))
		resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"id":"x","choices":[]}`)}

		evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(500*time.Microsecond))

		require.Len(t, evt.Attempts, 1)
		require.NotNil(t, evt.Latency.ProviderMs)
		assert.Equal(t, int64(0), *evt.Latency.ProviderMs)
		raw, err := json.Marshal(evt.Latency)
		require.NoError(t, err)
		assert.Contains(t, string(raw), `"provider_ms":0`)
	})
}

func TestBuilder_CarriesTheClientCorrelationIDs(t *testing.T) {
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	tests := []struct {
		name        string
		kind        string
		path        string
		wantSession string
	}{
		{name: "mcp keeps the session", kind: events.KindMCP, path: "/mcp", wantSession: "mcp-sess-1"},
		{name: "llm drops a stray session", kind: "", path: "/v1/chat/completions", wantSession: ""},
		{name: "a2a drops a stray session", kind: events.KindA2A, path: "/bot/agents/research", wantSession: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := trace.New("trace-correlation", trace.Metadata{
				GatewayID:     "gw-1",
				Kind:          tt.kind,
				ClientTraceID: traceID,
				MCPSessionID:  "mcp-sess-1",
			})
			req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: tt.path}
			resp := &infracontext.ResponseContext{StatusCode: 200}

			start := time.UnixMilli(1_000_000)
			evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(time.Millisecond))

			assert.Equal(t, traceID, evt.ClientTraceID)
			assert.Equal(t, tt.wantSession, evt.MCPSessionID)
		})
	}
}
