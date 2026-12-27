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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func TestBuilder_AttemptsCarryTheSmartRoutingTier(t *testing.T) {
	score := 0.62349
	rt := trace.New("trace-tier", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-low", Provider: "openai", Outcome: "retryable", Attempt: 1, TierApplied: true,
		Tier: routingdomain.TierChoice{Tier: 2, Tiers: 3, Reason: routingdomain.TierByScore, Score: &score},
	}, 503, 10*time.Millisecond, ""))
	_ = rt.AddSpan(llmSpan("anthropic", &trace.LLMAttrs{
		RegistryID: "reg-high", Provider: "anthropic", Outcome: "success", Attempt: 2, TierApplied: true,
		Tier: routingdomain.TierChoice{Tier: 3, Tiers: 3, Requested: 2, Reason: routingdomain.TierBySession},
	}, 200, 5*time.Millisecond, ""))
	_ = rt.AddSpan(llmSpan("anthropic", &trace.LLMAttrs{
		RegistryID: "reg-high", Provider: "anthropic", Outcome: "success", Attempt: 3,
		Tier: routingdomain.TierChoice{Tier: 3, Tiers: 3, Reason: routingdomain.TierByFallback, Fallback: routingdomain.TierFallbackScorerUnavailable},
	}, 200, 5*time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(20*time.Millisecond))

	raw, err := json.Marshal(evt.Attempts)
	require.NoError(t, err)
	assert.JSONEq(t, `[
		{"registry_id":"reg-low","provider":"openai","attempt":1,"fallback":false,"pinned":false,"outcome":"retryable",
		 "status_code":503,"latency_ms":10,"tier":2,"tier_count":3,"tier_reason":"score","tier_score":0.623},
		{"registry_id":"reg-high","provider":"anthropic","attempt":2,"fallback":false,"pinned":false,"outcome":"success",
		 "status_code":200,"latency_ms":5,"tier":3,"tier_count":3,"tier_reason":"session","tier_requested":2},
		{"registry_id":"reg-high","provider":"anthropic","attempt":3,"fallback":false,"pinned":false,"outcome":"success",
		 "status_code":200,"latency_ms":5,"tier":3,"tier_count":3,"tier_reason":"fallback","tier_fallback":"scorer_unavailable"}
	]`, string(raw))
}

func TestBuilder_ScoreZeroIsKeptOnTheTier(t *testing.T) {
	score := 0.0
	rt := trace.New("trace-tier-zero", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-low", Provider: "openai", Outcome: "success", Attempt: 1, TierApplied: true,
		Tier: routingdomain.TierChoice{Tier: 1, Tiers: 2, Reason: routingdomain.TierByScore, Score: &score},
	}, 200, 5*time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(20*time.Millisecond))

	require.Len(t, evt.Attempts, 1)
	require.NotNil(t, evt.Attempts[0].TierScore, "a score of zero is a score, not its absence")
	assert.Zero(t, *evt.Attempts[0].TierScore)
	assert.Equal(t, 1, evt.Attempts[0].Tier)
}
