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

package proxy

import (
	"io"
	"log/slog"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/strategies"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nilRedis struct{}

func (nilRedis) RedisClient() redis.UniversalClient { return nil }

func baselineRegistry(provider string, pricing *registrydomain.Pricing) *registrydomain.Registry {
	return &registrydomain.Registry{
		ID:   ids.New[ids.RegistryKind](),
		Name: provider,
		Type: registrydomain.TypeLLM,
		LLMTarget: &registrydomain.LLMTarget{
			Provider: provider,
			Auth:     registrydomain.NewAPIKeyAuth("sk-1"),
			Pricing:  pricing,
		},
	}
}

func baselineBalancer(
	t *testing.T,
	alg string,
	routes []routingdomain.Route,
	cfg *registrydomain.SmartRoutingConfig,
) *loadbalancer.LoadBalancer {
	t.Helper()
	lb, err := loadbalancer.NewLoadBalancer(
		baselineFactory(t, alg),
		loadbalancer.Pool{ID: "pool", Routes: routes, Algorithm: alg, SmartRoutingConfig: cfg},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nilRedis{},
	)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	return lb
}

func baselineFactory(t *testing.T, alg string) loadbalancer.Factory {
	t.Helper()
	var state strategies.SR1Store
	if alg == algorithm.SmartRouting {
		mr := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		state = strategies.NewRedisSR1Store(client)
	}
	return loadbalancer.NewBaseFactory(nil, nil, nil, state, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func assertUnpinnedBaselineRejected(t *testing.T, routes []routingdomain.Route, cfg *registrydomain.SmartRoutingConfig) {
	t.Helper()
	strategy, err := baselineFactory(t, algorithm.SmartRouting).CreateStrategy(loadbalancer.StrategyInput{
		Algorithm: algorithm.SmartRouting, Routes: routes, SmartRoutingConfig: cfg,
	})
	require.ErrorIs(t, err, registrydomain.ErrInvalidSmartRouting)
	assert.Nil(t, strategy)
}

func TestSmartRoutingBaseline(t *testing.T) {
	cheap := baselineRegistry("openai", nil)
	premium := baselineRegistry("anthropic", &registrydomain.Pricing{Discount: 0.25})
	pinnedRoutes := []routingdomain.Route{
		{Registry: cheap, Model: "gpt-4o-mini"},
		{Registry: premium, Model: "claude-opus"},
	}
	tiers := func(topModel string) *registrydomain.SmartRoutingConfig {
		return &registrydomain.SmartRoutingConfig{SR1: &registrydomain.SR1Config{CacheTTLSeconds: 300}, Tiers: []registrydomain.SmartRoutingTier{
			{MinScore: 0, RegistryID: cheap.ID, Model: "gpt-4o-mini"},
			{MinScore: 0.45, RegistryID: premium.ID, Model: topModel},
		}}
	}
	unpinnedTiers := &registrydomain.SmartRoutingConfig{SR1: &registrydomain.SR1Config{CacheTTLSeconds: 300}, Tiers: []registrydomain.SmartRoutingTier{
		{MinScore: 0, RegistryID: cheap.ID},
		{MinScore: 0.45, RegistryID: premium.ID},
	}}

	t.Run("resolves the top tier to its route", func(t *testing.T) {
		lb := baselineBalancer(t, algorithm.SmartRouting, pinnedRoutes, tiers("claude-opus"))

		base := smartRoutingBaseline(lb, nil)

		require.NotNil(t, base)
		assert.Equal(t, "anthropic", base.Provider)
		assert.Equal(t, "claude-opus", base.Model)
		require.NotNil(t, base.Pricing)
		assert.InDelta(t, 0.25, base.Pricing.Discount, 1e-12)
	})

	t.Run("rejects unpinned tiers even with pinned routes", func(t *testing.T) {
		assertUnpinnedBaselineRejected(t, pinnedRoutes, unpinnedTiers)
	})

	t.Run("rejects unpinned tiers even with route defaults", func(t *testing.T) {
		routes := []routingdomain.Route{
			{Registry: cheap, Default: "gpt-4o-mini"},
			{Registry: premium, Default: "claude-opus"},
		}
		assertUnpinnedBaselineRejected(t, routes, unpinnedTiers)
	})

	t.Run("rejects unpinned tiers without any route model", func(t *testing.T) {
		routes := []routingdomain.Route{{Registry: cheap}, {Registry: premium}}
		assertUnpinnedBaselineRejected(t, routes, unpinnedTiers)
	})

	t.Run("no baseline when the top tier matches no route", func(t *testing.T) {
		lb := baselineBalancer(t, algorithm.SmartRouting, pinnedRoutes, tiers("claude-sonnet"))

		assert.Nil(t, smartRoutingBaseline(lb, nil))
	})

	t.Run("no baseline when the top tier is excluded for this request", func(t *testing.T) {
		lb := baselineBalancer(t, algorithm.SmartRouting, pinnedRoutes, tiers("claude-opus"))
		excluded := map[routingdomain.RouteKey]struct{}{pinnedRoutes[1].Key(): {}}

		assert.Nil(t, smartRoutingBaseline(lb, excluded),
			"the strategy could not have picked it either, so pricing against it would be fiction")
	})

	t.Run("no baseline for other algorithms", func(t *testing.T) {
		lb := baselineBalancer(t, algorithm.RoundRobin, pinnedRoutes, tiers("claude-opus"))

		assert.Nil(t, smartRoutingBaseline(lb, nil))
	})

	t.Run("no baseline without a balancer", func(t *testing.T) {
		assert.Nil(t, smartRoutingBaseline(nil, nil))
	})
}

func TestTakeRoutingDecision(t *testing.T) {
	t.Run("reports and drains a tier decision", func(t *testing.T) {
		score := 0.62
		tier := routingdomain.TierChoice{Tier: 2, Tiers: 3, Reason: routingdomain.TierByScore, Score: &score}
		req := &infracontext.RequestContext{
			RoutingDecision: &infracontext.RoutingDecision{TierApplied: true, Tier: tier},
		}

		got := takeRoutingDecision(req)
		assert.True(t, got.TierApplied)
		assert.Equal(t, tier, got.Tier)
		assert.Nil(t, req.RoutingDecision,
			"a hop that never consults the strategy must not inherit this decision")
		assert.Equal(t, infracontext.RoutingDecision{}, takeRoutingDecision(req))
	})

	t.Run("keeps the tier of a fail-open decision", func(t *testing.T) {
		tier := routingdomain.TierChoice{Tier: 3, Tiers: 3, Reason: routingdomain.TierByFallback, Fallback: routingdomain.TierFallbackScorerUnavailable}
		req := &infracontext.RequestContext{
			RoutingDecision: &infracontext.RoutingDecision{TierApplied: false, Tier: tier},
		}

		got := takeRoutingDecision(req)
		assert.False(t, got.TierApplied)
		assert.Equal(t, tier, got.Tier)
		assert.Nil(t, req.RoutingDecision)
	})

	t.Run("reports nothing when no strategy decided", func(t *testing.T) {
		assert.Equal(t, infracontext.RoutingDecision{}, takeRoutingDecision(&infracontext.RequestContext{}))
		assert.Equal(t, infracontext.RoutingDecision{}, takeRoutingDecision(nil))
	})
}
