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
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/strategies"
)

func TestProbeLeaseFromConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		provider config.ProviderConfig
		want     time.Duration
	}{
		{"defaults", config.ProviderConfig{RequestTimeout: 60 * time.Second, ResponseHeaderTimeout: 60 * time.Second}, 70 * time.Second},
		{"longer request timeout", config.ProviderConfig{RequestTimeout: 120 * time.Second, ResponseHeaderTimeout: 30 * time.Second}, 130 * time.Second},
		{"longer header timeout", config.ProviderConfig{RequestTimeout: 30 * time.Second, ResponseHeaderTimeout: 90 * time.Second}, 100 * time.Second},
		{"unset", config.ProviderConfig{}, 0},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, probeLeaseFromConfig(&config.Config{Provider: tc.provider}))
		})
	}
	assert.Zero(t, probeLeaseFromConfig(nil))
}

func TestLoadBalancerCache_PoolCarriesTheProbeLease(t *testing.T) {
	t.Parallel()
	c := newLoadBalancerCache(nil, nil, nil, nil, 95*time.Second)
	rc := &appconsumer.RoutableConsumer{Consumer: &domainconsumer.Consumer{
		ID: ids.New[ids.ConsumerKind](), GatewayID: ids.New[ids.GatewayKind](),
	}}
	assert.Equal(t, 95*time.Second, c.pool(rc, "key").ProbeLease)
}

func TestNewForwarder_PassesTheConfiguredProbeLease(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Provider: config.ProviderConfig{RequestTimeout: 120 * time.Second, ResponseHeaderTimeout: 30 * time.Second}}
	fwd := NewForwarder(loadbalancer.NewBaseFactory(nil, nil, nil, nil, nil), nil, cache.NewTTLMapManager(time.Minute),
		nil, nil, nil, nil, nil, nil, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	built, ok := fwd.(*forwarder)
	require.True(t, ok)
	assert.Equal(t, 130*time.Second, built.balancers.probeLease)
}

func TestFailsOpenOnRefusal(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	factory := loadbalancer.NewBaseFactory(nil, nil, nil, strategies.NewRedisSR1Store(client), nil)
	build := func(alg string) *loadbalancer.LoadBalancer {
		lb, err := loadbalancer.NewLoadBalancer(factory, loadbalancer.Pool{Algorithm: alg},
			slog.New(slog.NewTextHandler(io.Discard, nil)), nilRedis{})
		require.NoError(t, err)
		t.Cleanup(lb.Close)
		return lb
	}
	assert.True(t, failsOpenOnRefusal(build(loadbalancer.AlgorithmRoundRobin)))
	assert.True(t, failsOpenOnRefusal(build(loadbalancer.AlgorithmLowestLatency)))
	low, high := baselineRegistry("openai", nil), baselineRegistry("anthropic", nil)
	smart, err := loadbalancer.NewLoadBalancer(factory, loadbalancer.Pool{
		Algorithm: loadbalancer.AlgorithmSmartRouting,
		Routes:    []routingdomain.Route{routingdomain.RouteForRegistry(low), routingdomain.RouteForRegistry(high)},
		SmartRoutingConfig: &registrydomain.SmartRoutingConfig{SR1: &registrydomain.SR1Config{CacheTTLSeconds: 60}, Tiers: []registrydomain.SmartRoutingTier{
			{RegistryID: low.ID, Model: "low", MinScore: 0}, {RegistryID: high.ID, Model: "high", MinScore: .45},
		}},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), nilRedis{})
	require.NoError(t, err)
	t.Cleanup(smart.Close)
	assert.False(t, failsOpenOnRefusal(smart), "smart routing refuses instead of failing open")
	assert.False(t, failsOpenOnRefusal(nil))
}

func TestRefusedOnlyError(t *testing.T) {
	t.Parallel()
	route := routingdomain.RouteForRegistry(baselineRegistry("openai", nil))
	assert.NoError(t, refusedOnlyError(nil, 0))
	assert.NoError(t, refusedOnlyError(&route, 1), "an attempt was made: its answer is relayed")
	err := refusedOnlyError(&route, 0)
	assert.ErrorIs(t, err, ErrNoBackendAvailable)
	assert.ErrorIs(t, err, routingdomain.ErrSR1PolicyExhausted, "the same cause selection reports for a probe in flight")
}
