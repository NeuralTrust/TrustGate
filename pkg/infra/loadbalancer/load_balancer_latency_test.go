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

package loadbalancer_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

type latencyPool struct {
	mr      *miniredis.Miniredis
	factory loadbalancer.Factory
	store   *latency.Store
	cache   *cachemocks.Client
	routes  []routingdomain.Route
}

func newLatencyPool(t testing.TB, names ...string) *latencyPool {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(rdb).Maybe()

	routes := make([]routingdomain.Route, len(names))
	for i, name := range names {
		reg, err := registry.NewLLMRegistry(ids.New[ids.GatewayKind](), name, "",
			&registry.LLMTarget{Provider: "openai", Auth: registry.NewAPIKeyAuth("sk-1")})
		require.NoError(t, err)
		routes[i] = routingdomain.RouteForRegistry(reg)
		routes[i].Default = "gpt-4o"
	}
	store := latency.NewStore()
	return &latencyPool{
		mr:      mr,
		factory: loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(store)),
		store:   store,
		cache:   cacheClient,
		routes:  routes,
	}
}

func (p *latencyPool) build(t *testing.T, algorithm string) *loadbalancer.LoadBalancer {
	t.Helper()
	cfg := latencydomain.DefaultConfig()
	cfg.ExplorationPct = 0
	lb, err := loadbalancer.NewLoadBalancer(p.factory, loadbalancer.Pool{
		ID:            uuid.New().String(),
		Routes:        p.routes,
		Algorithm:     algorithm,
		LatencyConfig: &cfg,
	}, newTestLogger(), p.cache)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	return lb
}

func (p *latencyPool) markDown(t *testing.T, reg *registry.Registry, since time.Time) {
	t.Helper()
	status := fmt.Sprintf(`{"Healthy":false,"LastCheck":%q}`, since.UTC().Format(time.RFC3339Nano))
	require.NoError(t, p.mr.Set(fmt.Sprintf("lb:health:%s", reg.ID.String()), status))
}

func TestLoadBalancer_LatencyStatsSurviveRebuild(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "slow", "fast")
	first := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	require.True(t, first.ObservesLatency())

	first.ReportLatency(pool.routes[0], latency.Observation{Elapsed: 900 * time.Millisecond})
	first.ReportLatency(pool.routes[1], latency.Observation{Elapsed: 100 * time.Millisecond})
	first.Close()

	rebuilt := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	for i := 0; i < 10; i++ {
		route, err := rebuilt.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
		require.NoError(t, err)
		assert.Equal(t, "fast", route.Registry.Name, "a rebuilt load balancer keeps routing on the shared averages")
	}
	assert.Equal(t, 2, pool.store.Len())
}

func TestLoadBalancer_ReportLatencyIsANoOpForOtherAlgorithms(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "a")
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin)

	assert.False(t, lb.ObservesLatency())
	lb.ReportLatency(pool.routes[0], latency.Observation{Elapsed: time.Second})
	assert.Zero(t, pool.store.Len())
}

func TestLoadBalancer_LowestLatencySkipsUnhealthyRoutes(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "down", "up")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	lb.ReportLatency(pool.routes[0], latency.Observation{Elapsed: 10 * time.Millisecond})
	lb.ReportLatency(pool.routes[1], latency.Observation{Elapsed: 900 * time.Millisecond})
	pool.markDown(t, pool.routes[0].Registry, time.Now())

	for i := 0; i < 5; i++ {
		route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
		require.NoError(t, err)
		assert.Equal(t, "up", route.Registry.Name, "the fastest route is skipped while it is down")
	}
}

func TestLoadBalancer_LowestLatencyReadmitsAfterTheRetryInterval(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "recovered", "slow")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	lb.ReportLatency(pool.routes[0], latency.Observation{Elapsed: 10 * time.Millisecond})
	lb.ReportLatency(pool.routes[1], latency.Observation{Elapsed: 900 * time.Millisecond})
	pool.markDown(t, pool.routes[0].Registry, time.Now().Add(-time.Minute))

	route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	assert.Equal(t, "recovered", route.Registry.Name, "a route down longer than the retry interval is offered again")
}

func TestLoadBalancer_LowestLatencyWithEveryRouteDown(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "recent", "oldest", "older")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	now := time.Now()
	pool.markDown(t, pool.routes[0].Registry, now.Add(-time.Second))
	pool.markDown(t, pool.routes[1].Registry, now.Add(-20*time.Second))
	pool.markDown(t, pool.routes[2].Registry, now.Add(-10*time.Second))

	_, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.ErrorIs(t, err, routingdomain.ErrNoHealthyRoute)
	assert.NotErrorIs(t, err, routingdomain.ErrSR1PolicyExhausted, "the consumer fallback chain must still be reachable")

	last := lb.LastResort(context.Background(), nil)
	require.NotNil(t, last)
	assert.Equal(t, "oldest", last.Registry.Name)

	last = lb.LastResort(context.Background(), map[routingdomain.RouteKey]struct{}{pool.routes[1].Key(): {}})
	require.NotNil(t, last)
	assert.Equal(t, "older", last.Registry.Name, "an excluded route is never the last resort")

	all := map[routingdomain.RouteKey]struct{}{}
	for _, route := range pool.routes {
		all[route.Key()] = struct{}{}
	}
	assert.Nil(t, lb.LastResort(context.Background(), all))
}

func TestLoadBalancer_LastResortNeedsADownRoute(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "a", "b")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	excluded := map[routingdomain.RouteKey]struct{}{pool.routes[0].Key(): {}}

	assert.Nil(t, lb.LastResort(context.Background(), excluded), "a healthy route is not a last resort")

	rr := pool.build(t, loadbalancer.AlgorithmRoundRobin)
	pool.markDown(t, pool.routes[1].Registry, time.Now())
	assert.Nil(t, rr.LastResort(context.Background(), excluded), "only health-aware strategies have a last resort")
}

func BenchmarkLoadBalancer_NextRoute(b *testing.B) {
	for _, alg := range []string{loadbalancer.AlgorithmRoundRobin, loadbalancer.AlgorithmLowestLatency} {
		b.Run(alg, func(b *testing.B) {
			pool := newLatencyPool(b, "a", "b", "c")
			lb, err := loadbalancer.NewLoadBalancer(pool.factory, loadbalancer.Pool{
				ID: uuid.New().String(), Routes: pool.routes, Algorithm: alg,
			}, newTestLogger(), pool.cache)
			if err != nil {
				b.Fatal(err)
			}
			defer lb.Close()
			for i, route := range pool.routes {
				lb.ReportLatency(route, latency.Observation{Elapsed: time.Duration(100+i*5) * time.Millisecond})
			}
			ctx := context.Background()
			req := &infracontext.RequestContext{}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := lb.NextRoute(ctx, req, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkLoadBalancer_NextRouteWithADownRegistry(b *testing.B) {
	for _, alg := range []string{loadbalancer.AlgorithmRoundRobin, loadbalancer.AlgorithmLowestLatency} {
		for _, tc := range []struct {
			name    string
			since   time.Duration
			holding bool
		}{
			{"in-window", time.Second, false},
			{"probe-in-flight", time.Minute, true},
		} {
			b.Run(alg+"/"+tc.name, func(b *testing.B) {
				pool := newLatencyPool(b, "a", "b", "c")
				lb, err := loadbalancer.NewLoadBalancer(pool.factory, loadbalancer.Pool{
					ID: uuid.New().String(), Routes: pool.routes, Algorithm: alg,
				}, newTestLogger(), pool.cache)
				if err != nil {
					b.Fatal(err)
				}
				defer lb.Close()
				for i, route := range pool.routes {
					lb.ReportLatency(route, latency.Observation{Elapsed: time.Duration(100+i*5) * time.Millisecond})
				}
				down := pool.routes[0].Registry
				since := time.Now().Add(-tc.since).Truncate(time.Millisecond)
				status := fmt.Sprintf(`{"Healthy":false,"LastCheck":%q}`, since.UTC().Format(time.RFC3339Nano))
				if err := pool.mr.Set(fmt.Sprintf("lb:health:%s", down.ID.String()), status); err != nil {
					b.Fatal(err)
				}
				if tc.holding {
					if err := pool.mr.Set(fmt.Sprintf("lb:health:%s:probe:%d", down.ID.String(), since.UnixMilli()), "1"); err != nil {
						b.Fatal(err)
					}
				}
				ctx := context.Background()
				req := &infracontext.RequestContext{}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					route, err := lb.NextRoute(ctx, req, nil)
					if err != nil {
						b.Fatal(err)
					}
					lb.AdmitCall(ctx, *route, false)
				}
			})
		}
	}
}
