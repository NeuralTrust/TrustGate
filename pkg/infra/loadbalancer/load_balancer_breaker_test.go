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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

type breakerClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *breakerClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *breakerClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newBreakerPool(t *testing.T, names ...string) (*latencyPool, *breakerClock) {
	t.Helper()
	pool := newLatencyPool(t, names...)
	clock := &breakerClock{now: time.Now()}
	breaker := latency.NewBreaker(latency.WithBreakerClock(clock.Now))
	pool.factory = loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(),
		loadbalancer.WithLatencyStore(pool.store), loadbalancer.WithRouteBreaker(breaker))
	return pool, clock
}

func failRoute(lb *loadbalancer.LoadBalancer, route routingdomain.Route) {
	for range latency.FailureThreshold {
		lb.ReportResult(route, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
}

func nextName(t *testing.T, lb *loadbalancer.LoadBalancer) string {
	t.Helper()
	route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	return route.Registry.Name
}

func TestLoadBalancer_BreakerEjectsAFailingRoute(t *testing.T) {
	t.Parallel()
	pool, _ := newBreakerPool(t, "failing", "slow")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	lb.ReportLatency(pool.routes[0], latency.Observation{Elapsed: 10 * time.Millisecond})
	lb.ReportLatency(pool.routes[1], latency.Observation{Elapsed: 900 * time.Millisecond})

	failRoute(lb, pool.routes[0])

	assert.True(t, lb.RouteEjected(pool.routes[0]))
	assert.False(t, lb.RouteEjected(pool.routes[1]))
	for range 5 {
		assert.Equal(t, "slow", nextName(t, lb), "an ejected route is skipped although it is the fastest")
	}
}

func TestLoadBalancer_BreakerStateSurvivesRebuild(t *testing.T) {
	t.Parallel()
	pool, _ := newBreakerPool(t, "failing", "ok")
	first := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	failRoute(first, pool.routes[0])
	first.Close()

	rebuilt := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	assert.True(t, rebuilt.RouteEjected(pool.routes[0]))
	assert.Equal(t, "ok", nextName(t, rebuilt))
}

func TestLoadBalancer_BreakerProbesAfterTheCooldown(t *testing.T) {
	t.Parallel()
	pool, clock := newBreakerPool(t, "failing", "ok")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	failRoute(lb, pool.routes[0])
	clock.Advance(latency.Cooldown)

	assert.Equal(t, "failing", nextName(t, lb), "the first request after the cooldown is offered the route to probe")
	probe, ok := lb.AdmitRoute(pool.routes[0], false)
	require.True(t, ok)
	_, ok = lb.AdmitRoute(pool.routes[0], false)
	assert.False(t, ok, "only one probe at a time")
	assert.Equal(t, "ok", nextName(t, lb), "a route being probed is not offered")

	lb.ReportResult(pool.routes[0], routingdomain.CallResult{Kind: routingdomain.CallSuccess})
	assert.True(t, lb.RouteEjected(pool.routes[0]), "a result that is not the probe's never readmits")
	lb.ReportResult(pool.routes[0], routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: probe})
	assert.False(t, lb.RouteEjected(pool.routes[0]))
}

func TestLoadBalancer_BreakerEveryRouteEjected(t *testing.T) {
	t.Parallel()
	pool, clock := newBreakerPool(t, "older", "recent")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	failRoute(lb, pool.routes[0])
	clock.Advance(time.Second)
	failRoute(lb, pool.routes[1])

	_, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.ErrorIs(t, err, routingdomain.ErrNoHealthyRoute)

	last := lb.LastResort(context.Background(), nil)
	require.NotNil(t, last)
	assert.Equal(t, "older", last.Registry.Name)

	probe, ok := lb.AdmitRoute(*last, true)
	require.True(t, ok)
	lb.ReportResult(*last, routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: probe})
	assert.False(t, lb.RouteEjected(pool.routes[0]), "the last resort call is the route's probe")
	assert.True(t, lb.RouteEjected(pool.routes[1]))
}

func TestLoadBalancer_LastResortMixesBreakerAndHealthRecords(t *testing.T) {
	t.Parallel()
	pool, _ := newBreakerPool(t, "ejected", "down")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	failRoute(lb, pool.routes[0])
	pool.markDown(t, pool.routes[1].Registry, time.Now().Add(-10*time.Second))

	last := lb.LastResort(context.Background(), nil)
	require.NotNil(t, last)
	assert.Equal(t, "down", last.Registry.Name, "the route taken out longest ago wins, whatever took it out")
}

func TestLoadBalancer_LastResortWithoutRedis(t *testing.T) {
	t.Parallel()
	pool, _ := newBreakerPool(t, "ejected")
	noRedis := cachemocks.NewClient(t)
	noRedis.EXPECT().RedisClient().Return(nil).Maybe()
	pool.cache = noRedis
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	failRoute(lb, pool.routes[0])

	last := lb.LastResort(context.Background(), nil)
	require.NotNil(t, last, "the breaker still offers a last resort when the health records are unreadable")
	assert.Equal(t, "ejected", last.Registry.Name)
}

func TestLoadBalancer_ReportResultIsANoOpForOtherAlgorithms(t *testing.T) {
	t.Parallel()
	pool, _ := newBreakerPool(t, "a", "b")
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin)

	failRoute(lb, pool.routes[0])

	assert.False(t, lb.RouteEjected(pool.routes[0]))
	seen := map[string]bool{}
	for range 4 {
		seen[nextName(t, lb)] = true
	}
	assert.True(t, seen["a"], "round-robin keeps offering a route that failed")
}

func TestLoadBalancer_LastResortUsesTheEarlierOfEjectionAndHealthRecord(t *testing.T) {
	t.Parallel()
	pool, clock := newBreakerPool(t, "ejected-long-ago", "down-recently")
	clock.Advance(-20 * time.Second)
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	failRoute(lb, pool.routes[0])
	now := time.Now()
	pool.markDown(t, pool.routes[0].Registry, now.Add(-5*time.Second))
	pool.markDown(t, pool.routes[1].Registry, now.Add(-10*time.Second))

	last := lb.LastResort(context.Background(), nil)
	require.NotNil(t, last)
	assert.Equal(t, "ejected-long-ago", last.Registry.Name,
		"a route ejected 20 s ago is out longer than one marked down 10 s ago, whatever its own health record says")
}

func TestLoadBalancer_LastResortKeepsAnOlderHealthRecordOverARecentEjection(t *testing.T) {
	t.Parallel()
	pool, _ := newBreakerPool(t, "down-long-ago", "down-recently")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	now := time.Now()
	pool.markDown(t, pool.routes[0].Registry, now.Add(-25*time.Second))
	pool.markDown(t, pool.routes[1].Registry, now.Add(-10*time.Second))
	failRoute(lb, pool.routes[0])

	last := lb.LastResort(context.Background(), nil)
	require.NotNil(t, last)
	assert.Equal(t, "down-long-ago", last.Registry.Name,
		"a route marked down 25 s ago is out longer than one marked down 10 s ago, although it was ejected just now")
}
