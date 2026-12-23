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

package strategies

import (
	"context"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// sequence returns the given values in order, repeating the last one.
func sequence(values ...float64) func() float64 {
	var mu sync.Mutex
	i := 0
	return func() float64 {
		mu.Lock()
		defer mu.Unlock()
		v := values[i]
		if i < len(values)-1 {
			i++
		}
		return v
	}
}

func noExploration() latencydomain.Config {
	cfg := latencydomain.DefaultConfig()
	cfg.ExplorationPct = 0
	return cfg
}

type latencyFixture struct {
	clock  *testClock
	store  *latency.Store
	routes []routingdomain.Route
}

func newLatencyFixture(names ...string) *latencyFixture {
	clock := newTestClock()
	routes := makeRoutes(names...)
	for i := range routes {
		routes[i].Default = "gpt-4o"
	}
	return &latencyFixture{clock: clock, store: latency.NewStore(latency.WithClock(clock.Now)), routes: routes}
}

func (f *latencyFixture) seed(route routingdomain.Route, ms float64) {
	key := latency.Key{RegistryID: route.RegistryID(), Model: selectionModel(route), Metric: latencydomain.MetricE2E, Window: latencydomain.DefaultWindow}
	f.store.Record(key, ms, latencydomain.DefaultWindow)
}

func (f *latencyFixture) estimate(route routingdomain.Route) (float64, bool) {
	key := latency.Key{RegistryID: route.RegistryID(), Model: selectionModel(route), Metric: latencydomain.MetricE2E, Window: latencydomain.DefaultWindow}
	est, ok := f.store.Estimate(key)
	return est.Value, ok
}

func TestLowestLatency_Name(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a")
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store)
	assert.Equal(t, algorithm.LowestLatency, s.Name())
	assert.ErrorIs(t, s.NoRouteError(), routingdomain.ErrNoHealthyRoute)
}

func TestLowestLatency_WarmupRotatesWithoutSamples(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a", "b", "c")
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store)

	got := []string{}
	for i := 0; i < 4; i++ {
		sel := s.Select(nil)
		require.Equal(t, routingdomain.SelectionWarmup, sel.Reason)
		assert.Zero(t, sel.Estimate)
		got = append(got, routeName(t, sel.Route))
	}
	assert.Equal(t, []string{"a", "b", "c", "a"}, got)
}

func TestLowestLatency_PicksWithinBandWeightedByInverseLatency(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a", "b", "c")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 110)
	f.seed(f.routes[2], 200)

	// Weights 1/100 and 1/110 share 0.019091: a draw under 52.4 % of it is a.
	s := NewLowestLatency(f.routes, noExploration(), f.store, WithRandom(sequence(0.0, 0.52, 0.53, 0.999)))
	got := []string{}
	for i := 0; i < 4; i++ {
		sel := s.Select(nil)
		require.Equal(t, routingdomain.SelectionFastest, sel.Reason)
		got = append(got, routeName(t, sel.Route))
	}
	assert.Equal(t, []string{"a", "a", "b", "b"}, got, "c is outside the 20 % band and never picked")

	sel := NewLowestLatency(f.routes, noExploration(), f.store, WithRandom(sequence(0))).Select(nil)
	assert.InDelta(t, 100, sel.Estimate, 1e-9, "the selection carries the estimate it was made on")
}

func TestLowestLatency_DistributionFollowsInverseLatency(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("fast", "close", "slow")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 115)
	f.seed(f.routes[2], 400)

	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- deterministic test draws
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store, WithRandom(rng.Float64))

	counts := map[string]int{}
	const total = 20000
	for i := 0; i < total; i++ {
		counts[routeName(t, s.Next(context.Background(), nil, nil))]++
	}
	explored := float64(counts["slow"]) / total
	assert.InDelta(t, 0.02, explored, 0.005, "slow, outside the band, only gets the ~2 %% exploration share")
	ratio := float64(counts["fast"]) / float64(counts["close"])
	assert.InDelta(t, 1.15, ratio, 0.08, "the band splits by inverse latency")
}

func TestLowestLatency_UnknownRouteTakesThePoolMean(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("known", "new")
	f.seed(f.routes[0], 100)

	// The new route scores at the mean (100), so it shares the band equally
	// instead of taking all the traffic as a zero would.
	s := NewLowestLatency(f.routes, noExploration(), f.store, WithRandom(sequence(0.25, 0.75)))
	first := s.Select(nil)
	second := s.Select(nil)
	assert.Equal(t, "known", routeName(t, first.Route))
	assert.Equal(t, "new", routeName(t, second.Route))
	assert.Equal(t, routingdomain.SelectionFastest, second.Reason)
	assert.Zero(t, second.Estimate, "a route without data carries no estimate")

	g := newLatencyFixture("fast", "slow", "new")
	g.seed(g.routes[0], 100)
	g.seed(g.routes[1], 300)
	// Pool mean 200 puts the new route outside the band of the fastest: it is
	// measured once, then left out until it is due again.
	s = NewLowestLatency(g.routes, noExploration(), g.store, WithRandom(sequence(0.999)))
	measured := s.Select(nil)
	assert.Equal(t, "new", routeName(t, measured.Route))
	assert.Equal(t, routingdomain.SelectionExploration, measured.Reason)
	assert.Zero(t, measured.Estimate)
	for i := 0; i < 5; i++ {
		assert.Equal(t, "fast", routeName(t, s.Select(nil).Route))
	}
}

func TestLowestLatency_RemeasuresARouteOutsideTheBandOnceItIsDue(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("fast", "slow")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 500)
	cfg := noExploration()
	s := NewLowestLatency(f.routes, cfg, f.store, WithRandom(sequence(0.0)))

	assert.Equal(t, "fast", routeName(t, s.Select(nil).Route), "a route just measured is not due")
	f.clock.Advance(cfg.RemeasureAfter() - time.Second)
	assert.Equal(t, "fast", routeName(t, s.Select(nil).Route))

	f.clock.Advance(time.Second)
	sel := s.Select(nil)
	assert.Equal(t, "slow", routeName(t, sel.Route))
	assert.Equal(t, routingdomain.SelectionExploration, sel.Reason)
	assert.InDelta(t, 500, sel.Estimate, 1e-9)
	assert.Equal(t, "fast", routeName(t, s.Select(nil).Route), "one request re-measures it, not every one after")

	f.clock.Advance(cfg.RemeasureAfter())
	assert.Equal(t, "slow", routeName(t, s.Select(nil).Route))
}

func TestLowestLatency_RemeasuresTheRouteMeasuredLongestAgoFirst(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("fast", "older", "newer")
	f.seed(f.routes[1], 500)
	f.clock.Advance(time.Second)
	f.seed(f.routes[2], 500)
	f.seed(f.routes[0], 100)
	cfg := noExploration()
	s := NewLowestLatency(f.routes, cfg, f.store, WithRandom(sequence(0.0)))

	f.clock.Advance(cfg.RemeasureAfter())
	assert.Equal(t, "older", routeName(t, s.Select(nil).Route))
	assert.Equal(t, "newer", routeName(t, s.Select(nil).Route))
	assert.Equal(t, "fast", routeName(t, s.Select(nil).Route))
}

func TestLowestLatency_OneSlowAnswerDoesNotKeepARouteOutOfTheBand(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("steady", "recovering")
	steady, recovering := f.routes[0], f.routes[1]
	truth := map[string]time.Duration{"steady": 1220 * time.Millisecond, "recovering": 1120 * time.Millisecond}
	cfg := noExploration()
	s := NewLowestLatency(f.routes, cfg, f.store, WithRandom(rand.New(rand.NewPCG(1, 2)).Float64))
	s.Observe(steady, latency.Observation{Elapsed: truth["steady"]})
	s.Observe(recovering, latency.Observation{Elapsed: 2500 * time.Millisecond})

	served := map[string]int{}
	for i := 0; i < 60; i++ {
		f.clock.Advance(10 * time.Second)
		sel := s.Select(nil)
		name := routeName(t, sel.Route)
		if sel.Reason == routingdomain.SelectionFastest {
			served[name]++
		}
		s.Observe(*sel.Route, latency.Observation{Elapsed: truth[name]})
	}
	got, ok := f.estimate(recovering)
	require.True(t, ok)
	assert.Less(t, got, 1220*(1+cfg.TolerancePct/100), "the slow first answer is averaged away")
	assert.Positive(t, served["recovering"], "back in the band, it shares the traffic again")
}

func TestLowestLatency_ConcurrentSelectsRemeasureOnce(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("fast", "slow")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 500)
	cfg := noExploration()
	s := NewLowestLatency(f.routes, cfg, f.store)
	f.clock.Advance(cfg.RemeasureAfter())

	var wg sync.WaitGroup
	var mu sync.Mutex
	picked := map[string]int{}
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := routeName(t, s.Select(nil).Route)
			mu.Lock()
			picked[name]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, picked["slow"])
	assert.Equal(t, 15, picked["fast"])
}

func TestLowestLatency_ExplorationPicksOutsideTheBand(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("fast", "slow")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 500)

	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store, WithRandom(sequence(0.019, 0.0)))
	sel := s.Select(nil)
	assert.Equal(t, routingdomain.SelectionExploration, sel.Reason)
	assert.Equal(t, "slow", routeName(t, sel.Route))
	assert.InDelta(t, 500, sel.Estimate, 1e-9)

	s = NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store, WithRandom(sequence(0.02, 0.0)))
	sel = s.Select(nil)
	assert.Equal(t, routingdomain.SelectionFastest, sel.Reason, "a draw at the exploration share is not exploration")
	assert.Equal(t, "fast", routeName(t, sel.Route))
}

func TestLowestLatency_ExplorationRevisitsStaleRoutes(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("stale", "fresh")
	f.seed(f.routes[0], 100)
	f.clock.Advance(latencydomain.DefaultWindow + time.Second)
	f.seed(f.routes[1], 100)

	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store, WithRandom(sequence(0.0, 0.0)))
	sel := s.Select(nil)
	assert.Equal(t, routingdomain.SelectionExploration, sel.Reason)
	assert.Equal(t, "stale", routeName(t, sel.Route), "a route inside the band with old data is re-measured")
}

func TestLowestLatency_NoExplorationWhenEveryRouteIsInTheBand(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a", "b")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 101)

	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store, WithRandom(sequence(0.0)))
	assert.Equal(t, routingdomain.SelectionFastest, s.Select(nil).Reason)
}

func TestLowestLatency_RespectsExclusions(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("fast", "slow")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 500)

	s := NewLowestLatency(f.routes, noExploration(), f.store, WithRandom(sequence(0.0)))
	sel := s.Select(excludeRoutes(f.routes[0]))
	assert.Equal(t, "slow", routeName(t, sel.Route), "the fastest excluded leaves the next one")
	assert.Equal(t, routingdomain.SelectionFastest, sel.Reason)

	assert.Nil(t, s.Select(excludeRoutes(f.routes...)).Route)
	assert.Nil(t, s.Next(context.Background(), nil, excludeRoutes(f.routes...)))
}

func TestLowestLatency_ModelRoutesOfOneRegistryAreScoredApart(t *testing.T) {
	t.Parallel()
	clock := newTestClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	routes := modelRoutes("slow-model", "fast-model")
	s := NewLowestLatency(routes, noExploration(), store, WithRandom(sequence(0.0)))

	s.Observe(routes[0], latency.Observation{Elapsed: 900 * time.Millisecond})
	s.Observe(routes[1], latency.Observation{Elapsed: 100 * time.Millisecond})

	sel := s.Select(nil)
	assert.Equal(t, "fast-model", sel.Route.Model)
}

func TestLowestLatency_ObserveRecordsTheConfiguredMetric(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a")
	route := f.routes[0]

	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store)
	s.Observe(route, latency.Observation{Elapsed: 2 * time.Second, TTFB: 300 * time.Millisecond, Streamed: true})
	got, ok := f.estimate(route)
	require.True(t, ok)
	assert.InDelta(t, 2000, got, 1e-9, "e2e measures the whole stream")

	ttfb := latencydomain.DefaultConfig()
	ttfb.Metric = latencydomain.MetricTTFB
	s = NewLowestLatency(f.routes, ttfb, f.store)
	s.Observe(route, latency.Observation{Elapsed: time.Second})
	_, ok = f.store.Estimate(latency.Key{RegistryID: route.RegistryID(), Model: "gpt-4o", Metric: latencydomain.MetricTTFB, Window: latencydomain.DefaultWindow})
	assert.False(t, ok, "a buffered call has no ttfb sample")
}

func TestLowestLatency_ObserveKeysByTheRouteModel(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a")
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store)

	s.Observe(f.routes[0], latency.Observation{Elapsed: 250 * time.Millisecond})
	got, ok := f.estimate(f.routes[0])
	require.True(t, ok, "the sample lands on the key Select reads, whatever model was sent")
	assert.InDelta(t, 250, got, 1e-9)
	assert.Equal(t, 1, f.store.Len(), "a client-named model never adds a key")

	s.Observe(routingdomain.Route{}, latency.Observation{Elapsed: time.Second})
	assert.Equal(t, 1, f.store.Len())
}

func TestLowestLatency_ObserveKeysByTheWindow(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a")
	route := f.routes[0]

	short := latencydomain.DefaultConfig()
	short.Window = time.Minute
	NewLowestLatency(f.routes, short, f.store).Observe(route, latency.Observation{Elapsed: 100 * time.Millisecond})
	NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store).Observe(route, latency.Observation{Elapsed: 900 * time.Millisecond})

	assert.Equal(t, 2, f.store.Len(), "Applications with different windows keep separate averages")
	got, ok := f.store.Estimate(latency.Key{RegistryID: route.RegistryID(), Model: "gpt-4o", Metric: latencydomain.MetricE2E, Window: time.Minute})
	require.True(t, ok)
	assert.InDelta(t, 100, got.Value, 1e-9)
}

func TestLowestLatency_TimeoutRecordsAPenalty(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a", "b", "c")
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store)

	s.Observe(f.routes[0], latency.Observation{TimedOut: true})
	_, ok := f.estimate(f.routes[0])
	assert.False(t, ok, "without any data in the pool there is nothing to penalise against")

	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 400)
	f.clock.Advance(latencydomain.DefaultWindow)
	s.Observe(f.routes[0], latency.Observation{TimedOut: true})
	got, _ := f.estimate(f.routes[0])
	assert.InDelta(t, 150, got, 1e-6, "a penalty of twice the route's average, weighted one half-life later")

	s.Observe(f.routes[2], latency.Observation{TimedOut: true})
	got, ok = f.estimate(f.routes[2])
	require.True(t, ok)
	assert.InDelta(t, 400, got, 1e-9, "a route without data takes the worst average of the pool")
}

func TestLowestLatency_ConfigDefaults(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a")
	s := NewLowestLatency(f.routes, latencydomain.Config{Metric: "p99", Window: -1, TolerancePct: -5, ExplorationPct: 200}, f.store)
	assert.Equal(t, latencydomain.DefaultConfig(), s.Config())
}

func TestLowestLatency_ConcurrentSelectAndObserve(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("a", "b", "c")
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store)

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				route := s.Next(context.Background(), nil, nil)
				if route == nil {
					t.Error("expected a route")
					return
				}
				s.Observe(*route, latency.Observation{Elapsed: time.Duration(50+w*10) * time.Millisecond})
			}
		}(w)
	}
	wg.Wait()
}

func BenchmarkLowestLatency_Next(b *testing.B) {
	f := newLatencyFixture("a", "b", "c", "d")
	for i, route := range f.routes {
		f.seed(route, float64(100+i*10))
	}
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.Next(ctx, nil, nil)
	}
}

func BenchmarkRoundRobin_Next(b *testing.B) {
	s := NewRoundRobin(makeRoutes("a", "b", "c", "d"))
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.Next(ctx, nil, nil)
	}
}

func BenchmarkLowestLatency_Observe(b *testing.B) {
	f := newLatencyFixture("a", "b", "c", "d")
	s := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), latency.NewStore())
	obs := latency.Observation{Elapsed: 120 * time.Millisecond}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Observe(f.routes[i%len(f.routes)], obs)
	}
}

func TestLowestLatency_UnmeasuredPickCarriesNoEstimateOrMetric(t *testing.T) {
	t.Parallel()
	f := newLatencyFixture("measured", "new")
	f.seed(f.routes[0], 100)

	explored := NewLowestLatency(f.routes, latencydomain.DefaultConfig(), f.store, WithRandom(sequence(0.0, 0.0)))
	sel := explored.Select(nil)
	require.Equal(t, routingdomain.SelectionExploration, sel.Reason)
	require.Equal(t, "new", routeName(t, sel.Route))
	assert.Zero(t, sel.Estimate)
	assert.Empty(t, sel.Metric, "a route with no average carries neither the estimate nor its metric")

	banded := NewLowestLatency(f.routes, noExploration(), f.store, WithRandom(sequence(0.99)))
	sel = banded.Select(nil)
	require.Equal(t, routingdomain.SelectionFastest, sel.Reason)
	require.Equal(t, "new", routeName(t, sel.Route), "scored at the pool mean, the new route shares the band")
	assert.Zero(t, sel.Estimate)
	assert.Empty(t, sel.Metric)

	sel = NewLowestLatency(f.routes, noExploration(), f.store, WithRandom(sequence(0.0))).Select(nil)
	require.Equal(t, "measured", routeName(t, sel.Route))
	assert.Equal(t, latencydomain.MetricE2E, sel.Metric)
	assert.InDelta(t, 100, sel.Estimate, 1e-9)
}
