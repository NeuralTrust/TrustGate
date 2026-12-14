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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

var callFailure = routingdomain.CallResult{Kind: routingdomain.CallFailure}

type breakerFixture struct {
	*latencyFixture
	breaker *latency.Breaker
}

func newBreakerFixture(names ...string) *breakerFixture {
	f := newLatencyFixture(names...)
	return &breakerFixture{latencyFixture: f, breaker: latency.NewBreaker(latency.WithBreakerClock(f.clock.Now))}
}

func (f *breakerFixture) strategy(cfg latencydomain.Config, random func() float64) *LowestLatency {
	return NewLowestLatency(f.routes, cfg, f.store, WithRandom(random), WithBreaker(f.breaker))
}

func eject(s *LowestLatency, route routingdomain.Route) {
	for range latency.FailureThreshold {
		s.ObserveResult(route, callFailure)
	}
}

func succeeded(probe uint64) routingdomain.CallResult {
	return routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: probe}
}

func TestLowestLatencyBreaker_EjectedRouteLeavesTheBand(t *testing.T) {
	f := newBreakerFixture("a", "b")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 110)
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[0])

	for range 20 {
		sel := s.Select(nil)
		require.NotNil(t, sel.Route)
		assert.Equal(t, f.routes[1].Key(), sel.Route.Key())
		assert.Equal(t, routingdomain.SelectionFastest, sel.Reason)
	}
}

func TestLowestLatencyBreaker_EjectedRouteIsNotExplored(t *testing.T) {
	f := newBreakerFixture("a", "b")
	f.seed(f.routes[0], 100)
	f.seed(f.routes[1], 1000)
	cfg := latencydomain.DefaultConfig()
	cfg.ExplorationPct = 100
	s := f.strategy(cfg, sequence(0))
	eject(s, f.routes[1])

	sel := s.Select(nil)
	require.NotNil(t, sel.Route)
	assert.Equal(t, f.routes[0].Key(), sel.Route.Key())
}

func TestLowestLatencyBreaker_EveryRouteEjectedSelectsNothing(t *testing.T) {
	f := newBreakerFixture("a", "b")
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[0])
	eject(s, f.routes[1])

	assert.Nil(t, s.Select(nil).Route)
}

func TestLowestLatencyBreaker_HalfOpenRouteIsOfferedAndProbedOnSend(t *testing.T) {
	f := newBreakerFixture("a", "b")
	f.seed(f.routes[0], 500)
	f.seed(f.routes[1], 100)
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[0])
	f.clock.Advance(latency.Cooldown)

	offered := s.Select(nil)
	require.NotNil(t, offered.Route)
	assert.Equal(t, f.routes[0].Key(), offered.Route.Key())
	assert.Equal(t, routingdomain.SelectionHalfOpen, offered.Reason)
	assert.InDelta(t, 500, offered.Estimate, 0.001)
	assert.Equal(t, latencydomain.MetricE2E, offered.Metric, "a probe's estimate comes with its metric")

	again := s.Select(nil)
	require.NotNil(t, again.Route)
	assert.Equal(t, f.routes[0].Key(), again.Route.Key(), "selecting never claims the probe: a pick that is not sent holds nothing")

	probe, ok := s.AdmitCall(*offered.Route, false)
	require.True(t, ok)
	require.NotZero(t, probe)
	_, ok = s.AdmitCall(*again.Route, false)
	assert.False(t, ok, "only one call is sent as the probe")

	next := s.Select(nil)
	require.NotNil(t, next.Route)
	assert.Equal(t, f.routes[1].Key(), next.Route.Key(), "a route being probed is not offered")
}

func TestLowestLatencyBreaker_ProbeRespectsExclusions(t *testing.T) {
	f := newBreakerFixture("a", "b")
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[0])
	f.clock.Advance(latency.Cooldown)

	sel := s.Select(map[routingdomain.RouteKey]struct{}{f.routes[0].Key(): {}})
	require.NotNil(t, sel.Route)
	assert.Equal(t, f.routes[1].Key(), sel.Route.Key())
}

func TestLowestLatencyBreaker_LongestEjectedIsOfferedFirst(t *testing.T) {
	f := newBreakerFixture("a", "b", "c")
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[1])
	f.clock.Advance(latency.Cooldown / 2)
	eject(s, f.routes[0])
	f.clock.Advance(latency.Cooldown)

	first := s.Select(nil)
	require.NotNil(t, first.Route)
	assert.Equal(t, f.routes[1].Key(), first.Route.Key())
	_, ok := s.AdmitCall(*first.Route, false)
	require.True(t, ok)

	second := s.Select(nil)
	require.NotNil(t, second.Route)
	assert.Equal(t, f.routes[0].Key(), second.Route.Key())
	assert.Equal(t, routingdomain.SelectionHalfOpen, second.Reason)
}

func TestLowestLatencyBreaker_ProbeSuccessReadmits(t *testing.T) {
	f := newBreakerFixture("a", "b")
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[0])
	f.clock.Advance(latency.Cooldown)
	probe, ok := s.AdmitCall(f.routes[0], false)
	require.True(t, ok)

	s.ObserveResult(f.routes[0], succeeded(probe))

	_, ejected := s.EjectedSince(f.routes[0])
	assert.False(t, ejected)
}

func TestLowestLatencyBreaker_AdmitCall(t *testing.T) {
	f := newBreakerFixture("a")
	s := f.strategy(noExploration(), sequence(0))
	probe, ok := s.AdmitCall(f.routes[0], false)
	assert.True(t, ok, "a closed route takes every call")
	assert.Zero(t, probe)

	eject(s, f.routes[0])
	since, ejected := s.EjectedSince(f.routes[0])
	assert.True(t, ejected)
	assert.Equal(t, f.clock.Now(), since)
	_, ok = s.AdmitCall(f.routes[0], false)
	assert.False(t, ok, "an ejected route refuses a call chosen before it was ejected")

	probe, ok = s.AdmitCall(f.routes[0], true)
	require.True(t, ok, "a last resort goes out although the route is ejected")
	require.NotZero(t, probe, "and is its probe")
	_, ok = s.AdmitCall(f.routes[0], true)
	assert.True(t, ok, "a second last resort still goes out")

	s.ObserveResult(f.routes[0], succeeded(probe))
	_, ejected = s.EjectedSince(f.routes[0])
	assert.False(t, ejected)
}

func TestLowestLatencyBreaker_RoutesOfOneRegistryAreEjectedApart(t *testing.T) {
	f := newBreakerFixture("a")
	other := f.routes[0]
	other.Model = "gpt-4o-mini"
	f.routes = append(f.routes, other)
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[0])

	sel := s.Select(nil)
	require.NotNil(t, sel.Route)
	assert.Equal(t, other.Key(), sel.Route.Key())
}

func TestLowestLatencyBreaker_WithoutBreakerResultsAreIgnored(t *testing.T) {
	f := newLatencyFixture("a")
	s := NewLowestLatency(f.routes, noExploration(), f.store)
	eject(s, f.routes[0])

	assert.NotNil(t, s.Select(nil).Route)
	_, ejected := s.EjectedSince(f.routes[0])
	assert.False(t, ejected)
	_, ok := s.AdmitCall(f.routes[0], false)
	assert.True(t, ok)
}

func BenchmarkLowestLatency_NextWithBreaker(b *testing.B) {
	for _, bc := range []struct {
		name  string
		setup func(*breakerFixture, *LowestLatency)
	}{
		{name: "closed", setup: func(*breakerFixture, *LowestLatency) {}},
		{name: "one_open", setup: func(f *breakerFixture, s *LowestLatency) { eject(s, f.routes[0]) }},
		{name: "one_half_open", setup: func(f *breakerFixture, s *LowestLatency) {
			eject(s, f.routes[0])
			f.clock.Advance(latency.Cooldown)
		}},
	} {
		b.Run(bc.name, func(b *testing.B) {
			f := newBreakerFixture("a", "b", "c", "d")
			for i, route := range f.routes {
				f.seed(route, float64(100+i*5))
			}
			s := f.strategy(latencydomain.DefaultConfig(), sequence(0.5))
			bc.setup(f, s)
			b.ReportAllocs()
			for b.Loop() {
				s.Select(nil)
			}
		})
	}
}

func TestLowestLatencyBreaker_ProbeWithoutDataCarriesNoEstimateOrMetric(t *testing.T) {
	f := newBreakerFixture("a", "b")
	f.seed(f.routes[1], 100)
	s := f.strategy(noExploration(), sequence(0))
	eject(s, f.routes[0])
	f.clock.Advance(latency.Cooldown)

	offered := s.Select(nil)
	require.NotNil(t, offered.Route)
	require.Equal(t, routingdomain.SelectionHalfOpen, offered.Reason)
	assert.Zero(t, offered.Estimate)
	assert.Empty(t, offered.Metric)
}
