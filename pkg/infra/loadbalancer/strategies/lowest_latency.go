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
	"math"
	"math/rand/v2"
	"slices"
	"sync/atomic"
	"time"

	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

// minLatency keeps the inverse-latency weight finite for a zero average.
const minLatency = 1e-3

// LatencyStore is the process-wide store of latency averages the strategy
// reads to choose and feeds with what the forwarder observed.
type LatencyStore interface {
	Record(key latency.Key, sample float64, halfLife time.Duration)
	Estimate(key latency.Key) (latency.Estimate, bool)
	Now() time.Time
}

// RouteBreaker is the per-route circuit breaker the strategy consults before
// scoring and feeds with the result of every call.
type RouteBreaker interface {
	State(id latency.RouteID) (latency.BreakerState, time.Time)
	TryProbe(id latency.RouteID) (uint64, bool)
	ClaimProbe(id latency.RouteID) (uint64, bool)
	Report(id latency.RouteID, result routingdomain.CallResult) latency.Transition
}

// Selection is a route with the reason it was chosen and the latency estimate
// it was chosen on, in the metric's units (zero when the route had no data).
type Selection struct {
	Route    *routingdomain.Route
	Reason   routingdomain.SelectionReason
	Estimate float64
}

// LowestLatency sends each request to a route the provider is serving fastest.
// Routes within TolerancePct of the fastest share the traffic in proportion to
// the inverse of their latency; ExplorationPct of the requests go to a route
// outside that band, or with stale or no data, so it is measured again. A
// route without data is scored at the pool mean, never at zero, so a new route
// does not take all the traffic. With no data at all the routes rotate.
type LowestLatency struct {
	routes   []routingdomain.Route
	cfg      latencydomain.Config
	store    LatencyStore
	breaker  RouteBreaker
	random   func() float64
	rotation atomic.Uint64
}

// LowestLatencyOption configures a LowestLatency strategy.
type LowestLatencyOption func(*LowestLatency)

// WithRandom replaces the source of uniform numbers in [0, 1), for tests.
func WithRandom(random func() float64) LowestLatencyOption {
	return func(s *LowestLatency) {
		if random != nil {
			s.random = random
		}
	}
}

// WithBreaker ejects failing routes through breaker. Without it no route is
// ever ejected by the strategy itself.
func WithBreaker(breaker RouteBreaker) LowestLatencyOption {
	return func(s *LowestLatency) {
		s.breaker = breaker
	}
}

// NewLowestLatency builds the strategy over routes. Out-of-range settings fall
// back to their defaults.
func NewLowestLatency(
	routes []routingdomain.Route,
	cfg latencydomain.Config,
	store LatencyStore,
	opts ...LowestLatencyOption,
) *LowestLatency {
	s := &LowestLatency{
		routes: routes,
		cfg:    cfg.WithDefaults(),
		store:  store,
		random: rand.Float64, // #nosec G404 -- traffic split, not a secret
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *LowestLatency) Name() string { return algorithm.LowestLatency }

// Config is the effective configuration, defaults applied.
func (s *LowestLatency) Config() latencydomain.Config { return s.cfg }

// NoRouteError is what the load balancer returns when every candidate was
// excluded or unhealthy. It is not terminal: the forwarder moves on to the
// consumer's fallback chain.
func (s *LowestLatency) NoRouteError() error { return routingdomain.ErrNoHealthyRoute }

func (s *LowestLatency) Next(
	_ context.Context,
	_ *infracontext.RequestContext,
	exclude map[routingdomain.RouteKey]struct{},
) *routingdomain.Route {
	return s.Select(exclude).Route
}

type scoredRoute struct {
	route routingdomain.Route
	value float64
	known bool
	stale bool
}

// Select picks a route among those not excluded and not ejected by the
// breaker. A route whose cooldown has passed and that no probe holds is chosen
// before any scoring, to be probed; AdmitCall claims the probe when the call
// is sent. It returns a zero Selection when no route is left.
func (s *LowestLatency) Select(exclude map[routingdomain.RouteKey]struct{}) Selection {
	candidates := filterExcluded(s.routes, exclude)
	if s.breaker != nil {
		var probe *routingdomain.Route
		candidates, probe = s.admit(candidates)
		if probe != nil {
			return s.probeSelection(*probe)
		}
	}
	if len(candidates) == 0 {
		return Selection{}
	}
	scored, mean, ok := s.score(candidates)
	if !ok {
		i := (s.rotation.Add(1) - 1) % uint64(len(candidates))
		return Selection{Route: pick(candidates[i]), Reason: routingdomain.SelectionWarmup}
	}

	fastest := math.Inf(1)
	for i := range scored {
		if !scored[i].known {
			scored[i].value = mean
		}
		fastest = math.Min(fastest, scored[i].value)
	}
	limit := fastest * (1 + s.cfg.TolerancePct/100)

	band := make([]int, 0, len(scored))
	explore := make([]int, 0, len(scored))
	for i, sr := range scored {
		if sr.value <= limit {
			band = append(band, i)
		}
		if sr.value > limit || !sr.known || sr.stale {
			explore = append(explore, i)
		}
	}

	if len(explore) > 0 && s.cfg.ExplorationPct > 0 && s.random()*100 < s.cfg.ExplorationPct {
		chosen := scored[explore[s.index(len(explore))]]
		return s.selection(chosen, routingdomain.SelectionExploration)
	}
	return s.selection(scored[s.weighted(scored, band)], routingdomain.SelectionFastest)
}

// Observe folds what the forwarder saw of a call to route into the store,
// under the same key Select reads. The key is the route's configured model,
// never the model sent upstream: a client-named model would neither match a
// pool route nor stay bounded. A timeout records a penalty: twice the route's
// average, or the worst average of the pool when the route has none yet.
func (s *LowestLatency) Observe(route routingdomain.Route, obs latency.Observation) {
	if route.Registry == nil {
		return
	}
	key := s.key(route)
	if obs.TimedOut {
		if penalty, ok := s.penalty(key); ok {
			s.store.Record(key, penalty, s.cfg.Window)
		}
		return
	}
	if sample, ok := obs.Sample(s.cfg.Metric); ok {
		s.store.Record(key, sample, s.cfg.Window)
	}
}

// ObserveResult feeds the breaker with the result of a call to route.
func (s *LowestLatency) ObserveResult(route routingdomain.Route, result routingdomain.CallResult) latency.Transition {
	if s.breaker == nil || route.Registry == nil {
		return latency.Unchanged
	}
	return s.breaker.Report(s.routeID(route), result)
}

// EjectedSince reports whether the breaker holds route out of the pool, open
// or half-open, and since when.
func (s *LowestLatency) EjectedSince(route routingdomain.Route) (time.Time, bool) {
	if s.breaker == nil || route.Registry == nil {
		return time.Time{}, false
	}
	state, since := s.breaker.State(s.routeID(route))
	return since, state != latency.BreakerClosed
}

// AdmitCall decides, right before a call is sent, whether route may take it.
// A closed route always may. A half-open route takes it as its single probe,
// and the returned token must travel with the call's result. An open route,
// or one whose probe is already in flight, refuses it, unless the call is a
// last resort: then it goes out anyway and, when the slot is free, it is the
// route's probe. Selection never claims the slot, so a selected route that is
// never called does not hold it.
func (s *LowestLatency) AdmitCall(route routingdomain.Route, lastResort bool) (uint64, bool) {
	if s.breaker == nil || route.Registry == nil {
		return 0, true
	}
	id := s.routeID(route)
	switch state, _ := s.breaker.State(id); state {
	case latency.BreakerClosed:
		return 0, true
	case latency.BreakerHalfOpen:
		if probe, ok := s.breaker.TryProbe(id); ok {
			return probe, true
		}
	case latency.BreakerOpen:
	}
	if !lastResort {
		return 0, false
	}
	probe, _ := s.breaker.ClaimProbe(id)
	return probe, true
}

type ejectedRoute struct {
	route routingdomain.Route
	since time.Time
}

func (s *LowestLatency) admit(candidates []routingdomain.Route) ([]routingdomain.Route, *routingdomain.Route) {
	var admitted []routingdomain.Route
	var halfOpen []ejectedRoute
	for i, route := range candidates {
		state, since := s.breaker.State(s.routeID(route))
		if state == latency.BreakerClosed {
			if admitted != nil {
				admitted = append(admitted, route)
			}
			continue
		}
		if admitted == nil {
			admitted = append(make([]routingdomain.Route, 0, len(candidates)), candidates[:i]...)
		}
		if state == latency.BreakerHalfOpen {
			halfOpen = append(halfOpen, ejectedRoute{route: route, since: since})
		}
	}
	if admitted == nil {
		return candidates, nil
	}
	if len(halfOpen) == 0 {
		return admitted, nil
	}
	oldest := slices.MinFunc(halfOpen, func(a, b ejectedRoute) int { return a.since.Compare(b.since) })
	return admitted, pick(oldest.route)
}

func (s *LowestLatency) probeSelection(route routingdomain.Route) Selection {
	estimate := 0.0
	if est, ok := s.store.Estimate(s.key(route)); ok {
		estimate = est.Value
	}
	return Selection{Route: pick(route), Reason: routingdomain.SelectionHalfOpen, Estimate: estimate}
}

func (s *LowestLatency) routeID(route routingdomain.Route) latency.RouteID {
	return latency.RouteID{RegistryID: route.RegistryID(), Model: selectionModel(route)}
}

func (s *LowestLatency) penalty(key latency.Key) (float64, bool) {
	if est, ok := s.store.Estimate(key); ok {
		return 2 * est.Value, true
	}
	worst, found := 0.0, false
	for _, route := range s.routes {
		if est, ok := s.store.Estimate(s.key(route)); ok && est.Value > worst {
			worst, found = est.Value, true
		}
	}
	return worst, found
}

func (s *LowestLatency) score(candidates []routingdomain.Route) ([]scoredRoute, float64, bool) {
	now := s.store.Now()
	scored := make([]scoredRoute, len(candidates))
	sum, known := 0.0, 0
	for i, route := range candidates {
		scored[i].route = route
		est, ok := s.store.Estimate(s.key(route))
		if !ok {
			continue
		}
		scored[i].value = est.Value
		scored[i].known = true
		scored[i].stale = now.Sub(est.Updated) > s.cfg.Window
		sum += est.Value
		known++
	}
	if known == 0 {
		return scored, 0, false
	}
	return scored, sum / float64(known), true
}

func (s *LowestLatency) weighted(scored []scoredRoute, band []int) int {
	total := 0.0
	for _, i := range band {
		total += 1 / math.Max(scored[i].value, minLatency)
	}
	target := s.random() * total
	for _, i := range band {
		target -= 1 / math.Max(scored[i].value, minLatency)
		if target < 0 {
			return i
		}
	}
	return band[len(band)-1]
}

func (s *LowestLatency) index(n int) int {
	i := int(s.random() * float64(n))
	if i >= n {
		return n - 1
	}
	return i
}

func (s *LowestLatency) selection(sr scoredRoute, reason routingdomain.SelectionReason) Selection {
	estimate := 0.0
	if sr.known {
		estimate = sr.value
	}
	return Selection{Route: pick(sr.route), Reason: reason, Estimate: estimate}
}

func (s *LowestLatency) key(route routingdomain.Route) latency.Key {
	return latency.Key{RegistryID: route.RegistryID(), Model: selectionModel(route), Metric: s.cfg.Metric, Window: s.cfg.Window}
}

// selectionModel is the model a pool route sends when the client names none:
// its pinned model, else its default. It identifies the route in the store.
func selectionModel(route routingdomain.Route) string {
	if route.Model != "" {
		return route.Model
	}
	return route.Default
}
