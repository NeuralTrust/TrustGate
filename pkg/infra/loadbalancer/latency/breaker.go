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

package latency

import (
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
)

const (
	// FailureThreshold is how many consecutive failures eject a route.
	FailureThreshold = 3
	// Cooldown is how long an ejected route stays out before it is probed.
	Cooldown = 30 * time.Second
	// ProbeLease is how long a probe holds the route's single probe slot
	// before another request may probe it, so a probe that never reports does
	// not keep the route out for good. A probe's result still decides after
	// its lease ends; the lease only bounds how often a second probe may
	// start. It outlasts the default timeout of a buffered call (60 s), but a
	// streamed probe is judged when its stream ends, which can take up to the
	// provider stream timeout (5 min), so a long streamed probe may be joined
	// by a second one.
	ProbeLease = 150 * time.Second
	// MaxRetryAfter caps how long a provider's Retry-After keeps a route out.
	MaxRetryAfter = 5 * time.Minute
	// breakerIdle is how long an entry may go without activity before it is
	// dropped, so routes removed from every pool do not stay in memory.
	breakerIdle = 10 * time.Minute
)

// RouteID identifies a route to the breaker: its registry and the model the
// pool route sends, the same pair the latency averages are keyed by.
type RouteID struct {
	RegistryID ids.RegistryID
	Model      string
}

// BreakerState is where a route stands in the circuit breaker.
type BreakerState uint8

const (
	// BreakerClosed routes are offered normally.
	BreakerClosed BreakerState = iota
	// BreakerOpen routes are ejected, or are being probed, and not offered.
	BreakerOpen
	// BreakerHalfOpen routes have served their cooldown and wait for a probe.
	BreakerHalfOpen
)

// Breaker is a per-replica, per-route circuit breaker. FailureThreshold
// consecutive failures, or one rate-limited failure with a Retry-After, eject
// a route. Once its cooldown has passed a single probe decides: success
// readmits it, failure ejects it again. A call reaches an ejected route only
// with a probe token, claimed when the call is sent; while the route is out,
// only results carrying a token of the current ejection decide, so calls
// chosen or sent before it never readmit the route or eject it again. Once a
// probe readmits a route, a failure sent before that readmission is ignored
// too, for as long as the route keeps its entry. Only routes with failures,
// ejected, or readmitted within breakerIdle hold an entry.
type Breaker struct {
	mu        sync.Mutex
	routes    map[RouteID]*routeState
	now       func() time.Time
	lastSweep time.Time
	lastProbe uint64
}

type routeState struct {
	failures     int
	open         bool
	openedAt     time.Time
	openUntil    time.Time
	probe        uint64
	probeUntil   time.Time
	firstProbe   uint64
	lastActivity time.Time
	// readmittedAt is when a probe last readmitted the route, zero if never:
	// failures sent before it are from calls to the route as it was.
	readmittedAt time.Time
}

// BreakerOption configures a Breaker.
type BreakerOption func(*Breaker)

// WithBreakerClock replaces the wall clock, for tests.
func WithBreakerClock(now func() time.Time) BreakerOption {
	return func(b *Breaker) {
		if now != nil {
			b.now = now
		}
	}
}

// NewBreaker returns a breaker with every route closed.
func NewBreaker(opts ...BreakerOption) *Breaker {
	b := &Breaker{routes: make(map[RouteID]*routeState), now: time.Now}
	for _, opt := range opts {
		opt(b)
	}
	b.lastSweep = b.now()
	return b
}

// State returns where id stands and, when it is ejected, since when. A route
// whose cooldown has passed but whose probe is in flight is open.
func (b *Breaker) State(id RouteID) (BreakerState, time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.routes[id]
	if !ok || !st.open {
		return BreakerClosed, time.Time{}
	}
	now := b.now()
	if now.Before(st.openUntil) || now.Before(st.probeUntil) {
		return BreakerOpen, st.openedAt
	}
	return BreakerHalfOpen, st.openedAt
}

// Admit decides, under one lock, whether a call about to be sent to id may go,
// and returns the probe token its result must carry. A closed route admits
// every call, without a token. An ejected route admits a call as its probe
// once its cooldown has passed and no probe holds the slot; otherwise it
// refuses the call, unless the call is a last resort: then it goes anyway,
// and is the probe when the slot is free.
func (b *Breaker) Admit(id RouteID, lastResort bool) (uint64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.routes[id]
	if !ok || !st.open {
		return 0, true
	}
	now := b.now()
	if !now.Before(st.openUntil) {
		if token, claimed := b.claim(st, now); claimed {
			return token, true
		}
	}
	if !lastResort {
		return 0, false
	}
	token, _ := b.claim(st, now)
	return token, true
}

// TryProbe claims the probe slot of a half-open route for a call about to be
// sent and returns the token its result must carry. It returns false when the
// route is not half-open or another probe holds the slot.
func (b *Breaker) TryProbe(id RouteID) (uint64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	st, ok := b.routes[id]
	if !ok || !st.open || now.Before(st.openUntil) {
		return 0, false
	}
	return b.claim(st, now)
}

// ClaimProbe claims the probe slot of an ejected route without waiting for
// its cooldown, for a call sent to it anyway as a last resort, so that call's
// result decides like a probe's. It returns false when the route is not
// ejected or another probe holds the slot.
func (b *Breaker) ClaimProbe(id RouteID) (uint64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.routes[id]
	if !ok || !st.open {
		return 0, false
	}
	return b.claim(st, b.now())
}

// Transition is the change one reported result made to a route's state.
type Transition uint8

const (
	// Unchanged: the result left the route in or out as it was.
	Unchanged Transition = iota
	// Ejected: the result took a route that was in the pool out.
	Ejected
	// Readmitted: a probe's success brought the route back.
	Readmitted
	// ProbeFailed: the probe sent once the cooldown ended failed, so the
	// route stays out for another cooldown.
	ProbeFailed
	// LastResortFailed: a call sent to the route before its cooldown ended,
	// because no other route was left, failed. The route stays out.
	LastResortFailed
)

// Report folds the result of a call to id into its state and returns the
// change it made, decided under the same lock.
func (b *Breaker) Report(id RouteID, result routingdomain.CallResult) Transition {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.maybeSweep(now)
	st, ok := b.routes[id]
	if ok && st.open {
		return b.reportEjected(id, st, result, now)
	}
	switch result.Kind {
	case routingdomain.CallSuccess:
		if ok && !st.readmittedAt.IsZero() && now.Sub(st.readmittedAt) <= breakerIdle {
			st.failures = 0
			st.lastActivity = now
		} else {
			delete(b.routes, id)
		}
	case routingdomain.CallFailure:
		if !ok {
			st = &routeState{}
			b.routes[id] = st
		}
		if !result.SentAt.IsZero() && result.SentAt.Before(st.readmittedAt) {
			return Unchanged
		}
		st.lastActivity = now
		st.failures++
		if result.RetryAfter > 0 || st.failures >= FailureThreshold {
			b.eject(st, now, result)
			return Ejected
		}
	case routingdomain.CallNeutral:
	}
	return Unchanged
}

func (b *Breaker) reportEjected(id RouteID, st *routeState, result routingdomain.CallResult, now time.Time) Transition {
	if result.Probe == 0 || result.Probe < st.firstProbe {
		return Unchanged
	}
	switch result.Kind {
	case routingdomain.CallSuccess:
		*st = routeState{readmittedAt: now, lastActivity: now}
		return Readmitted
	case routingdomain.CallFailure:
		early := now.Before(st.openUntil)
		b.eject(st, now, result)
		if early {
			return LastResortFailed
		}
		return ProbeFailed
	case routingdomain.CallNeutral:
		if result.Probe == st.probe {
			st.probeUntil = time.Time{}
			st.lastActivity = now
		}
	}
	return Unchanged
}

// Len is the number of routes holding an entry: with failures, ejected, or
// readmitted within breakerIdle.
func (b *Breaker) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.routes)
}

func (b *Breaker) maybeSweep(now time.Time) {
	if now.Sub(b.lastSweep) < sweepInterval {
		return
	}
	b.lastSweep = now
	for id, st := range b.routes {
		if now.Sub(st.lastActivity) > breakerIdle {
			delete(b.routes, id)
		}
	}
}

func (b *Breaker) claim(st *routeState, now time.Time) (uint64, bool) {
	if now.Before(st.probeUntil) {
		return 0, false
	}
	b.lastProbe++
	st.probe = b.lastProbe
	st.probeUntil = now.Add(ProbeLease)
	st.lastActivity = st.probeUntil
	return st.probe, true
}

func (b *Breaker) eject(st *routeState, now time.Time, result routingdomain.CallResult) {
	out := Cooldown
	if result.RetryAfter > 0 {
		out = min(result.RetryAfter, MaxRetryAfter)
		if st.failures >= FailureThreshold {
			out = max(out, Cooldown)
		}
	}
	st.open = true
	st.failures = 0
	st.openedAt = now
	st.openUntil = now.Add(out)
	st.probe = 0
	st.probeUntil = time.Time{}
	st.firstProbe = b.lastProbe + 1
	st.lastActivity = st.openUntil
}
