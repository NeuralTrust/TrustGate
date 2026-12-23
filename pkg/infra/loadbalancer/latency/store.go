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

// Package latency keeps the per-replica latency averages the lowest-latency
// strategy routes by. It lives outside any load balancer, which is rebuilt on
// every configuration change, so the averages survive the rebuild.
package latency

import (
	"math"
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
)

// sweepInterval bounds how often Record walks the map to evict idle entries.
const sweepInterval = time.Minute

// Key identifies one average: the registry, the model of the pool route, the
// metric measured and the half-life it decays with. Applications that share a
// registry, model, metric and window share it; a different window is a
// different average, so one Application's window never changes another's.
type Key struct {
	RegistryID ids.RegistryID
	Model      string
	Metric     latencydomain.Metric
	Window     time.Duration
}

// Estimate is the current average of a key, in milliseconds for e2e and ttfb
// and milliseconds per output token for tpot.
type Estimate struct {
	Value   float64
	Samples uint64
	Updated time.Time
}

// Store is an in-memory, concurrency-safe set of exponentially weighted moving
// averages. Each Record decays the previous average by the time elapsed since
// the last sample, with the half-life the caller passes; entries idle for more
// than twice that half-life are dropped.
type Store struct {
	mu        sync.RWMutex
	entries   map[Key]*entry
	now       func() time.Time
	lastSweep time.Time
}

type entry struct {
	mu       sync.Mutex
	value    float64
	samples  uint64
	updated  time.Time
	claimed  time.Time
	halfLife time.Duration
}

// Option configures a Store.
type Option func(*Store)

// WithClock replaces the wall clock, for tests.
func WithClock(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// NewStore returns an empty store.
func NewStore(opts ...Option) *Store {
	s := &Store{entries: make(map[Key]*entry), now: time.Now}
	for _, opt := range opts {
		opt(s)
	}
	s.lastSweep = s.now()
	return s
}

// Now is the store's clock, so callers judge staleness on the same time base.
func (s *Store) Now() time.Time { return s.now() }

// Record folds sample into the average of key. A negative, NaN or infinite
// sample, or a non-positive half-life, is ignored.
func (s *Store) Record(key Key, sample float64, halfLife time.Duration) {
	if halfLife <= 0 || sample < 0 || math.IsNaN(sample) || math.IsInf(sample, 0) {
		return
	}
	now := s.now()
	s.maybeSweep(now)
	e := s.entryFor(key)
	e.mu.Lock()
	e.observe(sample, now, halfLife)
	e.mu.Unlock()
}

// Estimate returns the average of key, or false when it has no samples or has
// been idle for more than twice its half-life.
func (s *Store) Estimate(key Key) (Estimate, bool) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		return Estimate{}, false
	}
	now := s.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.samples == 0 || e.expired(now) {
		return Estimate{}, false
	}
	return Estimate{Value: e.value, Samples: e.samples, Updated: e.updated}, true
}

// Claim reserves the next request for key once interval has passed since its
// last measurement or its last claim, and reports whether it did. Only one of
// concurrent callers gets a claim. A key with no measurement can be claimed at
// once; the claim does not give it an estimate.
func (s *Store) Claim(key Key, interval time.Duration) bool {
	now := s.now()
	s.maybeSweep(now)
	e := s.entryFor(key)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.halfLife <= 0 {
		e.halfLife = key.Window
	}
	last := e.claimed
	if e.samples > 0 && !e.expired(now) && e.updated.After(last) {
		last = e.updated
	}
	if !last.IsZero() && now.Sub(last) < interval {
		return false
	}
	e.claimed = now
	return true
}

// Len is the number of entries held, expired ones not yet swept included.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

func (s *Store) entryFor(key Key) *entry {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if ok {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok = s.entries[key]; ok {
		return e
	}
	e = &entry{}
	s.entries[key] = e
	return e
}

func (s *Store) maybeSweep(now time.Time) {
	s.mu.RLock()
	due := now.Sub(s.lastSweep) >= sweepInterval
	s.mu.RUnlock()
	if !due {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.lastSweep) < sweepInterval {
		return
	}
	s.lastSweep = now
	for key, e := range s.entries {
		e.mu.Lock()
		idle := e.idle(now)
		e.mu.Unlock()
		if idle {
			delete(s.entries, key)
		}
	}
}

// observe applies a time-decayed EWMA. The weight of the new sample is the
// share of the half-life elapsed since the previous one, but never less than
// 1/(n+1): the first samples are averaged rather than letting the very first
// one, often a cold connection, dominate for a whole window.
func (e *entry) observe(sample float64, now time.Time, halfLife time.Duration) {
	if e.samples > 0 && e.expired(now) {
		e.samples = 0
	}
	e.halfLife = halfLife
	if e.samples == 0 {
		e.value = sample
		e.samples = 1
		e.updated = now
		return
	}
	dt := now.Sub(e.updated)
	if dt < 0 {
		dt = 0
	}
	alpha := 1 - math.Exp2(-dt.Seconds()/halfLife.Seconds())
	if floor := 1 / float64(e.samples+1); alpha < floor {
		alpha = floor
	}
	e.value += alpha * (sample - e.value)
	e.samples++
	if now.After(e.updated) {
		e.updated = now
	}
}

func (e *entry) expired(now time.Time) bool {
	return now.Sub(e.updated) > 2*e.halfLife
}

func (e *entry) idle(now time.Time) bool {
	last := e.updated
	if e.claimed.After(last) {
		last = e.claimed
	}
	return now.Sub(last) > 2*e.halfLife
}
