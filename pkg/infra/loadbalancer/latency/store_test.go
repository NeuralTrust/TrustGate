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

package latency_test

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func testKey(model string) latency.Key {
	return latency.Key{RegistryID: ids.RegistryID(uuid.New()), Model: model, Metric: latencydomain.MetricE2E}
}

const halfLife = 300 * time.Second

func TestStore_FirstSampleIsTheEstimate(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	key := testKey("gpt-4o")

	_, ok := store.Estimate(key)
	require.False(t, ok, "a key without samples has no estimate")

	store.Record(key, 120, halfLife)
	est, ok := store.Estimate(key)
	require.True(t, ok)
	assert.InDelta(t, 120, est.Value, 1e-9)
	assert.Equal(t, uint64(1), est.Samples)
	assert.Equal(t, clock.Now(), est.Updated)
}

func TestStore_EarlySamplesAreAveraged(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	key := testKey("m")

	for _, v := range []float64{1000, 100, 100, 100} {
		store.Record(key, v, halfLife)
		clock.Advance(time.Millisecond)
	}
	est, ok := store.Estimate(key)
	require.True(t, ok)
	assert.InDelta(t, 325, est.Value, 0.5, "a cold first sample must not dominate the window")
}

func TestStore_DecaysByHalfLife(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	key := testKey("m")

	for i := 0; i < 1000; i++ {
		store.Record(key, 100, halfLife)
	}
	clock.Advance(halfLife)
	store.Record(key, 300, halfLife)

	est, ok := store.Estimate(key)
	require.True(t, ok)
	assert.InDelta(t, 200, est.Value, 1e-6, "one half-life later the new sample weighs one half")
}

func TestStore_LongGapLetsTheNewSampleDominate(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	key := testKey("m")

	for i := 0; i < 1000; i++ {
		store.Record(key, 100, halfLife)
	}
	clock.Advance(3 * halfLife / 2)
	store.Record(key, 500, halfLife)

	est, ok := store.Estimate(key)
	require.True(t, ok)
	want := 100 + (1-math.Exp2(-1.5))*400
	assert.InDelta(t, want, est.Value, 1e-6)

	clock.Advance(3 * halfLife)
	store.Record(key, 40, halfLife)
	est, ok = store.Estimate(key)
	require.True(t, ok)
	assert.InDelta(t, 40, est.Value, 1e-9, "an evicted average starts over from the next sample")
	assert.Equal(t, uint64(1), est.Samples)
}

func TestStore_IgnoresInvalidSamples(t *testing.T) {
	t.Parallel()
	store := latency.NewStore()
	key := testKey("m")

	store.Record(key, -1, halfLife)
	store.Record(key, math.NaN(), halfLife)
	store.Record(key, math.Inf(1), halfLife)
	store.Record(key, 10, 0)

	_, ok := store.Estimate(key)
	assert.False(t, ok)
}

func TestStore_KeysAreIndependent(t *testing.T) {
	t.Parallel()
	store := latency.NewStore()
	a := testKey("m")
	b := a
	b.Model = "other"
	c := a
	c.Metric = latencydomain.MetricTTFB

	store.Record(a, 100, halfLife)
	store.Record(b, 200, halfLife)
	store.Record(c, 300, halfLife)

	for key, want := range map[latency.Key]float64{a: 100, b: 200, c: 300} {
		est, ok := store.Estimate(key)
		require.True(t, ok)
		assert.InDelta(t, want, est.Value, 1e-9)
	}
}

func TestStore_ExpiresAndEvictsIdleEntries(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	idle := testKey("idle")
	live := testKey("live")

	store.Record(idle, 100, halfLife)
	clock.Advance(2 * halfLife)
	_, ok := store.Estimate(idle)
	assert.True(t, ok, "an entry idle for exactly twice the half-life is still served")

	clock.Advance(time.Second)
	_, ok = store.Estimate(idle)
	assert.False(t, ok, "an entry idle for more than twice the half-life is not served")
	require.Equal(t, 1, store.Len(), "expiry alone does not delete")

	store.Record(live, 50, halfLife)
	assert.Equal(t, 1, store.Len(), "the next record sweeps idle entries")
	_, ok = store.Estimate(live)
	assert.True(t, ok)
}

func TestStore_ClaimWaitsForTheIntervalSinceTheLastMeasurement(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	key := testKey("m")
	key.Window = halfLife
	interval := 30 * time.Second

	store.Record(key, 100, halfLife)
	clock.Advance(interval - time.Second)
	assert.False(t, store.Claim(key, interval))
	clock.Advance(time.Second)
	assert.True(t, store.Claim(key, interval))
	assert.False(t, store.Claim(key, interval), "a claim holds until the interval passes again")

	clock.Advance(10 * time.Second)
	store.Record(key, 100, halfLife)
	clock.Advance(interval - time.Second)
	assert.False(t, store.Claim(key, interval), "a measurement after the claim restarts the wait")
	clock.Advance(time.Second)
	assert.True(t, store.Claim(key, interval))
}

func TestStore_ClaimOnAnUnmeasuredKeyGivesNoEstimate(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	store := latency.NewStore(latency.WithClock(clock.Now))
	key := testKey("new")
	key.Window = halfLife

	assert.True(t, store.Claim(key, time.Minute), "a key never measured is due at once")
	assert.False(t, store.Claim(key, time.Minute))
	_, ok := store.Estimate(key)
	assert.False(t, ok)

	clock.Advance(2*halfLife + time.Second)
	store.Record(testKey("other"), 100, halfLife)
	assert.Equal(t, 1, store.Len(), "a claim alone is swept once idle")
}

func TestStore_ConcurrentClaimsGrantOne(t *testing.T) {
	t.Parallel()
	store := latency.NewStore()
	key := testKey("m")
	key.Window = halfLife

	var wg sync.WaitGroup
	var granted atomic.Int64
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if store.Claim(key, time.Minute) {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int64(1), granted.Load())
}

func TestStore_ConcurrentRecordAndEstimate(t *testing.T) {
	t.Parallel()
	store := latency.NewStore()
	keys := []latency.Key{testKey("a"), testKey("b"), testKey("c")}

	var wg sync.WaitGroup
	var reads atomic.Int64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				key := keys[(w+i)%len(keys)]
				store.Record(key, float64(10+i%50), halfLife)
				if _, ok := store.Estimate(key); ok {
					reads.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()

	assert.Positive(t, reads.Load())
	for _, key := range keys {
		est, ok := store.Estimate(key)
		require.True(t, ok)
		assert.GreaterOrEqual(t, est.Value, 10.0)
		assert.LessOrEqual(t, est.Value, 60.0)
	}
}

func TestObservation_Sample(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		obs    latency.Observation
		metric latencydomain.Metric
		want   float64
		ok     bool
	}{
		{name: "e2e buffered", obs: latency.Observation{Elapsed: 1500 * time.Millisecond}, metric: latencydomain.MetricE2E, want: 1500, ok: true},
		{name: "e2e streamed uses the end of the stream", obs: latency.Observation{Elapsed: 2 * time.Second, TTFB: 200 * time.Millisecond, Streamed: true}, metric: latencydomain.MetricE2E, want: 2000, ok: true},
		{name: "e2e without elapsed", obs: latency.Observation{}, metric: latencydomain.MetricE2E},
		{name: "ttfb streamed", obs: latency.Observation{Elapsed: 2 * time.Second, TTFB: 200 * time.Millisecond, Streamed: true}, metric: latencydomain.MetricTTFB, want: 200, ok: true},
		{name: "ttfb buffered has no sample", obs: latency.Observation{Elapsed: time.Second}, metric: latencydomain.MetricTTFB},
		{name: "tpot", obs: latency.Observation{Elapsed: time.Second, OutputTokens: 50}, metric: latencydomain.MetricTPOT, want: 20, ok: true},
		{name: "tpot without tokens", obs: latency.Observation{Elapsed: time.Second}, metric: latencydomain.MetricTPOT},
		{name: "timeout carries no sample", obs: latency.Observation{Elapsed: time.Second, TimedOut: true}, metric: latencydomain.MetricE2E},
		{name: "unknown metric", obs: latency.Observation{Elapsed: time.Second}, metric: "p99"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := tc.obs.Sample(tc.metric)
			assert.Equal(t, tc.ok, ok)
			assert.InDelta(t, tc.want, got, 1e-9)
		})
	}
}
