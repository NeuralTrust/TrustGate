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
	"sync/atomic"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
)

var (
	success = routingdomain.CallResult{Kind: routingdomain.CallSuccess}
	failure = routingdomain.CallResult{Kind: routingdomain.CallFailure}
	neutral = routingdomain.CallResult{Kind: routingdomain.CallNeutral}
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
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

func newTestBreaker() (*Breaker, *fakeClock, RouteID) {
	clock := newFakeClock()
	id := RouteID{RegistryID: ids.New[ids.RegistryKind](), Model: "model-a"}
	return NewBreaker(WithBreakerClock(clock.Now)), clock, id
}

func assertState(t *testing.T, b *Breaker, id RouteID, want BreakerState) {
	t.Helper()
	if got, _ := b.State(id); got != want {
		t.Fatalf("state = %v, want %v", got, want)
	}
}

func ejectRoute(b *Breaker, id RouteID) {
	for range FailureThreshold {
		b.Report(id, failure)
	}
}

func probed(kind routingdomain.CallResultKind, probe uint64) routingdomain.CallResult {
	return routingdomain.CallResult{Kind: kind, Probe: probe}
}

func mustProbe(t *testing.T, b *Breaker, id RouteID) uint64 {
	t.Helper()
	probe, ok := b.TryProbe(id)
	if !ok || probe == 0 {
		t.Fatalf("TryProbe = %d, %v; want a token", probe, ok)
	}
	return probe
}

func TestBreaker_ConsecutiveFailuresEject(t *testing.T) {
	b, _, id := newTestBreaker()
	b.Report(id, failure)
	b.Report(id, failure)
	assertState(t, b, id, BreakerClosed)
	b.Report(id, failure)
	assertState(t, b, id, BreakerOpen)
}

func TestBreaker_SuccessResetsCounter(t *testing.T) {
	b, _, id := newTestBreaker()
	b.Report(id, failure)
	b.Report(id, failure)
	b.Report(id, success)
	b.Report(id, failure)
	b.Report(id, failure)
	assertState(t, b, id, BreakerClosed)
	if b.Len() != 1 {
		t.Fatalf("Len = %d, want 1", b.Len())
	}
	b.Report(id, success)
	if b.Len() != 0 {
		t.Fatalf("Len = %d after success, want 0", b.Len())
	}
}

func TestBreaker_NeutralNeitherCountsNorResets(t *testing.T) {
	b, _, id := newTestBreaker()
	b.Report(id, failure)
	b.Report(id, neutral)
	b.Report(id, failure)
	b.Report(id, neutral)
	assertState(t, b, id, BreakerClosed)
	b.Report(id, failure)
	assertState(t, b, id, BreakerOpen)
}

func TestBreaker_HalfOpenAfterCooldownWithSingleProbe(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	if _, ok := b.TryProbe(id); ok {
		t.Fatal("probe granted before the cooldown")
	}
	clock.Advance(Cooldown - time.Millisecond)
	assertState(t, b, id, BreakerOpen)
	clock.Advance(time.Millisecond)
	assertState(t, b, id, BreakerHalfOpen)
	mustProbe(t, b, id)
	assertState(t, b, id, BreakerOpen)
	if _, ok := b.TryProbe(id); ok {
		t.Fatal("second concurrent probe granted")
	}
}

func TestBreaker_ProbeSuccessReadmits(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	b.Report(id, probed(routingdomain.CallSuccess, mustProbe(t, b, id)))
	assertState(t, b, id, BreakerClosed)
	if b.Len() != 1 {
		t.Fatalf("Len = %d, want 1: the readmission is stamped, so older failures do not eject again", b.Len())
	}
}

func TestBreaker_ProbeFailureEjectsAgain(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	b.Report(id, probed(routingdomain.CallFailure, mustProbe(t, b, id)))
	assertState(t, b, id, BreakerOpen)
	_, since := b.State(id)
	if !since.Equal(clock.Now()) {
		t.Fatalf("ejected since %v, want %v", since, clock.Now())
	}
	clock.Advance(Cooldown - time.Millisecond)
	assertState(t, b, id, BreakerOpen)
	clock.Advance(time.Millisecond)
	assertState(t, b, id, BreakerHalfOpen)
}

func TestBreaker_NeutralProbeFreesTheSlot(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	b.Report(id, probed(routingdomain.CallNeutral, mustProbe(t, b, id)))
	assertState(t, b, id, BreakerHalfOpen)
	mustProbe(t, b, id)
}

func TestBreaker_ProbeLeaseExpires(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	mustProbe(t, b, id)
	clock.Advance(ProbeLease - time.Millisecond)
	if _, ok := b.TryProbe(id); ok {
		t.Fatal("probe granted while the lease runs")
	}
	clock.Advance(time.Millisecond)
	mustProbe(t, b, id)
}

func TestBreaker_ResultsWithoutAProbeAreIgnoredWhileEjected(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	b.Report(id, success)
	b.Report(id, failure)
	assertState(t, b, id, BreakerOpen)
	clock.Advance(Cooldown)
	probe := mustProbe(t, b, id)

	b.Report(id, success)
	b.Report(id, failure)
	b.Report(id, neutral)
	assertState(t, b, id, BreakerOpen)
	b.Report(id, probed(routingdomain.CallSuccess, probe))
	assertState(t, b, id, BreakerClosed)
}

func TestBreaker_ProbeOfAnEarlierEjectionIsIgnored(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	stale := mustProbe(t, b, id)
	b.Report(id, probed(routingdomain.CallFailure, mustProbeAfterLease(t, b, clock, id)))

	b.Report(id, probed(routingdomain.CallSuccess, stale))
	assertState(t, b, id, BreakerOpen)
}

func mustProbeAfterLease(t *testing.T, b *Breaker, clock *fakeClock, id RouteID) uint64 {
	t.Helper()
	clock.Advance(ProbeLease)
	return mustProbe(t, b, id)
}

func TestBreaker_ProbeOutlivingItsLeaseStillDecides(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	probe := mustProbe(t, b, id)
	clock.Advance(3 * ProbeLease)

	b.Report(id, probed(routingdomain.CallSuccess, probe))
	assertState(t, b, id, BreakerClosed)
}

func TestBreaker_NeutralFromAnotherProbeKeepsTheSlot(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	first := mustProbe(t, b, id)
	mustProbeAfterLease(t, b, clock, id)

	b.Report(id, probed(routingdomain.CallNeutral, first))
	if _, ok := b.TryProbe(id); ok {
		t.Fatal("a probe that no longer holds the slot freed it")
	}
}

func TestBreaker_ClaimProbeSkipsTheCooldown(t *testing.T) {
	b, _, id := newTestBreaker()
	if _, ok := b.ClaimProbe(id); ok {
		t.Fatal("probe claimed on a closed route")
	}
	ejectRoute(b, id)
	probe, ok := b.ClaimProbe(id)
	if !ok || probe == 0 {
		t.Fatal("early probe refused")
	}
	if _, ok := b.ClaimProbe(id); ok {
		t.Fatal("second probe granted while the early probe runs")
	}
	if _, ok := b.TryProbe(id); ok {
		t.Fatal("second probe granted while the early probe runs")
	}
	b.Report(id, probed(routingdomain.CallSuccess, probe))
	assertState(t, b, id, BreakerClosed)
}

func TestBreaker_RetryAfterEjectsAtOnce(t *testing.T) {
	b, clock, id := newTestBreaker()
	b.Report(id, routingdomain.CallResult{Kind: routingdomain.CallFailure, RetryAfter: 10 * time.Second})
	assertState(t, b, id, BreakerOpen)
	clock.Advance(10*time.Second - time.Millisecond)
	assertState(t, b, id, BreakerOpen)
	clock.Advance(time.Millisecond)
	assertState(t, b, id, BreakerHalfOpen)
}

func TestBreaker_ShortRetryAfterDoesNotShortenTheCooldown(t *testing.T) {
	b, clock, id := newTestBreaker()
	for range FailureThreshold - 1 {
		b.Report(id, failure)
	}
	b.Report(id, routingdomain.CallResult{Kind: routingdomain.CallFailure, RetryAfter: time.Second})
	clock.Advance(Cooldown - time.Millisecond)
	assertState(t, b, id, BreakerOpen)
	clock.Advance(time.Millisecond)
	assertState(t, b, id, BreakerHalfOpen)
}

func TestBreaker_RetryAfterIsCapped(t *testing.T) {
	b, clock, id := newTestBreaker()
	b.Report(id, routingdomain.CallResult{Kind: routingdomain.CallFailure, RetryAfter: time.Hour})
	clock.Advance(MaxRetryAfter)
	assertState(t, b, id, BreakerHalfOpen)
}

func TestBreaker_ProbeFailureHonoursRetryAfter(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	probe := mustProbe(t, b, id)
	b.Report(id, routingdomain.CallResult{Kind: routingdomain.CallFailure, RetryAfter: 2 * time.Minute, Probe: probe})
	clock.Advance(Cooldown)
	assertState(t, b, id, BreakerOpen)
	clock.Advance(2*time.Minute - Cooldown)
	assertState(t, b, id, BreakerHalfOpen)
}

func TestBreaker_RoutesAreIndependent(t *testing.T) {
	b, _, id := newTestBreaker()
	other := RouteID{RegistryID: id.RegistryID, Model: "model-b"}
	ejectRoute(b, id)
	assertState(t, b, other, BreakerClosed)
}

func TestBreaker_IdleEntriesAreSwept(t *testing.T) {
	b, clock, id := newTestBreaker()
	other := RouteID{RegistryID: id.RegistryID, Model: "model-b"}
	b.Report(id, failure)
	ejectRoute(b, other)
	clock.Advance(Cooldown + breakerIdle + sweepInterval)
	b.Report(RouteID{RegistryID: id.RegistryID, Model: "model-c"}, neutral)
	if b.Len() != 0 {
		t.Fatalf("Len = %d after sweep, want 0", b.Len())
	}
}

func TestBreaker_ConcurrentProbeIsGrantedOnce(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	var granted atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := b.TryProbe(id); ok {
				granted.Add(1)
			}
			b.Report(id, failure)
			b.State(id)
		}()
	}
	wg.Wait()
	if granted.Load() != 1 {
		t.Fatalf("probes granted = %d, want 1", granted.Load())
	}
}

func BenchmarkBreaker_State(b *testing.B) {
	br, _, id := newTestBreaker()
	b.ReportAllocs()
	for b.Loop() {
		br.State(id)
	}
}

func BenchmarkBreaker_Report(b *testing.B) {
	for _, bc := range []struct {
		name   string
		result routingdomain.CallResult
	}{
		{name: "success", result: success},
		{name: "failure", result: failure},
	} {
		b.Run(bc.name, func(b *testing.B) {
			br, _, id := newTestBreaker()
			b.ReportAllocs()
			for b.Loop() {
				br.Report(id, bc.result)
			}
		})
	}
}

func TestBreaker_ReportReturnsTheTransitionItApplied(t *testing.T) {
	b, clock, id := newTestBreaker()
	for range FailureThreshold - 1 {
		if got := b.Report(id, failure); got != Unchanged {
			t.Fatalf("a failure under the threshold: %v", got)
		}
	}
	if got := b.Report(id, failure); got != Ejected {
		t.Fatalf("the failure that reaches the threshold: %v, want Ejected", got)
	}
	if got := b.Report(id, failure); got != Unchanged {
		t.Fatalf("a failure without a probe while out: %v", got)
	}
	clock.Advance(Cooldown)
	stale := mustProbe(t, b, id)
	b.Report(id, probed(routingdomain.CallFailure, stale))
	clock.Advance(Cooldown)
	current := mustProbe(t, b, id)
	if got := b.Report(id, probed(routingdomain.CallFailure, stale)); got != Unchanged {
		t.Fatalf("a stale probe's failure: %v, want Unchanged", got)
	}
	if got := b.Report(id, probed(routingdomain.CallNeutral, current)); got != Unchanged {
		t.Fatalf("a neutral probe: %v", got)
	}
	current = mustProbe(t, b, id)
	if got := b.Report(id, probed(routingdomain.CallSuccess, current)); got != Readmitted {
		t.Fatalf("the probe's success: %v, want Readmitted", got)
	}
	if got := b.Report(id, routingdomain.CallResult{Kind: routingdomain.CallSuccess}); got != Unchanged {
		t.Fatalf("a success on a closed route: %v", got)
	}
}

func TestBreaker_ShortRetryAfterOnAFailedProbeIsHonoured(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	probe := mustProbe(t, b, id)
	b.Report(id, routingdomain.CallResult{Kind: routingdomain.CallFailure, RetryAfter: 5 * time.Second, Probe: probe})
	clock.Advance(5*time.Second - time.Millisecond)
	assertState(t, b, id, BreakerOpen)
	clock.Advance(time.Millisecond)
	assertState(t, b, id, BreakerHalfOpen)
}

func sentAt(kind routingdomain.CallResultKind, at time.Time) routingdomain.CallResult {
	return routingdomain.CallResult{Kind: kind, SentAt: at}
}

func TestBreaker_FailuresSentBeforeReadmissionDoNotEjectAgain(t *testing.T) {
	b, clock, id := newTestBreaker()
	hungSince := clock.Now()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	probe := mustProbe(t, b, id)
	if got := b.Report(id, probed(routingdomain.CallSuccess, probe)); got != Readmitted {
		t.Fatalf("probe success: %v, want Readmitted", got)
	}
	readmittedAt := clock.Now()

	clock.Advance(30 * time.Second)
	for range FailureThreshold + 2 {
		if got := b.Report(id, sentAt(routingdomain.CallFailure, hungSince)); got != Unchanged {
			t.Fatalf("a failure from a call sent before the readmission: %v, want Unchanged", got)
		}
	}
	stale := probe
	if got := b.Report(id, routingdomain.CallResult{Kind: routingdomain.CallFailure, Probe: stale, SentAt: readmittedAt.Add(-time.Second)}); got != Unchanged {
		t.Fatalf("an older probe's failure sent before the readmission: %v", got)
	}
	assertState(t, b, id, BreakerClosed)

	for range FailureThreshold - 1 {
		b.Report(id, sentAt(routingdomain.CallFailure, clock.Now()))
	}
	assertState(t, b, id, BreakerClosed)
	if got := b.Report(id, sentAt(routingdomain.CallFailure, clock.Now())); got != Ejected {
		t.Fatalf("failures sent after the readmission still count: %v, want Ejected", got)
	}
}

func TestBreaker_FailureWithoutSendTimeCountsAfterReadmission(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	b.Report(id, probed(routingdomain.CallSuccess, mustProbe(t, b, id)))

	ejectRoute(b, id)
	assertState(t, b, id, BreakerOpen)
}

func TestBreaker_ReadmissionStampEndsAfterIdle(t *testing.T) {
	b, clock, id := newTestBreaker()
	ejectRoute(b, id)
	clock.Advance(Cooldown)
	b.Report(id, probed(routingdomain.CallSuccess, mustProbe(t, b, id)))
	b.Report(id, success)
	if b.Len() != 1 {
		t.Fatalf("a readmitted route keeps its stamp for a while: Len = %d", b.Len())
	}
	for range 11 {
		clock.Advance(time.Minute)
		b.Report(id, success)
	}
	if b.Len() != 0 {
		t.Fatalf("Len = %d on a busy route past the stamp's window, want 0", b.Len())
	}
}

func TestBreaker_Admit(t *testing.T) {
	b, _, id := newTestBreaker()
	if token, ok := b.Admit(id, false); !ok || token != 0 {
		t.Fatalf("closed route: (%d, %v), want (0, true)", token, ok)
	}
	ejectRoute(b, id)
	if _, ok := b.Admit(id, false); ok {
		t.Fatal("an ejected route in its cooldown refuses an ordinary call")
	}
	if token, ok := b.Admit(id, true); !ok || token == 0 {
		t.Fatalf("a last resort goes, as the probe: (%d, %v)", token, ok)
	}
	if token, ok := b.Admit(id, true); !ok || token != 0 {
		t.Fatalf("a second last resort goes without the held slot: (%d, %v)", token, ok)
	}

	b2, clock2, id2 := newTestBreaker()
	ejectRoute(b2, id2)
	clock2.Advance(Cooldown)
	token, ok := b2.Admit(id2, false)
	if !ok || token == 0 {
		t.Fatalf("a half-open route takes the call as its probe: (%d, %v)", token, ok)
	}
	if _, ok := b2.Admit(id2, false); ok {
		t.Fatal("a second call is refused while the probe holds the slot")
	}
}
