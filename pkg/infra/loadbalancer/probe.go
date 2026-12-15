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

package loadbalancer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/redis/go-redis/v9"
)

// The default provider timeout, SageMaker's raised header timeout and a
// margin to write the result: a probe must not lose its slot while it can
// still report.
const defaultProbeLease = 70 * time.Second

// A lost claim is trusted for a few seconds only: the holder may release its
// slot long before the lease ends, and every replica that lost the race
// should notice soon after.
const heldRecheck = 5 * time.Second

const probeLogInterval = 30 * time.Second

var releaseProbeScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

// ProbeTicket is the readmission probe slot a call holds. The zero value holds
// none.
type ProbeTicket struct {
	backendID string
	key       string
	token     string
	held      heldKey
}

// Held reports whether the call holds a probe slot, so its outcome must be
// reported with ReportProbeSuccess or ReportFailure, or the slot released.
func (t ProbeTicket) Held() bool { return t.key != "" }

type heldKey struct {
	backendID string
	downAtMs  int64
}

type downState struct {
	downAt time.Time
	probe  bool
}

type probeState struct {
	now           func() time.Time
	down          atomic.Pointer[map[string]downState]
	mu            sync.Mutex
	held          map[heldKey]time.Time
	lastClaimErr  atomic.Int64
	lastRefusalAt atomic.Int64
}

// probeKey names the probe slot of one down record. It carries the record's
// LastCheck, so a failed probe, which writes a new down record, opens a fresh
// slot for the next window instead of waiting for the old lease to end.
func probeKey(backendID string, downAt time.Time) string {
	return fmt.Sprintf("%s:probe:%d", healthKey(backendID), downAt.UnixMilli())
}

func (lb *LoadBalancer) probeClock() time.Time {
	if lb.probes.now != nil {
		return lb.probes.now()
	}
	return time.Now()
}

func newHeldKey(backendID string, downAt time.Time) heldKey {
	return heldKey{backendID: backendID, downAtMs: downAt.UnixMilli()}
}

// parseHealthState reads a stored health record. A missing or unreadable
// record is healthy. A down record past its retry window is not healthy but
// probe-eligible, and downAt is its LastCheck.
func parseHealthState(v any, retryAfter time.Duration, now time.Time) (healthy, probe bool, downAt time.Time) {
	raw, ok := v.(string)
	if !ok {
		return true, false, time.Time{}
	}
	var status struct {
		Healthy   bool
		LastCheck time.Time
	}
	if err := json.Unmarshal([]byte(raw), &status); err != nil || status.Healthy {
		return true, false, time.Time{}
	}
	probe = retryAfter > 0 && !now.Before(status.LastCheck.Add(retryAfter))
	return false, probe, status.LastCheck
}

// publishDown keeps the down registries of the last health read for
// AdmitCall, which runs after selection. It stores only when the set changes,
// so a pool with every registry healthy writes nothing per request.
func (lb *LoadBalancer) publishDown(down map[string]downState) {
	if sameDownSet(lb.probes.down.Load(), down) {
		return
	}
	if len(down) == 0 {
		lb.probes.down.Store(nil)
		return
	}
	lb.probes.down.Store(&down)
}

func sameDownSet(current *map[string]downState, down map[string]downState) bool {
	if current == nil {
		return len(down) == 0
	}
	if len(*current) != len(down) {
		return false
	}
	for id, state := range down {
		if got, ok := (*current)[id]; !ok || got.probe != state.probe || !got.downAt.Equal(state.downAt) {
			return false
		}
	}
	return true
}

func (lb *LoadBalancer) heldElsewhere(key heldKey, now time.Time) bool {
	lb.probes.mu.Lock()
	defer lb.probes.mu.Unlock()
	until, ok := lb.probes.held[key]
	return ok && now.Before(until)
}

func (lb *LoadBalancer) rememberHeld(key heldKey, until, now time.Time) {
	lb.probes.mu.Lock()
	defer lb.probes.mu.Unlock()
	if lb.probes.held == nil {
		lb.probes.held = make(map[heldKey]time.Time)
	}
	for k, u := range lb.probes.held {
		if !now.Before(u) {
			delete(lb.probes.held, k)
		}
	}
	lb.probes.held[key] = until
}

func (lb *LoadBalancer) forgetHeld(key heldKey) {
	lb.probes.mu.Lock()
	defer lb.probes.mu.Unlock()
	delete(lb.probes.held, key)
}

// AdmitCall asks, right before the first attempt on route, whether the call
// may go. A registry past its retry window admits one call across replicas,
// the one that wins its probe slot; that call holds the returned ticket. A
// lost slot, or a registry marked down again since it was selected, refuses
// the call unless it is a last resort, which goes without a ticket; in a
// rotating pool with every registry down, every call is a last resort. A
// healthy registry, or one outside this pool, admits every call without
// touching Redis. A claim Redis fails admits the call without a ticket, the
// same fail-open answer a failed health read gives.
func (lb *LoadBalancer) AdmitCall(ctx context.Context, route routingdomain.Route, lastResort bool) (ProbeTicket, bool) {
	if route.Registry == nil {
		return ProbeTicket{}, true
	}
	down := lb.probes.down.Load()
	if down == nil {
		return ProbeTicket{}, true
	}
	backendID := route.Registry.ID.String()
	state, ok := (*down)[backendID]
	if !ok {
		return ProbeTicket{}, true
	}
	if lb.healthAware == nil && len(*down) >= len(lb.backendIDs) {
		// A rotating pool with no healthy registry left fails open in
		// NextRoute, so every call is a last resort. A health-aware pool
		// reaches a down registry only through LastResort, which says so,
		// and smart routing never fails open.
		lastResort = true
	}
	held := newHeldKey(backendID, state.downAt)
	now := lb.probeClock()
	if !state.probe || lb.heldElsewhere(held, now) {
		lb.logRefusal(backendID, state.probe, lastResort)
		return ProbeTicket{}, lastResort
	}
	redisClient := lb.cache.RedisClient()
	if redisClient == nil {
		return ProbeTicket{}, true
	}
	token := newProbeToken()
	key := probeKey(backendID, state.downAt)
	claimCtx, cancel := context.WithTimeout(ctx, healthWriteTimeout)
	defer cancel()
	pipe := redisClient.Pipeline()
	set := pipe.SetNX(claimCtx, key, token, lb.probeLease)
	ttl := pipe.PTTL(claimCtx, key)
	// Each command carries its own error; the claim is judged on set's.
	_, _ = pipe.Exec(claimCtx)
	claimed, err := set.Result()
	switch {
	case err != nil:
		lb.warnClaimError(ctx, backendID, err)
		return ProbeTicket{}, true
	case claimed:
		lb.logger.Info("readmission probe sent",
			slog.String("registry_id", backendID),
			slog.Time("down_since", state.downAt),
			slog.Bool("last_resort", lastResort),
		)
		return ProbeTicket{backendID: backendID, key: key, token: token, held: held}, true
	}
	if remaining, ttlErr := ttl.Result(); ttlErr == nil && remaining > 0 {
		lb.rememberHeld(held, now.Add(min(remaining, heldRecheck)), now)
	}
	lb.logRefusal(backendID, true, lastResort)
	return ProbeTicket{}, lastResort
}

func newProbeToken() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (lb *LoadBalancer) logRefusal(backendID string, probe, lastResort bool) {
	if !throttled(&lb.probes.lastRefusalAt) {
		return
	}
	lb.logger.Debug("registry down: call refused or sent as last resort without a probe",
		slog.String("registry_id", backendID),
		slog.Bool("probe_in_flight", probe),
		slog.Bool("last_resort", lastResort),
	)
}

func (lb *LoadBalancer) warnClaimError(ctx context.Context, backendID string, err error) {
	if errors.Is(err, context.Canceled) || ctx.Err() != nil || !throttled(&lb.probes.lastClaimErr) {
		return
	}
	lb.logger.Warn("failed to claim a readmission probe; sending without one",
		slog.String("registry_id", backendID), slog.Any("error", err))
}

func throttled(last *atomic.Int64) bool {
	now := time.Now().UnixNano()
	prev := last.Load()
	return now-prev >= int64(probeLogInterval) && last.CompareAndSwap(prev, now)
}

// ReportProbeSuccess records the success of a call. A call that held a probe
// slot writes the recovery before returning instead of queueing it like
// ReportSuccess: the probe is the only call that can readmit the registry, and
// a dropped report would keep it out for another lease.
func (lb *LoadBalancer) ReportProbeSuccess(ctx context.Context, b *registry.Registry, ticket ProbeTicket) {
	if !ticket.Held() {
		lb.ReportSuccess(b)
		return
	}
	redisClient := lb.cache.RedisClient()
	if redisClient == nil {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthWriteTimeout)
	defer cancel()
	if err := markHealthy(writeCtx, redisClient, ticket.backendID, time.Now()); err != nil {
		lb.logger.Warn("failed to record a readmission probe's success",
			slog.String("registry_id", ticket.backendID), slog.Any("error", err))
		lb.ReleaseProbe(ctx, ticket)
		lb.ReportSuccess(b)
	}
}

// ReleaseProbe frees the slot of a probe whose call ended with no outcome
// recorded: this replica can probe again at once, and a replica that saw the
// slot held retries within heldRecheck. It deletes the slot only while this
// call still holds it.
func (lb *LoadBalancer) ReleaseProbe(ctx context.Context, ticket ProbeTicket) {
	if !ticket.Held() {
		return
	}
	lb.forgetHeld(ticket.held)
	redisClient := lb.cache.RedisClient()
	if redisClient == nil {
		return
	}
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthWriteTimeout)
	defer cancel()
	if err := releaseProbeScript.Run(releaseCtx, redisClient, []string{ticket.key}, ticket.token).Err(); err != nil {
		lb.logger.Warn("failed to release a readmission probe",
			slog.String("registry_id", ticket.backendID), slog.Any("error", err))
	}
}
