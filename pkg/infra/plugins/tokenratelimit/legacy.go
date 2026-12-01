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

package tokenratelimit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/redis/go-redis/v9"
)

// Counters written before keys named their measure are carried into the new
// key once, so the release does not reset budgets mid-window. The legacy
// counter itself is left in place, so pods of the previous release, and a
// rollback, keep reading its total; a marker next to it, living as long as it
// does, makes sure only one request carries it and that a later edit of the
// unit, the counting or the window starts from zero. The legacy key does not
// name its measure, so the policy keeps the measure it had at its first carry
// and a counter is not carried once the policy counts in another one.
// Calendar windows and rolling windows up to about two months have expired by
// legacyCarryOverEnd; a longer rolling window starts afresh then, when the
// lookup stops costing a round trip.
var legacyCarryOverEnd = time.Date(2027, time.February, 1, 0, 0, 0, 0, time.UTC)

const (
	legacyCarriedSuffix = ":carried"
	legacyMeasureSuffix = ":legacy-measure"
	legacyCarryTimeout  = 500 * time.Millisecond
)

var legacyMeasureScript = redis.NewScript(`
local v = redis.call('GET', KEYS[1])
if v then
    return v
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
return ARGV[1]
`)

var legacySnapshotScript = redis.NewScript(`
local v = redis.call('GET', KEYS[1])
if not v then
    return false
end
return {v, redis.call('PTTL', KEYS[1])}
`)

// addLegacyScript seeds a missing counter, or adds to one a concurrent request
// created first. Either way the counter ends with a TTL, never longer than
// the legacy one.
var addLegacyScript = redis.NewScript(`
if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'PX', ARGV[2]) then
    return tonumber(ARGV[1])
end
local total = redis.call('INCRBY', KEYS[1], ARGV[1])
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 or pttl > tonumber(ARGV[2]) then
    redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return total
`)

type legacyClaim int

const (
	legacyAbsent legacyClaim = iota
	legacyWon
	legacyCarriedElsewhere
)

type legacyCounter struct {
	value int64
	ttl   time.Duration
}

func (p *Plugin) legacyPending(w budgetWindow) bool {
	return w.legacyKey != "" && w.legacyKey != w.key && p.now().Before(legacyCarryOverEnd)
}

func (p *Plugin) claimLegacy(ctx context.Context, w budgetWindow) (legacyCounter, legacyClaim, error) {
	now := p.now()
	res, err := legacySnapshotScript.Run(ctx, p.redis, []string{w.legacyKey}).Slice()
	if errors.Is(err, redis.Nil) {
		return legacyCounter{}, legacyAbsent, nil
	}
	if err != nil {
		return legacyCounter{}, legacyAbsent, fmt.Errorf("legacy snapshot: %w", err)
	}
	if len(res) != 2 {
		return legacyCounter{}, legacyAbsent, fmt.Errorf("legacy counter: unexpected reply %v", res)
	}
	value, err := strconv.ParseInt(fmt.Sprint(res[0]), 10, 64)
	if err != nil {
		return legacyCounter{}, legacyAbsent, fmt.Errorf("legacy counter: %w", err)
	}
	if value <= 0 {
		return legacyCounter{}, legacyAbsent, nil
	}
	untilEnd := legacyCarryOverEnd.Sub(now)
	if untilEnd < time.Millisecond {
		return legacyCounter{}, legacyAbsent, nil
	}
	measure, err := legacyMeasureScript.Run(ctx, p.redis,
		[]string{counterKeyPrefix + ":" + w.policyID + legacyMeasureSuffix}, w.measure, untilEnd.Milliseconds()).Text()
	if err != nil {
		return legacyCounter{}, legacyAbsent, fmt.Errorf("legacy measure: %w", err)
	}
	if measure != w.measure {
		return legacyCounter{}, legacyAbsent, nil
	}
	remaining := untilEnd
	if pttl, ok := res[1].(int64); ok && pttl > 0 {
		remaining = time.Duration(pttl) * time.Millisecond
	}
	won, err := p.redis.SetNX(ctx, w.legacyKey+legacyCarriedSuffix, 1, remaining).Result()
	if err != nil {
		return legacyCounter{}, legacyAbsent, fmt.Errorf("legacy marker: %w", err)
	}
	if !won {
		return legacyCounter{}, legacyCarriedElsewhere, nil
	}
	ttl := min(time.Duration(w.windowSec)*time.Second, remaining)
	return legacyCounter{value: value, ttl: ttl}, legacyWon, nil
}

// carryLegacy does not stop when the caller does: a claim without its add
// would drop the legacy total for the rest of its window.
func (p *Plugin) carryLegacy(ctx context.Context, w budgetWindow) (int64, legacyClaim, error) {
	if !p.legacyPending(w) {
		return 0, legacyAbsent, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), legacyCarryTimeout)
	defer cancel()
	legacy, claim, err := p.claimLegacy(ctx, w)
	if err != nil || claim != legacyWon {
		return 0, claim, err
	}
	total, err := addLegacyScript.Run(ctx, p.redis, []string{w.key}, legacy.value, legacy.ttl.Milliseconds()).Int64()
	if err != nil {
		p.releaseLegacyClaim(ctx, w, err)
		return 0, claim, fmt.Errorf("legacy add: %w", err)
	}
	return total, legacyWon, nil
}

// releaseLegacyClaim lets a later read carry the counter after Redis refused
// the add before any write created it; once a write has, nothing carries it
// again. A timeout or a dropped connection keeps the claim: the add may have
// run, and carrying twice would charge the legacy total twice.
func (p *Plugin) releaseLegacyClaim(ctx context.Context, w budgetWindow, err error) {
	var reply redis.Error
	if !errors.As(err, &reply) || errors.Is(err, redis.Nil) {
		return
	}
	// Best effort: the caller already reports the failed carry, and a claim
	// left in place only means this counter is not carried.
	if delErr := p.redis.Del(ctx, w.legacyKey+legacyCarriedSuffix).Err(); delErr != nil {
		slog.DebugContext(ctx, "token_rate_limiter: legacy claim not released",
			slog.String("error_class", appplugins.CounterErrorClass(delErr)))
	}
}

// readOrSeedCounter treats a failed carry like a missing counter, since the
// carry is only a migration aid, except on a hard limit, which fails closed
// as it does on any counter error, and when the caller stopped waiting, which
// is not a Redis failure.
func (p *Plugin) readOrSeedCounter(ctx context.Context, w budgetWindow, hardLimit bool) (int64, error) {
	consumed, err := p.redis.Get(ctx, w.key).Int64()
	if !errors.Is(err, redis.Nil) {
		return consumed, err
	}
	consumed, err = p.seedFromLegacy(ctx, w)
	if err == nil {
		return consumed, nil
	}
	if hardLimit || ctx.Err() != nil {
		return 0, err
	}
	warnLegacyNotCarried(ctx, policy.StagePreRequest, err)
	return 0, nil
}

func (p *Plugin) seedFromLegacy(ctx context.Context, w budgetWindow) (int64, error) {
	total, claim, err := p.carryLegacy(ctx, w)
	if err == nil && claim == legacyCarriedElsewhere {
		return p.counterValue(ctx, w)
	}
	return total, err
}

func (p *Plugin) counterValue(ctx context.Context, w budgetWindow) (int64, error) {
	consumed, err := p.redis.Get(ctx, w.key).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	return consumed, err
}

// carryOverFresh runs after a write. Increments are always positive, so a
// total equal to the amount added means this write created the counter.
func (p *Plugin) carryOverFresh(ctx context.Context, w budgetWindow, total, added int64) int64 {
	if total != added {
		return total
	}
	carried, claim, err := p.carryLegacy(ctx, w)
	switch {
	case err != nil && ctx.Err() == nil:
		warnLegacyNotCarried(ctx, policy.StagePostResponse, err)
	case err == nil && claim == legacyWon:
		return carried
	}
	return total
}

func warnLegacyNotCarried(ctx context.Context, stage policy.Stage, err error) {
	slog.WarnContext(ctx, "token_rate_limiter: legacy counter not carried over",
		slog.String("stage", string(stage)),
		slog.String("error_class", appplugins.CounterErrorClass(err)))
}
