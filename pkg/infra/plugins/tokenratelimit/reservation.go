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
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"sync"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/llmcost"
	"github.com/redis/go-redis/v9"
)

const (
	// reservationLeaseTTL is how long a reservation survives without a
	// heartbeat: the time a pod that died mid-request keeps budget held.
	reservationLeaseTTL = 2 * time.Minute
	// reservationHeartbeat keeps the reservation of a long stream alive;
	// several beats fit in one TTL so a missed one does not drop it.
	reservationHeartbeat = reservationLeaseTTL / 4
	// reservationMaxLife bounds the heartbeat, so a request whose end never
	// runs cannot hold budget forever.
	reservationMaxLife = time.Hour
	// reservationGrace is how long a request that ended without being settled
	// keeps its reservation: post_response, which settles it, runs detached
	// and may still be on its way. A request that never gets there, such as
	// one the gateway answered itself, lets it lapse then.
	reservationGrace = 10 * time.Second
	// reservationCallTimeout bounds every reservation call that outlives the
	// request context: the release, the lapse and the heartbeat.
	reservationCallTimeout = 2 * time.Second

	reservationMetaKey = "token_rate_limiter.reservation."
)

// admitScript holds a request's estimate in one window, unless the window has
// no room for it. KEYS: held total, leases (member "<id>:<amount>", scored by
// expiry). It first drops expired leases from the total. A request fits when
// what is spent and held leaves room for its firm part, and is refused when
// nothing is left. ARGV: now_ms, ttl_ms, member, amount, consumed, max, firm,
// force (1 holds even when it does not fit, to keep counting in observe mode).
// Returns {granted, held before this request, fits}.
var admitScript = redis.NewScript(`
local now = tonumber(ARGV[1])
local expired = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', now)
if #expired > 0 then
  local freed = 0
  for _, m in ipairs(expired) do
    freed = freed + tonumber(string.match(m, ':(%d+)$') or '0')
  end
  redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
  if redis.call('DECRBY', KEYS[1], freed) <= 0 then
    redis.call('DEL', KEYS[1])
  end
end
local held = tonumber(redis.call('GET', KEYS[1]) or '0')
local used = tonumber(ARGV[5]) + held
local max = tonumber(ARGV[6])
local fits = 1
if used >= max or used + tonumber(ARGV[7]) > max then
  fits = 0
end
if fits == 0 and ARGV[8] == '0' then
  return {0, held, 0}
end
local amount = tonumber(ARGV[4])
if amount > 0 then
  redis.call('ZADD', KEYS[2], now + tonumber(ARGV[2]), ARGV[3])
  redis.call('INCRBY', KEYS[1], amount)
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
  redis.call('PEXPIRE', KEYS[2], ARGV[2])
end
return {1, held, fits}
`)

// releaseScript drops a lease and its amount from the held total. ARGV:
// member, amount.
var releaseScript = redis.NewScript(`
if redis.call('ZREM', KEYS[2], ARGV[1]) == 1 then
  if redis.call('DECRBY', KEYS[1], ARGV[2]) <= 0 then
    redis.call('DEL', KEYS[1])
  end
end
return 0
`)

// lapseScript brings a lease's expiry forward to ARGV[2], never back. ARGV:
// member, until_ms.
var lapseScript = redis.NewScript(`
local expiry = redis.call('ZSCORE', KEYS[1], ARGV[1])
if expiry and tonumber(expiry) > tonumber(ARGV[2]) then
  redis.call('ZADD', KEYS[1], ARGV[2], ARGV[1])
end
return 0
`)

// refreshScript extends a live lease only; a released or purged one stays
// gone. ARGV: member, now_ms, ttl_ms.
var refreshScript = redis.NewScript(`
if redis.call('ZSCORE', KEYS[2], ARGV[1]) then
  redis.call('ZADD', KEYS[2], tonumber(ARGV[2]) + tonumber(ARGV[3]), ARGV[1])
  redis.call('PEXPIRE', KEYS[1], ARGV[3])
  redis.call('PEXPIRE', KEYS[2], ARGV[3])
  return 1
end
return 0
`)

// afterFunc schedules f once after d and returns what cancels it.
type afterFunc func(d time.Duration, f func()) (stop func())

func defaultAfterFunc(d time.Duration, f func()) func() {
	t := time.AfterFunc(d, f)
	return func() { t.Stop() }
}

// reservationKeys are the held total and the leases of a counter. Both carry
// the counter key as their hash tag, so a cluster serves them from one slot.
func reservationKeys(counterKey string) (held, leases string) {
	tag := "{" + counterKey + "}"
	return tag + ":held", tag + ":leases"
}

type heldWindow struct {
	held   string
	leases string
	member string
	amount int64
}

// reservation is what one request holds in its windows while it runs. It is
// settled by post_response once the usage is charged; a request that ends
// without being settled lets it lapse after reservationGrace.
type reservation struct {
	p       *Plugin
	id      string
	started time.Time
	windows []heldWindow

	mu       sync.Mutex
	halted   bool
	released bool
	stop     func()
}

// newReservation registers the end of the reservation before anything is
// held: a hold whose reply is lost may still have been written. It returns
// nil when the request has no end hook, or has already ended, and then
// nothing is held.
func (p *Plugin) newReservation(ctx context.Context) *reservation {
	done := appplugins.RequestDoneFrom(ctx)
	if done == nil {
		return nil
	}
	r := &reservation{p: p, id: p.newID(), started: p.now()}
	if !done.OnDone(r.end) {
		return nil
	}
	return r
}

// admit holds the request's estimate in every window, so requests in flight
// count against the budget before their usage is known. It returns what each
// window has spent and held for other requests, and the first window the
// request does not fit in, -1 when it fits in all. A refused request holds
// nothing; in observe mode it holds all the same.
func (p *Plugin) admit(
	ctx context.Context,
	cfg *config,
	policyID string,
	windows []budgetWindow,
	consumed []int64,
	model string,
	req *infracontext.RequestContext,
	mode policy.Mode,
) ([]int64, int, error) {
	amount, firm := p.reservationAmounts(ctx, cfg, req, model)
	force := !appplugins.Blocks(mode)
	var r *reservation
	if amount > 0 {
		r = p.newReservation(ctx)
	}
	used := slices.Clone(consumed)
	refused := -1
	for i, w := range windows {
		adm, err := p.admitWindow(ctx, r, w, consumed[i], amount, firm, force)
		if err != nil {
			r.release(ctx)
			return nil, -1, err
		}
		used[i] += adm.held
		if !adm.fits && refused == -1 {
			refused = i
		}
		if !adm.granted {
			break
		}
	}
	if r == nil {
		return used, refused, nil
	}
	if refused != -1 && !force {
		r.release(ctx)
		return used, refused, nil
	}
	r.keep(req, policyID)
	return used, refused, nil
}

type windowAdmission struct {
	granted bool
	fits    bool
	held    int64
}

// admitWindow checks w for room and, when r is set and amount is positive,
// holds amount in it.
func (p *Plugin) admitWindow(ctx context.Context, r *reservation, w budgetWindow, consumed, amount, firm int64, force bool) (windowAdmission, error) {
	held, leases := reservationKeys(w.key)
	member := ""
	if r == nil || amount <= 0 {
		amount = 0
	} else {
		member = r.id + ":" + strconv.FormatInt(amount, 10)
		r.windows = append(r.windows, heldWindow{held: held, leases: leases, member: member, amount: amount})
	}
	flag := "0"
	if force {
		flag = "1"
	}
	res, err := admitScript.Run(ctx, p.redis, []string{held, leases},
		p.now().UnixMilli(), reservationLeaseTTL.Milliseconds(), member, amount, consumed, int64(w.max), firm, flag).Int64Slice()
	if err != nil {
		return windowAdmission{}, fmt.Errorf("reserve budget: %w", err)
	}
	if len(res) != 3 {
		return windowAdmission{}, fmt.Errorf("reserve budget: unexpected reply %v", res)
	}
	return windowAdmission{granted: res[0] == 1, held: res[1], fits: res[2] == 1}, nil
}

func (p *Plugin) reservationAmounts(ctx context.Context, cfg *config, req *infracontext.RequestContext, model string) (amount, firm int64) {
	if req == nil {
		return 0, 0
	}
	est := estimateRequest(req.Body)
	if cfg.Unit != unitDollars {
		return reservationFor(cfg.Counting, est)
	}
	return p.dollarReservation(ctx, cfg, req, model, est)
}

func (p *Plugin) dollarReservation(ctx context.Context, cfg *config, req *infracontext.RequestContext, model string, est requestEstimate) (amount, firm int64) {
	rates, found, _ := resolveRates(ctx, p.pricing, cfg.CustomPricing, llmcost.RatesFromDomain(req.RegistryPricing), req.Provider, req,
		model, req.RequestedModel, resolvedModel(req))
	if !found {
		return 0, 0
	}
	inputCost := float64(est.input) * rates.Input
	firm = holdMicroUSD(inputCost + float64(est.maxOutput)*rates.Output)
	holdOutput := est.maxOutput
	if holdOutput == 0 {
		holdOutput = undeclaredOutputHold
	}
	amount = holdMicroUSD(inputCost + float64(holdOutput)*rates.Output)
	return amount, firm
}

func holdMicroUSD(costUSD float64) int64 {
	if math.IsNaN(costUSD) || costUSD <= 0 {
		return 0
	}
	if math.IsInf(costUSD, 1) || costUSD >= float64(math.MaxInt64)/1e6 {
		return math.MaxInt64
	}
	micros := llmcost.MicroUSD(costUSD)
	if micros < 0 {
		return math.MaxInt64
	}
	if micros < 1 {
		return 1
	}
	return micros
}

func reservationFrom(req *infracontext.RequestContext, policyID string) *reservation {
	if req == nil {
		return nil
	}
	r, _ := req.Metadata[reservationMetaKey+policyID].(*reservation)
	return r
}

func (r *reservation) keep(req *infracontext.RequestContext, policyID string) {
	if req.Metadata == nil {
		req.Metadata = map[string]any{}
	}
	req.Metadata[reservationMetaKey+policyID] = r
	r.schedule()
}

// settle releases what the request held, once its usage has been charged.
func (r *reservation) settle(ctx context.Context) {
	if r == nil {
		return
	}
	r.halt()
	r.release(ctx)
}

func (r *reservation) release(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.released {
		r.mu.Unlock()
		return
	}
	r.released = true
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reservationCallTimeout)
	defer cancel()
	for _, w := range r.windows {
		if err := releaseScript.Run(ctx, r.p.redis, []string{w.held, w.leases}, w.member, w.amount).Err(); err != nil {
			slog.WarnContext(ctx, "token_rate_limiter: reservation not released, it lapses with its lease",
				slog.String("error_class", appplugins.CounterErrorClass(err)))
		}
	}
}

// end runs when the request ends. A reservation post_response has not settled
// yet is left to it for reservationGrace, then lapses.
func (r *reservation) end() {
	r.halt()
	r.mu.Lock()
	released := r.released
	r.mu.Unlock()
	if !released && len(r.windows) > 0 {
		r.p.spawn(r.lapse)
	}
}

func (r *reservation) lapse() {
	ctx, cancel := context.WithTimeout(context.Background(), reservationCallTimeout)
	defer cancel()
	until := r.p.now().Add(reservationGrace).UnixMilli()
	for _, w := range r.windows {
		if err := lapseScript.Run(ctx, r.p.redis, []string{w.leases}, w.member, until).Err(); err != nil {
			slog.WarnContext(ctx, "token_rate_limiter: reservation kept until its lease expires",
				slog.String("error_class", appplugins.CounterErrorClass(err)))
		}
	}
}

func (r *reservation) halt() {
	r.mu.Lock()
	r.halted = true
	stop := r.stop
	r.stop = nil
	r.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (r *reservation) schedule() {
	stop := r.p.after(reservationHeartbeat, r.beat)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.halted {
		stop()
		return
	}
	r.stop = stop
}

func (r *reservation) beat() {
	if r.p.now().Sub(r.started) >= reservationMaxLife {
		return
	}
	r.refresh()
	r.schedule()
}

func (r *reservation) refresh() {
	ctx, cancel := context.WithTimeout(context.Background(), reservationCallTimeout)
	defer cancel()
	now := r.p.now().UnixMilli()
	for _, w := range r.windows {
		if err := refreshScript.Run(ctx, r.p.redis, []string{w.held, w.leases}, w.member, now, reservationLeaseTTL.Milliseconds()).Err(); err != nil {
			slog.WarnContext(ctx, "token_rate_limiter: reservation heartbeat failed",
				slog.String("error_class", appplugins.CounterErrorClass(err)))
		}
	}
}
