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

package ratelimit

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestPlugin(t *testing.T) (*Plugin, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	fixed := time.Unix(1_700_000_000, 0)
	seq := 0
	p := New(rdb,
		WithClock(func() time.Time { return fixed }),
		WithIDGenerator(func() string { seq++; return string(rune('a' + seq)) }),
	)
	return p, mr
}

func consumerScope(consumerID string) appplugins.RuntimeScope {
	return appplugins.RuntimeScope{ConsumerID: consumerID, GatewayID: "gw-1"}
}

func globalScope() appplugins.RuntimeScope {
	return appplugins.RuntimeScope{GatewayID: "gw-1", Global: true}
}

func execInput(settings map[string]any, scope appplugins.RuntimeScope) appplugins.ExecInput {
	return appplugins.ExecInput{
		Stage:    policy.StagePreRequest,
		Config:   policy.PluginConfig{ID: "plugin-1", Slug: PluginName, Name: PluginName, Settings: settings},
		Scope:    scope,
		Request:  &infracontext.RequestContext{},
		Response: &infracontext.ResponseContext{},
	}
}

func limitSettings(limit int, window string) map[string]any {
	return map[string]any{"limit": limit, "window": window}
}

func headerSettings(limit int, window, header string) map[string]any {
	s := limitSettings(limit, window)
	s["group_by_header"] = header
	return s
}

func execInputHdr(settings map[string]any, scope appplugins.RuntimeScope, headers map[string][]string) appplugins.ExecInput {
	in := execInput(settings, scope)
	in.Request = &infracontext.RequestContext{Headers: headers}
	return in
}

func TestPlugin_Stages(t *testing.T) {
	p := New(nil)
	assert.Equal(t, []policy.Stage{policy.StagePreRequest}, p.MandatoryStages())
	assert.Equal(t, []policy.Stage{policy.StagePreRequest}, p.SupportedStages())
	assert.Equal(t, PluginName, p.Name())
}

func TestPlugin_ValidateConfig(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]any
		wantErr  bool
	}{
		{
			name:     "valid",
			settings: limitSettings(5, "1m"),
		},
		{
			name:     "missing limit",
			settings: map[string]any{"window": "1m"},
			wantErr:  true,
		},
		{
			name:     "non-positive limit",
			settings: limitSettings(0, "1m"),
			wantErr:  true,
		},
		{
			name:     "missing window",
			settings: map[string]any{"limit": 5},
			wantErr:  true,
		},
		{
			name:     "bad window",
			settings: limitSettings(5, "nope"),
			wantErr:  true,
		},
		{
			name:     "zero window would let everything through",
			settings: limitSettings(5, "0s"),
			wantErr:  true,
		},
		{
			name:     "window below the counting resolution",
			settings: limitSettings(5, "500ms"),
			wantErr:  true,
		},
		{
			name:     "window at the counting resolution",
			settings: limitSettings(5, "1s"),
		},
		{
			name:     "rejects legacy nested limits map",
			settings: map[string]any{"limits": map[string]any{"global": map[string]any{"limit": 5, "window": "1m"}}},
			wantErr:  true,
		},
		{
			name:     "group_by subject",
			settings: map[string]any{"limit": 5, "window": "1m", "group_by": "subject"},
		},
		{
			name:     "group_by claim with its claim",
			settings: map[string]any{"limit": 5, "window": "1m", "group_by": "claim", "group_by_claim": "oid"},
		},
		{
			name:     "group_by claim without a claim",
			settings: map[string]any{"limit": 5, "window": "1m", "group_by": "claim"},
			wantErr:  true,
		},
		{
			name:     "group_by header without a header",
			settings: map[string]any{"limit": 5, "window": "1m", "group_by": "header"},
			wantErr:  true,
		},
		{
			name:     "group_by subject with a stray header",
			settings: map[string]any{"limit": 5, "window": "1m", "group_by": "subject", "group_by_header": "X-User"},
			wantErr:  true,
		},
		{
			name:     "unknown group_by",
			settings: map[string]any{"limit": 5, "window": "1m", "group_by": "ip"},
			wantErr:  true,
		},
		{
			name:     "ignores unknown fields",
			settings: map[string]any{"limit": 5, "window": "1m", "actions": map[string]any{"type": "explode"}},
			wantErr:  false,
		},
	}
	p := New(nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.ValidateConfig(tt.settings)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestPlugin_Execute_AllowsUnderLimit(t *testing.T) {
	p, _ := newTestPlugin(t)

	res, err := p.Execute(context.Background(), execInput(limitSettings(3, "1m"), consumerScope("c-1")))
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, []string{"3"}, res.Headers["X-RateLimit-consumer-Limit"])
	assert.Equal(t, []string{"2"}, res.Headers["X-RateLimit-consumer-Remaining"],
		"remaining counts the budget left once this request is counted")
}

func TestPlugin_Execute_RejectsOverLimit(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := map[string]any{"limit": 2, "window": "1m", "retry_after": "30"}

	for i := 0; i < 2; i++ {
		_, err := p.Execute(context.Background(), execInput(settings, consumerScope("c-1")))
		require.NoError(t, err, "request %d should pass", i)
	}

	_, err := p.Execute(context.Background(), execInput(settings, consumerScope("c-1")))
	require.Error(t, err)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, 429, pe.StatusCode)
	assert.Equal(t, errcode.RateLimited, pe.ErrorCode)
	assert.Equal(t, []string{"30"}, pe.Headers["Retry-After"])
	assert.Equal(t, []string{"0"}, pe.Headers["X-RateLimit-consumer-Remaining"])
	require.NotEmpty(t, pe.Body)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(pe.Body, &payload))
	assert.Equal(t, "rate limit exceeded", payload["error"])
	assert.Equal(t, "consumer", payload["reason"])
	assert.Equal(t, float64(2), payload["limit"])
	assert.Equal(t, float64(30), payload["retry_after_seconds"])
	// Clients such as Zed show the message verbatim, so it has to say who
	// blocked the request and which limit it hit.
	assert.Equal(t, "TrustGate blocked this request: consumer rate limit exceeded (2 requests per 1m). Retry in 30s.",
		payload["message"])
	assert.Equal(t, payload["message"], pe.Message)
}

func TestBlockedMessage_SingularLimit(t *testing.T) {
	cfg := &config{Limit: 1, Window: "10s", RetryAfter: "10"}
	assert.Equal(t, "TrustGate blocked this request: global rate limit exceeded (1 request per 10s). Retry in 10s.",
		blockedMessage("global", cfg))
}

// A client that reads "1 remaining" must be able to spend it, so the countdown
// reaches zero on the last request the window still allows.
func TestPlugin_Execute_RemainingHitsZeroOnTheLastAllowedRequest(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := limitSettings(3, "1m")

	var remaining []string
	for i := 0; i < 3; i++ {
		res, err := p.Execute(context.Background(), execInput(settings, consumerScope("c-1")))
		require.NoError(t, err, "request %d should pass", i)
		remaining = append(remaining, res.Headers["X-RateLimit-consumer-Remaining"][0])
	}

	assert.Equal(t, []string{"2", "1", "0"}, remaining)

	_, err := p.Execute(context.Background(), execInput(settings, consumerScope("c-1")))
	require.Error(t, err, "the request after a zero remaining must be rejected")
}

// A non-global policy must give each consumer an independent budget even when
// they share the same policy (same Config.ID).
func TestPlugin_Execute_ConsumerScopeIsolatesBudgets(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := limitSettings(1, "1m")

	_, err := p.Execute(context.Background(), execInput(settings, consumerScope("c-1")))
	require.NoError(t, err)
	// c-1 is now exhausted.
	_, err = p.Execute(context.Background(), execInput(settings, consumerScope("c-1")))
	require.Error(t, err)

	// c-2 shares the policy but must have its own budget.
	_, err = p.Execute(context.Background(), execInput(settings, consumerScope("c-2")))
	require.NoError(t, err, "a sibling consumer must not be affected by another consumer's usage")
}

// A global policy shares one counter across every consumer of the gateway.
func TestPlugin_Execute_GlobalScopeSharesBudget(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := limitSettings(1, "1m")

	res, err := p.Execute(context.Background(), execInput(settings, globalScope()))
	require.NoError(t, err)
	assert.Equal(t, []string{"1"}, res.Headers["X-RateLimit-global-Limit"])

	// The single global counter is now exhausted for the whole gateway.
	_, err = p.Execute(context.Background(), execInput(settings, globalScope()))
	require.Error(t, err)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, 429, pe.StatusCode)
}

// A non-global policy that reaches execution without a consumer id is a wiring
// bug; the plugin must surface it instead of falling back to a shared bucket.
func TestPlugin_Execute_ConsumerScopeRequiresConsumerID(t *testing.T) {
	p, _ := newTestPlugin(t)
	_, err := p.Execute(context.Background(), execInput(limitSettings(1, "1m"), appplugins.RuntimeScope{GatewayID: "gw-1"}))
	require.Error(t, err)
	_, ok := appplugins.AsPluginError(err)
	assert.False(t, ok, "a missing consumer id is an internal error, not a client rejection")
}

func TestPlugin_Execute_ObserveDoesNotReject(t *testing.T) {
	p, _ := newTestPlugin(t)
	assert.Equal(t, []policy.Mode{policy.ModeEnforce, policy.ModeThrottle, policy.ModeObserve}, p.SupportedModes())

	settings := map[string]any{"limit": 1, "window": "1m", "retry_after": "30"}

	for i := 0; i < 5; i++ {
		in := execInput(settings, consumerScope("c-1"))
		in.Mode = policy.ModeObserve
		res, err := p.Execute(context.Background(), in)
		require.NoError(t, err, "observe request %d should never be rejected", i)
		require.NotNil(t, res)
		assert.Equal(t, 200, res.StatusCode)
	}
}

func TestPlugin_Execute_ObserveReportsExceeded(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := limitSettings(1, "1m")

	first := execInput(settings, consumerScope("c-1"))
	first.Mode = policy.ModeObserve
	_, err := p.Execute(context.Background(), first)
	require.NoError(t, err)

	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	second := execInput(settings, consumerScope("c-1"))
	second.Mode = policy.ModeObserve
	second.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), second)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, 200, res.StatusCode)

	require.NotNil(t, span.Plugin)
	assert.Equal(t, "observe", span.Plugin.Decision)
	data, ok := span.Plugin.Extras.(RateLimiterData)
	require.True(t, ok, "extras should carry rate limiter data")
	assert.True(t, data.RateLimitExceeded, "must report the exceeded limit")
	assert.Equal(t, "consumer", data.ExceededType)
}

func TestPlugin_Execute_ThrottleDelaysButAllows(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := limitSettings(1, "1s")

	for i := 0; i < 3; i++ {
		in := execInput(settings, consumerScope("c-1"))
		in.Mode = policy.ModeThrottle
		res, err := p.Execute(context.Background(), in)
		require.NoError(t, err, "throttle request %d should not be rejected", i)
		require.NotNil(t, res)
		assert.Equal(t, 200, res.StatusCode)
	}
}

// With a group_by_header configured, the counter is sub-partitioned by header
// value within the policy scope: distinct values get independent budgets.
func TestPlugin_Execute_GroupByHeaderIsolatesByValue(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := headerSettings(1, "1m", "X-User-Id")

	u1 := map[string][]string{"X-User-Id": {"user-1"}}
	u2 := map[string][]string{"X-User-Id": {"user-2"}}

	_, err := p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), u1))
	require.NoError(t, err)
	// user-1's bucket is exhausted.
	_, err = p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), u1))
	require.Error(t, err)
	// user-2 has its own bucket within the same consumer.
	_, err = p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), u2))
	require.NoError(t, err, "a different header value must have an independent budget")
}

// Under a global policy the header partition is shared across consumers because
// the scope subject is the gateway, not the consumer.
func TestPlugin_Execute_GroupByHeaderSharedAcrossConsumersWhenGlobal(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := headerSettings(1, "1m", "X-User-Id")
	u1 := map[string][]string{"X-User-Id": {"user-1"}}

	// Same gateway, same header value, but two different consumers.
	scopeA := appplugins.RuntimeScope{GatewayID: "gw-1", ConsumerID: "c-1", Global: true}
	scopeB := appplugins.RuntimeScope{GatewayID: "gw-1", ConsumerID: "c-2", Global: true}

	_, err := p.Execute(context.Background(), execInputHdr(settings, scopeA, u1))
	require.NoError(t, err)
	_, err = p.Execute(context.Background(), execInputHdr(settings, scopeB, u1))
	require.Error(t, err, "global scope must share the header bucket across consumers of the gateway")
}

// When the header is configured but absent from the request, the counter falls
// back to the scope subject (here, the consumer).
func TestPlugin_Execute_GroupByHeaderFallsBackWhenAbsent(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := headerSettings(1, "1m", "X-User-Id")

	noHeader := map[string][]string{"X-Other": {"x"}}
	_, err := p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), noHeader))
	require.NoError(t, err)
	// The consumer-level fallback bucket is now exhausted.
	_, err = p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), noHeader))
	require.Error(t, err)
	// A request that does carry the header gets its own bucket.
	withHeader := map[string][]string{"X-User-Id": {"user-1"}}
	_, err = p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), withHeader))
	require.NoError(t, err)
}

// An empty header value is treated as if the header were absent: it falls back
// to the scope subject instead of creating an "empty value" bucket.
func TestPlugin_Execute_GroupByHeaderEmptyValueFallsBack(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := headerSettings(1, "1m", "X-User-Id")
	empty := map[string][]string{"X-User-Id": {""}}

	_, err := p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), empty))
	require.NoError(t, err)
	_, err = p.Execute(context.Background(), execInputHdr(settings, consumerScope("c-1"), empty))
	require.Error(t, err, "an empty header value must share the consumer fallback bucket")
}

func TestThrottleDelay(t *testing.T) {
	assert.Equal(t, time.Duration(0), throttleDelay(time.Minute, 0))
	assert.Equal(t, time.Duration(0), throttleDelay(0, 10))
	assert.Equal(t, 100*time.Millisecond, throttleDelay(time.Second, 10))
}

// Without an explicit retry_after the client is told to come back when the
// window releases the budget, not after an unrelated fixed minute.
func TestPlugin_Execute_DefaultRetryAfterIsTheWindow(t *testing.T) {
	for _, tt := range []struct {
		window string
		want   string
	}{
		{window: "1m", want: "60"},
		{window: "10s", want: "10"},
		{window: "1500ms", want: "2"},
	} {
		t.Run(tt.window, func(t *testing.T) {
			p, _ := newTestPlugin(t)
			settings := limitSettings(1, tt.window)

			_, err := p.Execute(context.Background(), execInput(settings, globalScope()))
			require.NoError(t, err)
			_, err = p.Execute(context.Background(), execInput(settings, globalScope()))
			require.Error(t, err)
			pe, _ := appplugins.AsPluginError(err)
			assert.Equal(t, []string{tt.want}, pe.Headers["Retry-After"])
		})
	}
}

// pipelineBreakerHook fails only a pipeline (TxPipeline) call carrying a
// command named target, letting plain commands and any other pipeline
// (including go-redis's own internal handshake) through untouched. It is how
// TestPlugin_Execute_CounterStoreRecordFailureFailsOpen simulates a record
// (write-back) failure on a counter store that answered the read (ZCount)
// just fine — closing miniredis outright would fail both indiscriminately.
type pipelineBreakerHook struct {
	target string
	err    error
}

func (h pipelineBreakerHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h pipelineBreakerHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error { return next(ctx, cmd) }
}
func (h pipelineBreakerHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, c := range cmds {
			if c.Name() == h.target {
				return h.err
			}
		}
		return next(ctx, cmds)
	}
}

// TestPlugin_Execute_CounterStoreReadFailureFailsOpen proves RUN-1675: our
// own counter store being unreachable for the read (ZCount) never rejects
// the request, in enforce or in observe, unlike a rejected/exceeded limit.
// The event still records it — decision failed_open, with
// failure_reason/failure_detail on the plugin's own extras.
func TestPlugin_Execute_CounterStoreReadFailureFailsOpen(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeThrottle, policy.ModeObserve} {
		mode := mode
		t.Run(string(mode), func(t *testing.T) {
			mr := miniredis.RunT(t)
			// MaxRetries: -1 skips go-redis's own retry-with-backoff, so the
			// closed connection below fails fast instead of adding several
			// seconds of retry sleep to every run of this test.
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
			t.Cleanup(func() { _ = rdb.Close() })
			p := New(rdb)
			mr.Close()

			rt := trace.New("t", trace.Metadata{})
			span := rt.StartSpan(trace.SpanPlugin, PluginName)
			in := execInput(limitSettings(1, "1m"), consumerScope("c-1"))
			in.Mode = mode
			in.Event = metrics.NewEventContext(span)

			res, err := p.Execute(context.Background(), in)
			require.NoError(t, err, "a counter-store read failure must never reject the request")
			require.NotNil(t, res)
			assert.Equal(t, 200, res.StatusCode)

			require.NotNil(t, span.Plugin)
			assert.Equal(t, "failed_open", span.Plugin.Decision)
			data, ok := span.Plugin.Extras.(RateLimiterData)
			require.True(t, ok, "extras should carry rate limiter data")
			assert.Equal(t, string(appplugins.FailureCounterUnavailable), data.FailureReason)
			assert.Equal(t, "read", data.FailureDetail)
			assert.Equal(t, "connection", data.FailureErrorClass)
		})
	}
}

// TestPlugin_Execute_CounterStoreRecordFailureFailsOpen proves the second
// half of RUN-1675: a read that already allowed the request must not turn
// into a refusal just because the write-back (record) failed.
func TestPlugin_Execute_CounterStoreRecordFailureFailsOpen(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeThrottle, policy.ModeObserve} {
		mode := mode
		t.Run(string(mode), func(t *testing.T) {
			p, _ := newTestPlugin(t)
			p.redis.AddHook(pipelineBreakerHook{target: "zadd", err: errors.New("dial tcp: connection refused")})

			rt := trace.New("t", trace.Metadata{})
			span := rt.StartSpan(trace.SpanPlugin, PluginName)
			in := execInput(limitSettings(1, "1m"), consumerScope("c-1"))
			in.Mode = mode
			in.Event = metrics.NewEventContext(span)

			res, err := p.Execute(context.Background(), in)
			require.NoError(t, err, "a counter-store record failure must never reject the request")
			require.NotNil(t, res)
			assert.Equal(t, 200, res.StatusCode)

			require.NotNil(t, span.Plugin)
			assert.Equal(t, "failed_open", span.Plugin.Decision)
			data, ok := span.Plugin.Extras.(RateLimiterData)
			require.True(t, ok, "extras should carry rate limiter data")
			assert.Equal(t, string(appplugins.FailureCounterUnavailable), data.FailureReason)
			assert.Equal(t, "record", data.FailureDetail)
		})
	}
}

// TestPlugin_Execute_CounterStoreRecordFailureAfterExceededReadKeepsModeDecision
// proves item 3 of the RUN-1675 review: when the read already found the
// window exceeded (only reachable here in throttle/observe — enforce would
// already have returned its PluginError), a record failure on top of that
// must not throw the exceeded signal away. The throttle/observe decision
// wins over HandleCounterFailure's default failed_open (the exceed signal is
// what those modes exist to report), the X-RateLimit-* headers still
// describe the exceeded window, and failure_reason/failure_detail still
// travel in the same extras to say the write-back failed on top of it.
func TestPlugin_Execute_CounterStoreRecordFailureAfterExceededReadKeepsModeDecision(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeThrottle, policy.ModeObserve} {
		mode := mode
		t.Run(string(mode), func(t *testing.T) {
			p, _ := newTestPlugin(t)
			settings := limitSettings(1, "1m")

			// First call fills the window to its limit, cleanly.
			first := execInput(settings, consumerScope("c-1"))
			first.Mode = mode
			_, err := p.Execute(context.Background(), first)
			require.NoError(t, err)

			// The second call's read now finds the window exceeded; break
			// only the record leg so the read — and the exceeded verdict it
			// already produced — survives untouched.
			p.redis.AddHook(pipelineBreakerHook{target: "zadd", err: errors.New("dial tcp: connection refused")})

			rt := trace.New("t", trace.Metadata{})
			span := rt.StartSpan(trace.SpanPlugin, PluginName)
			second := execInput(settings, consumerScope("c-1"))
			second.Mode = mode
			second.Event = metrics.NewEventContext(span)

			res, err := p.Execute(context.Background(), second)
			require.NoError(t, err, "throttle/observe must still pass the request through")
			require.NotNil(t, res)
			assert.Equal(t, 200, res.StatusCode)
			assert.NotEmpty(t, res.Headers["X-RateLimit-consumer-Limit"],
				"the exceeded-window headers must survive the record failure")

			require.NotNil(t, span.Plugin)
			assert.Equal(t, string(mode), span.Plugin.Decision,
				"the throttle/observe decision must win over failed_open")

			data, ok := span.Plugin.Extras.(RateLimiterData)
			require.True(t, ok, "extras should carry rate limiter data")
			assert.True(t, data.RateLimitExceeded, "the exceeded signal from the read must survive")
			assert.Equal(t, int64(1), data.CurrentCount)
			assert.Equal(t, 1, data.Limit)
			assert.Equal(t, string(appplugins.FailureCounterUnavailable), data.FailureReason)
			assert.Equal(t, "record", data.FailureDetail)
		})
	}
}

// redisReplyError stands in for the error go-redis returns for a Redis error
// reply (it carries a RedisError method).
type redisReplyError string

func (e redisReplyError) Error() string { return string(e) }
func (redisReplyError) RedisError()     {}

// rejectedWritesHook answers a MULTI/EXEC the way a real Redis does when it
// refuses the writes as they are queued (a replica, OOM, MISCONF): each
// refused command carries its own error, the rest are discarded, and Exec only
// returns EXECABORT. Plain commands such as the ZCOUNT read go through.
type rejectedWritesHook struct {
	refused map[string]error
}

func (h rejectedWritesHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h rejectedWritesHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return next
}
func (h rejectedWritesHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		isRecord := false
		for _, c := range cmds {
			if c.Name() == "zadd" {
				isRecord = true
			}
		}
		if !isRecord {
			return next(ctx, cmds)
		}
		abort := redisReplyError("EXECABORT Transaction discarded because of previous errors.")
		for _, c := range cmds {
			if err, ok := h.refused[c.Name()]; ok {
				c.SetErr(err)
				continue
			}
			c.SetErr(abort)
		}
		return abort
	}
}

// TestPlugin_Execute_RecordRefusedByRedisReportsTheCause covers a counter
// store that answers reads but refuses writes: the request still passes, and
// the failure names what Redis refused rather than the EXECABORT that is all
// the transaction itself returns.
func TestPlugin_Execute_RecordRefusedByRedisReportsTheCause(t *testing.T) {
	readOnly := redisReplyError("READONLY You can't write against a read only replica.")
	oom := redisReplyError("OOM command not allowed when used memory > 'maxmemory'.")
	tests := []struct {
		name      string
		refused   map[string]error
		wantClass string
		wantInErr string
	}{
		{
			name:      "replica",
			refused:   map[string]error{"zremrangebyscore": readOnly, "zadd": readOnly, "expire": readOnly},
			wantClass: "readonly",
			wantInErr: "READONLY",
		},
		{
			name:      "out of memory",
			refused:   map[string]error{"zadd": oom},
			wantClass: "oom",
			wantInErr: "OOM",
		},
	}

	for _, tt := range tests {
		for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeThrottle, policy.ModeObserve} {
			tt, mode := tt, mode
			t.Run(tt.name+"/"+string(mode), func(t *testing.T) {
				p, _ := newTestPlugin(t)
				p.redis.AddHook(rejectedWritesHook{refused: tt.refused})

				rt := trace.New("t", trace.Metadata{})
				span := rt.StartSpan(trace.SpanPlugin, PluginName)
				in := execInput(limitSettings(1, "1m"), consumerScope("c-1"))
				in.Mode = mode
				in.Event = metrics.NewEventContext(span)

				res, err := p.Execute(context.Background(), in)
				require.NoError(t, err, "a refused write must never reject the request")
				require.NotNil(t, res)
				assert.Equal(t, 200, res.StatusCode)

				require.NotNil(t, span.Plugin)
				assert.Equal(t, "failed_open", span.Plugin.Decision)
				data, ok := span.Plugin.Extras.(RateLimiterData)
				require.True(t, ok, "extras should carry rate limiter data")
				assert.Equal(t, string(appplugins.FailureCounterUnavailable), data.FailureReason)
				assert.Equal(t, "record", data.FailureDetail)
				assert.Equal(t, tt.wantClass, data.FailureErrorClass)
			})
		}

		t.Run(tt.name+"/record error", func(t *testing.T) {
			p, _ := newTestPlugin(t)
			p.redis.AddHook(rejectedWritesHook{refused: tt.refused})

			err := p.record(context.Background(), "ratelimit:plugin-1:consumer:c-1", time.Unix(1_700_000_000, 0), time.Minute)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.wantInErr, "the logged error must name what Redis refused")
			assert.NotContains(t, err.Error(), "EXECABORT")
		})
	}
}

func execInputAs(settings map[string]any, scope appplugins.RuntimeScope, subject string, claims map[string]any) appplugins.ExecInput {
	in := execInput(settings, scope)
	in.Request = &infracontext.RequestContext{CallerSubject: subject, CallerClaims: claims}
	return in
}

// With group_by subject each verified caller of a consumer has its own budget:
// one noisy identity no longer throttles the others. A request without a
// subject counts against the consumer's shared counter.
func TestPlugin_Execute_GroupBySubjectIsolatesCallers(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := map[string]any{"limit": 1, "window": "1m", "group_by": "subject"}

	_, err := p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "agent-a", nil))
	require.NoError(t, err)
	_, err = p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "agent-a", nil))
	require.Error(t, err, "the same subject shares its budget")
	_, err = p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "agent-b", nil))
	require.NoError(t, err, "another subject must not be throttled by the first one's burst")

	_, err = p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "", nil))
	require.NoError(t, err)
	_, err = p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "", nil))
	require.Error(t, err, "anonymous requests share the consumer counter")
}

// A header cannot stand in for the subject: a client that sends a fresh
// header value does not get a fresh budget under group_by subject.
func TestPlugin_Execute_GroupBySubjectIgnoresHeaders(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := map[string]any{"limit": 1, "window": "1m", "group_by": "subject"}
	in := execInputAs(settings, consumerScope("c-1"), "agent-a", nil)
	in.Request.Headers = map[string][]string{"X-User-Id": {"one"}}
	_, err := p.Execute(context.Background(), in)
	require.NoError(t, err)
	in = execInputAs(settings, consumerScope("c-1"), "agent-a", nil)
	in.Request.Headers = map[string][]string{"X-User-Id": {"two"}}
	_, err = p.Execute(context.Background(), in)
	require.Error(t, err)
}

func TestPlugin_Execute_GroupByClaimIsolatesByClaimValue(t *testing.T) {
	p, _ := newTestPlugin(t)
	settings := map[string]any{"limit": 1, "window": "1m", "group_by": "claim", "group_by_claim": "oid"}

	_, err := p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "s", map[string]any{"oid": "o-1"}))
	require.NoError(t, err)
	_, err = p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "other-sub", map[string]any{"oid": "o-1"}))
	require.Error(t, err, "the same claim value shares a budget whatever the subject")
	_, err = p.Execute(context.Background(), execInputAs(settings, consumerScope("c-1"), "s", map[string]any{"oid": "o-2"}))
	require.NoError(t, err)
}

func newClockedPlugin(t *testing.T, start time.Time) (*Plugin, *time.Time) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	clock := start
	seq := 0
	p := New(rdb,
		WithClock(func() time.Time { return clock }),
		WithIDGenerator(func() string { seq++; return string(rune('a' + seq)) }),
	)
	return p, &clock
}

// retry_after "reset" tells the client when the counter admits a request
// again: the moment the entry that keeps it at the limit leaves the window.
func TestPlugin_Execute_RetryAfterResetIsTimeUntilCounterAllowsARequest(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name     string
		limit    int
		window   string
		requests []time.Duration // offsets at which requests are admitted
		blockAt  time.Duration
		want     string
	}{
		{name: "single entry, full window minus elapsed", limit: 1, window: "60s", requests: []time.Duration{0}, blockAt: 10 * time.Second, want: "51"},
		{name: "same instant", limit: 1, window: "60s", requests: []time.Duration{0}, blockAt: 0, want: "61"},
		{name: "limit 2 waits for the oldest entry", limit: 2, window: "10s", requests: []time.Duration{0, 4 * time.Second}, blockAt: 5 * time.Second, want: "6"},
		{name: "sub-second remainder rounds up", limit: 1, window: "10s", requests: []time.Duration{0}, blockAt: 9500 * time.Millisecond, want: "2"},
		{name: "one second window", limit: 1, window: "1s", requests: []time.Duration{0}, blockAt: 0, want: "2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, clock := newClockedPlugin(t, base)
			settings := limitSettings(tt.limit, tt.window)
			settings["retry_after"] = "reset"

			for _, off := range tt.requests {
				*clock = base.Add(off)
				_, err := p.Execute(context.Background(), execInput(settings, globalScope()))
				require.NoError(t, err)
			}
			*clock = base.Add(tt.blockAt)
			_, err := p.Execute(context.Background(), execInput(settings, globalScope()))
			require.Error(t, err)
			pe, ok := appplugins.AsPluginError(err)
			require.True(t, ok)
			assert.Equal(t, []string{tt.want}, pe.Headers["Retry-After"])

			var payload map[string]any
			require.NoError(t, json.Unmarshal(pe.Body, &payload))
			assert.Contains(t, pe.Message, "Retry in "+tt.want+"s.")
			want, _ := strconv.Atoi(tt.want)
			assert.Equal(t, float64(want), payload["retry_after_seconds"])
		})
	}
}

// Waiting the advertised Retry-After must actually get the next request in.
func TestPlugin_Execute_RetryAfterResetIsHonest(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).Add(300 * time.Millisecond)
	p, clock := newClockedPlugin(t, base)
	settings := limitSettings(2, "10s")
	settings["retry_after"] = "reset"

	for _, off := range []time.Duration{0, 3700 * time.Millisecond} {
		*clock = base.Add(off)
		_, err := p.Execute(context.Background(), execInput(settings, globalScope()))
		require.NoError(t, err)
	}
	*clock = base.Add(5 * time.Second)
	_, err := p.Execute(context.Background(), execInput(settings, globalScope()))
	pe, _ := appplugins.AsPluginError(err)
	secs, convErr := strconv.Atoi(pe.Headers["Retry-After"][0])
	require.NoError(t, convErr)

	*clock = clock.Add(time.Duration(secs) * time.Second)
	_, err = p.Execute(context.Background(), execInput(settings, globalScope()))
	require.NoError(t, err)
}

func TestPlugin_Execute_FixedRetryAfterIgnoresReset(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	p, clock := newClockedPlugin(t, base)
	settings := limitSettings(1, "60s")
	settings["retry_after"] = "30"

	_, err := p.Execute(context.Background(), execInput(settings, globalScope()))
	require.NoError(t, err)
	*clock = base.Add(10 * time.Second)
	_, err = p.Execute(context.Background(), execInput(settings, globalScope()))
	pe, _ := appplugins.AsPluginError(err)
	assert.Equal(t, []string{"30"}, pe.Headers["Retry-After"])
}

func TestPlugin_Execute_RetryAfterResetIsCaseAndSpaceInsensitive(t *testing.T) {
	for _, v := range []string{"Reset", " reset ", "RESET"} {
		t.Run(v, func(t *testing.T) {
			base := time.Unix(1_700_000_000, 0)
			p, clock := newClockedPlugin(t, base)
			settings := limitSettings(1, "60s")
			settings["retry_after"] = v

			_, err := p.Execute(context.Background(), execInput(settings, globalScope()))
			require.NoError(t, err)
			*clock = base.Add(10 * time.Second)
			_, err = p.Execute(context.Background(), execInput(settings, globalScope()))
			pe, _ := appplugins.AsPluginError(err)
			assert.Equal(t, []string{"51"}, pe.Headers["Retry-After"])
		})
	}
}
