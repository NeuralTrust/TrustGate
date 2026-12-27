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
	"math"
	"net/http"
	"sync"
	"testing"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/clustertest"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func dollarReservationSettings(max float64, window string, input, output float64) map[string]any {
	return map[string]any{
		"unit":          unitDollars,
		"pricing_table": "custom",
		"custom_pricing": map[string]any{
			"gpt-4o-mini": map[string]any{"input": input, "output": output},
		},
		"aggregate": map[string]any{"max": max, "time_window": window},
	}
}

func remainingUSD(t *testing.T, a admission) string {
	t.Helper()
	require.NotEmpty(t, a.headers[headerBudgetRemainingUSD])
	return a.headers[headerBudgetRemainingUSD][0]
}

func settleDollarRequest(t *testing.T, p *Plugin, settings map[string]any, a admission, inputTokens, outputTokens int) {
	t.Helper()
	body := fmt.Appendf(nil, `{"id":"x","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d}}`,
		inputTokens, outputTokens, inputTokens+outputTokens)
	snapshot := *a.req
	_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, &snapshot, &infracontext.ResponseContext{StatusCode: 200, Body: body}))
	require.NoError(t, err)
	a.done.Run()
}

func dollarBurst(t *testing.T, p *Plugin, settings map[string]any, body string, n int) (admitted, refused int) {
	t.Helper()
	statuses := make([]int, n)
	remainings := make([]string, n)
	var start, wg sync.WaitGroup
	start.Add(1)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start.Wait()
			done := appplugins.NewRequestDone()
			res, err := p.Execute(done.Bind(context.Background()), input(policy.StagePreRequest, settings, llmRequest(body, nil), &infracontext.ResponseContext{}))
			statuses[i] = http.StatusOK
			if pe, ok := appplugins.AsPluginError(err); ok {
				statuses[i] = pe.StatusCode
				if pe.Headers != nil && len(pe.Headers[headerBudgetRemainingUSD]) > 0 {
					remainings[i] = pe.Headers[headerBudgetRemainingUSD][0]
				}
			} else if err != nil {
				statuses[i] = http.StatusInternalServerError
			} else if res != nil && len(res.Headers[headerBudgetRemainingUSD]) > 0 {
				remainings[i] = res.Headers[headerBudgetRemainingUSD][0]
			}
		}()
	}
	start.Done()
	wg.Wait()
	for i, s := range statuses {
		switch s {
		case http.StatusOK:
			admitted++
		case http.StatusTooManyRequests:
			refused++
		default:
			t.Fatalf("unexpected status %d remaining %q", s, remainings[i])
		}
	}
	return admitted, refused
}

func TestHoldMicroUSD(t *testing.T) {
	tests := []struct {
		name string
		cost float64
		want int64
	}{
		{name: "zero", cost: 0, want: 0},
		{name: "negative", cost: -1, want: 0},
		{name: "nan", cost: math.NaN(), want: 0},
		{name: "negative infinity", cost: math.Inf(-1), want: 0},
		{name: "exact micro", cost: 0.000015, want: 15},
		{name: "tiny positive never holds zero", cost: 0.0000004, want: 1},
		{name: "one micro", cost: 0.000001, want: 1},
		{name: "positive infinity", cost: math.Inf(1), want: math.MaxInt64},
		{name: "overflowing micro-USD", cost: float64(math.MaxInt64)/1e6 + 1, want: math.MaxInt64},
		{name: "huge declared output at a high rate", cost: float64(maxDeclaredOutput) * 10, want: math.MaxInt64},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, holdMicroUSD(tt.cost))
		})
	}
}

func TestPlugin_DollarReservationPricesTheEstimate(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	cfg, err := parseConfig(dollarReservationSettings(1, "5m", 0.001, 0.002))
	require.NoError(t, err)
	req := llmRequest(promptBody(15, `,"max_tokens":10`), nil)

	amount, firm := p.dollarReservation(context.Background(), cfg, req, "gpt-4o-mini", estimateRequest(req.Body))

	assert.Equal(t, int64(35000), firm, "15 input tokens at $0.001 plus 10 output tokens at $0.002")
	assert.Equal(t, int64(35000), amount)
}

func TestPlugin_DollarReservationHoldsUndeclaredOutput(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	cfg, err := parseConfig(dollarReservationSettings(1, "5m", 0.001, 0.002))
	require.NoError(t, err)
	req := llmRequest(promptBody(15, ""), nil)

	amount, firm := p.dollarReservation(context.Background(), cfg, req, "gpt-4o-mini", estimateRequest(req.Body))

	assert.Equal(t, int64(15000), firm, "undeclared output is held, not required to fit")
	assert.Equal(t, int64(15000+undeclaredOutputHold*2000), amount)
}

func TestPlugin_DollarReservationUnpricedHoldsNothing(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	cfg, err := parseConfig(map[string]any{
		"unit":      unitDollars,
		"aggregate": map[string]any{"max": 1, "time_window": "5m"},
	})
	require.NoError(t, err)
	req := llmRequest(promptBody(15, ""), nil)

	amount, firm := p.dollarReservation(context.Background(), cfg, req, "gpt-4o-mini", estimateRequest(req.Body))

	assert.Zero(t, amount)
	assert.Zero(t, firm)
}

func TestPlugin_DollarParallelBurstAdmitsOnlyWhatFits(t *testing.T) {
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	body := promptBody(15, "")

	for range 30 {
		p, _, _ := newReservingPlugin(t)
		admitted, refused := dollarBurst(t, p, settings, body, 8)
		assert.Equal(t, 2, admitted, "two 15-token prompts at $0.001 fit in $0.04, a third would take it to $0.045")
		assert.Equal(t, 6, refused)
	}
}

func TestPlugin_DollarTinyBudgetParallelBurstDoesNotOvershoot(t *testing.T) {
	settings := dollarReservationSettings(0.00001, "5m", 0.0000002, 0)
	body := promptBody(15, "")

	for range 30 {
		p, _, _ := newReservingPlugin(t)
		admitted, refused := dollarBurst(t, p, settings, body, 6)
		assert.Equal(t, 3, admitted, "three $0.000003 holds fit in $0.00001")
		assert.Equal(t, 3, refused)
		assert.Less(t, admitted, 6)
	}
}

func TestPlugin_DollarInFlightRequestsShowInTheRemainingHeader(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	body := promptBody(15, "")

	first := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, first.status)
	assert.Equal(t, "0.040000", remainingUSD(t, first))

	second := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, second.status)
	assert.Equal(t, "0.025000", remainingUSD(t, second), "the first request is in flight")
}

func TestPlugin_DollarTinyBudgetRemainingHeaderUsesMicroUSD(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.00001, "5m", 0.0000002, 0)
	body := promptBody(15, "")

	first := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, first.status)
	assert.Equal(t, "0.000010", remainingUSD(t, first))

	second := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, second.status)
	assert.Equal(t, "0.000007", remainingUSD(t, second), "the first $0.000003 hold is visible")
}

func TestPlugin_DollarSettlementChargesTheCostAndReleasesTheHold(t *testing.T) {
	p, _, timers := newReservingPlugin(t)
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	body := promptBody(15, "")

	first := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, first.status)
	assert.Equal(t, 1, timers.pending(), "an admitted request keeps its hold alive")

	settleDollarRequest(t, p, settings, first, 9, 0)
	assert.Zero(t, timers.pending(), "a settled request stops its heartbeat")

	next := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, next.status)
	assert.Equal(t, "0.031000", remainingUSD(t, next), "the $0.009 used is charged and the $0.015 held is released")
}

func TestPlugin_DollarSettlementWhenActualExceedsReservation(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	body := promptBody(15, "")

	first := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, first.status)

	settleDollarRequest(t, p, settings, first, 25, 0)

	next := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, next.status)
	assert.Equal(t, "0.015000", remainingUSD(t, next), "actual cost above the hold is charged in full")
}

func TestPlugin_DollarAnswerWithoutUsageReleasesTheHold(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	body := promptBody(15, "")

	first := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, first.status)
	snapshot := *first.req
	_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, &snapshot,
		&infracontext.ResponseContext{StatusCode: http.StatusBadRequest, Body: []byte(`{"error":{"message":"bad"}}`)}))
	require.NoError(t, err)

	next := admitRequest(t, p, settings, policy.ModeEnforce, body)
	assert.Equal(t, "0.040000", remainingUSD(t, next), "a 400 consumes nothing")
}

func TestPlugin_DollarRefusedRequestHoldsNothing(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	settings["rules"] = []map[string]any{{"model": "gpt-4o-mini", "max": 0.02, "time_window": "5m"}}
	body := promptBody(15, "")

	first := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, first.status)
	refused := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusTooManyRequests, refused.status)
	assert.Equal(t, []string{"0.020000"}, refused.headers[headerBudgetLimitUSD], "the model's own bucket refused it")
	assert.Equal(t, "0.005000", remainingUSD(t, refused))
	refused.done.Run()

	settleDollarRequest(t, p, settings, first, 0, 0)
	next := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, next.status)
	assert.Equal(t, "0.020000", remainingUSD(t, next), "the refused request left nothing held in either window")
}

func TestPlugin_DollarUnsettledReservationLapsesAfterTheGrace(t *testing.T) {
	p, clock, timers := newReservingPlugin(t)
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	body := promptBody(15, "")

	failed := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, failed.status)
	failed.done.Run()
	assert.Zero(t, timers.pending(), "the end of the request stops its heartbeat")

	clock.advance(reservationGrace / 2)
	during := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(4, ""))
	assert.Equal(t, "0.025000", remainingUSD(t, during), "post_response may still settle it")
	during.done.Run()

	clock.advance(reservationGrace)
	after := admitRequest(t, p, settings, policy.ModeEnforce, body)
	assert.Equal(t, "0.040000", remainingUSD(t, after), "a request that never reached post_response consumes nothing")
}

func TestPlugin_DollarHeartbeatKeepsALongRequestHeld(t *testing.T) {
	p, clock, timers := newReservingPlugin(t)
	settings := dollarReservationSettings(0.04, "5m", 0.001, 0)
	body := promptBody(15, "")

	long := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, long.status)

	for range 4 {
		clock.advance(reservationHeartbeat)
		timers.fire()
	}
	clock.advance(reservationHeartbeat)

	next := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(4, ""))
	assert.Equal(t, "0.025000", remainingUSD(t, next), "the long request still holds its estimate")
}

func TestPlugin_DollarHugeMaxTokensIsRefused(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(1, "5m", 0, 10)
	cfg, err := parseConfig(settings)
	require.NoError(t, err)
	req := llmRequest(`{"model":"gpt-4o-mini","max_tokens":1e15}`, nil)

	amount, firm := p.dollarReservation(context.Background(), cfg, req, "gpt-4o-mini", estimateRequest(req.Body))
	assert.Equal(t, int64(math.MaxInt64), firm)
	assert.Equal(t, int64(math.MaxInt64), amount)

	got := admitRequest(t, p, settings, policy.ModeEnforce, `{"model":"gpt-4o-mini","max_tokens":1e15}`)
	require.Equal(t, http.StatusTooManyRequests, got.status, "an overflowing output cap is refused, not held as $0.000001")
	got.done.Run()

	next := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(4, ""))
	assert.Equal(t, http.StatusOK, next.status)
	assert.Equal(t, "1.000000", remainingUSD(t, next), "the refused request left nothing held")
}

func TestPlugin_DollarLargeMaxTokensMustFitTheRemainingBudget(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.03, "1m", 0.001, 0.001)
	spent := admitRequest(t, p, settings, policy.ModeEnforce, `{"model":"gpt-4o-mini","max_tokens":20}`)
	require.Equal(t, http.StatusOK, spent.status)
	settleDollarRequest(t, p, settings, spent, 4, 20)

	tooLarge := admitRequest(t, p, settings, policy.ModeEnforce, `{"model":"gpt-4o-mini","max_tokens":500}`)
	require.Equal(t, http.StatusTooManyRequests, tooLarge.status)
	assert.Equal(t, "0.006000", remainingUSD(t, tooLarge))
	assert.NotEmpty(t, tooLarge.headers[headerRetryAfter])
	tooLarge.done.Run()

	fits := admitRequest(t, p, settings, policy.ModeEnforce, `{"model":"gpt-4o-mini","max_tokens":2}`)
	assert.Equal(t, http.StatusOK, fits.status, "the estimated prompt and 2 output tokens fit in the $0.006 left")
}

func TestPlugin_DollarObserveModeAdmitsWhatDoesNotFit(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.03, "1m", 0.001, 0.001)

	res := admitRequest(t, p, settings, policy.ModeObserve, `{"model":"gpt-4o-mini","max_tokens":500}`)

	assert.Equal(t, http.StatusOK, res.status)
}

func TestPlugin_DollarUndeclaredOutputHoldMakesConcurrentRequestsSeeEachOther(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := dollarReservationSettings(0.000025, "5m", 0, 0.00000003)

	admitted, refused := dollarBurst(t, p, settings, promptBody(15, ""), 8)

	assert.Equal(t, 1, admitted, "a request without max_tokens holds more output cost than $0.000025 while it runs")
	assert.Equal(t, 7, refused)
}

func TestPlugin_DollarBudgetWindowExpiryResetsSpend(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := clustertest.New(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	t.Cleanup(func() { _ = rdb.Close() })
	p := New(rdb, adapter.NewRegistry(), nil)
	settings := dollarReservationSettings(0.00001, "5m", 0.0000002, 0)
	body := promptBody(15, "")

	first := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, first.status)
	settleDollarRequest(t, p, settings, first, 15, 0)

	second := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, second.status)
	settleDollarRequest(t, p, settings, second, 15, 0)

	third := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, third.status)
	settleDollarRequest(t, p, settings, third, 15, 0)

	exhausted := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusTooManyRequests, exhausted.status)
	exhausted.done.Run()

	mr.FastForward(5*time.Minute + time.Second)

	after := admitRequest(t, p, settings, policy.ModeEnforce, body)
	require.Equal(t, http.StatusOK, after.status)
	assert.Equal(t, "0.000010", remainingUSD(t, after), "a new window starts with the full dollar budget")
}
