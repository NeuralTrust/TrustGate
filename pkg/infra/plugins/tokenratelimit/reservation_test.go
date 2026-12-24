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
	"net/http"
	"strings"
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

type manualTimers struct {
	mu  sync.Mutex
	fns map[int]func()
	n   int
}

func (m *manualTimers) after(_ time.Duration, f func()) func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fns == nil {
		m.fns = map[int]func(){}
	}
	id := m.n
	m.n++
	m.fns[id] = f
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.fns, id)
	}
}

func (m *manualTimers) fire() {
	m.mu.Lock()
	due := make([]func(), 0, len(m.fns))
	for id, f := range m.fns {
		due = append(due, f)
		delete(m.fns, id)
	}
	m.mu.Unlock()
	for _, f := range due {
		f()
	}
}

func (m *manualTimers) pending() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.fns)
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newReservingPlugin(t *testing.T) (*Plugin, *testClock, *manualTimers) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := clustertest.New(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	t.Cleanup(func() { _ = rdb.Close() })
	clock := &testClock{now: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	timers := &manualTimers{}
	p := New(rdb, adapter.NewRegistry(), nil)
	p.now = clock.Now
	p.after = timers.after
	p.spawn = func(f func()) { f() }
	return p, clock, timers
}

func promptBody(tokens int, extra string) string {
	content := strings.Repeat("x", estimateBytesPerToken*tokens-len("gpt-4o-mini")-len("user"))
	return `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"` + content + `"}]` + extra + `}`
}

type admission struct {
	status  int
	headers map[string][]string
	req     *infracontext.RequestContext
	done    *appplugins.RequestDone
}

func admitRequest(t *testing.T, p *Plugin, settings map[string]any, mode policy.Mode, body string) admission {
	t.Helper()
	done := appplugins.NewRequestDone()
	req := llmRequest(body, nil)
	in := input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{})
	in.Mode = mode
	res, err := p.Execute(done.Bind(context.Background()), in)
	a := admission{status: http.StatusOK, req: req, done: done}
	if err != nil {
		pe, ok := appplugins.AsPluginError(err)
		require.True(t, ok, "unexpected error: %v", err)
		a.status, a.headers = pe.StatusCode, pe.Headers
		return a
	}
	a.headers = res.Headers
	return a
}

func settleRequest(t *testing.T, p *Plugin, settings map[string]any, a admission, inputTokens, outputTokens int) {
	t.Helper()
	body := fmt.Appendf(nil, `{"id":"x","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d}}`,
		inputTokens, outputTokens, inputTokens+outputTokens)
	snapshot := *a.req
	_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, &snapshot, &infracontext.ResponseContext{StatusCode: 200, Body: body}))
	require.NoError(t, err)
	a.done.Run()
}

func budgetSettings(counting string, maxTokens int, window string) map[string]any {
	return map[string]any{"counting": counting, "aggregate": map[string]any{"max": maxTokens, "time_window": window}}
}

func TestEstimateRequest(t *testing.T) {
	image := strings.Repeat("A", 4096)
	tests := []struct {
		name string
		body string
		want requestEstimate
	}{
		{name: "prompt text", body: promptBody(15, ""), want: requestEstimate{input: 15}},
		{name: "max_tokens", body: promptBody(15, `,"max_tokens":500`), want: requestEstimate{input: 15, maxOutput: 500}},
		{name: "max_completion_tokens", body: `{"max_completion_tokens":64}`, want: requestEstimate{maxOutput: 64}},
		{name: "responses max_output_tokens", body: `{"max_output_tokens":32}`, want: requestEstimate{maxOutput: 32}},
		{name: "gemini generation config", body: `{"generationConfig":{"maxOutputTokens":128}}`, want: requestEstimate{maxOutput: 128}},
		{name: "bedrock inference config", body: `{"inferenceConfig":{"maxTokens":256}}`, want: requestEstimate{maxOutput: 256}},
		{name: "a tool schema naming max_tokens caps nothing", body: `{"tools":[{"max_tokens":9000}]}`, want: requestEstimate{}},
		{name: "an absurd cap is clamped, not dropped", body: `{"max_tokens":1e30}`, want: requestEstimate{maxOutput: maxDeclaredOutput}},
		{name: "the largest of two caps", body: `{"max_tokens":10,"max_completion_tokens":20}`, want: requestEstimate{maxOutput: 20}},
		{name: "inline image", body: `{"content":"data:image/png;base64,` + image + `"}`, want: requestEstimate{}},
		{name: "base64 attachment", body: `{"data":"` + image + `"}`, want: requestEstimate{}},
		{name: "not json", body: "--boundary\r\nbinary", want: requestEstimate{}},
		{name: "empty", body: "", want: requestEstimate{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, estimateRequest([]byte(tt.body)))
		})
	}
}

func TestReservationFor(t *testing.T) {
	declared := requestEstimate{input: 15, maxOutput: 500}
	undeclared := requestEstimate{input: 15}
	tests := []struct {
		name       string
		counting   string
		est        requestEstimate
		wantAmount int64
		wantFirm   int64
	}{
		{name: "total declared", counting: countingTotal, est: declared, wantAmount: 515, wantFirm: 515},
		{name: "total undeclared", counting: countingTotal, est: undeclared, wantAmount: 15 + undeclaredOutputHold, wantFirm: 15},
		{name: "input", counting: countingInput, est: declared, wantAmount: 15, wantFirm: 15},
		{name: "output declared", counting: countingOutput, est: declared, wantAmount: 500, wantFirm: 500},
		{name: "output undeclared", counting: countingOutput, est: undeclared, wantAmount: undeclaredOutputHold, wantFirm: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			amount, firm := reservationFor(tt.counting, tt.est)
			assert.Equal(t, tt.wantAmount, amount)
			assert.Equal(t, tt.wantFirm, firm)
		})
	}
}

func burst(t *testing.T, p *Plugin, settings map[string]any, body string, n int) (admitted, refused int) {
	t.Helper()
	statuses := make([]int, n)
	var start, wg sync.WaitGroup
	start.Add(1)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start.Wait()
			done := appplugins.NewRequestDone()
			_, err := p.Execute(done.Bind(context.Background()), input(policy.StagePreRequest, settings, llmRequest(body, nil), &infracontext.ResponseContext{}))
			statuses[i] = http.StatusOK
			if pe, ok := appplugins.AsPluginError(err); ok {
				statuses[i] = pe.StatusCode
			} else if err != nil {
				statuses[i] = http.StatusInternalServerError
			}
		}()
	}
	start.Done()
	wg.Wait()
	for _, s := range statuses {
		switch s {
		case http.StatusOK:
			admitted++
		case http.StatusTooManyRequests:
			refused++
		default:
			t.Fatalf("unexpected status %d", s)
		}
	}
	return admitted, refused
}

func TestPlugin_ParallelBurstAdmitsOnlyWhatFits(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingInput, 40, "5m")
	settings["group_by_header"] = "X-QA-Bucket"

	admitted, refused := burst(t, p, settings, promptBody(15, ""), 8)

	assert.Equal(t, 2, admitted, "two 15-token prompts fit in 40 tokens, a third would take it to 45")
	assert.Equal(t, 6, refused)
}

func TestPlugin_ParallelBurstHoldsUndeclaredOutput(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingOutput, 25, "5m")

	admitted, refused := burst(t, p, settings, promptBody(15, ""), 8)

	assert.Equal(t, 1, admitted, "a request without max_tokens holds more output than 25 tokens while it runs")
	assert.Equal(t, 7, refused)
}

func TestPlugin_ParallelBurstHoldsDeclaredOutput(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingOutput, 100, "5m")

	admitted, refused := burst(t, p, settings, promptBody(15, `,"max_tokens":30`), 8)

	assert.Equal(t, 3, admitted, "three 30-token caps fit in 100 tokens")
	assert.Equal(t, 5, refused)
}

func TestPlugin_InFlightRequestsShowInTheHeaders(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingInput, 40, "5m")

	first := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, first.status)
	assert.Equal(t, []string{"40"}, first.headers["X-Ratelimit-Remaining-Tokens"])

	second := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, second.status)
	assert.Equal(t, []string{"25"}, second.headers["X-Ratelimit-Remaining-Tokens"], "the first request is in flight")
}

func TestPlugin_SettlementChargesTheUsageAndReleasesTheHold(t *testing.T) {
	p, _, timers := newReservingPlugin(t)
	settings := budgetSettings(countingInput, 40, "5m")

	first := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, first.status)
	assert.Equal(t, 1, timers.pending(), "an admitted request keeps its hold alive")

	settleRequest(t, p, settings, first, 9, 0)
	assert.Zero(t, timers.pending(), "a settled request stops its heartbeat")

	next := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, next.status)
	assert.Equal(t, []string{"31"}, next.headers["X-Ratelimit-Remaining-Tokens"], "the 9 tokens used are charged and the 15 held are released")
}

func TestPlugin_AnAnswerWithoutUsageReleasesTheHold(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingInput, 40, "5m")

	first := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, first.status)
	snapshot := *first.req
	_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, &snapshot,
		&infracontext.ResponseContext{StatusCode: http.StatusBadRequest, Body: []byte(`{"error":{"message":"bad"}}`)}))
	require.NoError(t, err)

	next := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	assert.Equal(t, []string{"40"}, next.headers["X-Ratelimit-Remaining-Tokens"], "a 400 consumes nothing")
}

func TestPlugin_RefusedRequestHoldsNothing(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := map[string]any{
		"counting":  countingInput,
		"aggregate": map[string]any{"max": 40, "time_window": "5m"},
		"rules":     []map[string]any{{"model": "gpt-4o-mini", "max": 20, "time_window": "5m"}},
	}

	first := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, first.status)
	refused := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusTooManyRequests, refused.status)
	assert.Equal(t, []string{"20"}, refused.headers["X-Ratelimit-Limit-Tokens"], "the model's own bucket refused it")
	assert.Equal(t, []string{"5"}, refused.headers["X-Ratelimit-Remaining-Tokens"])
	refused.done.Run()

	settleRequest(t, p, settings, first, 0, 0)
	next := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, next.status)
	assert.Equal(t, []string{"20"}, next.headers["X-Ratelimit-Remaining-Tokens"], "the refused request left nothing held in either window")
}

func TestPlugin_UnsettledReservationLapsesAfterTheGrace(t *testing.T) {
	p, clock, timers := newReservingPlugin(t)
	settings := budgetSettings(countingInput, 40, "5m")

	failed := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, failed.status)
	failed.done.Run()
	assert.Zero(t, timers.pending(), "the end of the request stops its heartbeat")

	clock.advance(reservationGrace / 2)
	during := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(4, ""))
	assert.Equal(t, []string{"25"}, during.headers["X-Ratelimit-Remaining-Tokens"], "post_response may still settle it")
	during.done.Run()

	clock.advance(reservationGrace)
	after := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	assert.Equal(t, []string{"40"}, after.headers["X-Ratelimit-Remaining-Tokens"], "a request that never reached post_response consumes nothing")
}

func TestPlugin_HeartbeatKeepsALongRequestHeld(t *testing.T) {
	p, clock, timers := newReservingPlugin(t)
	settings := budgetSettings(countingInput, 40, "5m")

	long := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, ""))
	require.Equal(t, http.StatusOK, long.status)

	for range 4 {
		clock.advance(reservationHeartbeat)
		timers.fire()
	}
	clock.advance(reservationHeartbeat)
	require.Greater(t, clock.Now().Sub(time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)), reservationLeaseTTL)

	next := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(4, ""))
	assert.Equal(t, []string{"25"}, next.headers["X-Ratelimit-Remaining-Tokens"], "the long request still holds its estimate")
}

func TestPlugin_LargeMaxTokensMustFitTheRemainingBudget(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingTotal, 30, "1m")
	spent := admitRequest(t, p, settings, policy.ModeEnforce, `{"model":"m","max_tokens":20}`)
	require.Equal(t, http.StatusOK, spent.status)
	settleRequest(t, p, settings, spent, 4, 20)

	tooLarge := admitRequest(t, p, settings, policy.ModeEnforce, `{"model":"m","max_tokens":500}`)
	require.Equal(t, http.StatusTooManyRequests, tooLarge.status)
	assert.Equal(t, []string{"6"}, tooLarge.headers["X-Ratelimit-Remaining-Tokens"])
	assert.NotEmpty(t, tooLarge.headers["Retry-After"])
	tooLarge.done.Run()

	fits := admitRequest(t, p, settings, policy.ModeEnforce, `{"model":"m","max_tokens":5}`)
	assert.Equal(t, http.StatusOK, fits.status, "1 prompt token and 5 output tokens fit in the 6 left")
}

func TestPlugin_ObserveModeAdmitsWhatDoesNotFit(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingTotal, 30, "1m")

	res := admitRequest(t, p, settings, policy.ModeObserve, `{"model":"m","max_tokens":500}`)

	assert.Equal(t, http.StatusOK, res.status)
}
