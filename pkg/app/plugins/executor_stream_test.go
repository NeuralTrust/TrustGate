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

package plugins

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// streamPlugin is a fakePlugin that implements StreamInspector, so the tests
// cover both sides of the opt-in without touching a real plugin.
type streamPlugin struct {
	fakePlugin
	verdict   *SegmentVerdict
	err       error
	closedErr error
	seen      []StreamSegment
	inputs    []ExecInput
	clock     *testClock
	spend     time.Duration
	// silentOnClose makes closedErr fire before the inspector attributes its
	// own latency, which is what leaves a span with no explicit figure.
	silentOnClose bool
}

// testClock replaces the executor's wall clock so a per-entry latency assertion
// states an exact number rather than a tolerance. Every inspector in a chain
// shares one instance, which is what makes the shares comparable.
type testClock struct{ at time.Time }

func (c *testClock) now() time.Time { return c.at }

func (c *testClock) advance(d time.Duration) { c.at = c.at.Add(d) }

func (p *streamPlugin) SupportedModes() []policy.Mode {
	return []policy.Mode{policy.ModeEnforce, policy.ModeObserve, policy.ModeThrottle}
}

func (p *streamPlugin) InspectSegment(_ context.Context, in ExecInput, seg StreamSegment) (*SegmentVerdict, error) {
	p.seen = append(p.seen, seg)
	p.inputs = append(p.inputs, in)
	if p.clock != nil {
		p.clock.advance(p.spend)
	}
	if seg.Closing {
		if p.closedErr != nil && p.silentOnClose {
			// The inspector that fails before it reaches its own attribution:
			// the case the span's fallback charge exists for.
			return nil, p.closedErr
		}
		// What the trustguard inspector does with the report it is handed, so
		// the executor's attribution can be asserted where it actually lands.
		in.Event.SetSLatency(seg.Report.GuardLatency)
		return nil, p.closedErr
	}
	if p.err != nil {
		return nil, p.err
	}
	return p.verdict, nil
}

// StreamSettings answers from the settings map the way a real plugin does, so
// the plan can tell a participating policy from one that is not on the
// response leg without knowing any plugin's schema.
func (p *streamPlugin) StreamSettings(settings map[string]any) (bool, StreamOptions) {
	enabled, _ := settings["enabled"].(bool)
	if !enabled {
		return false, StreamOptions{}
	}
	var opts StreamOptions
	opts.HeadChars, _ = settings["head_chars"].(int)
	opts.OnError, _ = settings["on_error"].(string)
	opts.MaxAccumulatedBytes, _ = settings["max_accumulated_bytes"].(int)
	return true, opts
}

func newStreamPlugin(name string, verdict *SegmentVerdict) *streamPlugin {
	return &streamPlugin{
		fakePlugin: fakePlugin{
			name:   name,
			stages: []policy.Stage{policy.StagePreResponse},
			result: &Result{StatusCode: 200},
		},
		verdict: verdict,
	}
}

type entrySpec struct {
	slug    string
	mode    policy.Mode
	verdict *SegmentVerdict
	spend   time.Duration
}

func streamChain(t *testing.T, specs ...entrySpec) (Executor, []*policy.Policy, map[string]*streamPlugin) {
	t.Helper()
	plugins := make([]Plugin, 0, len(specs))
	inspectors := make(map[string]*streamPlugin, len(specs))
	pols := make([]*policy.Policy, 0, len(specs))
	for i, spec := range specs {
		p := newStreamPlugin(spec.slug, spec.verdict)
		plugins = append(plugins, p)
		inspectors[spec.slug] = p
		pol := policies(t, polSpec{
			slug:     spec.slug,
			enabled:  true,
			priority: (i + 1) * 10,
			stages:   []policy.Stage{policy.StagePreResponse},
		})[0]
		pol.Mode = spec.mode
		pol.Settings = map[string]any{"enabled": true}
		pols = append(pols, pol)
	}
	return NewExecutor(newRegistry(t, plugins...), nil), pols, inspectors
}

// streamChainWithClock is streamChain with the executor's wall clock replaced
// and a fixed cost per inspector call, so the shares a chain is charged come out
// as exact numbers rather than as tolerances.
func streamChainWithClock(
	t *testing.T,
	clock *testClock,
	specs ...entrySpec,
) (*executor, []*policy.Policy, map[string]*streamPlugin) {
	t.Helper()
	exec, pols, inspectors := streamChain(t, specs...)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	runner.now = clock.now
	for _, spec := range specs {
		inspectors[spec.slug].clock = clock
		inspectors[spec.slug].spend = spec.spend
	}
	return runner, pols, inspectors
}

// fingerprints drops the entry the executor tagged each key with, so a merge
// assertion states the keys in chain order. The tags are asserted where
// attribution is what is under test.
func fingerprints(findings []StreamFinding) []string {
	if len(findings) == 0 {
		return nil
	}
	out := make([]string, 0, len(findings))
	for _, finding := range findings {
		out = append(out, finding.Fingerprint)
	}
	return out
}

func segment(seq int, final bool) StreamSegment {
	return StreamSegment{StreamID: "stream-1", Seq: seq, Final: final, Text: "tail", Accumulated: "head tail"}
}

func runSegment(t *testing.T, exec Executor, in StageInput, seg StreamSegment) (*SegmentOutcome, error) {
	t.Helper()
	runner, ok := exec.(*executor)
	require.True(t, ok, "RunStreamSegment lives on the concrete executor, never on the Executor interface")
	return runner.RunStreamSegment(context.Background(), in, seg)
}

func TestStreamInspector_DefaultsToDenyWithoutTheInterface(t *testing.T) {
	plain := &fakePlugin{name: "plain", stages: []policy.Stage{policy.StagePreResponse}, result: &Result{}}
	_, plainOK := streamInspector(plain)
	assert.False(t, plainOK, "a descriptor that does not implement StreamInspector must be denied")
	_, guardOK := streamInspector(newStreamPlugin("guard", nil))
	assert.True(t, guardOK)
}

func TestExecutor_RunStreamSegment_EmptyChain(t *testing.T) {
	out, err := runSegment(t, NewExecutor(NewRegistry(), nil), StageInput{
		Stage:    policy.StagePreResponse,
		Response: &infracontext.ResponseContext{},
	}, segment(0, false))

	require.NoError(t, err)
	require.NotNil(t, out)
	assert.False(t, out.Block)
	assert.Empty(t, out.Fingerprints)
}

func TestExecutor_RunStreamSegment_RateLimitStatus(t *testing.T) {
	body := []byte(`{"error":"rate limit exceeded","reason":"quota"}`)
	headers := map[string][]string{
		"Retry-After":           {"7"},
		"X-RateLimit-Limit":     {"60"},
		"X-RateLimit-Remaining": {"0"},
		"X-RateLimit-Reason":    {"quota"},
	}
	verdict := &SegmentVerdict{
		Block:      true,
		Type:       "trustguard_rate_limited",
		Message:    "rate limit exceeded",
		Body:       body,
		StatusCode: http.StatusTooManyRequests,
		Headers:    headers,
	}

	t.Run("enforce", func(t *testing.T) {
		exec, pols, _ := streamChain(t, entrySpec{slug: "guard", mode: policy.ModeEnforce, verdict: verdict})
		out, err := runSegment(t, exec, StageInput{
			Stage:    policy.StagePreResponse,
			Policies: pols,
			Request:  &infracontext.RequestContext{},
			Response: &infracontext.ResponseContext{},
		}, segment(1, false))
		require.NoError(t, err)
		require.NotNil(t, out)
		assert.True(t, out.Block)
		assert.Equal(t, http.StatusTooManyRequests, out.StatusCode)
		assert.Equal(t, "trustguard_rate_limited", out.Type)
		assert.Equal(t, "rate limit exceeded", out.Message)
		assert.Equal(t, body, out.Body)
		assert.Equal(t, headers, out.Headers)
	})

	t.Run("observe", func(t *testing.T) {
		exec, pols, _ := streamChain(t, entrySpec{slug: "guard", mode: policy.ModeObserve, verdict: verdict})
		out, err := runSegment(t, exec, StageInput{
			Stage:    policy.StagePreResponse,
			Policies: pols,
			Request:  &infracontext.RequestContext{},
			Response: &infracontext.ResponseContext{},
		}, segment(1, false))
		require.NoError(t, err)
		require.NotNil(t, out)
		assert.False(t, out.Block)
		assert.Zero(t, out.StatusCode)
		assert.Nil(t, out.Body)
		assert.Nil(t, out.Headers)
		assert.Equal(t, "trustguard_rate_limited", out.Type)
		assert.Equal(t, "rate limit exceeded", out.Message)
	})
}

func TestExecutor_RunStreamSegment_FiltersTheChain(t *testing.T) {
	inspector := newStreamPlugin("guard", &SegmentVerdict{Fingerprints: []string{"f1"}})
	plain := &fakePlugin{name: "plain", stages: []policy.Stage{policy.StagePreResponse}, result: &Result{StatusCode: 200}}
	preRequestOnly := newStreamPlugin("early", &SegmentVerdict{Block: true, Type: "pii"})
	preRequestOnly.stages = []policy.Stage{policy.StagePreRequest}
	// An inspector whose policy did not opt in: on a stream another policy
	// opted into, it must not be walked, so it can neither fail every block
	// (RUN-1745 F8) nor leave a span with no decision (F5).
	optedOut := newStreamPlugin("quiet", &SegmentVerdict{Block: true, Type: "pii"})
	optedOut.err = errors.New("settings no longer parse")
	exec := NewExecutor(newRegistry(t, inspector, plain, preRequestOnly, optedOut), nil)

	pols := policies(t,
		polSpec{slug: "guard", enabled: true, priority: 10, stages: []policy.Stage{policy.StagePreResponse}},
		polSpec{slug: "plain", enabled: true, priority: 20, stages: []policy.Stage{policy.StagePreResponse}},
		polSpec{slug: "early", enabled: true, priority: 30, stages: []policy.Stage{policy.StagePreRequest}},
		polSpec{slug: "quiet", enabled: true, priority: 5, stages: []policy.Stage{policy.StagePreResponse}},
	)
	pols[0].Settings = map[string]any{"enabled": true}
	pols[2].Settings = map[string]any{"enabled": true}

	out, err := runSegment(t, exec, StageInput{
		Stage:    policy.StagePreResponse,
		Policies: pols,
		Response: &infracontext.ResponseContext{},
	}, segment(0, false))

	require.NoError(t, err)
	assert.False(t, out.Block, "a plugin that only runs at pre_request is not part of the stream chain")
	assert.Equal(t, []string{"f1"}, fingerprints(out.Fingerprints))
	assert.Len(t, inspector.seen, 1)
	assert.Empty(t, preRequestOnly.seen)
	assert.Empty(t, optedOut.seen, "an opted-out policy is not part of the stream chain")
}

func TestExecutor_RunStreamSegment_MergesTheChainVerdicts(t *testing.T) {
	block := func() *SegmentVerdict {
		return &SegmentVerdict{Block: true, Type: "jailbreak", Message: "cut", Fingerprints: []string{"f-block"}}
	}
	mask := func(text, kind string) *SegmentVerdict {
		return &SegmentVerdict{HasTransform: true, Transformed: text, Type: kind}
	}

	tests := []struct {
		name          string
		specs         []entrySpec
		want          SegmentOutcome
		wantPrints    []string
		wantConsulted []string
	}{
		{
			name:          "a nil verdict is an allow",
			specs:         []entrySpec{{slug: "guard", mode: policy.ModeEnforce}},
			wantConsulted: []string{"guard"},
		},
		{
			name:          "enforce blocks",
			specs:         []entrySpec{{slug: "guard", mode: policy.ModeEnforce, verdict: block()}},
			want:          SegmentOutcome{Block: true, Type: "jailbreak", Message: "cut"},
			wantPrints:    []string{"f-block"},
			wantConsulted: []string{"guard"},
		},
		{
			name:          "throttle blocks",
			specs:         []entrySpec{{slug: "guard", mode: policy.ModeThrottle, verdict: block()}},
			want:          SegmentOutcome{Block: true, Type: "jailbreak", Message: "cut"},
			wantPrints:    []string{"f-block"},
			wantConsulted: []string{"guard"},
		},
		{
			name:          "observe reports but never blocks",
			specs:         []entrySpec{{slug: "guard", mode: policy.ModeObserve, verdict: block()}},
			want:          SegmentOutcome{Type: "jailbreak", Message: "cut"},
			wantPrints:    []string{"f-block"},
			wantConsulted: []string{"guard"},
		},
		{
			name:          "observe never rewrites held text",
			specs:         []entrySpec{{slug: "guard", mode: policy.ModeObserve, verdict: mask("masked", "pii")}},
			want:          SegmentOutcome{Type: "pii"},
			wantConsulted: []string{"guard"},
		},
		{
			name:          "enforce rewrites held text",
			specs:         []entrySpec{{slug: "guard", mode: policy.ModeEnforce, verdict: mask("masked", "pii")}},
			want:          SegmentOutcome{HasTransform: true, Transformed: "masked", Type: "pii"},
			wantConsulted: []string{"guard"},
		},
		{
			name: "block beats transform and stops the chain",
			specs: []entrySpec{
				{slug: "a_masker", mode: policy.ModeEnforce, verdict: mask("masked", "pii")},
				{slug: "b_blocker", mode: policy.ModeEnforce, verdict: block()},
				{slug: "c_last", mode: policy.ModeEnforce, verdict: &SegmentVerdict{Fingerprints: []string{"never"}}},
			},
			want:          SegmentOutcome{Block: true, Type: "jailbreak", Message: "cut"},
			wantPrints:    []string{"f-block"},
			wantConsulted: []string{"a_masker", "b_blocker"},
		},
		{
			name: "transform beats allow and the last one in chain order wins",
			specs: []entrySpec{
				{slug: "a_allow", mode: policy.ModeEnforce, verdict: &SegmentVerdict{Fingerprints: []string{"f-allow"}}},
				{slug: "b_first", mode: policy.ModeEnforce, verdict: mask("first", "pii")},
				{slug: "c_second", mode: policy.ModeEnforce, verdict: mask("second", "secret")},
			},
			want:          SegmentOutcome{HasTransform: true, Transformed: "second", Type: "secret"},
			wantPrints:    []string{"f-allow"},
			wantConsulted: []string{"a_allow", "b_first", "c_second"},
		},
		{
			name: "an observe-mode block never stops the enforcing entry behind it",
			specs: []entrySpec{
				{slug: "a_observer", mode: policy.ModeObserve, verdict: block()},
				{slug: "b_enforcer", mode: policy.ModeEnforce, verdict: &SegmentVerdict{Fingerprints: []string{"f-enforce"}}},
			},
			want:          SegmentOutcome{Type: "jailbreak", Message: "cut"},
			wantPrints:    []string{"f-block", "f-enforce"},
			wantConsulted: []string{"a_observer", "b_enforcer"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			exec, pols, inspectors := streamChain(t, tt.specs...)

			out, err := runSegment(t, exec, StageInput{
				Stage:    policy.StagePreResponse,
				Policies: pols,
				Response: &infracontext.ResponseContext{},
			}, segment(1, false))

			require.NoError(t, err)
			assert.Equal(t, tt.want.Block, out.Block)
			assert.Equal(t, tt.want.HasTransform, out.HasTransform)
			assert.Equal(t, tt.want.Transformed, out.Transformed)
			assert.Equal(t, tt.want.Type, out.Type)
			assert.Equal(t, tt.want.Message, out.Message)
			assert.Equal(t, tt.wantPrints, fingerprints(out.Fingerprints))

			consulted := make([]string, 0, len(tt.specs))
			for _, spec := range tt.specs {
				if len(inspectors[spec.slug].seen) > 0 {
					consulted = append(consulted, spec.slug)
				}
			}
			assert.Equal(t, tt.wantConsulted, consulted)
		})
	}
}

func TestExecutor_RunStreamSegment_HandsTheEntryToTheInspector(t *testing.T) {
	exec, pols, inspectors := streamChain(t, entrySpec{slug: "guard", mode: policy.ModeObserve})

	_, err := runSegment(t, exec, StageInput{
		Stage:    policy.StagePreResponse,
		Policies: pols,
		Request:  &infracontext.RequestContext{GatewayID: "gw-1", ConsumerID: "c-1"},
		Response: &infracontext.ResponseContext{},
	}, segment(3, true))

	require.NoError(t, err)
	guard := inspectors["guard"]
	require.Len(t, guard.inputs, 1)
	assert.Equal(t, policy.StagePreResponse, guard.inputs[0].Stage)
	assert.Equal(t, policy.ModeObserve, guard.inputs[0].Mode)
	assert.Equal(t, "guard", guard.inputs[0].Config.Slug)
	assert.Equal(t, "c-1", guard.inputs[0].Scope.ConsumerID)
	require.Len(t, guard.seen, 1)
	assert.Equal(t, 3, guard.seen[0].Seq)
	assert.True(t, guard.seen[0].Final)
}

// The guard folds one set for a chain two policies sit in, so the tag the
// executor writes is what keeps the closing segment from handing either of them
// the other's findings. A plugin answers for itself and never says so.
func TestExecutor_RunStreamSegment_NarrowsTheStreamsFindingsToTheEntry(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "a_guard", mode: policy.ModeObserve, verdict: &SegmentVerdict{Fingerprints: []string{"f-a"}}},
		entrySpec{slug: "b_guard", mode: policy.ModeObserve, verdict: &SegmentVerdict{Fingerprints: []string{"f-b"}}},
	)
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	out, err := runSegment(t, exec, in, segment(1, false))
	require.NoError(t, err)
	assert.Equal(t, []StreamFinding{
		{Entry: pols[0].ID.String(), Fingerprint: "f-a"},
		{Entry: pols[1].ID.String(), Fingerprint: "f-b"},
	}, out.Fingerprints, "the entry is the executor's to record; the plugin returned a bare key")

	_, err = runSegment(t, exec, in, StreamSegment{
		StreamID: "stream-1", Seq: 2, Closing: true, Findings: out.Fingerprints,
	})
	require.NoError(t, err)

	assert.Equal(t, []StreamFinding{{Entry: pols[0].ID.String(), Fingerprint: "f-a"}},
		lastSeen(t, inspectors["a_guard"]).Findings)
	assert.Equal(t, []StreamFinding{{Entry: pols[1].ID.String(), Fingerprint: "f-b"}},
		lastSeen(t, inspectors["b_guard"]).Findings)
}

func TestExecutor_RunStreamSegment_WrapsTheInspectorError(t *testing.T) {
	sentinel := errors.New("guard unreachable")
	exec, pols, inspectors := streamChain(t, entrySpec{slug: "guard", mode: policy.ModeEnforce})
	inspectors["guard"].err = sentinel

	out, err := runSegment(t, exec, StageInput{
		Stage:    policy.StagePreResponse,
		Policies: pols,
		Response: &infracontext.ResponseContext{},
	}, segment(4, false))

	require.ErrorIs(t, err, sentinel)
	assert.Nil(t, out, "the caller applies its own on_error policy; a partial outcome would hide the failure")
	assert.Contains(t, err.Error(), "guard")
}

func TestExecutor_RunStreamSegment_OpensOneSpanPerStream(t *testing.T) {
	exec, pols, _ := streamChain(t, entrySpec{slug: "guard", mode: policy.ModeObserve})
	runner, ok := exec.(*executor)
	require.True(t, ok)
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
	defer publish()
	for seq := range 3 {
		_, err := runner.RunStreamSegment(ctx, in, segment(seq, seq == 2))
		require.NoError(t, err)
	}
	closing := segment(3, false)
	closing.Closing = true
	_, err := runner.RunStreamSegment(ctx, in, closing)
	require.NoError(t, err)

	spans := rt.Spans()
	require.Len(t, spans, 1, "three segments of one stream must share a single plugin span")
	assert.Equal(t, trace.SpanPlugin, spans[0].Type)
	assert.Equal(t, "guard", spans[0].Name)
	require.NotNil(t, spans[0].Plugin)
	assert.Equal(t, string(policy.StagePreResponse), spans[0].Plugin.Stage)
	assert.Equal(t, string(policy.ModeObserve), spans[0].Plugin.Mode)
	assert.True(t, spans[0].Plugin.Streamed,
		"the stream forces pre_response, so only this marker tells the metrics fold "+
			"the leg ran during drain and is already inside provider_ms")
	assert.False(t, spans[0].EndedAt().IsZero(), "the closing segment ends the stream span")

	twoExec, twoPols, _ := streamChain(t,
		entrySpec{slug: "guard_a", mode: policy.ModeObserve},
		entrySpec{slug: "guard_b", mode: policy.ModeObserve},
	)
	twoRunner, ok := twoExec.(*executor)
	require.True(t, ok)
	twoRT := trace.New("t", trace.Metadata{})
	twoCtx, twoPublish := NewStreamSpanContext(trace.NewContext(context.Background(), twoRT))
	defer twoPublish()
	for seq := range 2 {
		_, err := twoRunner.RunStreamSegment(twoCtx, StageInput{
			Stage:    policy.StagePreResponse,
			Policies: twoPols,
			Response: &infracontext.ResponseContext{},
		}, segment(seq, seq == 1))
		require.NoError(t, err)
	}
	twoSpans := twoRT.Spans()
	require.Len(t, twoSpans, 2, "two inspecting policies share the stream but never share a span")
	assert.ElementsMatch(t, []string{"guard_a", "guard_b"}, []string{twoSpans[0].Name, twoSpans[1].Name},
		"one span per policy id, and each policy carries its own plugin")

	bare := trace.New("t", trace.Metadata{})
	_, err = runner.RunStreamSegment(trace.NewContext(context.Background(), bare), in, segment(0, false))
	require.NoError(t, err)
	assert.Empty(t, bare.Spans(), "without a stream span context no span is opened per segment")
}

func TestExecutor_RunStreamSegment_UsesThePreResponsePlan(t *testing.T) {
	exec, pols, inspectors := streamChain(t, entrySpec{
		slug:    "guard",
		mode:    policy.ModeEnforce,
		verdict: &SegmentVerdict{Fingerprints: []string{"f1"}},
	})
	runner, ok := exec.(*executor)
	require.True(t, ok)

	out, err := runSegment(t, exec, StageInput{
		Stage:    policy.StagePostResponse,
		Plan:     NewStagePlan(runner.registry, pols, nil),
		Response: &infracontext.ResponseContext{},
	}, segment(0, false))

	require.NoError(t, err)
	assert.Equal(t, []string{"f1"}, fingerprints(out.Fingerprints),
		"the stream chain is the pre_response chain whatever StageInput.Stage says")
	assert.Len(t, inspectors["guard"].seen, 1)
}

// chainReport is the guard's account of a stream that cost three blocks and
// 120ms of chain time, of which the enforcing entry cut on the third.
func chainReport() StreamReport {
	return StreamReport{
		Evals:           3,
		GuardCalls:      3,
		GuardLatency:    120 * time.Millisecond,
		GuardLatencyMax: 40 * time.Millisecond,
		AddedLatency:    200 * time.Millisecond,
		CutAtEval:       3,
		CutOffsetChars:  42,
	}
}

// TestExecutor_RunStreamSegment_ChargesTheHoldOncePerChain is the N>1 case the
// per-entry split exists for. The guard measures the chain as one call and hands
// the same account to every inspector; written unchanged onto every span it
// would be summed once per streaming policy by foldPluginSpans, so two policies
// would charge the policy chain twice the hold and drive gateway_ms to zero.
func TestExecutor_RunStreamSegment_ChargesTheHoldOncePerChain(t *testing.T) {
	clock := &testClock{at: time.UnixMilli(1_000_000)}
	runner, pols, inspectors := streamChainWithClock(t, clock,
		entrySpec{slug: "watcher", mode: policy.ModeObserve, spend: 30 * time.Millisecond},
		entrySpec{slug: "enforcer", mode: policy.ModeEnforce, spend: 10 * time.Millisecond},
	)
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
	defer publish()

	for seq := 1; seq <= 2; seq++ {
		_, err := runner.RunStreamSegment(ctx, in, segment(seq, false))
		require.NoError(t, err)
	}
	inspectors["enforcer"].verdict = &SegmentVerdict{Block: true, Type: "trustguard_blocked", Message: "no"}
	out, err := runner.RunStreamSegment(ctx, in, segment(3, false))
	require.NoError(t, err)
	require.True(t, out.Block)

	closing := StreamSegment{StreamID: "stream-1", Seq: 3, Closing: true, Report: chainReport()}
	_, err = runner.RunStreamSegment(ctx, in, closing)
	require.NoError(t, err)

	watcher := lastSeen(t, inspectors["watcher"])
	enforcer := lastSeen(t, inspectors["enforcer"])
	require.True(t, watcher.Closing)
	require.True(t, enforcer.Closing)

	assert.Equal(t, 90*time.Millisecond, watcher.Report.GuardLatency,
		"the observing entry is charged the three calls it made, not the chain's")
	assert.Equal(t, 30*time.Millisecond, enforcer.Report.GuardLatency)
	assert.Equal(t, chainReport().GuardLatency, watcher.Report.GuardLatency+enforcer.Report.GuardLatency,
		"the shares must add up to the hold the guard measured, exactly once")

	assert.Zero(t, watcher.Report.CutAtEval,
		"an observe-mode entry must not report the cut an enforcing entry beside it made")
	assert.Zero(t, watcher.Report.CutOffsetChars)
	assert.Equal(t, 3, enforcer.Report.CutAtEval)
	assert.Equal(t, 42, enforcer.Report.CutOffsetChars)

	assert.Equal(t, 3, watcher.Report.Evals, "what the stream cost reaches every entry unchanged")
	assert.Equal(t, 200*time.Millisecond, watcher.Report.AddedLatency)
	assert.True(t, watcher.ReportsStream, "each plugin records its own per-response instruments")
	assert.True(t, enforcer.ReportsStream, "the entry that cut speaks for its plugin")

	spans := rt.Spans()
	require.Len(t, spans, 2)
	var total time.Duration
	for _, span := range spans {
		total += span.Latency()
		assert.False(t, span.EndedAt().IsZero(), "the closing segment ends every span in the chain")
	}
	assert.Equal(t, chainReport().GuardLatency, total,
		"foldPluginSpans sums these; the sum is one hold, never one per policy")
}

func lastSeen(t *testing.T, p *streamPlugin) StreamSegment {
	t.Helper()
	require.NotEmpty(t, p.seen)
	return p.seen[len(p.seen)-1]
}

// TestExecutor_RunStreamSegment_ClosingSurvivesAnInspectorError pins the tail of
// the chain: a closing segment asks for no verdict, so one inspector failing on
// it must not cost the ones after it the only point at which they can publish,
// nor leave their spans to end on the default wall clock.
func TestExecutor_RunStreamSegment_ObserveEntryErrorFailsOpen(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "first", mode: policy.ModeObserve},
		entrySpec{slug: "second", mode: policy.ModeEnforce},
	)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	inspectors["first"].err = errors.New("guard unreachable")

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))

	out, err := runner.RunStreamSegment(ctx, StageInput{
		Stage:    policy.StagePreResponse,
		Policies: pols,
		Response: &infracontext.ResponseContext{},
	}, segment(1, false))
	publish()

	require.NoError(t, err, "an observe entry must never cut the stream, whatever streaming.on_error says")
	require.NotNil(t, out)
	assert.Len(t, inspectors["second"].seen, 1, "the chain carries on past the observe entry that failed")

	var found bool
	for _, span := range rt.Spans() {
		if span.Name != "first" {
			continue
		}
		found = true
		assert.Equal(t, DecisionFailedOpen, span.Plugin.Decision)
		assert.NotEmpty(t, span.Error(), "the failure is still recorded on the span")
	}
	assert.True(t, found, "no span for the observe entry")
}

func TestExecutor_RunStreamSegment_ClosingSurvivesAnInspectorError(t *testing.T) {
	sentinel := errors.New("aggregate rejected")
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "first", mode: policy.ModeEnforce},
		entrySpec{slug: "second", mode: policy.ModeEnforce},
		entrySpec{slug: "third", mode: policy.ModeObserve},
	)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	inspectors["second"].closedErr = sentinel
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
	defer publish()

	_, err := runner.RunStreamSegment(ctx, in, segment(1, false))
	require.NoError(t, err)
	_, err = runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 1, Closing: true})
	require.NoError(t, err, "a closing segment reads no verdict, so it cannot fail the chain")

	for _, slug := range []string{"first", "second", "third"} {
		assert.True(t, lastSeen(t, inspectors[slug]).Closing, "%s never got its closing segment", slug)
	}
	spans := rt.Spans()
	require.Len(t, spans, 3)
	errored := 0
	for _, span := range spans {
		assert.False(t, span.EndedAt().IsZero(), "%s ended on the default wall clock", span.Name)
		if span.Error() != "" {
			errored++
			assert.Equal(t, "second", span.Name, "the error belongs to the inspector that raised it")
		}
	}
	assert.Equal(t, 1, errored, "the failure is recorded, on one span")
}

func TestExecutor_RunStreamSegment_ClosingIsNeverFinal(t *testing.T) {
	exec, pols, inspectors := streamChain(t, entrySpec{slug: "guard", mode: policy.ModeEnforce})

	_, err := runSegment(t, exec, StageInput{
		Stage:    policy.StagePreResponse,
		Policies: pols,
		Response: &infracontext.ResponseContext{},
	}, StreamSegment{StreamID: "stream-1", Seq: 7, Final: true, Closing: true})

	require.NoError(t, err)
	seen := lastSeen(t, inspectors["guard"])
	assert.True(t, seen.Closing)
	assert.False(t, seen.Final,
		"the span lifecycle keys on Closing alone; a segment carrying no text is not the final block")
}

// TestExecutor_RunStreamSegment_ChargesASilentSpanItsOwnShare covers the
// inspector that fails on the closing segment before it attributes its own
// time. A stream span opens on the first block and ends when the stream does,
// so left to its wall clock it would report the whole drain — and pkg/app/metrics
// now deducts a streamed leg's latency from provider_ms, so that wall clock
// would be subtracted from the provider as if the guard had held every byte.
func TestExecutor_RunStreamSegment_ChargesASilentSpanItsOwnShare(t *testing.T) {
	clock := &testClock{at: time.UnixMilli(1_000_000)}
	runner, pols, inspectors := streamChainWithClock(t, clock,
		entrySpec{slug: "quiet", mode: policy.ModeEnforce, spend: 25 * time.Millisecond},
	)
	inspectors["quiet"].closedErr = errors.New("aggregate rejected")
	inspectors["quiet"].silentOnClose = true
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))

	for seq := 1; seq <= 2; seq++ {
		_, err := runner.RunStreamSegment(ctx, in, segment(seq, false))
		require.NoError(t, err)
	}
	_, err := runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 2, Closing: true})
	require.NoError(t, err)
	publish()

	spans := rt.Spans()
	require.Len(t, spans, 1)
	assert.Equal(t, 50*time.Millisecond, spans[0].Latency(),
		"the two blocks it did inspect, not the span's wall clock")
	assert.NotEmpty(t, spans[0].Error(), "the failure is still recorded")
}

// RUN-1745 F5: a per-response instrument belongs to its plugin, so one entry
// per plugin records it. Two policies of one plugin must not count the response
// twice, and the one that cut speaks for the plugin.
func TestExecutor_RunStreamSegment_OneReporterPerPlugin(t *testing.T) {
	guard := newStreamPlugin("guard", &SegmentVerdict{Block: true, Type: "jailbreak"})
	other := newStreamPlugin("other", nil)
	exec := NewExecutor(newRegistry(t, guard, other), nil)
	pols := policies(t,
		polSpec{slug: "other", enabled: true, priority: 5, stages: []policy.Stage{policy.StagePreResponse}},
		polSpec{slug: "guard", enabled: true, priority: 10, stages: []policy.Stage{policy.StagePreResponse}},
		polSpec{slug: "guard", enabled: true, priority: 20, stages: []policy.Stage{policy.StagePreResponse}},
	)
	for _, pol := range pols {
		pol.Settings = map[string]any{"enabled": true}
	}
	pols[1].Mode = policy.ModeObserve
	pols[2].Mode = policy.ModeEnforce
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
	defer publish()
	out, err := exec.(*executor).RunStreamSegment(ctx, in, segment(1, false))
	require.NoError(t, err)
	require.True(t, out.Block)
	_, err = exec.(*executor).RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 1, Closing: true, Report: chainReport()})
	require.NoError(t, err)

	reports := map[string]bool{}
	for i, seg := range guard.seen {
		if seg.Closing {
			reports[guard.inputs[i].Config.ID] = seg.ReportsStream
		}
	}
	require.Len(t, reports, 2)
	assert.False(t, reports[pols[1].ID.String()], "the observing policy of the same plugin does not record again")
	assert.True(t, reports[pols[2].ID.String()], "the policy that cut records for its plugin")
	require.True(t, lastSeen(t, other).Closing)
	assert.True(t, lastSeen(t, other).ReportsStream, "another plugin still records its own")
}

// FailedEvals is per entry: the guard's degraded_reason is one value for the
// chain and is copied to every entry, which labelled a policy with a good key
// as failed too.
func TestExecutor_RunStreamSegment_FailedEvalsAreCountedPerEntry(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		t.Run(string(mode), func(t *testing.T) {
			exec, pols, inspectors := streamChain(t,
				entrySpec{slug: "a_good", mode: mode},
				entrySpec{slug: "b_bad", mode: mode},
			)
			runner, ok := exec.(*executor)
			require.True(t, ok)
			inspectors["b_bad"].err = errors.New("guard unreachable")
			in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

			rt := trace.New("t", trace.Metadata{})
			ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
			defer publish()
			for seq := 1; seq <= 2; seq++ {
				_, _ = runner.RunStreamSegment(ctx, in, segment(seq, false))
			}
			_, err := runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 2, Closing: true})
			require.NoError(t, err)

			assert.Equal(t, 0, lastSeen(t, inspectors["a_good"]).Report.FailedEvals)
			assert.Equal(t, 2, lastSeen(t, inspectors["b_bad"]).Report.FailedEvals)
		})
	}
}

func TestExecutor_RunStreamSegment_CancellationIsNotAFailedEval(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		t.Run(string(mode), func(t *testing.T) {
			exec, pols, inspectors := streamChain(t, entrySpec{slug: "guard", mode: mode})
			runner, ok := exec.(*executor)
			require.True(t, ok)
			inspectors["guard"].err = context.Canceled
			in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

			rt := trace.New("t", trace.Metadata{})
			ctx, cancel := context.WithCancel(trace.NewContext(context.Background(), rt))
			ctx, publish := NewStreamSpanContext(ctx)
			defer publish()
			cancel()
			_, _ = runner.RunStreamSegment(ctx, in, segment(1, false))
			_, _ = runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 1, Closing: true})

			assert.Equal(t, 0, lastSeen(t, inspectors["guard"]).Report.FailedEvals)
			for _, span := range rt.Spans() {
				assert.NotEqual(t, DecisionFailedOpen, span.Plugin.Decision)
			}
		})
	}
}

func withOnError(pols []*policy.Policy, slug, onError string) {
	for _, pol := range pols {
		if pol.Slug == slug {
			pol.Settings["on_error"] = onError
		}
	}
}

// streaming.on_error is resolved per entry: an enforcing entry that asked for
// fail_open is handled like an observe one, so it does not cost the entries
// behind it the block, and the stream's one on_error is never applied to it.
func TestExecutor_RunStreamSegment_FailOpenEntryErrorContinuesTheChain(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "a_flaky", mode: policy.ModeEnforce},
		entrySpec{slug: "b_after", mode: policy.ModeEnforce},
	)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	withOnError(pols, "a_flaky", "fail_open")
	inspectors["a_flaky"].err = errors.New("provider down")
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
	out, err := runner.RunStreamSegment(ctx, in, segment(1, true))
	require.NoError(t, err, "a fail_open entry must not hand its error to the guard")
	require.NotNil(t, out)
	assert.Len(t, inspectors["b_after"].seen, 1, "the entry behind it still inspects the final block")
	_, err = runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 1, Closing: true})
	require.NoError(t, err)
	publish()

	assert.Equal(t, 1, lastSeen(t, inspectors["a_flaky"]).Report.FailedEvals)
	assert.Equal(t, 0, lastSeen(t, inspectors["b_after"]).Report.FailedEvals)
	for _, span := range rt.Spans() {
		if span.Name == "a_flaky" {
			assert.Equal(t, DecisionFailedOpen, span.Plugin.Decision)
		}
	}
}

func TestExecutor_RunStreamSegment_FailClosedEntryErrorStillGoesToTheGuard(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "a_strict", mode: policy.ModeEnforce},
		entrySpec{slug: "b_after", mode: policy.ModeEnforce},
	)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	withOnError(pols, "a_strict", "fail_closed")
	inspectors["a_strict"].err = errors.New("provider down")
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	_, err := runner.RunStreamSegment(context.Background(), in, segment(1, false))

	require.Error(t, err)
	assert.Empty(t, inspectors["b_after"].seen, "the guard resolves it; the chain stops")
}

func TestExecutor_RunStreamSegment_FailOpenCancellationIsNotCounted(t *testing.T) {
	exec, pols, inspectors := streamChain(t, entrySpec{slug: "guard", mode: policy.ModeEnforce})
	runner, ok := exec.(*executor)
	require.True(t, ok)
	withOnError(pols, "guard", "fail_open")
	inspectors["guard"].err = context.Canceled
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, cancel := context.WithCancel(trace.NewContext(context.Background(), rt))
	ctx, publish := NewStreamSpanContext(ctx)
	defer publish()
	cancel()
	_, _ = runner.RunStreamSegment(ctx, in, segment(1, false))
	_, _ = runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 1, Closing: true})

	assert.Equal(t, 0, lastSeen(t, inspectors["guard"]).Report.FailedEvals)
	for _, span := range rt.Spans() {
		assert.NotEqual(t, DecisionFailedOpen, span.Plugin.Decision)
	}
}

// The cut a fail_closed failure causes is the failing entry's, not the masker's
// that sorted before it.
func TestExecutor_RunStreamSegment_FailClosedCutIsAttributedToTheStrictEntry(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "a_masker", mode: policy.ModeEnforce, verdict: &SegmentVerdict{HasTransform: true, Transformed: "masked"}},
		entrySpec{slug: "b_strict", mode: policy.ModeEnforce},
	)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	withOnError(pols, "b_strict", "fail_closed")
	inspectors["b_strict"].err = errors.New("provider down")
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
	defer publish()
	_, err := runner.RunStreamSegment(ctx, in, segment(1, false))
	require.Error(t, err)
	_, err = runner.RunStreamSegment(ctx, in, StreamSegment{
		StreamID: "stream-1", Seq: 1, Closing: true,
		Report: StreamReport{Evals: 1, CutAtEval: 1, CutOnFailure: true},
	})
	require.NoError(t, err)

	assert.Equal(t, 1, lastSeen(t, inspectors["b_strict"]).Report.CutAtEval, "the failing entry authored the cut")
	assert.Zero(t, lastSeen(t, inspectors["a_masker"]).Report.CutAtEval, "the masker did not")
}

// A masker, then a fail_open entry that fails, then a reader: the reader judges
// what is released, so it sees the masked text.
func TestExecutor_RunStreamSegment_MaskSurvivesAFailOpenEntryBehindIt(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "a_masker", mode: policy.ModeEnforce, verdict: &SegmentVerdict{HasTransform: true, Transformed: "masked"}},
		entrySpec{slug: "b_flaky", mode: policy.ModeEnforce},
		entrySpec{slug: "c_reader", mode: policy.ModeEnforce},
	)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	withOnError(pols, "b_flaky", "fail_open")
	inspectors["b_flaky"].err = errors.New("provider down")
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	out, err := runner.RunStreamSegment(context.Background(), in, segment(1, false))

	require.NoError(t, err)
	require.Len(t, inspectors["c_reader"].seen, 1)
	assert.Equal(t, "masked", inspectors["c_reader"].seen[0].Accumulated)
	assert.True(t, out.HasTransform, "the mask still reaches the guard")
	assert.Equal(t, "masked", out.Transformed)
	assert.Equal(t, 1, out.FailedEntries)
}

func TestExecutor_RunStreamSegment_UninspectedFinalPreservesTheMaskAndContinues(t *testing.T) {
	t.Parallel()

	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "masker", mode: policy.ModeEnforce, verdict: &SegmentVerdict{HasTransform: true, Transformed: "masked"}},
		entrySpec{slug: "unavailable", mode: policy.ModeEnforce, verdict: &SegmentVerdict{Uninspected: true}},
		entrySpec{slug: "reader", mode: policy.ModeEnforce},
	)
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}
	out, err := runSegment(t, exec, in, segment(1, true))
	require.NoError(t, err)
	require.NotNil(t, out)
	assert.Equal(t, 1, out.FailedEntries)
	assert.False(t, out.Block)
	assert.True(t, out.HasTransform)
	assert.Equal(t, "masked", out.Transformed)
	require.Len(t, inspectors["reader"].seen, 1)
	assert.Equal(t, "masked", inspectors["reader"].seen[0].Accumulated)
}

// An entry that failed three blocks in a row is not called again, and one that
// returns in between starts over.
func TestExecutor_RunStreamSegment_EntryIsRetiredAfterThreeFailuresInARow(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "a_flaky", mode: policy.ModeEnforce},
		entrySpec{slug: "b_ok", mode: policy.ModeEnforce},
	)
	runner, ok := exec.(*executor)
	require.True(t, ok)
	withOnError(pols, "a_flaky", "fail_open")
	inspectors["a_flaky"].err = errors.New("provider down")
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}
	rt := trace.New("t", trace.Metadata{})
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), rt))
	defer publish()

	for seq := 1; seq <= 6; seq++ {
		_, err := runner.RunStreamSegment(ctx, in, segment(seq, false))
		require.NoError(t, err)
	}
	_, err := runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 6, Closing: true})
	require.NoError(t, err)

	assert.Len(t, inspectors["a_flaky"].seen, 3+1, "three blocks, then only the closing segment")
	assert.Len(t, inspectors["b_ok"].seen, 6+1, "the healthy entry sees every block")
	assert.Equal(t, StreamFallbackEntryRetired, lastSeen(t, inspectors["a_flaky"]).Report.FallbackReason)
	assert.Empty(t, lastSeen(t, inspectors["b_ok"]).Report.FallbackReason)
}

func TestExecutor_RunStreamSegment_ASuccessEndsTheFailureStreak(t *testing.T) {
	exec, pols, inspectors := streamChain(t, entrySpec{slug: "a_flaky", mode: policy.ModeObserve})
	runner, ok := exec.(*executor)
	require.True(t, ok)
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), trace.New("t", trace.Metadata{})))
	defer publish()

	for seq, failing := range []bool{true, true, false, true, true, false, true, true} {
		inspectors["a_flaky"].err = nil
		if failing {
			inspectors["a_flaky"].err = errors.New("provider down")
		}
		_, err := runner.RunStreamSegment(ctx, in, segment(seq+1, false))
		require.NoError(t, err)
	}

	assert.Len(t, inspectors["a_flaky"].seen, 8, "never three in a row, so never retired")
}

// Retirement is for absorbed failures only. An entry whose errors go back to the
// guard (here: no on_error stated, with the guard resolving fail_open) is the
// guard's to resolve, so the executor never marks it retired or stops calling it.
func TestExecutor_RunStreamSegment_HandedBackFailuresAreNeverRetiredByTheExecutor(t *testing.T) {
	exec, pols, inspectors := streamChain(t, entrySpec{slug: "a_silent", mode: policy.ModeEnforce})
	runner, ok := exec.(*executor)
	require.True(t, ok)
	inspectors["a_silent"].err = errors.New("provider down")
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}
	ctx, publish := NewStreamSpanContext(trace.NewContext(context.Background(), trace.New("t", trace.Metadata{})))
	defer publish()

	for seq := 1; seq <= 5; seq++ {
		_, err := runner.RunStreamSegment(ctx, in, segment(seq, false))
		require.Error(t, err, "the error goes back to the guard")
	}
	_, err := runner.RunStreamSegment(ctx, in, StreamSegment{StreamID: "stream-1", Seq: 5, Closing: true})
	require.NoError(t, err)

	assert.Len(t, inspectors["a_silent"].seen, 5+1, "called on every block, then the closing segment")
	report := lastSeen(t, inspectors["a_silent"]).Report
	assert.Equal(t, 5, report.FailedEvals, "still counted as failed evals")
	assert.NotEqual(t, StreamFallbackEntryRetired, report.FallbackReason)
}

// ENG-1738: the guard's Truncated flag cannot see an entry's own window, which
// narrows a copy of the segment. The outcome must say so, or post_response
// skips an audit for an entry that never read the whole response.
func TestExecutor_RunStreamSegment_CountsEntriesHandedOnlyATail(t *testing.T) {
	exec, pols, inspectors := streamChain(t,
		entrySpec{slug: "a_full", mode: policy.ModeEnforce},
		entrySpec{slug: "b_small_window", mode: policy.ModeEnforce},
	)
	for _, pol := range pols {
		if pol.Slug == "b_small_window" {
			pol.Settings["max_accumulated_bytes"] = 5
		}
	}
	in := StageInput{Stage: policy.StagePreResponse, Policies: pols, Response: &infracontext.ResponseContext{}}

	out, err := runSegment(t, exec, in, segment(1, true))

	require.NoError(t, err)
	assert.Equal(t, "head tail", inspectors["a_full"].seen[0].Accumulated)
	assert.Equal(t, " tail", inspectors["b_small_window"].seen[0].Accumulated)
	assert.Equal(t, 1, out.WindowedEntries)
	assert.Zero(t, out.FailedEntries)
}
