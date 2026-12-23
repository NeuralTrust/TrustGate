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

package trustguard

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func TestGuardFindingJSONRoundTrip(t *testing.T) {
	t.Parallel()

	raw := `{"source":{"kind":"gate","gate_name":"max_tokens","policy_id":"pol-1"},"signal":{"type":"gate_block"},"outcome":{"action":"block"},"evidence":{"matched":"true"}}`
	var f GuardFinding
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if f.Source == nil || f.Source.Kind != "gate" || f.Source.GateName != "max_tokens" || f.Source.PolicyID != "pol-1" {
		t.Fatalf("source = %+v", f.Source)
	}
	if f.Signal == nil || f.Signal.Type != "gate_block" {
		t.Fatalf("signal = %+v", f.Signal)
	}
	if f.Outcome == nil || f.Outcome.Action != "block" {
		t.Fatalf("outcome = %+v", f.Outcome)
	}
	if f.Evidence["matched"] != "true" {
		t.Fatalf("evidence = %+v", f.Evidence)
	}

	encoded, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var again GuardFinding
	if err := json.Unmarshal(encoded, &again); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if again.Source == nil || again.Source.GateName != "max_tokens" {
		t.Fatalf("round-trip source = %+v", again.Source)
	}
}

func TestGuardOutcomeDecision(t *testing.T) {
	t.Parallel()

	tests := []struct {
		status string
		mode   policy.Mode
		want   string
	}{
		{status: statusBlock, mode: policy.ModeEnforce, want: decisionBlocked},
		{status: statusBlock, mode: policy.ModeObserve, want: decisionReported},
		{status: statusBlock, mode: policy.ModeThrottle, want: decisionBlocked},
		// ask has nobody to prompt on a gateway, so it is enforced like a
		// block and, in observe mode, recorded like one.
		{status: statusAsk, mode: policy.ModeEnforce, want: decisionBlocked},
		{status: statusAsk, mode: policy.ModeObserve, want: decisionReported},
		{status: statusAsk, mode: policy.ModeThrottle, want: decisionBlocked},
		{status: statusReport, mode: policy.ModeEnforce, want: decisionReported},
		{status: statusReport, mode: policy.ModeObserve, want: decisionReported},
		{status: statusAllow, mode: policy.ModeEnforce, want: decisionAllowed},
		{status: statusAllow, mode: policy.ModeObserve, want: decisionAllowed},
		// No verdict expressed still passes.
		{status: "", mode: policy.ModeEnforce, want: decisionAllowed},
		{status: "", mode: policy.ModeObserve, want: decisionAllowed},
		// A Skip gate continues the request. Record it as allowed in every
		// mode, the same way the stream leg lets a skip through.
		{status: statusSkip, mode: policy.ModeEnforce, want: decisionAllowed},
		{status: statusSkip, mode: policy.ModeObserve, want: decisionAllowed},
		{status: statusSkip, mode: policy.ModeThrottle, want: decisionAllowed},
		// error used to hit the default, which forwards and records reported.
		{status: statusError, mode: policy.ModeEnforce, want: decisionReported},
		{status: statusError, mode: policy.ModeObserve, want: decisionReported},
		// transform is applied before this function. Asked directly, it keeps
		// the old default: recorded reported, not blocked.
		{status: statusTransform, mode: policy.ModeEnforce, want: decisionReported},
		{status: statusTransform, mode: policy.ModeObserve, want: decisionReported},
		// "allowed" is a decision, not a status. A mode that blocks fail-closes
		// it. Observe still only records it.
		{status: "allowed", mode: policy.ModeEnforce, want: decisionBlocked},
		{status: "allowed", mode: policy.ModeObserve, want: decisionReported},
		{status: "something-new", mode: policy.ModeEnforce, want: decisionBlocked},
		{status: "something-new", mode: policy.ModeObserve, want: decisionReported},
		{status: "something-new", mode: policy.ModeThrottle, want: decisionBlocked},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.status+"_"+string(tc.mode), func(t *testing.T) {
			t.Parallel()
			if got := guardOutcomeDecision(tc.status, tc.mode); got != tc.want {
				t.Fatalf("guardOutcomeDecision(%q, %q) = %q, want %q", tc.status, tc.mode, got, tc.want)
			}
		})
	}
}

func TestScoreLabelWorthy(t *testing.T) {
	t.Parallel()
	for _, d := range []string{decisionBlocked, decisionReported, decisionTransformed} {
		if !scoreLabelWorthy(d) {
			t.Fatalf("scoreLabelWorthy(%q) = false, want true", d)
		}
	}
	for _, d := range []string{decisionAllowed, decisionFailedOpen, ""} {
		if scoreLabelWorthy(d) {
			t.Fatalf("scoreLabelWorthy(%q) = true, want false", d)
		}
	}
}

func TestPrimaryFinding(t *testing.T) {
	t.Parallel()
	block := &GuardFindingOutcome{Action: "block"}
	report := &GuardFindingOutcome{Action: "report"}

	tests := []struct {
		name      string
		status    string
		findings  []GuardFinding
		wantLabel string
		wantScore float64
		wantOK    bool
	}{
		{name: "no findings", findings: nil, wantOK: false},
		{
			name:     "signal without type is ignored",
			findings: []GuardFinding{{Signal: &GuardFindingSignal{Confidence: 0.9}}},
			wantOK:   false,
		},
		{
			name: "prefers enforced over higher-confidence unenforced",
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "toxicity", Confidence: 0.95}},
				{Signal: &GuardFindingSignal{Type: "prompt_injection", Confidence: 0.6}, Outcome: block},
			},
			wantLabel: "prompt_injection",
			wantScore: 0.6,
			wantOK:    true,
		},
		{
			name: "highest confidence among enforced",
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "toxicity", Confidence: 0.7}, Outcome: block},
				{Signal: &GuardFindingSignal{Type: "prompt_injection", Confidence: 0.9}, Outcome: block},
			},
			wantLabel: "prompt_injection",
			wantScore: 0.9,
			wantOK:    true,
		},
		{
			name: "falls back to highest confidence signal",
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "toxicity", Confidence: 0.4}},
				{Signal: &GuardFindingSignal{Type: "pii", Confidence: 0.8}},
			},
			wantLabel: "pii",
			wantScore: 0.8,
			wantOK:    true,
		},
		{
			name:   "the action that is the status beats a surer report",
			status: statusBlock,
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "runaway_execution", Confidence: 1}, Outcome: report},
				{Signal: &GuardFindingSignal{Type: "jailbreak", Confidence: 0.93}, Outcome: block},
			},
			wantLabel: "jailbreak",
			wantScore: 0.93,
			wantOK:    true,
		},
		{
			name:   "a control that did not run explains its own refusal",
			status: statusBlock,
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "pii", Confidence: 0.9}, Outcome: report},
				{Signal: &GuardFindingSignal{Type: "guard_payload_too_large"}, Outcome: block, NotExecuted: true},
			},
			wantLabel: "guard_payload_too_large",
			wantOK:    true,
		},
		{
			name:   "a control that ran beats one that did not",
			status: statusBlock,
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "guard_failed_closed", Confidence: 1}, Outcome: block, NotExecuted: true},
				{Signal: &GuardFindingSignal{Type: "pii", Confidence: 0.5}, Outcome: block},
			},
			wantLabel: "pii",
			wantScore: 0.5,
			wantOK:    true,
		},
		{
			name:   "a plain signal beats a report of a control that did not run",
			status: statusTransform,
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "guard_failed_closed"}, Outcome: report, NotExecuted: true},
				{Signal: &GuardFindingSignal{Type: "toxicity", Confidence: 0.2}},
			},
			wantLabel: "toxicity",
			wantScore: 0.2,
			wantOK:    true,
		},
		{
			name:   "a control that failed open explains nothing",
			status: statusBlock,
			findings: []GuardFinding{
				{Signal: &GuardFindingSignal{Type: "guard_failed_open"}, NotExecuted: true},
			},
			wantOK: false,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			label, score, ok := primaryFinding(tc.findings, tc.status)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			if label != tc.wantLabel {
				t.Fatalf("label = %q, want %q", label, tc.wantLabel)
			}
			if score != tc.wantScore {
				t.Fatalf("score = %v, want %v", score, tc.wantScore)
			}
		})
	}
}

func TestRecordGuardOutcomeSetsScoreLabel(t *testing.T) {
	t.Parallel()
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)

	recordGuardOutcome(metrics.NewEventContext(span), guardData{
		Decision: decisionBlocked,
		Findings: []GuardFinding{
			{Signal: &GuardFindingSignal{Type: "prompt_injection", Confidence: 0.93}, Outcome: &GuardFindingOutcome{Action: "block"}},
		},
	})

	attrs := span.PluginAttrsCopy()
	if attrs.ScoreLabel != "prompt_injection" {
		t.Fatalf("ScoreLabel = %q, want prompt_injection", attrs.ScoreLabel)
	}
	if attrs.Score == nil || *attrs.Score != 0.93 {
		t.Fatalf("Score = %v, want 0.93", attrs.Score)
	}
}

func TestRecordGuardOutcomeLabelsTheControlThatDecided(t *testing.T) {
	t.Parallel()
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)

	recordGuardOutcome(metrics.NewEventContext(span), guardData{
		Status:   statusBlock,
		Decision: decisionBlocked,
		Findings: []GuardFinding{
			{Signal: &GuardFindingSignal{Type: "runaway_execution", Confidence: 1}, Outcome: &GuardFindingOutcome{Action: statusReport}},
			{Signal: &GuardFindingSignal{Type: "jailbreak", Confidence: 0.93}, Outcome: &GuardFindingOutcome{Action: statusBlock}},
		},
	})

	attrs := span.PluginAttrsCopy()
	if attrs.ScoreLabel != "jailbreak" {
		t.Fatalf("ScoreLabel = %q, want jailbreak", attrs.ScoreLabel)
	}
}

func TestRecordGuardOutcomeAllowedHasNoScoreLabel(t *testing.T) {
	t.Parallel()
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)

	recordGuardOutcome(metrics.NewEventContext(span), guardData{
		Decision: decisionAllowed,
		Findings: []GuardFinding{{Signal: &GuardFindingSignal{Type: "toxicity", Confidence: 0.9}}},
	})

	attrs := span.PluginAttrsCopy()
	if attrs.ScoreLabel != "" {
		t.Fatalf("ScoreLabel = %q, want empty", attrs.ScoreLabel)
	}
	if attrs.Score != nil {
		t.Fatalf("Score = %v, want nil", attrs.Score)
	}
}

// marshalKeys returns the top-level keys of v's JSON encoding, sorted.
func marshalKeys(t *testing.T, v any) []string {
	t.Helper()
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	keys := make([]string, 0, len(decoded))
	for k := range decoded {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func hasKey(keys []string, want string) bool {
	return slices.Contains(keys, want)
}

func TestGuardAttributesStreamOmittedWhenNil(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		attrs      GuardAttributes
		wantStream bool
	}{
		{
			name:       "nil stream is absent",
			attrs:      GuardAttributes{ContentType: "text", Model: GuardModel{Name: "gpt-4o", Provider: "openai"}},
			wantStream: false,
		},
		{
			name:       "zero-value stream is still present",
			attrs:      GuardAttributes{ContentType: "text", Stream: &GuardStream{}},
			wantStream: true,
		},
		{
			name:       "populated stream is present",
			attrs:      GuardAttributes{ContentType: "text", Stream: &GuardStream{ID: "trace-1:response", Seq: 3, Final: true}},
			wantStream: true,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			keys := marshalKeys(t, tc.attrs)
			if got := hasKey(keys, "stream"); got != tc.wantStream {
				t.Fatalf("stream present = %v, want %v (keys %v)", got, tc.wantStream, keys)
			}
			for _, always := range []string{"content_type", "model"} {
				if !hasKey(keys, always) {
					t.Fatalf("missing %q in %v", always, keys)
				}
			}
		})
	}
}

func TestGuardStreamJSONFieldNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		stream   GuardStream
		wantKeys []string
	}{
		{
			name:     "truncated omitted when false",
			stream:   GuardStream{ID: "trace-1:response", Seq: 0, Final: false},
			wantKeys: []string{"final", "id", "seq"},
		},
		{
			name:     "truncated omitted on the zero value",
			stream:   GuardStream{},
			wantKeys: []string{"final", "id", "seq"},
		},
		{
			name:     "truncated present when true",
			stream:   GuardStream{ID: "trace-1:response", Seq: 7, Final: true, Truncated: true},
			wantKeys: []string{"final", "id", "seq", "truncated"},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := marshalKeys(t, tc.stream); !slices.Equal(got, tc.wantKeys) {
				t.Fatalf("keys = %v, want %v", got, tc.wantKeys)
			}
		})
	}
}

func TestGuardStreamJSONValues(t *testing.T) {
	t.Parallel()

	encoded, err := json.Marshal(GuardAttributes{
		ContentType: "text",
		Model:       GuardModel{Name: "gpt-4o", Provider: "openai"},
		Stream:      &GuardStream{ID: "trace-1:response", Seq: 4, Final: true, Truncated: true},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	const want = `{"content_type":"text","model":{"name":"gpt-4o","provider":"openai"},"stream":{"id":"trace-1:response","seq":4,"final":true,"truncated":true}}`
	if string(encoded) != want {
		t.Fatalf("encoded = %s, want %s", encoded, want)
	}
}

func TestGuardDataStreamingBlock(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		data          guardData
		wantStreaming bool
	}{
		{
			name:          "buffered leg carries no streaming block",
			data:          guardData{Direction: "output", Decision: decisionAllowed},
			wantStreaming: false,
		},
		{
			name:          "streamed leg carries the aggregate",
			data:          guardData{Direction: "output", Streaming: &streamData{Enabled: true, StreamID: "trace-1:response"}},
			wantStreaming: true,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := hasKey(marshalKeys(t, tc.data), "streaming"); got != tc.wantStreaming {
				t.Fatalf("streaming present = %v, want %v", got, tc.wantStreaming)
			}
		})
	}
}

func TestStreamDataJSONFieldNames(t *testing.T) {
	t.Parallel()

	want := []string{
		"added_latency_ms",
		"cut_at_eval",
		"cut_offset_chars",
		"degraded_reason",
		"enabled",
		"evals_total",
		"fallback_reason",
		"final_pass",
		"guard_calls",
		"guard_latency_ms_max",
		"guard_latency_ms_total",
		"stream_id",
	}
	// The zero value is marshalled on purpose: every key must survive it, or
	// an absent key would be ambiguous with a leg that never reported.
	if got := marshalKeys(t, streamData{}); !slices.Equal(got, want) {
		t.Fatalf("keys = %v, want %v", got, want)
	}
}

func TestStreamOutcomeShape(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		report appplugins.StreamReport
		want   guardData
	}{
		{
			name: "a clean stream reports what it cost and nothing else",
			report: appplugins.StreamReport{
				Evals: 4, GuardCalls: 4, FinalPass: true,
				GuardLatency: 410 * time.Millisecond, GuardLatencyMax: 120 * time.Millisecond,
				AddedLatency: 95 * time.Millisecond,
			},
			want: guardData{
				Direction: directionOutput,
				Decision:  decisionAllowed,
				Streaming: &streamData{
					Enabled: true, StreamID: "trace-1:response",
					EvalsTotal: 4, GuardCalls: 4, FinalPass: true,
					GuardLatencyMsTotal: 410, GuardLatencyMsMax: 120, AddedLatencyMs: 95,
				},
			},
		},
		{
			name: "a cut names the eval that cut and what the client had already read",
			report: appplugins.StreamReport{
				Evals: 5, GuardCalls: 5, CutAtEval: 5, CutOffsetChars: 1840,
			},
			want: guardData{
				Direction: directionOutput,
				Decision:  decisionBlocked,
				Streaming: &streamData{
					Enabled: true, StreamID: "trace-1:response",
					EvalsTotal: 5, GuardCalls: 5, CutAtEval: 5, CutOffsetChars: 1840,
				},
			},
		},
		{
			// RUN-1745 F7: a masked stream used to read allowed.
			name:   "a stream this entry masked reads transformed",
			report: appplugins.StreamReport{Evals: 4, GuardCalls: 4, FinalPass: true, MaskedEvals: 2},
			want: guardData{
				Direction: directionOutput,
				Decision:  decisionTransformed,
				Streaming: &streamData{
					Enabled: true, StreamID: "trace-1:response",
					EvalsTotal: 4, GuardCalls: 4, FinalPass: true,
				},
			},
		},
		{
			name: "a degraded stream is degraded on the event, not only inside the aggregate",
			report: appplugins.StreamReport{
				Evals: 3, GuardCalls: 2, FinalPass: true,
				DegradedReason: degradedReasonGuardTimeout,
			},
			want: guardData{
				Direction: directionOutput,
				Decision:  decisionAllowed,
				Degraded:  true, DegradedReason: degradedReasonGuardTimeout,
				Streaming: &streamData{
					Enabled: true, StreamID: "trace-1:response",
					EvalsTotal: 3, GuardCalls: 2, FinalPass: true,
					DegradedReason: degradedReasonGuardTimeout,
				},
			},
		},
		{
			name: "a retired loop carries the fallback that retired it",
			report: appplugins.StreamReport{
				Evals: 3, GuardCalls: 0, FinalPass: true,
				DegradedReason: degradedReasonGuardTimeout,
				FallbackReason: fallbackReasonSegmentationUnavail,
			},
			want: guardData{
				Direction: directionOutput,
				Decision:  decisionAllowed,
				Degraded:  true, DegradedReason: degradedReasonGuardTimeout,
				Streaming: &streamData{
					Enabled: true, StreamID: "trace-1:response",
					EvalsTotal: 3, FinalPass: true,
					DegradedReason: degradedReasonGuardTimeout,
					FallbackReason: fallbackReasonSegmentationUnavail,
				},
			},
		},
		{
			name:   "no block ever closed is a skip, never a clean pass",
			report: appplugins.StreamReport{},
			want: guardData{
				Direction: directionOutput,
				Decision:  decisionAllowed,
				Skipped:   true, SkipReason: skipReasonProviderNotStreaming,
				Streaming: &streamData{Enabled: true, StreamID: "trace-1:response"},
			},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := streamOutcome("trace-1:response", tc.report, nil)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("streamOutcome =\n%+v\nwant\n%+v", got, tc.want)
			}
		})
	}
}

func TestStreamOutcomeLabel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		report appplugins.StreamReport
		want   string
	}{
		{
			name: "a cut outranks every reason that led to it",
			report: appplugins.StreamReport{
				Evals: 3, CutAtEval: 3,
				DegradedReason: degradedReasonAccumulationCap,
				FallbackReason: fallbackReasonClientDisconnected,
			},
			want: streamOutcomeBlocked,
		},
		{
			name:   "a retired loop outranks the degrade that retired it",
			report: appplugins.StreamReport{Evals: 3, DegradedReason: degradedReasonGuardTimeout, FallbackReason: fallbackReasonSegmentationUnavail},
			want:   streamOutcomeFallback,
		},
		{
			name:   "a client that left is a fallback",
			report: appplugins.StreamReport{Evals: 2, FallbackReason: fallbackReasonClientDisconnected},
			want:   streamOutcomeFallback,
		},
		{
			name:   "the accumulation cap is a degrade",
			report: appplugins.StreamReport{Evals: 9, DegradedReason: degradedReasonAccumulationCap},
			want:   streamOutcomeDegraded,
		},
		{
			name:   "zero evals is a skip",
			report: appplugins.StreamReport{},
			want:   streamOutcomeSkipped,
		},
		{
			name:   "inspected throughout",
			report: appplugins.StreamReport{Evals: 4, GuardCalls: 4, FinalPass: true},
			want:   streamOutcomeAllowed,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := streamOutcomeLabel(tc.report); got != tc.want {
				t.Fatalf("streamOutcomeLabel = %q, want %q", got, tc.want)
			}
		})
	}
}

// The aggregate has to be written once and last. SetExtras takes ownership of
// what it is handed and replaces whatever was there, so a per-block write keeps
// only the final block's account of a response that took several — this asserts
// the overwrite directly, so the single-write rule has a reason on the record
// and not only a comment.
func TestSpanExtrasKeepOnlyTheLastWrite(t *testing.T) {
	t.Parallel()
	rt := trace.New("t", trace.Metadata{})
	span := rt.StartSpan(trace.SpanPlugin, PluginName)
	event := metrics.NewEventContext(span)

	setExtras(event, streamOutcome("trace-1:response", appplugins.StreamReport{Evals: 1, GuardCalls: 1}, nil))
	setExtras(event, streamOutcome("trace-1:response", appplugins.StreamReport{Evals: 2, GuardCalls: 2}, nil))

	data, ok := span.PluginAttrsCopy().Extras.(guardData)
	if !ok {
		t.Fatalf("Extras = %T, want guardData", span.PluginAttrsCopy().Extras)
	}
	if data.Streaming.EvalsTotal != 2 {
		t.Fatalf("evals_total = %d, want 2: the second write replaced the first rather than merging with it",
			data.Streaming.EvalsTotal)
	}
}
