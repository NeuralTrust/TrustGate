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
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func (g *segmentGuard) answerStatus(status int) {
	g.mu.Lock()
	g.status = status
	g.mu.Unlock()
}

func reportAnswer() GuardResponse {
	pii := piiFinding()
	pii.Outcome.Action = statusReport
	return GuardResponse{Status: statusReport, Findings: []GuardFinding{pii}}
}

func reportOf(signal string, confidence float64) streamBlock {
	resp := reportAnswer()
	resp.Findings[0].Signal.Type = signal
	resp.Findings[0].Signal.Confidence = confidence
	return streamBlock{resp: resp}
}

func blockAnswer() GuardResponse {
	return GuardResponse{Status: statusBlock, Findings: []GuardFinding{injectionFinding()}}
}

func maskAnswer() GuardResponse {
	mask := piiFinding()
	mask.Signal.Type = "secret"
	return GuardResponse{
		Status:             statusTransform,
		TransformedPayload: map[string]any{transformedInputKey: "[MASKED]"},
		Findings:           []GuardFinding{mask},
	}
}

type streamBlock struct {
	resp GuardResponse
	// httpStatus, when set, is a TrustGuard failure instead of resp.
	httpStatus int
}

// runStream drives the blocks through the real executor, which is what decides
// who authored a cut and how many blocks a policy masked, and returns the span
// the stream left.
//
// clientLeft closes it as a client that left before the last block does: that
// block is still inspected, but whatever it decides cuts nothing.
func runStream(t *testing.T, mode policy.Mode, settings map[string]any, blocks []streamBlock, clientLeft bool) trace.PluginAttrs {
	t.Helper()
	g := &segmentGuard{}
	p := newTestPlugin(t, adapter.NewRegistry(), newSegmentServer(t, g).URL)
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(p))
	runner, ok := appplugins.NewExecutor(reg, nil).(interface {
		RunStreamSegment(context.Context, appplugins.StageInput, appplugins.StreamSegment) (*appplugins.SegmentOutcome, error)
	})
	require.True(t, ok)
	in := appplugins.StageInput{
		Stage: policy.StagePreResponse,
		Policies: []*policy.Policy{{
			ID: ids.New[ids.PolicyKind](), Name: PluginName, Slug: PluginName, Enabled: true,
			Stages: []policy.Stage{policy.StagePreResponse}, Mode: mode, Settings: settings,
		}},
		Request:  segmentRequest(),
		Response: &infracontext.ResponseContext{},
	}
	rt := trace.New(testStreamTraceID, trace.Metadata{})
	ctx, publish := appplugins.NewStreamSpanContext(trace.NewContext(context.Background(), rt))

	report := appplugins.StreamReport{FinalPass: true}
	var findings []appplugins.StreamFinding
	for i, block := range blocks {
		g.answer(block.resp)
		g.answerStatus(block.httpStatus)
		seq := i + 1
		outcome, err := runner.RunStreamSegment(ctx, in, appplugins.StreamSegment{
			StreamID: "s-1", Seq: seq, Final: seq == len(blocks), Accumulated: dedupeAccumulated(seq),
		})
		require.NoError(t, err)
		require.NotNil(t, outcome)
		report.Evals, report.GuardCalls = seq, seq
		for _, finding := range outcome.Fingerprints {
			if !slices.Contains(findings, finding) {
				findings = append(findings, finding)
			}
		}
		if outcome.Block && !clientLeft {
			require.Equal(t, len(blocks), seq, "the stream was cut before its last block")
			report.CutAtEval, report.FinalPass = seq, false
		}
	}
	_, err := runner.RunStreamSegment(ctx, in, appplugins.StreamSegment{
		StreamID: "s-1", Seq: len(blocks), Closing: true, Report: report, Findings: findings,
	})
	require.NoError(t, err)
	publish()

	left := 0
	p.streamBlocks.Range(func(any, any) bool { left++; return true })
	assert.Zero(t, left, "the closing segment must leave nothing behind for the stream")
	for _, span := range rt.Spans() {
		if span.Name == PluginName {
			attrs := span.PluginAttrsCopy()
			assert.True(t, attrs.Streamed)
			return attrs
		}
	}
	t.Fatal("the stream left no span")
	return trace.PluginAttrs{}
}

func TestStreamDecisionIsTheStrongestActionOfTheStream(t *testing.T) {
	t.Parallel()

	clean := streamBlock{resp: GuardResponse{Status: statusAllow}}
	reported := streamBlock{resp: reportAnswer()}
	masked := streamBlock{resp: maskAnswer()}
	asked := streamBlock{resp: reportAnswer()}
	asked.resp.Status, asked.resp.Findings[0].Outcome.Action = statusAsk, statusAsk
	askedMasked := streamBlock{resp: maskAnswer()}
	askedMasked.resp.Status = statusAsk
	blocked := streamBlock{resp: blockAnswer()}
	failed := streamBlock{httpStatus: http.StatusServiceUnavailable}
	limited := streamBlock{httpStatus: http.StatusTooManyRequests}
	unappliable := streamBlock{resp: maskAnswer()}
	unappliable.resp.TransformedPayload = nil
	tooLarge := streamBlock{httpStatus: http.StatusRequestEntityTooLarge}
	surerReport := streamBlock{resp: blockAnswer()}
	surerReport.resp.Findings = append(reportOf("runaway_execution", 1).resp.Findings, surerReport.resp.Findings...)
	closed := streamingSettings(nil)
	closed["failure_mode"] = "closed"

	tests := []struct {
		name           string
		mode           policy.Mode
		settings       map[string]any
		blocks         []streamBlock
		wantDecision   string
		wantLabel      string
		wantFindings   int
		wantFailedOpen bool
		clientLeft     bool
	}{
		{name: "clean", mode: policy.ModeEnforce, blocks: []streamBlock{clean, clean}, wantDecision: "allowed"},
		{name: "a control in Monitor", mode: policy.ModeEnforce, blocks: []streamBlock{clean, reported, reported},
			wantDecision: "reported", wantLabel: "pii", wantFindings: 1},
		{name: "a control in Monitor whose finding is gone by the last block", mode: policy.ModeEnforce,
			blocks: []streamBlock{reported, clean}, wantDecision: "reported", wantLabel: "pii", wantFindings: 1},
		{name: "a control that asks", mode: policy.ModeEnforce, blocks: []streamBlock{clean, asked, clean},
			wantDecision: "reported", wantLabel: "pii", wantFindings: 1},
		{name: "a control that asks beside a mask", mode: policy.ModeEnforce, blocks: []streamBlock{clean, askedMasked},
			wantDecision: "transformed", wantLabel: "secret"},
		{name: "a block", mode: policy.ModeEnforce, blocks: []streamBlock{clean, blocked},
			wantDecision: "block", wantLabel: "prompt_injection"},
		{name: "Monitor, then a block", mode: policy.ModeEnforce, blocks: []streamBlock{reported, blocked},
			wantDecision: "block", wantLabel: "prompt_injection", wantFindings: 1},
		{name: "Monitor, then a mask", mode: policy.ModeEnforce, blocks: []streamBlock{reported, masked},
			wantDecision: "transformed", wantLabel: "secret", wantFindings: 1},
		{name: "a mask, then Monitor", mode: policy.ModeEnforce, blocks: []streamBlock{masked, reported},
			wantDecision: "transformed", wantLabel: "secret", wantFindings: 1},
		{name: "Monitor beside a block that went uninspected", mode: policy.ModeEnforce, blocks: []streamBlock{reported, failed},
			wantDecision: "reported", wantLabel: "pii", wantFindings: 1, wantFailedOpen: true},
		{name: "only a block that went uninspected", mode: policy.ModeEnforce, blocks: []streamBlock{clean, failed},
			wantDecision: "failed_open", wantFailedOpen: true},
		{name: "a closed policy that could not inspect", mode: policy.ModeEnforce, settings: closed,
			blocks: []streamBlock{clean, failed}, wantDecision: "failed_closed"},
		{name: "Monitor, then a closed policy that could not inspect", mode: policy.ModeEnforce, settings: closed,
			blocks: []streamBlock{reported, failed}, wantDecision: "failed_closed", wantFindings: 1},
		{name: "content TrustGuard refuses for its size", mode: policy.ModeEnforce,
			blocks: []streamBlock{clean, tooLarge}, wantDecision: "failed_closed"},
		{name: "an observing policy reports a block it does not make", mode: policy.ModeObserve,
			blocks: []streamBlock{clean, blocked, blocked}, wantDecision: "reported", wantLabel: "prompt_injection", wantFindings: 1},
		{name: "a surer control in Monitor does not name another's block", mode: policy.ModeObserve,
			blocks: []streamBlock{clean, surerReport}, wantDecision: "reported", wantLabel: "prompt_injection", wantFindings: 2},
		{name: "the most confident finding names the stream, when it comes last", mode: policy.ModeEnforce,
			blocks: []streamBlock{reportOf("pii", 0.2), reportOf("toxicity", 0.9)}, wantDecision: "reported", wantLabel: "toxicity", wantFindings: 2},
		{name: "the most confident finding names the stream, when it comes first", mode: policy.ModeEnforce,
			blocks: []streamBlock{reportOf("pii", 0.9), reportOf("toxicity", 0.2)}, wantDecision: "reported", wantLabel: "pii", wantFindings: 2},
		{name: "a mask that cannot be applied", mode: policy.ModeEnforce, blocks: []streamBlock{clean, unappliable},
			wantDecision: "block", wantLabel: "secret"},
		{name: "a plan limit", mode: policy.ModeEnforce, blocks: []streamBlock{clean, limited}, wantDecision: "block"},
		{name: "a plan limit after a mask that was applied", mode: policy.ModeEnforce, blocks: []streamBlock{masked, limited},
			wantDecision: "block"},
		{name: "a block answered after the client left", mode: policy.ModeEnforce, clientLeft: true,
			blocks: []streamBlock{clean, blocked}, wantDecision: "reported", wantLabel: "prompt_injection"},
		{name: "a mask that cannot be applied after the client left", mode: policy.ModeEnforce, clientLeft: true,
			blocks: []streamBlock{clean, unappliable}, wantDecision: "reported", wantLabel: "secret"},
		{name: "Monitor, then a block answered after the client left", mode: policy.ModeEnforce, clientLeft: true,
			blocks: []streamBlock{reported, blocked}, wantDecision: "reported", wantLabel: "prompt_injection", wantFindings: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			settings := tt.settings
			if settings == nil {
				settings = streamingSettings(nil)
			}
			attrs := runStream(t, tt.mode, settings, tt.blocks, tt.clientLeft)

			assert.Equal(t, tt.wantDecision, attrs.Decision)
			assert.Equal(t, tt.wantLabel, attrs.ScoreLabel)
			data, ok := attrs.Extras.(guardData)
			require.True(t, ok, "extras = %T, want guardData", attrs.Extras)
			assert.Equal(t, tt.wantFindings, data.FindingsCount)
			assert.Equal(t, tt.wantFailedOpen, data.FailedOpen)
			if tt.wantFailedOpen {
				assert.NotEmpty(t, data.FailureReason)
			}
		})
	}
}

// The same policy over the same answer must read the same whether or not the
// client asked for a stream.
func TestStreamedAndBufferedResponsesRecordTheSameDecision(t *testing.T) {
	t.Parallel()

	answers := map[string]GuardResponse{
		"allow":     {Status: statusAllow},
		"report":    reportAnswer(),
		"transform": maskAnswer(),
		"block":     blockAnswer(),
	}
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		for name, answer := range answers {
			t.Run(string(mode)+" "+name, func(t *testing.T) {
				t.Parallel()
				g := &segmentGuard{response: answer}
				p := newTestPlugin(t, adapter.NewRegistry(), newSegmentServer(t, g).URL)
				event, span := newEvent()
				_, err := p.Execute(segmentTraceContext(), execInputWithEvent(policy.StagePreResponse, mode,
					streamingSettings(nil), segmentRequest(),
					&infracontext.ResponseContext{StatusCode: http.StatusOK, Body: openAIResponseBody()}, event))
				if mode == policy.ModeEnforce && answer.Status == statusBlock {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				buffered := span.PluginAttrsCopy()

				streamed := runStream(t, mode, streamingSettings(nil), []streamBlock{{resp: answer}}, false)

				assert.Equal(t, buffered.Decision, streamed.Decision)
				assert.Equal(t, buffered.ScoreLabel, streamed.ScoreLabel)
				assert.Equal(t, buffered.Score, streamed.Score)
			})
		}
	}
}
