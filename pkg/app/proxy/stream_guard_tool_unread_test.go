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

package proxy

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// toolFailRunner gives no verdict on the first segments that carry tool input.
type toolFailRunner struct {
	failures int
	needle   string
	segments []appplugins.StreamSegment
}

func (r *toolFailRunner) RunStreamSegment(
	_ context.Context,
	_ appplugins.StageInput,
	seg appplugins.StreamSegment,
) (*appplugins.SegmentOutcome, error) {
	if seg.Closing {
		return &appplugins.SegmentOutcome{}, nil
	}
	r.segments = append(r.segments, seg)
	carries := len(seg.ToolCalls) > 0 || r.needle != "" && strings.Contains(seg.Accumulated, r.needle)
	if carries && r.failures > 0 {
		r.failures--
		return &appplugins.SegmentOutcome{FailedEntries: 1}, nil
	}
	return &appplugins.SegmentOutcome{}, nil
}

func (r *toolFailRunner) sawText(needle string) bool {
	for _, seg := range r.segments {
		if strings.Contains(seg.Accumulated, needle) {
			return true
		}
	}
	return false
}

func TestObservedToolCallOverTheCapIsReleased(t *testing.T) {
	t.Parallel()
	args := `{"file":"` + strings.Repeat("a", 12<<10) + `"}`
	g := chatToolGuard(&toolGuardStub{}, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1 << 20, maxAccumBytes: 4 << 10,
		onError: streamFailOpen, holdChatTools: true, observeTools: true,
	})
	run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, args)...), nil)

	requireReleased(t, g, run)
	assert.Equal(t, degradeAccumulationCap, g.degradedReason)
}

// A released call is not sent again, so a call no entry gave a verdict on must
// leave the full-text audit of post_response on.
func TestFinalBlockDoesNotSpeakForAToolCallWithoutAVerdict(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		failures  int
		inspected bool
	}{
		"verdict":    {failures: 0, inspected: true},
		"no verdict": {failures: 1, inspected: false},
	} {
		t.Run("chat/"+name, func(t *testing.T) {
			t.Parallel()
			g := chatToolGuard(&toolFailRunner{failures: tc.failures}, adapter.FormatOpenAI, streamGuardConfig{
				headChars: 5, minChars: 1, onError: streamFailOpen, holdChatTools: true,
			})
			run := runChatToolGuard(t, g, callThenText(t, [2]string{`{"k":"v"}`, "ok."}, [2]string{`{"k":"w"}`, "done."}), nil)

			requireReleased(t, g, run)
			assert.Equal(t, tc.inspected, g.wasFinalInspected())
		})
		t.Run("native/"+name, func(t *testing.T) {
			t.Parallel()
			frames := append([][]byte{deltaFrame(t, "Sending it")}, converseToolFrames(t, 1, `{"k":"CALL-INPUT"}`)...)
			frames = append(frames, deltaFrame(t, "done"), testEventFrame(t, "messageStop", `{"stopReason":"end_turn"}`))
			cfg := toolBlocks
			cfg.holdNativeTools = true
			g, _ := loggedGuard(&toolFailRunner{failures: tc.failures, needle: "CALL-INPUT"}, cfg)
			got, pe := runNativeGuard(t, g, frames)

			require.Nil(t, pe)
			assert.Equal(t, frames, got)
			assert.Equal(t, tc.inspected, g.wasFinalInspected())
		})
	}
}

// A native call is read as a text of its own, so neither the text beside it nor
// the escapes its input arrives with count against it.
func TestNativeCallThatFitsOnItsOwnIsNotCut(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ text, input, seen string }{
		"beside text":   {strings.Repeat("t", 1500), `{"p":"CALL` + strings.Repeat("a", 7<<10) + `"}`, "CALLaaa"},
		"escaped input": {"ok", `{"p":"CALL` + strings.Repeat(`\u00e1`, 2000) + `"}`, "CALLá"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			frames := append([][]byte{deltaFrame(t, "Sending it"), deltaFrame(t, tc.text)}, converseToolFrames(t, 1, tc.input)...)
			frames = append(frames, testEventFrame(t, "messageStop", `{"stopReason":"tool_use"}`))
			cfg := toolBlocks
			cfg.minChars, cfg.maxAccumBytes, cfg.holdNativeTools = 2048, 8<<10, true
			runner := &toolFailRunner{}
			g, _ := loggedGuard(runner, cfg)
			got, pe := runNativeGuard(t, g, frames)

			require.Nil(t, pe)
			assert.False(t, g.wasCut())
			assert.Equal(t, frames, got)
			assert.True(t, runner.sawText(tc.seen), "the call was read")
		})
	}
}

// Reading a native input undoes its escapes, which can also make it longer than
// the cap its raw bytes fit.
func TestNativeCallWhoseReadFormOutgrowsTheCapIsCut(t *testing.T) {
	t.Parallel()
	input := `{"s":"SECRET-MARKER","p":"` + strings.Repeat("\u2028", 2000) + `"}`
	require.Less(t, len(input), 8<<10)
	frames := append([][]byte{deltaFrame(t, "Sending it")}, converseToolFrames(t, 1, input)...)
	frames = append(frames, testEventFrame(t, "messageStop", `{"stopReason":"tool_use"}`))
	cfg := toolBlocks
	cfg.maxAccumBytes, cfg.holdNativeTools = 8<<10, true
	g, _ := loggedGuard(&toolFailRunner{}, cfg)
	got, pe := runNativeGuard(t, g, frames)

	require.Nil(t, pe)
	assert.True(t, g.wasCut())
	assert.NotContains(t, releasedText(t, got), "SECRET-MARKER")
}

// A text frame inside a native call keeps it from being read on its own. Once
// released it no longer counts against the calls after it.
func TestReleasedNativeCallsDoNotCountTowardTheBudget(t *testing.T) {
	t.Parallel()
	frames := [][]byte{deltaFrame(t, "Sending it")}
	for i := 1; i <= 3; i++ {
		call := converseToolFrames(t, i, `{"p":"`, strings.Repeat("a", 3<<10)+`"}`)
		frames = append(frames, call[0], call[1], deltaFrame(t, "x"))
		frames = append(frames, call[2:]...)
		frames = append(frames, deltaFrame(t, "and next"))
	}
	frames = append(frames, testEventFrame(t, "messageStop", `{"stopReason":"tool_use"}`))
	cfg := toolBlocks
	cfg.maxAccumBytes, cfg.holdNativeTools = 8<<10, true
	runner := &toolFailRunner{}
	g, _ := loggedGuard(runner, cfg)
	got, pe := runNativeGuard(t, g, frames)

	require.Nil(t, pe)
	assert.False(t, g.wasCut())
	assert.Equal(t, frames, got)
	carried := map[string]bool{}
	for _, seg := range runner.segments {
		assert.LessOrEqual(t, len(seg.ToolCalls), 1, "a released call is not sent again")
		for _, tc := range seg.ToolCalls {
			carried[tc.Arguments] = true
		}
	}
	assert.NotEmpty(t, carried, "the calls still reach the chain")
}

func TestToolCallRefusedAtTheHeadIsReportedAsACut(t *testing.T) {
	t.Parallel()
	g := chatToolGuard(&toolGuardStub{}, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 400, maxAccumBytes: 4 << 10, onError: streamFailOpen, holdChatTools: true,
	})
	args := `{"file":"` + strings.Repeat("a", 12<<10) + `"}`
	run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, args)...), nil)

	require.NotNil(t, run.pe)
	report := g.report()
	assert.Zero(t, report.Evals)
	assert.Equal(t, 1, report.CutAtEval)
	assert.Zero(t, report.CutOffsetChars)
}

// The engine closes its record of the response on the final segment, so a
// client that leaves after the only call was released is still owed one.
func TestDisconnectAfterAReleasedToolCallStillOwesTheFinalSegment(t *testing.T) {
	t.Parallel()
	g := chatToolGuard(&toolGuardStub{}, adapter.FormatOpenAI, streamGuardConfig{holdChatTools: true})
	ev := &streamEvent{toolCalls: []adapter.StreamToolCallDelta{{Index: 0, ID: "c", ArgumentsDelta: "{}"}}}
	g.produced = []*streamEvent{ev}
	g.tools.merge(ev.toolCalls)
	g.releasedIdx, g.clearedIdx = 1, 1
	g.fallbackReason = fallbackClientDisconnected

	seg, owed := g.abortFinal()

	assert.True(t, owed)
	assert.True(t, seg.Final)
}
