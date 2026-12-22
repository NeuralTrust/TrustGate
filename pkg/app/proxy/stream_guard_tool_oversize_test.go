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
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// A tool call larger than the inspection budget is cut, wherever the secret
// sits, instead of being released after only its tail was read.
func TestChatToolCallOverBudgetIsCutWhateverTheSecretPosition(t *testing.T) {
	t.Parallel()
	const secret = "SECRET-MARKER"
	const budget = 4 << 10
	pad := strings.Repeat("a", 3*budget)
	positions := map[string]string{
		"start":  `{"k":"` + secret + pad + `"}`,
		"middle": `{"k":"` + pad[:len(pad)/2] + secret + pad[len(pad)/2:] + `"}`,
		"end":    `{"k":"` + pad + secret + `"}`,
	}
	for name, args := range positions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runner := &toolGuardStub{pattern: secret}
			g := chatToolGuard(runner, adapter.FormatOpenAI, streamGuardConfig{
				headChars: 5, minChars: 1 << 20, maxAccumBytes: budget,
				onError: streamFailOpen, holdChatTools: true,
			})
			run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, args)...), nil)

			require.Nil(t, run.pe)
			assert.True(t, g.wasCut(), "an oversized call is not released")
			assert.Zero(t, run.argLines, "no fragment of the call reaches the client")
			assert.NotContains(t, strings.Join(run.out, "\n"), secret)
		})
	}
}

func overBudgetGuard(runner segmentRunner, hold bool) *streamGuard {
	return chatToolGuard(runner, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1 << 20, maxAccumBytes: 4 << 10,
		onError: streamFailOpen, holdChatTools: hold,
	})
}

func requireReleased(t *testing.T, g *streamGuard, run chatToolRun) {
	t.Helper()
	require.Nil(t, run.pe)
	assert.False(t, g.wasCut())
	assert.Positive(t, run.argLines)
}

func TestChatToolCallWithinBudgetIsReleased(t *testing.T) {
	t.Parallel()
	g := overBudgetGuard(&toolGuardStub{pattern: "SECRET-MARKER"}, true)
	run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, `{"k":"small"}`)...), nil)

	requireReleased(t, g, run)
	assert.Empty(t, g.degradedReason)
}

// A chain that does not read tool calls never asked for them to be held, so a
// large call is not cut on its account.
func TestChatToolCallOverBudgetIsReleasedWithoutAToolReader(t *testing.T) {
	t.Parallel()
	args := `{"k":"` + strings.Repeat("a", 12<<10) + `"}`
	g := overBudgetGuard(&toolGuardStub{}, false)
	run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, args)...), nil)

	requireReleased(t, g, run)
}

// A call that was already released does not count toward the budget of the
// next one.
func TestReleasedToolCallsDoNotCountTowardTheBudget(t *testing.T) {
	t.Parallel()
	a := `{"k":"` + strings.Repeat("a", 3<<10) + `"}`
	lines := []string{
		`data: {"id":"c1","model":"gpt-5","choices":[{"index":0,"delta":{"role":"assistant","content":"Let me check that."}}]}`, "",
	}
	for _, d := range singleCallDeltas(t, a) {
		lines = append(lines, d, "")
	}
	lines = append(lines,
		`data: {"id":"c1","choices":[{"index":0,"delta":{"content":"and again"}}]}`, "")
	for _, d := range []string{chatToolDelta(t, 1, "call_2", "run", "")} {
		lines = append(lines, d, "")
	}
	for _, frag := range splitArgs(a, 8) {
		lines = append(lines, chatToolDelta(t, 1, "", "", frag), "")
	}
	lines = append(lines,
		`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, "",
		"data: [DONE]", "")
	g := chatToolGuard(&toolGuardStub{pattern: "SECRET-MARKER"}, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1, maxAccumBytes: 4 << 10,
		onError: streamFailOpen, holdChatTools: true,
	})
	run := runChatToolGuard(t, g, lines, nil)

	requireReleased(t, g, run)
}

// textRunner blocks a segment whose text carries the needle.
type textRunner struct{ needle string }

func (r textRunner) RunStreamSegment(
	_ context.Context,
	_ appplugins.StageInput,
	seg appplugins.StreamSegment,
) (*appplugins.SegmentOutcome, error) {
	if !seg.Closing && strings.Contains(seg.Accumulated, r.needle) {
		return &appplugins.SegmentOutcome{Block: true, Type: "blocked", Message: "blocked"}, nil
	}
	return &appplugins.SegmentOutcome{}, nil
}

func callsThenText(t *testing.T, calls int, text string) []string {
	t.Helper()
	a := `{"k":"` + strings.Repeat("a", 3<<10) + `"}`
	lines := []string{
		`data: {"id":"c1","model":"gpt-5","choices":[{"index":0,"delta":{"role":"assistant","content":"Let me check that."}}]}`, "",
	}
	for i := range calls {
		lines = append(lines, chatToolDelta(t, i, "call", "run", a), "")
	}
	if text != "" {
		lines = append(lines, `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"`+text+`"}}]}`, "")
	}
	return append(lines,
		`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, "",
		"data: [DONE]", "")
}

// Pending calls that outgrow the budget are cut, and so is text that would be
// windowed away to make room for them.
func TestPendingToolCallsOverBudgetAreCut(t *testing.T) {
	t.Parallel()
	for _, onError := range []streamOnError{streamFailOpen, streamFailClosed} {
		for name, lines := range map[string][]string{
			"calls only": callsThenText(t, 2, ""),
			"with text":  callsThenText(t, 2, "TEXT-SECRET-123"),
		} {
			t.Run(string(onError)+"/"+name, func(t *testing.T) {
				t.Parallel()
				g := chatToolGuard(textRunner{needle: "TEXT-SECRET-123"}, adapter.FormatOpenAI, streamGuardConfig{
					headChars: 5, minChars: 1 << 20, maxAccumBytes: 4 << 10, toolCallMaxAccumBytes: 4 << 10,
					onError: onError, holdChatTools: true,
				})
				run := runChatToolGuard(t, g, lines, nil)

				require.Nil(t, run.pe)
				assert.True(t, g.wasCut())
				assert.Zero(t, run.argLines)
				assert.NotContains(t, strings.Join(run.out, "\n"), "TEXT-SECRET-123")
			})
		}
	}
}

func TestChatToolCallAfterLongTextIsNotCut(t *testing.T) {
	t.Parallel()
	lines := chatToolStream(singleCallDeltas(t, `{"k":"small"}`)...)
	lines[0] = strings.Replace(lines[0], "Let me check that.", strings.Repeat("t", 3<<10), 1)
	g := overBudgetGuard(&toolGuardStub{pattern: "SECRET-MARKER"}, true)
	run := runChatToolGuard(t, g, lines, nil)

	requireReleased(t, g, run)
}

// Small deltas make the wire large long before the arguments are: the call is
// judged on its arguments, not on how fast the model sent them.
func TestChatToolCallInSmallDeltasIsJudgedOnItsArguments(t *testing.T) {
	t.Parallel()
	args := `{"k":"` + strings.Repeat("a", 100<<10) + `"}`
	g := chatToolGuard(&toolGuardStub{pattern: "SECRET-MARKER"}, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1 << 20, onError: streamFailOpen, holdChatTools: true,
	})
	lines := chatToolStream(singleCallDeltas(t, args)...)
	require.Greater(t, sseWire(lines), maxHeadHeldBytes, "the wire crosses the held-bytes ceiling")
	run := runChatToolGuard(t, g, lines, nil)

	requireReleased(t, g, run)
}

// A call that fits its own cap is read in full even when the stream outgrows
// the budget: the secret sits at the start of the third of three calls.
func TestChatToolCallThatFitsItsCapIsReadWhole(t *testing.T) {
	t.Parallel()
	const secret = "SECRET-MARKER"
	pad := strings.Repeat("a", 3<<10)
	mk := func(lead string) string { return `{"k":"` + lead + pad + `"}` }
	deltas := []string{
		chatToolDelta(t, 0, "call_1", "run", mk("")),
		chatToolDelta(t, 1, "call_2", "run", mk("")),
		chatToolDelta(t, 2, "call_3", "run", mk(secret)),
	}
	runner := &toolGuardStub{pattern: secret}
	g := chatToolGuard(runner, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1 << 20, maxAccumBytes: 12 << 10, toolCallMaxAccumBytes: 4 << 10,
		onError: streamFailOpen, holdChatTools: true,
	})
	run := runChatToolGuard(t, g, chatToolStream(deltas...), nil)

	require.Nil(t, run.pe)
	assert.True(t, g.wasCut(), "the verdict on the third call applies")
	assert.Zero(t, run.argLines)
	assert.NotContains(t, strings.Join(run.out, "\n"), secret)
}

// Text is windowed to what the call leaves of the budget; the call is whole.
func TestLongTextDoesNotWindowASmallToolCall(t *testing.T) {
	t.Parallel()
	const secret = "SECRET-MARKER"
	args := `{"k":"` + secret + `"}`
	lines := chatToolStream(singleCallDeltas(t, args)...)
	lines[0] = strings.Replace(lines[0], "Let me check that.", strings.Repeat("t", 6<<10), 1)
	runner := &toolGuardStub{pattern: secret}
	g := overBudgetGuard(runner, true)
	run := runChatToolGuard(t, g, lines, nil)

	require.Nil(t, run.pe)
	assert.True(t, g.wasCut(), "the call was read whole")
	for _, seg := range runner.segments {
		assert.LessOrEqual(t, len(seg.Accumulated), 4<<10, "the text is still windowed")
	}
}

func oversizedConverseCall(t *testing.T) [][]byte {
	t.Helper()
	pad := strings.Repeat("a", 16<<10)
	frags := []string{`{"to":"bob@x.io","pad":"`}
	for range maxHeadHeldBytes/len(pad) + 4 {
		frags = append(frags, pad)
	}
	frags = append(frags, `"}`)
	tool := converseToolFrames(t, 1, frags...)
	frames := append([][]byte{deltaFrame(t, "Sending it")}, tool...)
	return append(frames, testEventFrame(t, "messageStop", `{"stopReason":"tool_use"}`))
}

// A native call that outgrows the held bytes is cut when the chain reads tool
// calls, and released as it always was when it does not.
func TestNativeConverseCallPastTheHeldBytesFollowsTheToolReader(t *testing.T) {
	t.Parallel()
	frames := oversizedConverseCall(t)
	for _, reads := range []bool{true, false} {
		t.Run(map[bool]string{true: "reader", false: "no reader"}[reads], func(t *testing.T) {
			t.Parallel()
			cfg := toolBlocks
			cfg.holdNativeTools = reads
			g, _ := loggedGuard(&maskRunner{from: streamEmail, to: "<EMAIL>"}, cfg)
			got, pe := runNativeGuard(t, g, frames)

			require.Nil(t, pe)
			assert.Equal(t, reads, g.wasCut())
			if reads {
				assert.NotContains(t, releasedText(t, got), "bob@x.io")
			} else {
				assert.Equal(t, frames, got)
			}
		})
	}
}

// A call past its own cap is cut even when the whole stream fits the budget.
func TestChatToolCallPastItsOwnCapIsCut(t *testing.T) {
	t.Parallel()
	args := `{"k":"` + strings.Repeat("a", 6<<10) + `"}`
	g := chatToolGuard(&toolGuardStub{}, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1 << 20, maxAccumBytes: 12 << 10, toolCallMaxAccumBytes: 4 << 10,
		onError: streamFailOpen, holdChatTools: true,
	})
	run := runChatToolGuard(t, g, chatToolStream(singleCallDeltas(t, args)...), nil)

	require.Nil(t, run.pe)
	assert.True(t, g.wasCut())
	assert.Zero(t, run.argLines)
}

// Calls already released take nothing from the budget of the text after them.
func TestTextAfterReleasedToolCallsIsStillInspected(t *testing.T) {
	t.Parallel()
	const secret = "TEXT-SECRET-123"
	a := `{"k":"` + strings.Repeat("a", 3<<10) + `"}`
	for _, calls := range []int{2, 6} {
		for _, onError := range []streamOnError{streamFailOpen, streamFailClosed} {
			t.Run(fmt.Sprintf("%d calls/%s", calls, onError), func(t *testing.T) {
				t.Parallel()
				lines := []string{
					`data: {"id":"c1","model":"gpt-5","choices":[{"index":0,"delta":{"role":"assistant","content":"Let me check that."}}]}`, "",
				}
				for i := range calls {
					lines = append(lines, chatToolDelta(t, i, "call", "run", a), "",
						`data: {"id":"c1","choices":[{"index":0,"delta":{"content":"ok."}}]}`, "")
				}
				lines = append(lines,
					`data: {"id":"c1","choices":[{"index":0,"delta":{"content":"`+secret+strings.Repeat("t", 1800)+`"}}]}`, "",
					`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`, "",
					"data: [DONE]", "")
				g := chatToolGuard(textRunner{needle: secret}, adapter.FormatOpenAI, streamGuardConfig{
					headChars: 5, minChars: 1, maxAccumBytes: 4 << 10, toolCallMaxAccumBytes: 4 << 10,
					onError: onError, holdChatTools: true,
				})
				run := runChatToolGuard(t, g, lines, nil)

				require.Nil(t, run.pe)
				assert.True(t, g.wasCut())
				assert.NotContains(t, strings.Join(run.out, "\n"), secret)
			})
		}
	}
}

// Released calls are neither counted nor re-sent: after many of them the
// segment the engine reads stays inside the budget and carries none of them,
// and the text released earlier is still in its window.
func TestSegmentAfterReleasedToolCallsStaysInBudgetWithoutThem(t *testing.T) {
	t.Parallel()
	const budget = 4 << 10
	a := `{"k":"` + strings.Repeat("a", 3<<10) + `"}`
	lines := []string{
		`data: {"id":"c1","model":"gpt-5","choices":[{"index":0,"delta":{"role":"assistant","content":"Let me check that."}}]}`, "",
	}
	for i := range 6 {
		lines = append(lines, chatToolDelta(t, i, "call", "run", a), "",
			`data: {"id":"c1","choices":[{"index":0,"delta":{"content":"ok."}}]}`, "")
	}
	lines = append(lines,
		`data: {"id":"c1","choices":[{"index":0,"delta":{"content":"done"}}]}`, "",
		`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`, "",
		"data: [DONE]", "")
	runner := &toolGuardStub{}
	g := chatToolGuard(runner, adapter.FormatOpenAI, streamGuardConfig{
		headChars: 5, minChars: 1, maxAccumBytes: budget, toolCallMaxAccumBytes: budget,
		onError: streamFailOpen, holdChatTools: true,
	})
	run := runChatToolGuard(t, g, lines, nil)

	require.Nil(t, run.pe)
	require.False(t, g.wasCut())
	require.NotEmpty(t, runner.segments)
	var released int
	for i, seg := range runner.segments {
		size := len(seg.Accumulated) + len(seg.Reasoning)
		for _, tc := range seg.ToolCalls {
			size += len(tc.Arguments)
		}
		assert.LessOrEqual(t, size, budget, "segment %d", i)
		released = max(released, len(seg.ToolCalls))
	}
	assert.LessOrEqual(t, released, 1, "a released call is not sent again")
	last := runner.segments[len(runner.segments)-1]
	assert.Contains(t, last.Accumulated, "Let me check that.", "released text is not windowed away by released calls")
}

func callThenText(t *testing.T, calls ...[2]string) []string {
	t.Helper()
	lines := []string{
		`data: {"id":"c1","model":"gpt-5","choices":[{"index":0,"delta":{"role":"assistant","content":"Let me check that."}}]}`, "",
	}
	for i, c := range calls {
		lines = append(lines, chatToolDelta(t, i, "call", "run", c[0]), "")
		if c[1] != "" {
			lines = append(lines, `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"`+c[1]+`"}}]}`, "")
		}
	}
	return append(lines,
		`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, "",
		"data: [DONE]", "")
}

// A pending call is masked in place when an earlier call was already released.
func TestMaskedToolCallAfterAReleasedCall(t *testing.T) {
	t.Parallel()
	cases := map[string][][2]string{
		"one pending": {
			{`{"cmd":"echo hi"}`, "ok."}, {`{"cmd":"echo secret"}`, ""},
		},
		"two pending, mask the second": {
			{`{"cmd":"echo hi"}`, "ok."}, {`{"cmd":"echo two"}`, ""}, {`{"cmd":"echo secret"}`, ""},
		},
	}
	for name, calls := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := regexGuard(t, streamGuardConfig{holdChatTools: true}, "secret", "[MASK]")
			run := runChatToolGuard(t, g, callThenText(t, calls...), nil)

			require.Nil(t, run.pe)
			require.False(t, g.wasCut(), "cause: %s", g.maskCause)
			joined := strings.Join(argumentFragments(t, run.out, "function", "arguments"), "")
			assert.Contains(t, joined, `{"cmd":"echo [MASK]"}`)
			assert.Contains(t, joined, `{"cmd":"echo hi"}`)
			assert.NotContains(t, joined, "secret")
			if len(calls) == 3 {
				assert.Contains(t, joined, `{"cmd":"echo two"}`, "the other pending call is untouched")
			}
		})
	}
}
