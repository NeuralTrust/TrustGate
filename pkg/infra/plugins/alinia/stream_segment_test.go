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

package alinia

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
)

func streamRun(mode policy.Mode, set map[string]any) run {
	return newRun(policy.StagePreResponse, mode, set, requestContext(chatRequest), nil)
}

func TestStreamSettingsCapTheWindowAtOneMessage(t *testing.T) {
	t.Parallel()
	p := newPlugin()
	acts, opts := p.StreamSettings(map[string]any{
		"api_key": "k", "detection_config_id": "c",
		"streaming": map[string]any{"max_accumulated_bytes": 500000},
	})
	require.True(t, acts)
	assert.Equal(t, maxStreamWindowBytes, opts.MaxAccumulatedBytes)
	assert.LessOrEqual(t, opts.MaxAccumulatedBytes, maxMessageChars)
	assert.Equal(t, pluginutil.StreamOnErrorFailOpen, opts.OnError)

	_, closed := p.StreamSettings(map[string]any{"api_key": "k", "detection_config_id": "c", "failure_mode": "closed"})
	assert.Equal(t, pluginutil.StreamOnErrorFailClosed, closed.OnError)
}

func TestStreamSettingsOfAnUnparsablePolicy(t *testing.T) {
	t.Parallel()
	p := newPlugin()
	acts, _ := p.StreamSettings(map[string]any{"api_key": "k"})
	assert.False(t, acts, "an open policy that does not parse leaves the stream chain")

	acts, opts := p.StreamSettings(map[string]any{"api_key": "k", "failure_mode": "closed"})
	assert.True(t, acts, "a closed one stays so its failure is enforced")
	assert.Equal(t, pluginutil.StreamOnErrorFailClosed, opts.OnError)
}

func TestInspectSegmentSendsTheAccumulatedAnswerWithTheQuestion(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	r := streamRun(policy.ModeEnforce, settings(srv.URL))

	v, err := newPlugin().InspectSegment(sessionCtx(), r.in, appplugins.StreamSegment{
		Seq: 2, Text: " more", Accumulated: "partial answer more",
	})
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.False(t, v.Block)
	calls := f.sent()
	require.Len(t, calls, 1)
	assert.Equal(t, []message{
		{Role: "user", Content: "latest question"},
		{Role: "assistant", Content: "partial answer more"},
	}, calls[0].Messages)
	assert.Equal(t, "response", calls[0].Metadata.Stage)
	assert.Equal(t, "conv-42", calls[0].Metadata.ConversationID)
}

func TestInspectSegmentBlocksAFlaggedBlock(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: flaggedResponse}
	srv := newServer(t, f)

	v, err := newPlugin().InspectSegment(context.Background(), streamRun(policy.ModeEnforce, settings(srv.URL)).in,
		appplugins.StreamSegment{Seq: 1, Accumulated: "buy now"})
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.True(t, v.Block)
	assert.Equal(t, typeContentFlagged, v.Type)
	assert.Empty(t, v.Fingerprints, "the first flag stops the stream in enforce")

	v, err = newPlugin().InspectSegment(context.Background(), streamRun(policy.ModeObserve, settings(srv.URL)).in,
		appplugins.StreamSegment{Seq: 1, Accumulated: "buy now"})
	require.NoError(t, err)
	assert.NotEmpty(t, v.Fingerprints, "observe reports one finding per category")
}

func TestInspectSegmentFailures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		status   int
		closed   bool
		wantCut  bool
		wantFail appplugins.FailureReason
	}{
		{"availability is released", 502, false, false, appplugins.FailureTransport},
		{"config error is released when open", 401, false, false, appplugins.FailureConfigInvalid},
		{"config error is cut when closed", 401, true, true, appplugins.FailureConfigInvalid},
		{"input is cut", 422, false, true, appplugins.FailureInputTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAlinia{statuses: []int{tc.status}}
			srv := newServer(t, f)
			set := settings(srv.URL)
			if tc.closed {
				set["failure_mode"] = "closed"
			}
			v, err := newPlugin().InspectSegment(context.Background(), streamRun(policy.ModeEnforce, set).in,
				appplugins.StreamSegment{Seq: 1, Accumulated: "text"})
			if tc.wantCut {
				require.NoError(t, err)
				require.NotNil(t, v)
				assert.True(t, v.Block)
				require.NotNil(t, v.Failure)
				assert.Equal(t, tc.wantFail, v.Failure.Reason)
				return
			}
			var failure *appplugins.ExternalStreamFailure
			require.True(t, errors.As(err, &failure), "want a released failure, got %v", err)
			assert.Equal(t, tc.wantFail, failure.Reason)
			assert.Len(t, f.sent(), 1, "the stream leg leaves retries to the executor")
		})
	}
}

func TestInspectSegmentClosingRecordsTheStream(t *testing.T) {
	t.Parallel()
	r := streamRun(policy.ModeObserve, settings("https://example.com/x"))
	v, err := newPlugin().InspectSegment(context.Background(), r.in, appplugins.StreamSegment{
		Closing:  true,
		Report:   appplugins.StreamReport{Evals: 3, GuardCalls: 3},
		Findings: []appplugins.StreamFinding{{Fingerprint: "fp"}},
	})
	require.NoError(t, err)
	require.NotNil(t, v)
	d := r.data(t)
	assert.Equal(t, decisionReported, d.Decision)
	assert.True(t, d.Flagged)
	require.NotNil(t, d.Streaming)
	assert.Equal(t, testConfigID, d.DetectionConfigID)
}

func TestInspectSegmentSkipsAnEmptyBlock(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	v, err := newPlugin().InspectSegment(context.Background(), streamRun(policy.ModeEnforce, settings(srv.URL)).in,
		appplugins.StreamSegment{Seq: 1, Accumulated: "   "})
	require.NoError(t, err)
	assert.False(t, v.Block)
	assert.Empty(t, f.sent())
}

func TestInspectSegmentUsesTheResponseDetectionConfig(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	set := settings(srv.URL, "response_detection_config_id", testResponseConfigID)
	_, err := newPlugin().InspectSegment(context.Background(), streamRun(policy.ModeEnforce, set).in,
		appplugins.StreamSegment{Seq: 1, Accumulated: "partial"})
	require.NoError(t, err)
	assert.Equal(t, testResponseConfigID, f.sent()[0].DetectionConfigID)
}

// The question cannot change during a stream, so it is decoded once and kept
// until the closing segment.
func TestTheStreamQuestionIsDecodedOncePerStream(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	p := newPlugin()
	r := streamRun(policy.ModeEnforce, settings(srv.URL))
	seg := appplugins.StreamSegment{StreamID: "s1", Seq: 1, Accumulated: "part one"}

	_, err := p.InspectSegment(context.Background(), r.in, seg)
	require.NoError(t, err)
	r.in.Request = requestContext(`{"model":"gpt-4o","messages":[{"role":"user","content":"a different question"}]}`)
	seg.Seq, seg.Accumulated = 2, "part one two"
	_, err = p.InspectSegment(context.Background(), r.in, seg)
	require.NoError(t, err)

	calls := f.sent()
	require.Len(t, calls, 2)
	assert.Equal(t, "latest question", calls[1].Messages[0].Content, "the second block reuses the stream's question")

	_, err = p.InspectSegment(context.Background(), r.in, appplugins.StreamSegment{StreamID: "s1", Closing: true})
	require.NoError(t, err)
	_, held := p.questions.Load("s1")
	assert.False(t, held, "the closing segment releases it")
}

// A closed policy whose settings no longer parse still records the stream it
// refused when the stream closes.
func TestAClosedPolicyWithBrokenSettingsRecordsTheStream(t *testing.T) {
	t.Parallel()
	r := streamRun(policy.ModeEnforce, map[string]any{"api_key": "k", "failure_mode": "closed"})
	v, err := newPlugin().InspectSegment(context.Background(), r.in, appplugins.StreamSegment{Seq: 1, Accumulated: "x"})
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.True(t, v.Block, "the block is cut")

	_, err = newPlugin().InspectSegment(context.Background(), r.in, appplugins.StreamSegment{
		Closing: true,
		Report:  appplugins.StreamReport{Evals: 1, CutAtEval: 1, CutOnFailure: true},
	})
	require.NoError(t, err)
	d := r.data(t)
	assert.NotEmpty(t, d.Decision)
	assert.Equal(t, "closed", d.FailureMode)
}
