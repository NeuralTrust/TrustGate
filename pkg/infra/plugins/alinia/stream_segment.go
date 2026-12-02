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
	"fmt"
	"strings"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

const streamIDSuffix = ":response"

var (
	_ appplugins.StreamInspector    = (*Plugin)(nil)
	_ appplugins.StreamPieceTimeout = (*Plugin)(nil)
)

// StreamGuardTimeout is the time one piece's call may take: the guard timeout
// the call itself runs under, so the block's deadline and the slow-call
// threshold are made of the same time.
func (p *Plugin) StreamGuardTimeout() time.Duration { return streamingDefaults.GuardTimeout }

// StreamSettings puts every policy that parses on the stream chain: the
// planner only asks it for a policy that selected pre_response, and whether a
// response streams is the client's call. The window each block
// sends is capped at one Alinia message. A policy that fails closed cuts on a
// block Alinia never answered. A closed policy whose settings do not parse
// stays on the chain with the default cadence, so InspectSegment can refuse (or,
// in observe, record) the parse failure instead of the response streaming out
// uninspected.
func (p *Plugin) StreamSettings(settings map[string]any) (actsOnResponse bool, opts appplugins.StreamOptions) {
	cfg, err := parseConfig(settings)
	if err != nil {
		if !pluginutil.FailClosedFromRaw(settings) {
			return false, appplugins.StreamOptions{}
		}
		var defaults pluginutil.StreamingSettings
		defaults.ApplyDefaults(streamingDefaults)
		opts = defaults.OptionsWithin(maxStreamWindowBytes)
		opts.OnError = pluginutil.StreamOnErrorFailClosed
		return true, opts
	}
	opts = cfg.Streaming.OptionsWithin(maxStreamWindowBytes)
	if cfg.failsClosed() {
		opts.OnError = pluginutil.StreamOnErrorFailClosed
	}
	return true, opts
}

// InspectSegment evaluates one closed block of a streamed response. The
// evaluated message is seg.Accumulated, the answer so far (at most the window,
// which the executor splits a longer block to), with the user question as
// context: a guardrail scores a whole answer, and a 300-character slice alone
// loses the context that made it a violation.
func (p *Plugin) InspectSegment(
	ctx context.Context,
	in appplugins.ExecInput,
	seg appplugins.StreamSegment,
) (*appplugins.SegmentVerdict, error) {
	if seg.Closing {
		p.questions.Delete(seg.StreamID)
	}
	cfg, err := parseConfig(in.Config.Settings)
	failClosed := pluginutil.FailClosedFromRaw(in.Config.Settings)
	if err != nil {
		// A closed policy stays on the stream when its settings do not parse
		// (StreamSettings), so its closing segment still records the blocks it
		// refused.
		if seg.Closing {
			if failClosed {
				p.recordStreamOutcome(ctx, in, Settings{}, failClosed, seg)
			}
			return &appplugins.SegmentVerdict{}, nil
		}
		return appplugins.ExternalStreamOutcomeUnder(PluginName, in.Mode, appplugins.FailureConfigInvalid, "", nil,
			failClosed, err)
	}
	if seg.Closing {
		p.recordStreamOutcome(ctx, in, cfg, failClosed, seg)
		return &appplugins.SegmentVerdict{}, nil
	}
	text := seg.Accumulated
	if strings.TrimSpace(text) == "" {
		return &appplugins.SegmentVerdict{}, nil
	}
	// The window is bytes and a byte is never fewer than a UTF-16 unit, so this
	// only trims when an operator's window is somehow above the cap.
	text = tailWithin(text, maxMessageChars)

	callCtx, cancel := context.WithTimeout(ctx, streamingDefaults.GuardTimeout)
	defer cancel()
	resp, err := p.client.Moderate(callCtx, cfg.Endpoint, cfg.APIKey, moderationRequest{
		Messages:          conversation(policy.StagePreResponse, p.streamQuestion(in, seg.StreamID), text),
		DetectionConfigID: cfg.configFor(policy.StagePreResponse),
		Metadata:          metadataOf(ctx, policy.StagePreResponse, in.Request),
	})
	if err != nil {
		reason, detail := failureOf(err)
		return appplugins.ExternalStreamOutcomeUnder(PluginName, in.Mode, reason, detail, nil, cfg.failsClosed(),
			fmt.Errorf("evaluating stream block %d: %w", seg.Seq, err))
	}
	if resp.Result == nil {
		return appplugins.ExternalStreamOutcomeUnder(PluginName, in.Mode, appplugins.FailureVerdictIncomplete, "", nil,
			cfg.failsClosed(), fmt.Errorf("stream block %d: %w", seg.Seq, errVerdictMissing))
	}
	if !resp.Result.Flagged {
		return &appplugins.SegmentVerdict{}, nil
	}
	return &appplugins.SegmentVerdict{
		Block:        true,
		Type:         typeContentFlagged,
		Message:      blockMessage(cfg.Message),
		Fingerprints: flaggedFingerprints(in.Mode, resp.Result.FlaggedCategories),
	}, nil
}

// streamQuestion is the last user message of the request, sent as context with
// every block. It cannot change during a stream, so it is decoded from the
// request once per stream and kept, trimmed to one message, until the closing
// segment. A request that cannot be decoded gives none.
func (p *Plugin) streamQuestion(in appplugins.ExecInput, streamID string) string {
	if streamID != "" {
		if q, ok := p.questions.Load(streamID); ok {
			return q.(string)
		}
	}
	var question string
	if p.registry != nil && in.Request != nil && in.Request.Provider != "" {
		if format, err := adapter.ResolveAgentFormat(in.Request.Provider, in.Request.SourceFormat, nil); err == nil {
			question = strings.Clone(tailWithin(p.questionOf(in, format), maxQuestionChars))
		}
	}
	if streamID != "" {
		p.questions.Store(streamID, question)
	}
	return question
}

// flaggedFingerprints identifies what was flagged, so that observe reports one
// incident per category per stream rather than one per block. In a mode that
// blocks the first flag stops the stream, so there is nothing to deduplicate.
func flaggedFingerprints(mode policy.Mode, categories []string) []string {
	if appplugins.Blocks(mode) {
		return nil
	}
	if len(categories) == 0 {
		categories = []string{"flagged"}
	}
	prints := make([]string, 0, len(categories))
	for _, c := range categories {
		prints = append(prints, pluginutil.StreamFingerprint(PluginName, c))
	}
	return pluginutil.DedupeFingerprints(prints)
}

// recordStreamOutcome publishes this entry's account of the stream, once, on
// the closing segment. Span.SetExtras overwrites rather than merges, so a
// per-block write would leave the span carrying only the last block's account.
func (p *Plugin) recordStreamOutcome(ctx context.Context, in appplugins.ExecInput, cfg Settings, failClosed bool, seg appplugins.StreamSegment) {
	if in.Event == nil {
		return
	}
	stream := pluginutil.NewStreamData(streamID(ctx, seg), seg.Report)
	stream.Findings = pluginutil.StreamFingerprints(seg.Findings)

	data := &Data{Streaming: stream}
	p.fillData(data, in, cfg)
	switch {
	case seg.Report.CutAtEval > 0:
		data.Decision = pluginutil.StreamCutDecision(seg.Report, decisionBlocked)
		data.Flagged = !seg.Report.CutOnFailure
	case len(stream.Findings) > 0:
		data.Decision = decisionReported
		data.Flagged = true
	case pluginutil.StreamFailedOpen(seg.Report):
		data.Decision = appplugins.DecisionFailedOpen
	default:
		data.Decision = decisionAllowed
	}
	data.FailureReason, data.FailureDetail = pluginutil.StreamFailure(seg.Report)
	data.FailureClass = pluginutil.StreamFailureClass(seg.Report)
	data.FailureMode = pluginutil.FailureModeStamp(failClosed)

	// A stream span's wall clock is the whole drain, provider generation
	// included; the guard latency is what the client waited for this plugin.
	in.Event.SetSLatency(seg.Report.GuardLatency)
	setExtras(in.Event, data)
	appplugins.SetDecisionFromOutcome(in.Event, data.Decision)
}

// streamID correlates every block of one response: the trace id when there is
// one, the guard's own id otherwise.
func streamID(ctx context.Context, seg appplugins.StreamSegment) string {
	if rt := trace.FromContext(ctx); rt != nil && rt.TraceID() != "" {
		return rt.TraceID() + streamIDSuffix
	}
	return strings.TrimSpace(seg.StreamID)
}
