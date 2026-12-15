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
	"bytes"
	"encoding/json"
	"errors"
	"iter"
	"log/slog"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

var (
	sseDataPrefix = []byte("data:")
	sseDoneMarker = []byte("[DONE]")
)

// injectStreamTrue sets "stream": true in a JSON request body so registries using
// the OpenAI-style API (openai, azure, anthropic, mistral) actually stream when
// the source format (e.g. Gemini) does not carry "stream" in the body.
func injectStreamTrue(body []byte) []byte {
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		return body
	}
	m["stream"] = true
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// applyStreamIncludeUsage injects stream_options.include_usage for families
// that accept it, and strips stream_options when the family rejects it
// (Azure Foundry Mistral and other non-OpenAI Foundry deployments).
func applyStreamIncludeUsage(body []byte, providerName, model string) []byte {
	if adapter.AcceptsStreamIncludeUsage(providerName, model) {
		return injectStreamIncludeUsage(body)
	}
	return stripStreamOptions(body)
}

// injectStreamIncludeUsage forces "stream_options.include_usage": true on an
// OpenAI Chat Completions request body. Without it OpenAI-wire backends omit the
// final usage chunk while streaming, leaving the request metrics without token
// usage. Existing stream_options keys are preserved. It must only be applied to
// families that accept the field: the Responses API, Anthropic and Mistral
// stream usage by default and reject (or ignore) this field.
func injectStreamIncludeUsage(body []byte) []byte {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return body
	}
	opts := map[string]json.RawMessage{}
	if raw, ok := m["stream_options"]; ok {
		_ = json.Unmarshal(raw, &opts)
	}
	opts["include_usage"] = json.RawMessage("true")
	encodedOpts, err := json.Marshal(opts)
	if err != nil {
		return body
	}
	m["stream_options"] = encodedOpts
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// stripStreamOptions removes stream_options from a JSON request body. Families
// that reject the field (Azure Foundry Mistral) 422 even when the client sent it.
func stripStreamOptions(body []byte) []byte {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return body
	}
	if _, ok := m["stream_options"]; !ok {
		return body
	}
	delete(m, "stream_options")
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// ClientNotifiedStreamError wraps an upstream stream failure an Anthropic,
// Cohere, Responses or Gemini client has already been sent a terminal event
// for in its own format, so the transport must not append a generic error
// frame of its own. A same-format client is in that position too once its
// upstream's own terminal event, or the error the upstream sent in its place,
// has been relayed: a read that fails after that, such as a reset on the way
// to the body's end, cost the client nothing, and an error event behind a
// finished answer would tell it the answer failed.
type ClientNotifiedStreamError struct {
	Err error
}

func (e *ClientNotifiedStreamError) Error() string {
	return e.Err.Error()
}

func (e *ClientNotifiedStreamError) Unwrap() error {
	return e.Err
}

// adaptStream transforms a sequence of raw backend SSE lines (in the target
// provider's wire format) into the source (client) format. When the two formats
// are wire-compatible it yields each line verbatim (byte-exact passthrough);
// otherwise it routes every "data:" payload through the canonical model via the
// adapter registry. A Gemini client gets each tool call once, with its whole
// arguments, as adapter.GeminiStreamEncoder holds and releases them, whatever
// upstream streamed the arguments.
//
// An OpenAI Chat Completions client, including Azure, gets each
// tool_calls[].function.arguments delta as it arrives. Those deltas used to be
// absorbed and flushed as one chunk immediately before finish_reason so an
// older SDK (langchain-mistralai) could read a finished argument string. That
// hold is not a policy check: a guardrail folds the same fragments in the
// stream guard's toolCallDigest, and tool_allowlist and per_tool_rate_limiter
// read the request's tools before the stream starts. Holding the call until
// the arguments are finished is what delayed the first tool byte until the
// model had finished writing them.
//
// onChunk, when non-nil, is invoked with every decoded upstream chunk in both
// passthrough and cross-format paths. Cross-format streams to Bedrock,
// Anthropic, Responses, Gemini and Cohere clients hold the finish and usage back and
// emit them once, with the merged usage, on an upstream event its format
// guarantees final or on [DONE], or else before the upstream ends or fails;
// nothing is flushed unless the upstream sent a finish, and nothing is emitted
// after the flush. Outer/mid-stream errors from raw are propagated as the
// sequence error.
//
// An Anthropic client whose upstream ends before a finish gets an error event
// instead, and [DONE] without a finish ends its message with end_turn. An
// error object its upstream sends as a payload (adapter.UpstreamStreamError)
// ends the stream like a mid-stream error. A Cohere client whose upstream sent
// such an error, or failed after its message started, gets a message-end with
// an ERROR finish. A Responses client whose upstream sent such an error, failed
// or ended without a finish after response.created gets an error event and
// response.failed, and [DONE] without a finish completes its response. A
// Gemini client whose upstream sent such an error, or failed or ended before
// its finish, gets no held tool calls and a Gemini error object instead of a
// finish. Once an Anthropic, Cohere, Responses or Gemini client has its
// terminal event for a failed upstream, the sequence error is wrapped in
// ClientNotifiedStreamError. A Responses client that has been sent nothing
// for a while gets an SSE comment, whether or not upstream lines keep
// arriving, so idle timeouts do not cut a stream whose tool calls are held or
// whose reasoning is not forwarded; its upstream is read on a goroutine of its own for that, while
// every line still reaches the client from the goroutine ranging over the
// returned sequence, one upstream line at a time. A Responses client whose
// upstream sent [DONE] without a finish while a held tool call had arguments
// that are not valid JSON gets response.failed, as for an upstream that ended
// without one; a Gemini client in that case gets a Gemini error object, and
// otherwise gets its held calls and a STOP finish.
//
// An OpenAI Chat Completions client of a re-encoded OpenAI-wire upstream gets
// the usage once: on the include_usage chunk when one follows the finish,
// otherwise on the finish chunk. A Mistral client of a Groq or OpenRouter
// upstream gets it once, on the finish chunk.
//
// A same-format stream whose upstream ends, without a read error, before the
// terminal event its wire format closes a response with (passthroughEnd) ends
// with errPassthroughUnterminated, so the transport writes its error event
// instead of letting a truncated answer pass for a finished one. A read error
// after that terminal, or after an error the upstream sent in-band, is wrapped
// in ClientNotifiedStreamError: the client already has its ending.
func adaptStream(
	raw iter.Seq2[[]byte, error],
	registry providerCodec,
	source, target adapter.Format,
	logger *slog.Logger,
	onChunk func(*adapter.CanonicalStreamChunk),
	opts ...streamOption,
) iter.Seq2[[]byte, error] {
	options := newStreamOptions(opts)
	crossFormat := !adapter.ShouldPassthroughSameWireFormat(source, target)
	var deferred *finishDeferral
	var geminiCalls *adapter.GeminiCallIndexer
	var geminiFinish *geminiClientFinish
	if crossFormat {
		deferred = newFinishDeferral(source, target, options)
		if adapter.IsSameWireFormat(target, adapter.FormatGemini) {
			geminiCalls = &adapter.GeminiCallIndexer{}
			if deferred == nil {
				geminiFinish = &geminiClientFinish{calls: geminiCalls}
			}
		}
	}
	if deferred != nil {
		deferred.geminiCalls = geminiCalls
	}
	var ends *passthroughEnd
	if !crossFormat {
		ends = newPassthroughEnd(target)
	}
	options.ending.track(target)
	usage := newUsageOnce(registry, source, target, crossFormat, logger)
	// On the cross-format path the adapter re-encodes payload chunks but never
	// produces the terminating "data: [DONE]" sentinel. OpenAI-wire clients
	// (openai, azure) rely on it to detect end-of-stream, so re-emit it when the
	// source they speak expects it. Other source formats use their own terminator.
	forwardDone := crossFormat && adapter.IsSameWireFormat(source, adapter.FormatOpenAI)
	if deferred != nil && deferred.chat != nil {
		forwardDone = false
	}

	stream := func(yield func([]byte, error) bool) {
		defer options.cancel()
		emit := func(lines [][]byte) bool {
			for _, l := range lines {
				if !yield(l, nil) {
					return false
				}
			}
			return true
		}

		handle := func(line []byte, err error) bool {
			if err != nil {
				if deferred != nil {
					ok, streamErr := deferred.fail(emit, registry, source, logger, err, nil)
					if !ok {
						return false
					}
					err = streamErr
				}
				if usage != nil && !usage.flush(emit) {
					return false
				}
				if ends.settled() {
					logStreamFailure(logger, "upstream stream failed after the client got its terminal event", source, target, err, nil, false)
					err = &ClientNotifiedStreamError{Err: err}
				}
				yield(nil, err)
				return false
			}

			if !crossFormat {
				var chunk *adapter.CanonicalStreamChunk
				if payload, ok := dataPayload(line); ok && (onChunk != nil || ends.pending() || options.ending.open()) {
					chunk = decodeChunk(registry, payload, target)
				}
				ends.observe(line, chunk)
				options.ending.see(line, chunk)
				reportChunk(chunk, onChunk)
				return yield(line, nil)
			}

			if deferred != nil && !deferred.keepalive(emit) {
				return false
			}

			if isSSEDone(line) {
				options.ending.see(line, nil)
				if deferred != nil && !deferred.done(emit, registry, source, logger) {
					return false
				}
				if deferred != nil && deferred.chat != nil {
					if deferred.clientAborted() {
						yield(nil, &ClientNotifiedStreamError{Err: errors.New("upstream stream ended without its terminal event")})
					}
					return false
				}
				if usage != nil && !usage.flush(emit) {
					return false
				}
				if forwardDone && !emit(sseDoneLines()) {
					return false
				}
				return true
			}

			payload, ok := dataPayload(line)
			if !ok {
				return true
			}
			if onChunk != nil || options.ending.open() {
				chunk := decodeChunk(registry, payload, target)
				options.ending.see(line, chunk)
				reportChunk(chunk, onChunk)
			}

			if deferred != nil {
				ok, upstreamErr := emitDeferred(emit, registry, payload, source, target, deferred, logger)
				if !ok {
					return false
				}
				if upstreamErr != nil {
					if ok, streamErr := deferred.fail(emit, registry, source, logger, upstreamErr, upstreamErr); ok {
						yield(nil, streamErr)
					}
					return false
				}
				if deferred.chat != nil && deferred.flushed {
					if deferred.clientAborted() {
						yield(nil, &ClientNotifiedStreamError{Err: errors.New("upstream stream could not be completed")})
					}
					return false
				}
				return true
			}

			if geminiFinish != nil {
				return emitGeminiUpstream(emit, registry, payload, source, target, geminiFinish, logger)
			}

			if usage != nil {
				return usage.adapt(emit, payload)
			}

			lines, adaptErr := registry.AdaptStreamChunk(payload, source, target)
			if adaptErr != nil {
				logger.Warn("stream adapt chunk failed", slog.String("error", adaptErr.Error()))
				return true
			}
			if !emit(lines) {
				return false
			}
			// TODO(B.3): plugin chunk forwarding hook here.
			return true
		}
		if deferred != nil && deferred.responses != nil {
			if !pumpWithKeepalive(options, logger, raw, handle, func() bool { return deferred.keepalive(emit) }) {
				return
			}
		} else {
			for line, err := range raw {
				if !handle(line, err) {
					return
				}
			}
		}
		options.ending.closed()
		if ends.pending() {
			logger.Warn("upstream stream ended before its terminal event; ended the client stream with an error event",
				slog.String("target", string(target)),
				slog.String("source", string(source)),
			)
			yield(nil, errPassthroughUnterminated)
			return
		}
		if deferred != nil {
			if !deferred.end(emit, registry, source, logger) {
				return
			}
			if deferred.chat != nil && deferred.clientAborted() {
				yield(nil, &ClientNotifiedStreamError{Err: errors.New("upstream stream ended before the message finished")})
				return
			}
		}
		if usage != nil {
			usage.flush(emit)
		}
	}

	return stream
}

func logStreamFailure(
	logger *slog.Logger,
	message string,
	source, target adapter.Format,
	err error,
	upstreamErr *adapter.UpstreamStreamError,
	aborted bool,
) {
	attrs := []any{
		slog.String("target", string(target)),
		slog.String("source", string(source)),
		slog.Bool("client_aborted", aborted),
	}
	if upstreamErr != nil {
		attrs = append(attrs,
			slog.String("error_type", upstreamErr.Type),
			slog.String("error_code", upstreamErr.Code),
			slog.String("error_message", upstreamErr.Message),
		)
	} else {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	logger.Warn(message, attrs...)
}

// isSSEDone reports whether line is the SSE "data: [DONE]" end-of-stream marker.
func isSSEDone(line []byte) bool {
	if !bytes.HasPrefix(line, sseDataPrefix) {
		return false
	}
	return bytes.Equal(bytes.TrimSpace(bytes.TrimPrefix(line, sseDataPrefix)), sseDoneMarker)
}

// sseDoneLines builds the terminating "data: [DONE]" event (data line plus the
// empty separator), matching the framing produced by the adapter's SSEData.
func sseDoneLines() [][]byte {
	return [][]byte{append([]byte("data: "), sseDoneMarker...), {}}
}

// dataPayload extracts the JSON payload of an SSE "data:" line. It returns
// (nil, false) for non-data lines, empty separators, and the [DONE] marker.
func dataPayload(line []byte) ([]byte, bool) {
	if !bytes.HasPrefix(line, sseDataPrefix) {
		return nil, false
	}
	payload := bytes.TrimSpace(bytes.TrimPrefix(line, sseDataPrefix))
	if len(payload) == 0 || bytes.Equal(payload, sseDoneMarker) {
		return nil, false
	}
	return payload, true
}

// observeChunk decodes payload for the target format and reports the canonical
// chunk to onChunk. Usage lives on the final chunk and model/finish_reason on
// the first/last chunks; the observer accumulates them. Decode failures and
// chunks carrying nothing but an upstream error are ignored: observation is
// best-effort.
func observeChunk(
	registry providerCodec,
	payload []byte,
	target adapter.Format,
	onChunk func(*adapter.CanonicalStreamChunk),
) {
	if onChunk == nil {
		return
	}
	reportChunk(decodeChunk(registry, payload, target), onChunk)
}

// decodeChunk decodes payload for the target format, or returns nil when it
// does not decode. A passthrough decodes each payload once, for the observer
// and for its terminal both.
func decodeChunk(registry providerCodec, payload []byte, target adapter.Format) *adapter.CanonicalStreamChunk {
	canonical, err := registry.DecodeStreamChunkFor(payload, target)
	if err != nil {
		return nil
	}
	return canonical
}

// reportChunk hands a decoded chunk to onChunk, unless there is none or it
// carries nothing but an upstream error.
func reportChunk(canonical *adapter.CanonicalStreamChunk, onChunk func(*adapter.CanonicalStreamChunk)) {
	if onChunk == nil || canonical == nil || canonical.UpstreamErrorOnly() {
		return
	}
	onChunk(canonical)
}

// finishDeferral holds a cross-format stream's finish and usage until the
// upstream's usage is final, so the client gets one finish even when the
// upstream sends several.
type finishDeferral struct {
	target        adapter.Format
	holdFinish    bool
	keepRoleUsage bool
	finished      bool
	flushed       bool
	dropLogged    bool
	reason        string
	id            string
	model         string
	fallbackModel string
	usage         *adapter.CanonicalUsage
	anthropic     *adapter.AnthropicStreamEncoder
	cohere        *adapter.CohereStreamEncoder
	responses     *adapter.ResponsesStreamEncoder
	gemini        *adapter.GeminiStreamEncoder
	chat          *adapter.OpenAIChatStreamEncoder
	geminiCalls   *adapter.GeminiCallIndexer
}

// geminiClientFinish tracks tool calls across a Gemini upstream for a client
// whose encoder does not. Gemini reports STOP after a functionCall, and an
// OpenAI-wire or Mistral client that trusts finish_reason cancels the tool
// (ENG-2787). Truncation and safety finishes stay as decoded.
type geminiClientFinish struct {
	calls   *adapter.GeminiCallIndexer
	sawTool bool
}

func (g *geminiClientFinish) prepare(chunk *adapter.CanonicalStreamChunk) {
	g.calls.Renumber(chunk.ToolCallDeltas)
	if len(chunk.ToolCallDeltas) > 0 {
		g.sawTool = true
	}
	if g.sawTool && chunk.FinishReason == "stop" {
		chunk.FinishReason = "tool_calls"
	}
}

func emitGeminiUpstream(
	emit func([][]byte) bool,
	registry providerCodec,
	payload []byte,
	source, target adapter.Format,
	finish *geminiClientFinish,
	logger *slog.Logger,
) bool {
	canonical, err := registry.DecodeStreamChunkFor(payload, target)
	if err != nil {
		logger.Warn("stream decode chunk failed", slog.String("error", err.Error()))
		return true
	}
	if canonical == nil || canonical.UpstreamErrorOnly() {
		return true
	}
	canonical.ProviderExtensions = nil
	finish.prepare(canonical)
	return encodeAndEmit(emit, registry, canonical, source, logger)
}

func newFinishDeferral(source, target adapter.Format, options streamOptions) *finishDeferral {
	switch source {
	case adapter.FormatOpenAI, adapter.FormatAzure:
		if adapter.IsSameWireFormat(target, adapter.FormatOpenAI) || target == adapter.FormatMistral {
			return nil
		}
		return &finishDeferral{target: target, holdFinish: true, fallbackModel: options.model,
			chat: adapter.NewOpenAIChatStreamEncoder(options.includeUsage)}
	case adapter.FormatBedrock:
		return &finishDeferral{target: target, holdFinish: true}
	case adapter.FormatAnthropic:
		encoder := adapter.NewAnthropicStreamEncoder(target)
		if options.signedReasoning && adapter.IsSameWireFormat(target, adapter.FormatBedrock) {
			encoder.EmitSignedReasoning()
		}
		return &finishDeferral{target: target, holdFinish: true, keepRoleUsage: true, anthropic: encoder}
	case adapter.FormatOpenAIResponses:
		return &finishDeferral{target: target, holdFinish: true, responses: adapter.NewResponsesStreamEncoder(adapter.WithResponsesClock(options.now))}
	case adapter.FormatGemini:
		return &finishDeferral{target: target, holdFinish: true, gemini: adapter.NewGeminiStreamEncoder()}
	case adapter.FormatCohere:
		return &finishDeferral{target: target, holdFinish: true, cohere: adapter.NewCohereStreamEncoder(target)}
	default:
		return nil
	}
}

// record merges chunk into d and reports whether the upstream's usage is now
// final: the upstream has finished and chunk is an event the target format
// sends only once, last, with the complete usage.
func (d *finishDeferral) record(chunk *adapter.CanonicalStreamChunk) bool {
	if d.id == "" {
		d.id = chunk.ID
	}
	if d.model == "" {
		d.model = chunk.Model
	}
	d.usage = adapter.MergeUsage(d.usage, chunk.Usage)
	if chunk.FinishReason != "" && !d.finished {
		d.finished = true
		d.reason = chunk.FinishReason
	}
	if d.chat != nil {
		return d.finished && chunk.StreamEnd
	}
	return d.finished && finalUsageEvent(d.target, chunk)
}

// recordUsage merges the usage of a chunk that arrived with an upstream error,
// whose finish an Anthropic, Cohere, Responses or Gemini client does not get,
// so a finish already recorded, or a Cohere client's ERROR message-end,
// carries it.
func (d *finishDeferral) recordUsage(chunk *adapter.CanonicalStreamChunk) {
	if d.flushed {
		return
	}
	d.usage = adapter.MergeUsage(d.usage, chunk.Usage)
}

// finalUsageEvent reports whether chunk is the target's closing usage event:
// Anthropic message_delta, Responses response.completed, Bedrock metadata or an
// OpenAI include_usage chunk. Gemini repeats usageMetadata on every chunk and
// an OpenAI-wire finish chunk may be followed by a usage chunk, so neither is
// final; those streams flush on [DONE] or when the upstream ends.
func finalUsageEvent(target adapter.Format, chunk *adapter.CanonicalStreamChunk) bool {
	if chunk.Usage == nil {
		return false
	}
	switch {
	case target == adapter.FormatAnthropic, target == adapter.FormatOpenAIResponses:
		return chunk.FinishReason != ""
	case target == adapter.FormatBedrock, adapter.IsSameWireFormat(target, adapter.FormatOpenAI):
		return chunk.FinishReason == "" && chunk.Role == "" && chunk.Delta == "" &&
			chunk.ReasoningDelta == "" && len(chunk.ToolCallDeltas) == 0
	default:
		return false
	}
}

// dropAfterFlush reports whether chunk arrived after the flushed finish and so
// must not reach the client, logging the first such chunk.
func (d *finishDeferral) dropAfterFlush(
	chunk *adapter.CanonicalStreamChunk,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if !d.flushed {
		return false
	}
	if chunk.StreamEnd && chunk.Role == "" && chunk.Delta == "" && chunk.ReasoningDelta == "" &&
		len(chunk.ToolCallDeltas) == 0 && chunk.Usage == nil && chunk.FinishReason == "" {
		return true
	}
	if !d.dropLogged {
		d.dropLogged = true
		logger.Warn("stream chunk after the flushed finish dropped",
			slog.String("target", string(d.target)),
			slog.String("source", string(source)),
			slog.Bool("content", chunk.Role != "" || chunk.Delta != "" || chunk.ReasoningDelta != "" || len(chunk.ToolCallDeltas) > 0),
			slog.Bool("usage", chunk.Usage != nil),
			slog.String("finish_reason", chunk.FinishReason),
		)
	}
	return true
}

// flushOnError flushes like flush, warning first when the usage merged so far
// has no output tokens and so is likely incomplete. An Anthropic client whose
// upstream failed before finishing gets an error event instead, and a
// Responses client whose response started response.failed.
func (d *finishDeferral) flushOnError(
	emit func([][]byte) bool,
	registry providerCodec,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if !d.finished {
		return d.abort(emit, "upstream stream failed", source, logger)
	}
	if !d.flushed && (d.usage == nil || d.usage.OutputTokens == 0) {
		logger.Warn("stream usage may be incomplete: upstream failed before sending output tokens",
			slog.String("target", string(d.target)),
			slog.String("source", string(source)),
		)
	}
	return d.flush(emit, registry, source, logger)
}

// end flushes when the upstream ends; an Anthropic client whose upstream ended
// without a finish gets an error event instead, a Cohere client whose message
// started an ERROR message-end, a Responses client whose response started
// response.failed, and a Gemini client an error object.
func (d *finishDeferral) end(
	emit func([][]byte) bool,
	registry providerCodec,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if d.chat != nil {
		if d.flushed {
			return true
		}
		// Gemini has no separate terminal event. Its finish is valid only after
		// a clean EOF; other upstreams must explicitly close their message.
		if adapter.IsSameWireFormat(d.target, adapter.FormatGemini) && d.finished {
			return d.flush(emit, registry, source, logger)
		}
		return d.abort(emit, "upstream stream ended before the message finished", source, logger)
	}
	if d.finished {
		return d.flush(emit, registry, source, logger)
	}
	const message = "upstream stream ended before the message finished"
	cohereStarted := d.cohere != nil && d.cohere.Started()
	responsesStarted := d.responses != nil && d.responses.Started()
	if !d.flushed && (d.anthropic != nil || d.gemini != nil || cohereStarted || responsesStarted) {
		logger.Warn("upstream stream ended without a finish; aborted the client stream with an error event",
			slog.String("target", string(d.target)),
			slog.String("source", string(source)),
		)
	}
	if cohereStarted {
		return d.abortCohere(emit, message, source, logger)
	}
	return d.abort(emit, message, source, logger)
}

// done flushes on the upstream's [DONE]. Anthropic, Cohere, Responses and
// Gemini clients whose upstream sent [DONE] without a finish get a stop, since
// it closed the stream cleanly, unless a Responses or Gemini client has a held
// tool call whose arguments are not valid JSON: nothing but a finish tells a
// whole call from a cut one, and a client executes the calls it gets, so that
// stream ends as one whose upstream ended without a finish does.
func (d *finishDeferral) done(
	emit func([][]byte) bool,
	registry providerCodec,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if d.chat != nil {
		return d.abort(emit, "upstream stream ended without its terminal event", source, logger)
	}
	if d.finished {
		return d.flush(emit, registry, source, logger)
	}
	if (d.responses != nil && !d.responses.HeldCallsComplete()) || (d.gemini != nil && !d.gemini.HeldCallsComplete()) {
		logger.Warn("upstream stream sent [DONE] without a finish while a tool call was incomplete; aborted the client stream with an error event",
			slog.String("target", string(d.target)),
			slog.String("source", string(source)),
		)
		return d.abort(emit, "upstream stream ended before its tool call arguments were complete", source, logger)
	}
	if d.anthropic != nil || d.cohere != nil || d.responses != nil || d.gemini != nil {
		d.finished = true
		d.reason = "stop"
	}
	return d.flush(emit, registry, source, logger)
}

// clientAborted reports whether an Anthropic client got an error event in
// place of message_stop, a Cohere client an ERROR message-end, a Responses
// client response.failed, or a Gemini client an error object.
func (d *finishDeferral) clientAborted() bool {
	return (d.anthropic != nil && d.anthropic.Aborted()) ||
		(d.chat != nil && d.chat.Aborted()) ||
		(d.cohere != nil && d.cohere.Aborted()) ||
		(d.responses != nil && d.responses.Aborted()) ||
		(d.gemini != nil && d.gemini.Failed())
}

// fail flushes or aborts the client stream for an upstream that failed with
// err, or sent upstreamErr as a payload, and returns the sequence error to
// yield. A Cohere client whose upstream finished before its transport failed
// gets that finish; otherwise it gets an ERROR message-end, unless the
// transport failed before its message started. A Gemini client whose upstream
// had not finished gets an error object. It returns false when the consumer
// stopped.
func (d *finishDeferral) fail(
	emit func([][]byte) bool,
	registry providerCodec,
	source adapter.Format,
	logger *slog.Logger,
	err error,
	upstreamErr *adapter.UpstreamStreamError,
) (bool, error) {
	terminated := d.flushed
	var ok bool
	switch {
	case d.chat != nil:
		ok = d.abort(emit, "upstream stream failed", source, logger)
	case d.gemini != nil && !d.finished:
		ok = d.failGemini(emit, "upstream stream failed", source, logger)
	case d.cohere == nil, upstreamErr == nil && d.finished:
		ok = d.flushOnError(emit, registry, source, logger)
	case upstreamErr != nil || d.cohere.Started():
		ok = d.abortCohere(emit, "upstream stream failed", source, logger)
	default:
		ok = true
	}
	if !ok {
		return false, nil
	}
	notify := d.chat != nil || d.anthropic != nil || d.gemini != nil ||
		(d.cohere != nil && (d.flushed || d.finished || d.cohere.Started())) ||
		(d.responses != nil && d.responses.Started())
	if !notify {
		return true, err
	}
	aborted := d.clientAborted()
	message := "upstream stream failed; the client stream ended with its terminal event"
	switch {
	case terminated:
		message = "upstream stream failed after the client got its terminal event"
	case aborted:
		message = "upstream stream failed; aborted the client stream with an error event"
	}
	logStreamFailure(logger, message, source, d.target, err, upstreamErr, aborted)
	return true, &ClientNotifiedStreamError{Err: err}
}

// failGemini ends a Gemini client's stream with an error object carrying
// message, withholding its held tool calls, unless the stream already ended.
func (d *finishDeferral) failGemini(
	emit func([][]byte) bool,
	message string,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if d.flushed {
		return true
	}
	d.flushed = true
	lines := d.gemini.Fail(message)
	d.logGemini(source, logger)
	return len(lines) == 0 || emit(lines)
}

// abortCohere ends a Cohere client's message with an ERROR finish carrying
// message and the usage merged so far, whether or not the upstream had
// finished: its message is not known to be whole.
func (d *finishDeferral) abortCohere(
	emit func([][]byte) bool,
	message string,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if d.flushed {
		return true
	}
	d.flushed = true
	lines := d.cohere.Abort(message, d.usage)
	d.logCohereDropped(source, logger)
	return emit(lines)
}

func (d *finishDeferral) logCohereDropped(source adapter.Format, logger *slog.Logger) {
	deltas, tools := d.cohere.Dropped()
	if deltas == 0 && tools == 0 {
		return
	}
	logger.Warn("cohere stream dropped tool call content",
		slog.String("target", string(d.target)),
		slog.String("source", string(source)),
		slog.Int("argument_deltas", deltas),
		slog.Int("dropped_tool_calls", tools),
	)
}

func (d *finishDeferral) abort(
	emit func([][]byte) bool,
	message string,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if d.flushed {
		return true
	}
	switch {
	case d.chat != nil:
		d.flushed = true
		return emit(d.chat.Abort(message))
	case d.anthropic != nil:
		d.flushed = true
		return emit(d.anthropic.Abort(message))
	case d.responses != nil && d.responses.Started():
		d.flushed = true
		lines := d.responses.Abort(message, d.usage)
		d.logResponsesDropped(source, logger)
		return emit(lines)
	case d.gemini != nil:
		return d.failGemini(emit, message, source, logger)
	default:
		return true
	}
}

// keepalive emits the Responses encoder's keepalive comment when one is due.
// It returns false when the consumer stopped.
func (d *finishDeferral) keepalive(emit func([][]byte) bool) bool {
	if d.responses == nil {
		return true
	}
	lines := d.responses.Keepalive()
	return len(lines) == 0 || emit(lines)
}

func (d *finishDeferral) logResponsesDropped(source adapter.Format, logger *slog.Logger) {
	nameless, withheld := d.responses.Dropped(), d.responses.Withheld()
	if nameless == 0 && withheld == 0 {
		return
	}
	logger.Warn("responses stream dropped tool calls",
		slog.String("target", string(d.target)),
		slog.String("source", string(source)),
		slog.Int("nameless_tool_calls", nameless),
		slog.Int("withheld_tool_calls", withheld),
	)
}

// flush emits the held finish with the merged usage at most once, and nothing
// when the upstream never finished. It returns false when the consumer stopped.
func (d *finishDeferral) flush(
	emit func([][]byte) bool,
	registry providerCodec,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	if !d.finished || d.flushed {
		return true
	}
	d.flushed = true
	chunk := &adapter.CanonicalStreamChunk{ID: d.id, Model: d.model, Usage: d.usage}
	if chunk.Model == "" && d.chat != nil {
		chunk.Model = d.fallbackModel
	}
	if d.holdFinish {
		chunk.FinishReason = d.reason
	}
	if chunk.FinishReason == "" && chunk.Usage == nil {
		return true
	}
	if d.chat != nil {
		return emit(d.chat.Finish(chunk))
	}
	if d.anthropic != nil {
		lines := d.anthropic.Finish(chunk)
		d.logFinish(chunk.FinishReason, source, logger)
		return emit(lines)
	}
	if d.cohere != nil {
		lines := d.cohere.Finish(chunk)
		d.logCohereDropped(source, logger)
		return emit(lines)
	}
	if d.responses != nil {
		lines := d.responses.Finish(chunk)
		d.logResponsesFinish(chunk.FinishReason, source, logger)
		return len(lines) == 0 || emit(lines)
	}
	if d.gemini != nil {
		lines := d.gemini.Finish(chunk)
		d.logGemini(source, logger)
		return len(lines) == 0 || emit(lines)
	}
	return encodeAndEmit(emit, registry, chunk, source, logger)
}

// logFinish warns about a finish an Anthropic client cannot be told
// faithfully: one reporting an upstream failure, which it gets as an error
// event, one whose tool call content it did not get, or one it gets as a plain
// end_turn.
func (d *finishDeferral) logFinish(reason string, source adapter.Format, logger *slog.Logger) {
	_, failed := adapter.FinishFailure(reason)
	deltas, tools := d.anthropic.Dropped()
	unmapped := !d.anthropic.Aborted() && adapter.AnthropicStopReasonUnmapped(reason)
	var message string
	switch {
	case failed:
		message = "upstream finished the stream with a failure reason"
	case deltas > 0 || tools > 0:
		message = "anthropic stream dropped tool call content"
	case unmapped:
		message = "upstream finish reason has no Anthropic stop_reason; sent end_turn"
	default:
		return
	}
	logger.Warn(message,
		slog.String("target", string(d.target)),
		slog.String("source", string(source)),
		slog.String("finish_reason", reason),
		slog.Bool("client_aborted", d.clientAborted()),
		slog.Int("argument_deltas", deltas),
		slog.Int("nameless_tool_calls", tools),
		slog.Bool("stop_reason_unmapped", unmapped),
	)
}

// logGemini logs what the Gemini encoder could not send once the client
// stream has ended.
func (d *finishDeferral) logGemini(source adapter.Format, logger *slog.Logger) {
	d.logGeminiEncodeError(source, logger)
	nameless, withheld := d.gemini.Dropped(), d.gemini.Withheld()
	if nameless == 0 && withheld == 0 {
		return
	}
	logger.Warn("gemini stream dropped tool calls",
		slog.String("target", string(d.target)),
		slog.String("source", string(source)),
		slog.Int("nameless_tool_calls", nameless),
		slog.Int("withheld_tool_calls", withheld),
	)
}

func (d *finishDeferral) logGeminiEncodeError(source adapter.Format, logger *slog.Logger) {
	if err := d.gemini.TakeEncodeError(); err != nil {
		logger.Warn("stream encode chunk failed",
			slog.String("target", string(d.target)),
			slog.String("source", string(source)),
			slog.String("error", err.Error()),
		)
	}
}

func (d *finishDeferral) logResponsesFinish(reason string, source adapter.Format, logger *slog.Logger) {
	if _, failed := adapter.FinishFailure(reason); failed {
		logger.Warn("upstream finished the stream with a failure reason",
			slog.String("target", string(d.target)),
			slog.String("source", string(source)),
			slog.String("finish_reason", reason),
			slog.Bool("client_aborted", d.clientAborted()),
		)
	}
	d.logResponsesDropped(source, logger)
}

func (d *finishDeferral) encode(
	emit func([][]byte) bool,
	registry providerCodec,
	chunk *adapter.CanonicalStreamChunk,
	source adapter.Format,
	logger *slog.Logger,
) bool {
	var lines [][]byte
	switch {
	case d.chat != nil:
		content := *chunk
		if content.ID == "" {
			content.ID = d.id
		}
		if content.Model == "" {
			content.Model = d.model
			if content.Model == "" {
				content.Model = d.fallbackModel
			}
		}
		lines = d.chat.Content(&content)
	case d.anthropic != nil:
		lines = d.anthropic.Content(chunk)
	case d.cohere != nil:
		lines = d.cohere.Content(chunk)
	case d.responses != nil:
		lines = d.responses.Content(chunk)
	case d.gemini != nil:
		lines = d.gemini.Content(chunk)
		d.logGeminiEncodeError(source, logger)
	default:
		return encodeAndEmit(emit, registry, chunk, source, logger)
	}
	return len(lines) == 0 || emit(lines)
}

// emitDeferred re-encodes a chunk without its usage, and without its finish
// when deferred holds it, so the client gets them once from flush with the
// merged usage instead of per chunk, the last of which may lack the cache
// counts. It returns false when the consumer stopped, and, for an Anthropic,
// Cohere, Responses or Gemini client, the error the upstream sent in payload, if any, after emitting
// the content that came with it; other clients get the rest of that payload as
// usual.
func emitDeferred(
	emit func([][]byte) bool,
	registry providerCodec,
	payload []byte,
	source, target adapter.Format,
	deferred *finishDeferral,
	logger *slog.Logger,
) (bool, *adapter.UpstreamStreamError) {
	canonical, err := registry.DecodeStreamChunkFor(payload, target)
	if err != nil {
		logger.Warn("stream decode chunk failed", slog.String("error", err.Error()))
		if deferred.chat != nil {
			return true, &adapter.UpstreamStreamError{Message: "upstream stream could not be decoded"}
		}
		return true, nil
	}
	if canonical == nil || canonical.DropGuardOnlyToolCalls() {
		return true, nil
	}
	deferred.geminiCalls.Renumber(canonical.ToolCallDeltas)
	if canonical.UpstreamError != nil {
		if deferred.chat != nil {
			return true, canonical.UpstreamError
		}
		// Only a Chat Completions client fails its stream on an unreadable
		// event; the other clients skip it, as they skip a decode error.
		if canonical.UpstreamError.DecoderFailure() {
			logger.Warn("stream decode chunk failed", slog.String("error", canonical.UpstreamError.Message))
			return true, nil
		}
		if deferred.anthropic != nil || deferred.cohere != nil || deferred.responses != nil || deferred.gemini != nil {
			deferred.recordUsage(canonical)
			content := adapter.CanonicalStreamChunk{
				ID:             canonical.ID,
				Model:          canonical.Model,
				Role:           canonical.Role,
				Delta:          canonical.Delta,
				ToolCallDeltas: canonical.ToolCallDeltas,
			}
			if !deferred.encode(emit, registry, &content, source, logger) {
				return false, nil
			}
			return true, canonical.UpstreamError
		}
		if canonical.UpstreamErrorOnly() {
			return true, nil
		}
	}
	if deferred.dropAfterFlush(canonical, source, logger) {
		return true, nil
	}
	terminal := deferred.record(canonical)
	if deferred.chat != nil {
		if target == adapter.FormatAnthropic && (deferred.id == "" || deferred.model == "") {
			return true, &adapter.UpstreamStreamError{Message: "upstream stream omitted its message identity"}
		}
		if canonical.StreamEnd && !deferred.finished {
			return true, &adapter.UpstreamStreamError{Message: "upstream stream ended without a finish reason"}
		}
	}
	chunk := *canonical
	chunk.ProviderExtensions = nil
	if !deferred.keepRoleUsage || chunk.Role == "" {
		chunk.Usage = nil
	}
	if deferred.holdFinish {
		chunk.FinishReason = ""
	}
	if !deferred.encode(emit, registry, &chunk, source, logger) {
		return false, nil
	}
	return !terminal || deferred.flush(emit, registry, source, logger), nil
}

func encodeAndEmit(
	emit func([][]byte) bool,
	registry providerCodec,
	chunk *adapter.CanonicalStreamChunk,
	format adapter.Format,
	logger *slog.Logger,
) bool {
	lines, err := registry.EncodeStreamChunkFor(chunk, format)
	if err != nil {
		logger.Warn("stream encode chunk failed", slog.String("error", err.Error()))
		return true
	}
	if len(lines) == 0 {
		return true
	}
	return emit(lines)
}
