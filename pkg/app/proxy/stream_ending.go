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

import "github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"

// streamEnding is how a provider stream's upstream ended, read from the
// upstream's own events as adaptStream decodes them, for the circuit breaker,
// which reads it once the stream is over. It does not depend on the client's
// wire format: what the client is sent, an error event, a synthesised finish
// or the upstream's lines verbatim, is decided by the adaptation and is not
// read here, so the same upstream bytes end the same way for every client.
type streamEnding struct {
	// tracked reports an upstream wire format whose end the gateway reads, so
	// a stream that closes before it was truncated.
	tracked bool
	// endsOnFinish reports a wire format whose answer ends with the finish
	// reason on its last chunk, Gemini's, which sends no closing event.
	// Elsewhere a finish reason can come before more of the answer, such as a
	// Responses tool call's or Anthropic's message_delta, so only [DONE] or
	// the terminal event ends it.
	endsOnFinish bool
	// complete reports that the upstream finished its answer: it sent [DONE],
	// its terminal event, the finish reason that ends a Gemini answer, an
	// in-band error or a refusal of the prompt. Anything it sends after that
	// does not change the ending.
	complete bool
	// upstream is the error the upstream sent in-band before it finished, or
	// its refusal of the prompt.
	upstream *adapter.UpstreamStreamError
	// truncated reports a tracked upstream that closed before it finished.
	truncated bool
}

// promptBlocked stands for an upstream that refused the prompt itself, which
// depends on the request and not on the route.
var promptBlocked = &adapter.UpstreamStreamError{Type: "prompt_blocked", Message: "upstream refused the prompt"}

func withStreamEnding(ending *streamEnding) streamOption {
	return func(o *streamOptions) { o.ending = ending }
}

// track starts tracking a stream from target, whose end the gateway reads
// only for the wire formats it knows the terminal of.
func (e *streamEnding) track(target adapter.Format) {
	if e != nil {
		e.tracked = newPassthroughEnd(target) != nil || target == adapter.FormatBedrock
		e.endsOnFinish = adapter.IsSameWireFormat(target, adapter.FormatGemini)
	}
}

// open reports whether the next upstream event can still change the ending,
// so it is worth decoding on that account.
func (e *streamEnding) open() bool {
	return e != nil && e.tracked && !e.complete
}

// see records one upstream line and its payload decoded for the upstream's
// format, nil when it carries none or did not decode.
func (e *streamEnding) see(line []byte, chunk *adapter.CanonicalStreamChunk) {
	if e == nil || e.complete {
		return
	}
	if isSSEDone(line) {
		e.complete = true
		return
	}
	if chunk == nil {
		return
	}
	switch {
	case chunk.UpstreamError != nil && !chunk.UpstreamError.DecoderFailure():
		e.upstream, e.complete = chunk.UpstreamError, true
	case chunk.PromptBlocked != "":
		e.upstream, e.complete = promptBlocked, true
	case chunk.StreamEnd, e.endsOnFinish && chunk.FinishReason != "":
		e.complete = true
	}
}

// closed records that the upstream closed its stream without an error.
func (e *streamEnding) closed() {
	if e != nil && e.tracked && !e.complete {
		e.truncated = true
	}
}

// answered reports an upstream that finished its answer without an error, so
// a failure after that, the upstream's or the gateway's, is not the route's.
func (e *streamEnding) answered() bool {
	return e != nil && e.complete && e.upstream == nil
}

// failed reports a stream that ended on an upstream error or before the
// upstream finished, although its sequence may have ended without an error.
func (e *streamEnding) failed() bool {
	return e != nil && (e.upstream != nil || e.truncated)
}
