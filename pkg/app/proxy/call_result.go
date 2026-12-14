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
	"context"
	"errors"
	"io"
	"iter"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

var (
	neutralCall = routingdomain.CallResult{Kind: routingdomain.CallNeutral}
	successCall = routingdomain.CallResult{Kind: routingdomain.CallSuccess}
	failureCall = routingdomain.CallResult{Kind: routingdomain.CallFailure}
)

// callResult reads one buffered upstream call the way the circuit breaker
// needs it, from the raw status, body and error rather than from the
// consumer's fallback triggers, so a destination answering fast 500s is a
// failure even when the Application treats a 500 as terminal. The breaker is
// shared by every caller of the route, so a call counts only when it says the
// route cannot serve: the provider could not be reached, answered with a
// server error or a rate limit, or the registry's own secret or credential
// could not be obtained. A call whose answer was coming but took long is left
// to the latency the strategy records, since its length depends on the
// request. Every other error depends on the request or is not known to be the
// route's, and is neutral. When the registry calls the provider with the
// caller's own credential, a rate limit or a credential error is the caller's
// too.
func callResult(resp *ProviderResponse, err error, traits callTraits) routingdomain.CallResult {
	if err != nil {
		return errorResult(err, traits)
	}
	if resp == nil {
		return failureCall
	}
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return successBodyResult(answerBody(resp), traits.rateLimitsNeutral())
	}
	if !backendFailureStatus(resp.StatusCode) {
		return neutralCall
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		return failureCall
	}
	if traits.rateLimitsNeutral() {
		return neutralCall
	}
	result := failureCall
	if delay, ok := registrydomain.ParseRetryAfter(http.Header(resp.Headers).Get("Retry-After"), time.Now()); ok {
		result.RetryAfter = delay
	}
	return result
}

// answerBody is the 2xx body as the provider sent it, before it was adapted to
// the client's format, when that body carried an error.
func answerBody(resp *ProviderResponse) []byte {
	if resp.upstreamAnswer != nil {
		return resp.upstreamAnswer
	}
	return providerWording(resp)
}

// successBodyResult judges a 2xx body by the error under its top-level
// "error" key, read as the stream decoders read an in-band error: one whose
// type, code or status names an outage or a rate limit counts. So does one the
// providerError markers name as retryable, the same markers that trigger reads;
// on the caller's own credential it is neutral, as it may be the caller's
// quota. Any other error is neutral, and a body with no error is a success.
// The body is the provider's own: the trigger reads the body as adapted to the
// client's format, which may have dropped the error.
func successBodyResult(body []byte, rateLimitsNeutral bool) routingdomain.CallResult {
	if !carriesErrorKey(body) {
		return successCall
	}
	cause, ok := adapter.ErrorBodyCause(body)
	if result := causeResult(cause, rateLimitsNeutral); ok && result != neutralCall {
		return result
	}
	if adapter.BodyCarriesRetryableError(body) && !rateLimitsNeutral {
		return failureCall
	}
	if !ok {
		return successCall
	}
	return neutralCall
}

// causeResult judges what an upstream error said about itself, its type,
// code and status, the same way for a 2xx body, an in-band stream error, a
// Bedrock exception frame and a Bedrock SDK exception. An outage counts. A
// rate limit counts, unless it is on the caller's own credential. Anything
// else, such as a rejected request, a timeout or an error with no cause, says
// nothing known about the route.
func causeResult(cause string, rateLimitsNeutral bool) routingdomain.CallResult {
	cause = strings.ToLower(cause)
	switch {
	case causeNames(cause, rateLimitCauses, rateLimitCodes):
		if rateLimitsNeutral {
			return neutralCall
		}
		return failureCall
	case causeNames(cause, outageCauses, outageCodes):
		return failureCall
	default:
		return neutralCall
	}
}

var (
	rateLimitCauses = []string{"rate_limit", "ratelimit", "insufficient_quota", "resource_exhausted", "throttl", "too_many_requests"}
	rateLimitCodes  = []string{"429"}
	outageCauses    = []string{"overloaded", "server_error", "api_error", "internal", "unavailable", "modelstreamerror"}
	outageCodes     = []string{"500", "502", "503", "504", "529"}
)

// causeNames reports whether cause contains one of words, or has one of codes
// as a whole word.
func causeNames(cause string, words, codes []string) bool {
	for _, word := range words {
		if strings.Contains(cause, word) {
			return true
		}
	}
	for _, field := range strings.Fields(cause) {
		for _, code := range codes {
			if field == code {
				return true
			}
		}
	}
	return false
}

func errorResult(err error, traits callTraits) routingdomain.CallResult {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, registrydomain.ErrCallerCredentialRejected), neverSent(err):
		return neutralCall
	case routeUnreachable(err, traits.awaitingAnswer):
		return failureCall
	case errors.Is(err, registrydomain.ErrSecretUnavailable), errors.Is(err, registrydomain.ErrCredentialAcquisition):
		if traits.callerCredentials {
			return neutralCall
		}
		return failureCall
	default:
		return neutralCall
	}
}

// routeUnreachable reports an error that shows the route did not serve the
// call: no response came back before the timeout, the provider could not be
// reached or closed the connection first, or it dropped an answer midway. The
// HTTP client wraps every error it returns before the response headers in a
// *url.Error, so a timeout there is one with no response. awaitingAnswer marks
// a buffered call whose request reached the provider in full: its headers come
// only once the whole answer is generated, so a timeout waiting for them
// measures the request rather than the route, and it is left to the latency
// the strategy records. A timeout once the answer is coming, while a body or a
// stream is read, does not count either.
func routeUnreachable(err error, awaitingAnswer bool) bool {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return (urlErr.Timeout() && !awaitingAnswer) || errors.Is(urlErr.Err, io.EOF) || connectionLost(urlErr.Err)
	}
	return connectionLost(err)
}

// connectionLost reports a connection the provider closed or broke before its
// answer was whole: a dial that failed, a refused or reset connection, a body
// or an HTTP/2 connection cut short (an unexpected EOF, or a GOAWAY followed by
// the close), or an HTTP/2 stream the server reset. The HTTP/2 errors are
// matched by their text: their types are internal to net/http. A plain EOF
// counts only before any response, inside the HTTP client's *url.Error, since
// a decoder also returns it for an empty body. A dial that timed out reaches
// it inside the *url.Error too, which routeUnreachable already counts.
func connectionLost(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return !opErr.Timeout()
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	message := err.Error()
	return strings.Contains(message, "http2: server sent GOAWAY and closed the connection") ||
		strings.Contains(message, "stream error: stream ID")
}

// neverSent reports a request URL that did not parse, such as one built from a
// model name the caller chose: the request never left the gateway, although
// the error it gets is a net.Error.
func neverSent(err error) bool {
	var urlErr *url.Error
	return errors.As(err, &urlErr) && urlErr.Op == "parse"
}

// carriesErrorKey reports whether body has an "error" key whose value is an
// object or a string, the shapes a provider error takes. It runs before the
// body is decoded, so a normal answer, including one with "error": null, is
// never parsed just to learn it carries no provider error.
func carriesErrorKey(body []byte) bool {
	key := []byte(`"error"`)
	for {
		i := bytes.Index(body, key)
		if i < 0 {
			return false
		}
		rest := bytes.TrimLeft(body[i+len(key):], " \t\r\n")
		if len(rest) > 0 && rest[0] == ':' {
			rest = bytes.TrimLeft(rest[1:], " \t\r\n")
			if len(rest) > 0 && (rest[0] == '{' || rest[0] == '"') {
				return true
			}
		}
		body = body[i+len(key):]
	}
}

// judgeStream wraps a provider stream so the breaker learns how it ended, not
// only that it started. ending is how adaptStream saw the upstream end, nil
// when the stream did not pass through it. A stream the client stopped
// reading is neutral. Otherwise an in-band upstream error decides by its
// cause, wherever the sequence put it; an upstream that finished its answer
// is a success even when a read failed after it; a tracked upstream that
// closed before it finished is a failure; a native Bedrock stream that ended
// on an exception frame is judged by the exception's type. Any other stream
// cut short by an error is judged by streamErrorResult, and any other stream
// read to its end is a success. report is called once at most; a stream that
// is never read reports nothing.
func judgeStream(
	stream iter.Seq2[[]byte, error],
	rawFrames bool,
	rateLimitsNeutral bool,
	ending *streamEnding,
	report func(routingdomain.CallResult),
) iter.Seq2[[]byte, error] {
	if stream == nil || report == nil {
		return stream
	}
	return func(yield func([]byte, error) bool) {
		reported := false
		var last []byte
		for line, err := range stream {
			if err != nil && !reported {
				reported = true
				report(streamErrorResult(err, rateLimitsNeutral, ending))
			}
			if rawFrames {
				last = line
			}
			if !yield(line, err) {
				if !reported {
					report(neutralCall)
				}
				return
			}
		}
		if !reported {
			report(streamEndResult(rawFrames, last, rateLimitsNeutral, ending))
		}
	}
}

// streamEndResult judges a stream whose sequence ended without an error.
func streamEndResult(rawFrames bool, last []byte, rateLimitsNeutral bool, ending *streamEnding) routingdomain.CallResult {
	switch {
	case ending != nil && ending.upstream != nil:
		return causeResult(ending.upstream.Cause, rateLimitsNeutral)
	case ending != nil && ending.truncated:
		return failureCall
	}
	if rawFrames {
		if exceptionType, ok := adapter.BedrockExceptionType(last); ok {
			return causeResult(exceptionType, rateLimitsNeutral)
		}
	}
	return successCall
}

// streamErrorResult judges an error that cut a stream short, with the same
// allow-list as a buffered call. An in-band upstream error the stream carried
// decides first; an upstream that had already finished its answer makes the
// error none of the route's, and the call a success. Otherwise a client that
// went away is neutral. An upstream that closed before its terminal event
// counts; an upstream error event or a Bedrock SDK exception is judged by its
// cause; a provider that dropped the connection counts; anything else, such as
// a timeout (once connected, a stream's length is the request's), a line over
// the scanner's limit or an event the gateway could not decode, is neutral.
func streamErrorResult(err error, rateLimitsNeutral bool, ending *streamEnding) routingdomain.CallResult {
	switch {
	case ending != nil && ending.upstream != nil:
		return causeResult(ending.upstream.Cause, rateLimitsNeutral)
	case ending.answered():
		return successCall
	case errors.Is(err, context.Canceled):
		return neutralCall
	case (ending != nil && ending.truncated) || errors.Is(err, errPassthroughUnterminated):
		return failureCall
	}
	var upstream *adapter.UpstreamStreamError
	if errors.As(err, &upstream) {
		if upstream.DecoderFailure() {
			return neutralCall
		}
		return causeResult(upstream.Cause, rateLimitsNeutral)
	}
	if code, ok := adapter.SDKErrorCode(err); ok {
		return causeResult(code, rateLimitsNeutral)
	}
	if !neverSent(err) && routeUnreachable(err, false) {
		return failureCall
	}
	return neutralCall
}

// callTraits is what the circuit breaker needs to know about a call besides
// its answer.
type callTraits struct {
	// callerCredentials: the registry called the provider with the caller's
	// own credential, so a rate limit or a credential error is the caller's.
	callerCredentials bool
	// sharedKey: the route is keyed by no model, so its calls go to whichever
	// allowed model the caller names, and a rate limit on one of them is not
	// the route's.
	sharedKey bool
	// awaitingAnswer: a buffered call whose request reached the provider in
	// full (see routeUnreachable).
	awaitingAnswer bool
}

func (t callTraits) rateLimitsNeutral() bool {
	return t.callerCredentials || t.sharedKey
}

// passthroughAuth reports a registry that calls the provider with the caller's
// own credential instead of a stored one.
func passthroughAuth(bk *registrydomain.Registry) bool {
	if bk == nil || bk.Managed {
		return false
	}
	auth := bk.EffectiveAuth()
	return auth != nil && auth.Type == registrydomain.AuthTypePassthrough
}
