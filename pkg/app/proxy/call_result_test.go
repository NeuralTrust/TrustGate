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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/smithy-go"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

type netTimeout struct{}

func (netTimeout) Error() string   { return "i/o timeout" }
func (netTimeout) Timeout() bool   { return true }
func (netTimeout) Temporary() bool { return true }

var _ net.Error = netTimeout{}

// namedTimeout is a timeout with the HTTP client's own wording.
type namedTimeout string

func (n namedTimeout) Error() string { return string(n) }
func (namedTimeout) Timeout() bool   { return true }
func (namedTimeout) Temporary() bool { return true }

func TestCallResult(t *testing.T) {
	t.Parallel()
	neutral := routingdomain.CallResult{Kind: routingdomain.CallNeutral}
	success := routingdomain.CallResult{Kind: routingdomain.CallSuccess}
	failure := routingdomain.CallResult{Kind: routingdomain.CallFailure}
	status := func(code int, headers map[string][]string) *ProviderResponse {
		return &ProviderResponse{StatusCode: code, Headers: headers}
	}
	retryAfter := map[string][]string{"Retry-After": {"10"}}
	refused := &url.Error{Op: "Post", URL: "https://provider.invalid", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	var input []string
	decodeErr := json.Unmarshal([]byte(`{"x":1}`), &input)
	_, urlParseErr := http.NewRequest(http.MethodPost, "https://example.invalid/v1beta/models/gemini-%zz:generateContent", nil)
	if urlParseErr == nil {
		t.Fatal("expected a URL parse error")
	}
	cases := []struct {
		name     string
		resp     *ProviderResponse
		err      error
		caller   bool
		shared   bool
		awaiting bool
		want     routingdomain.CallResult
	}{
		{name: "no headers in time after the request reached the provider", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: namedTimeout("net/http: timeout awaiting response headers")}, awaiting: true, want: neutral},
		{name: "connection closed after the request reached the provider", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: io.EOF}, awaiting: true, want: failure},
		{name: "429 on a route keyed by no model", resp: status(http.StatusTooManyRequests, retryAfter), shared: true, want: neutral},
		{name: "rate limit in a 2xx body on a route keyed by no model", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"type":"insufficient_quota","message":"q"}}`)}, shared: true, want: neutral},
		{name: "503 on a route keyed by no model", resp: status(http.StatusServiceUnavailable, nil), shared: true, want: failure},
		{name: "registry credential failing on a route keyed by no model", err: registrydomain.ErrSecretUnavailable, shared: true, want: failure},
		{name: "TLS handshake timeout", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: namedTimeout("net/http: TLS handshake timeout")}, want: failure},
		{name: "our deadline before any response", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: context.DeadlineExceeded}, want: failure},
		{name: "read timeout while reading the body", err: fmt.Errorf("failed to read response body: %w", &net.OpError{Op: "read", Net: "tcp", Err: netTimeout{}}), want: neutral},
		{name: "timeout while reading the body", err: fmt.Errorf("failed to read response body: %w", namedTimeout("context deadline exceeded (Client.Timeout or context cancellation while reading body)")), want: neutral},
		{name: "client cancelled while dialling", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: &net.OpError{Op: "dial", Net: "tcp", Err: context.Canceled}}, want: neutral},
		{name: "connection closed before any response", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: io.EOF}, want: failure},
		{name: "HTTP/2 connection closed before any response", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: io.ErrUnexpectedEOF}, want: failure},
		{name: "HTTP/2 GOAWAY then close before any response", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: errors.New(`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug=""`)}, want: failure},
		{name: "HTTP/2 GOAWAY then close while reading the body", err: fmt.Errorf("failed to read response body: %w", errors.New(`http2: server sent GOAWAY and closed the connection; LastStreamID=3, ErrCode=NO_ERROR, debug=""`)), want: failure},
		{name: "empty answer a decoder reports as EOF", err: fmt.Errorf("decoding chat response: %w", io.EOF), want: neutral},
		{name: "HTTP/2 stream reset by the server", err: errors.New("stream error: stream ID 3; INTERNAL_ERROR; received from peer"), want: failure},
		{name: "no response headers in time", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: namedTimeout("net/http: timeout awaiting response headers")}, want: failure},
		{name: "request the transport refused to send", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: errors.New(`net/http: invalid header field value for "X-Caller"`)}, want: neutral},
		{name: "200", resp: status(http.StatusOK, nil), want: success},
		{name: "stream", resp: &ProviderResponse{StatusCode: http.StatusOK, Stream: iter.Seq2[[]byte, error](func(func([]byte, error) bool) {})}, want: success},
		{name: "200 carrying a provider error", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)}, want: failure},
		{name: "200 carrying a quota error on a stored key", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"type":"insufficient_quota","message":"quota"}}`)}, want: failure},
		{name: "200 carrying a quota error on the caller's key", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"type":"insufficient_quota","message":"quota"}}`)}, caller: true, want: neutral},
		{name: "200 carrying an overloaded error on the caller's key", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"type":"overloaded_error","message":"busy"}}`)}, caller: true, want: failure},
		{name: "request URL built from a model that does not parse", err: fmt.Errorf("failed to create HTTP request: %w", urlParseErr), want: neutral},
		{name: "200 with a null error", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"object":"response","error": null,"output":[]}`)}, want: success},
		{name: "200 carrying an error about the request", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"type":"invalid_request_error","message":"bad"}}`)}, want: neutral},
		{name: "200 carrying a numeric 503 code", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"code":503,"message":"busy"}}`)}, want: failure},
		{name: "200 carrying a Gemini resource exhausted status", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`)}, want: failure},
		{name: "200 carrying a message the gateway fails over on", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"message":"The server had an error, please try again"}}`)}, want: failure},
		{name: "200 carrying an error named only in prose", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"message":"tool internal_lookup unavailable"}}`)}, want: neutral},
		{name: "200 carrying a string error", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":"Service overloaded"}`)}, want: neutral},
		{name: "200 carrying an error the gateway fails over on", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"message":"Service temporarily unavailable, try again"}}`)}, want: failure},
		{name: "200 carrying an error the gateway fails over on, on the caller's key", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"message":"Service temporarily unavailable, try again"}}`)}, caller: true, want: neutral},
		{name: "200 carrying a server error type the gateway fails over on", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"type":"server_error"}}`)}, want: failure},
		{name: "200 with an error object below the top level", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"choices":[{"error":{"type":"server_error"}}]}`)}, want: success},
		{name: "200 with a null code", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"error":{"code":null,"type":"overloaded_error","message":"m"}}`)}, want: failure},
		{name: "200 whose content mentions an error", resp: &ProviderResponse{StatusCode: http.StatusOK, Body: []byte(`{"choices":[{"message":{"content":"the \"error\" field is empty"}}]}`)}, want: success},
		{name: "500", resp: status(http.StatusInternalServerError, nil), want: failure},
		{name: "503", resp: status(http.StatusServiceUnavailable, nil), want: failure},
		{name: "408", resp: status(http.StatusRequestTimeout, nil), want: failure},
		{name: "429 without retry-after", resp: status(http.StatusTooManyRequests, nil), want: failure},
		{
			name: "429 with retry-after",
			resp: status(http.StatusTooManyRequests, retryAfter),
			want: routingdomain.CallResult{Kind: routingdomain.CallFailure, RetryAfter: 10 * time.Second},
		},
		{name: "429 on the caller's own key", resp: status(http.StatusTooManyRequests, retryAfter), caller: true, want: neutral},
		{name: "500 on the caller's own key", resp: status(http.StatusInternalServerError, nil), caller: true, want: failure},
		{name: "429 with unusable retry-after", resp: status(http.StatusTooManyRequests, map[string][]string{"Retry-After": {"later"}}), want: failure},
		{name: "503 retry-after is ignored", resp: status(http.StatusServiceUnavailable, retryAfter), want: failure},
		{name: "400", resp: status(http.StatusBadRequest, nil), want: neutral},
		{name: "401", resp: status(http.StatusUnauthorized, nil), want: neutral},
		{name: "404", resp: status(http.StatusNotFound, nil), want: neutral},
		{name: "302", resp: status(http.StatusFound, nil), want: neutral},
		{name: "nil response", want: failure},
		{name: "our timeout once connected", err: fmt.Errorf("call: %w", context.DeadlineExceeded), want: neutral},
		{name: "network timeout once connected", err: netTimeout{}, want: neutral},
		{name: "dial timeout", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: &net.OpError{Op: "dial", Net: "tcp", Err: netTimeout{}}}, want: failure},
		{name: "connection reset", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}}, want: failure},
		{name: "client cancelled, as the HTTP client reports it", err: &url.Error{Op: "Post", URL: "https://provider.invalid", Err: context.Canceled}, want: neutral},
		{name: "connection refused", err: fmt.Errorf("invoke: %w", refused), want: failure},
		{name: "client cancelled", err: fmt.Errorf("call: %w", context.Canceled), want: neutral},
		{name: "registry credential acquisition", err: fmt.Errorf("%w: sts", registrydomain.ErrCredentialAcquisition), want: failure},
		{name: "caller credential acquisition", err: fmt.Errorf("%w: iam", registrydomain.ErrCredentialAcquisition), caller: true, want: neutral},
		{name: "caller credential rejected", err: registrydomain.ErrCallerCredentialRejected, want: neutral},
		{name: "secret unavailable", err: registrydomain.ErrSecretUnavailable, want: failure},
		{name: "body that does not adapt", err: fmt.Errorf("adapt request (openai->cohere): %w", decodeErr), want: neutral},
		{name: "missing caller key", err: errors.New("API key is required for this provider"), caller: true, want: neutral},
		{name: "error not known to be the route's", err: errors.New("provider bedrock native: response too large"), want: neutral},
		{name: "body read cut short", err: fmt.Errorf("failed to read response body: %w", io.ErrUnexpectedEOF), want: failure},
		{name: "provider answer that does not decode", err: fmt.Errorf("watsonx: decoding chat response: %w", decodeErr), want: neutral},
		{name: "caller key and unreachable provider", err: fmt.Errorf("invoke: %w", refused), caller: true, want: failure},
		{name: "decode error the adapter wrapped", err: fmt.Errorf("adapt: %w", &adapter.RequestDecodeError{}), want: neutral},
		{name: "model not allowed", err: ErrModelNotAllowed, want: neutral},
		{name: "invalid payload", err: ErrInvalidRequestPayload, want: neutral},
		{name: "capability not supported", err: ErrCapabilityNotSupported, want: neutral},
		{name: "model not chat capable", err: ErrModelNotChatCapable, want: neutral},
		{name: "context window exceeded", err: ErrContextWindowExceeded, want: neutral},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := callResult(tc.resp, tc.err, callTraits{callerCredentials: tc.caller, sharedKey: tc.shared, awaitingAnswer: tc.awaiting}); got != tc.want {
				t.Fatalf("callResult = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestPassthroughAuth(t *testing.T) {
	t.Parallel()
	gatewayID := ids.New[ids.GatewayKind]()
	stored, err := registrydomain.NewLLMRegistry(gatewayID, "stored", "",
		&registrydomain.LLMTarget{Provider: "openai", Auth: registrydomain.NewAPIKeyAuth("sk-1")})
	if err != nil {
		t.Fatal(err)
	}
	caller, err := registrydomain.NewLLMRegistry(gatewayID, "caller", "",
		&registrydomain.LLMTarget{Provider: "openai", Auth: &registrydomain.TargetAuth{Type: registrydomain.AuthTypePassthrough}})
	if err != nil {
		t.Fatal(err)
	}
	if passthroughAuth(stored) || passthroughAuth(nil) {
		t.Fatal("a stored credential is not the caller's")
	}
	if !passthroughAuth(caller) {
		t.Fatal("a passthrough registry calls with the caller's credential")
	}
}

func TestCarriesErrorKey(t *testing.T) {
	t.Parallel()
	cases := []struct {
		body string
		want bool
	}{
		{body: `{"error":{"type":"overloaded_error"}}`, want: true},
		{body: `{"type":"error", "error" :  { "type": "x"}}`, want: true},
		{body: `{"error":null,"output":[]}`, want: false},
		{body: `{"error":"plain string"}`, want: true},
		{body: `{"error":0}`, want: false},
		{body: `{"content":"an \"error\" in text","error":{"code":"rate_limit"}}`, want: true},
		{body: `{"content":"\"error\": not an object"}`, want: false},
		{body: `{"choices":[]}`, want: false},
		{body: ``, want: false},
	}
	for _, tc := range cases {
		if got := carriesErrorKey([]byte(tc.body)); got != tc.want {
			t.Errorf("carriesErrorKey(%s) = %v, want %v", tc.body, got, tc.want)
		}
	}
}

func TestCauseResult(t *testing.T) {
	t.Parallel()
	cases := []struct {
		cause  string
		caller bool
		want   routingdomain.CallResultKind
	}{
		{cause: "overloaded_error", want: routingdomain.CallFailure},
		{cause: "server_error internal", want: routingdomain.CallFailure},
		{cause: "api_error", want: routingdomain.CallFailure},
		{cause: "502", want: routingdomain.CallFailure},
		{cause: "UNAVAILABLE", want: routingdomain.CallFailure},
		{cause: "InternalServerException", want: routingdomain.CallFailure},
		{cause: "ServiceUnavailableException", want: routingdomain.CallFailure},
		{cause: "rate_limit_error", want: routingdomain.CallFailure},
		{cause: "429", want: routingdomain.CallFailure},
		{cause: "429", caller: true, want: routingdomain.CallNeutral},
		{cause: "ThrottlingException", caller: true, want: routingdomain.CallNeutral},
		{cause: "overloaded_error", caller: true, want: routingdomain.CallFailure},
		{cause: "invalid_request_error", want: routingdomain.CallNeutral},
		{cause: "ValidationException", want: routingdomain.CallNeutral},
		{cause: "400", want: routingdomain.CallNeutral},
		{cause: "4290", want: routingdomain.CallNeutral},
		{cause: "content_filter", want: routingdomain.CallNeutral},
		{cause: "", want: routingdomain.CallNeutral},
	}
	for _, tc := range cases {
		if got := causeResult(tc.cause, tc.caller); got.Kind != tc.want {
			t.Errorf("causeResult(%q, caller=%v) = %v, want %v", tc.cause, tc.caller, got.Kind, tc.want)
		}
	}
}

func decoderFailure(t *testing.T) *adapter.UpstreamStreamError {
	t.Helper()
	chunk := decodeChunk(adapter.NewRegistry(), []byte(`{"type":"content_block_delta","delta":`), adapter.FormatAnthropic)
	if chunk == nil || !chunk.UpstreamError.DecoderFailure() {
		t.Fatalf("expected a decoder failure, got %+v", chunk)
	}
	return chunk.UpstreamError
}

func TestStreamEnding(t *testing.T) {
	t.Parallel()
	overloaded := &adapter.UpstreamStreamError{Cause: "overloaded_error"}
	invalid := &adapter.UpstreamStreamError{Cause: "invalid_request_error"}
	text := &adapter.CanonicalStreamChunk{Delta: "hi"}
	trackedFor := func(target adapter.Format) *streamEnding {
		e := &streamEnding{}
		e.track(target)
		return e
	}
	tracked := func() *streamEnding { return trackedFor(adapter.FormatAnthropic) }

	e := tracked()
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{UpstreamError: decoderFailure(t)})
	if e.upstream != nil || e.complete {
		t.Fatal("an event the gateway could not decode is not the upstream's error")
	}
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{UpstreamError: overloaded})
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{UpstreamError: invalid})
	if e.upstream != overloaded || !e.complete || !e.failed() || e.answered() {
		t.Fatalf("the first error the upstream sent ends the stream: %+v", e)
	}

	e = trackedFor(adapter.FormatGemini)
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{FinishReason: "stop"})
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{UpstreamError: overloaded})
	if !e.answered() || e.failed() {
		t.Fatalf("an error after a Gemini answer's finish does not change its ending: %+v", e)
	}

	e = tracked()
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{FinishReason: "end_turn"})
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{UpstreamError: overloaded})
	if e.upstream != overloaded {
		t.Fatalf("a finish reason does not end an answer whose wire ends with its own event: %+v", e)
	}

	for name, end := range map[string]func(*streamEnding){
		"[DONE]":       func(e *streamEnding) { e.see([]byte("data: [DONE]"), nil) },
		"stream end":   func(e *streamEnding) { e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{StreamEnd: true}) },
		"finish only":  func(e *streamEnding) { e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{FinishReason: "length"}) },
		"no more text": func(e *streamEnding) { e.see([]byte("data: x"), text) },
	} {
		e := tracked()
		end(e)
		e.closed()
		if want := name != "no more text" && name != "finish only"; e.answered() != want || e.truncated == want {
			t.Errorf("%s: %+v", name, e)
		}
	}

	e = tracked()
	e.see([]byte("data: x"), &adapter.CanonicalStreamChunk{PromptBlocked: "SAFETY"})
	if !e.complete || e.upstream == nil || causeResult(e.upstream.Cause, false) != neutralCall {
		t.Fatalf("a refused prompt ends the stream and is the request's: %+v", e)
	}

	untracked := &streamEnding{}
	untracked.track(adapter.FormatOpenAIImages)
	untracked.closed()
	if untracked.truncated || untracked.open() {
		t.Fatal("a format whose end the gateway does not read is never truncated")
	}

	var none *streamEnding
	none.track(adapter.FormatOpenAI)
	none.see([]byte("data: [DONE]"), nil)
	none.closed()
	if none.failed() || none.answered() || none.open() {
		t.Fatal("a nil ending never failed")
	}
}

func streamOf(items ...any) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		for _, item := range items {
			var ok bool
			switch v := item.(type) {
			case error:
				ok = yield(nil, v)
			case string:
				ok = yield([]byte(v), nil)
			}
			if !ok {
				return
			}
		}
	}
}

func TestJudgeStream(t *testing.T) {
	t.Parallel()
	neutral := routingdomain.CallResult{Kind: routingdomain.CallNeutral}
	success := routingdomain.CallResult{Kind: routingdomain.CallSuccess}
	failure := routingdomain.CallResult{Kind: routingdomain.CallFailure}
	reset := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	exception := func(kind string) string { return string(adapter.BedrockExceptionFrame(kind, "message")) }
	upstream := func(kind, message string) error {
		return &ClientNotifiedStreamError{Err: &adapter.UpstreamStreamError{Type: kind, Message: message, Cause: kind}}
	}
	cases := []struct {
		name      string
		stream    iter.Seq2[[]byte, error]
		rawFrames bool
		caller    bool
		stopAfter int
		ending    *streamEnding
		want      []routingdomain.CallResult
	}{
		{name: "in-band overloaded error on a clean sequence", stream: streamOf("a"), ending: &streamEnding{upstream: &adapter.UpstreamStreamError{Cause: "overloaded_error"}}, want: []routingdomain.CallResult{failure}},
		{name: "in-band request error on a clean sequence", stream: streamOf("a"), ending: &streamEnding{upstream: &adapter.UpstreamStreamError{Cause: "invalid_request_error"}}, want: []routingdomain.CallResult{neutral}},
		{name: "in-band error decides over the sequence error", stream: streamOf("a", context.Canceled), ending: &streamEnding{upstream: &adapter.UpstreamStreamError{Cause: "server_error"}}, want: []routingdomain.CallResult{failure}},
		{name: "truncated on a clean sequence", stream: streamOf("a"), ending: &streamEnding{truncated: true}, want: []routingdomain.CallResult{failure}},
		{name: "truncated and cut by an unknown error", stream: streamOf("a", errors.New("x")), ending: &streamEnding{truncated: true}, want: []routingdomain.CallResult{failure}},
		{name: "reset after the upstream finished", stream: streamOf("a", fmt.Errorf("read body: %w", reset)), ending: &streamEnding{complete: true}, want: []routingdomain.CallResult{success}},
		{name: "gateway error after the upstream finished", stream: streamOf("a", errors.New("upstream stream could not be completed")), ending: &streamEnding{complete: true}, want: []routingdomain.CallResult{success}},
		{name: "client went away, as the HTTP client reports it", stream: streamOf("a", &url.Error{Op: "Get", URL: "u", Err: context.Canceled}), want: []routingdomain.CallResult{neutral}},
		{name: "SDK throttling exception", stream: streamOf("a", fmt.Errorf("converse stream: %w", &smithy.GenericAPIError{Code: "ThrottlingException"})), want: []routingdomain.CallResult{failure}},
		{name: "SDK throttling exception on the caller's key", stream: streamOf("a", &smithy.GenericAPIError{Code: "ThrottlingException"}), caller: true, want: []routingdomain.CallResult{neutral}},
		{name: "SDK model stream error", stream: streamOf("a", &smithy.GenericAPIError{Code: "ModelStreamErrorException"}), want: []routingdomain.CallResult{failure}},
		{name: "SDK validation exception", stream: streamOf("a", &smithy.GenericAPIError{Code: "ValidationException"}), want: []routingdomain.CallResult{neutral}},
		{name: "read to its end", stream: streamOf("a", "b"), want: []routingdomain.CallResult{success}},
		{name: "connection reset midway", stream: streamOf("a", fmt.Errorf("read body: %w", reset), "b"), want: []routingdomain.CallResult{failure}},
		{name: "times out midway", stream: streamOf("a", context.DeadlineExceeded), want: []routingdomain.CallResult{neutral}},
		{name: "passthrough stream ends before its terminal event", stream: streamOf("a", errPassthroughUnterminated), want: []routingdomain.CallResult{failure}},
		{name: "provider overloaded event", stream: streamOf("a", upstream("overloaded_error", "Overloaded")), want: []routingdomain.CallResult{failure}},
		{name: "provider rate limit event on a stored key", stream: streamOf("a", upstream("rate_limit_error", "slow down")), want: []routingdomain.CallResult{failure}},
		{name: "provider rate limit event on the caller's key", stream: streamOf("a", upstream("rate_limit_error", "slow down")), caller: true, want: []routingdomain.CallResult{neutral}},
		{name: "provider event about the request", stream: streamOf("a", upstream("invalid_request_error", "prompt too long")), want: []routingdomain.CallResult{neutral}},
		{name: "event the gateway could not decode, as a decoder reports it", stream: streamOf("a", &ClientNotifiedStreamError{Err: decoderFailure(t)}), want: []routingdomain.CallResult{neutral}},
		{name: "event the gateway could not decode", stream: streamOf("a", upstream("", "upstream stream could not be decoded")), want: []routingdomain.CallResult{neutral}},
		{name: "line over the scanner limit", stream: streamOf("a", fmt.Errorf("sse scanner error: %w", bufio.ErrTooLong)), want: []routingdomain.CallResult{neutral}},
		{name: "unknown error", stream: streamOf("a", errors.New("something else")), want: []routingdomain.CallResult{neutral}},
		{name: "cut by the client going away", stream: streamOf("a", fmt.Errorf("read: %w", context.Canceled)), want: []routingdomain.CallResult{neutral}},
		{name: "client stops reading", stream: streamOf("a", "b", "c"), stopAfter: 1, want: []routingdomain.CallResult{neutral}},
		{name: "native stream throttled", stream: streamOf("frame", exception("throttlingException")), rawFrames: true, want: []routingdomain.CallResult{failure}},
		{name: "native stream throttled on the caller's key", stream: streamOf("frame", exception("throttlingException")), rawFrames: true, caller: true, want: []routingdomain.CallResult{neutral}},
		{name: "native stream internal error", stream: streamOf("frame", exception("internalServerException")), rawFrames: true, want: []routingdomain.CallResult{failure}},
		{name: "native stream validation error", stream: streamOf("frame", exception("validationException")), rawFrames: true, want: []routingdomain.CallResult{neutral}},
		{name: "native stream ends cleanly", stream: streamOf("frame"), rawFrames: true, want: []routingdomain.CallResult{success}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got []routingdomain.CallResult
			wrapped := judgeStream(tc.stream, tc.rawFrames, tc.caller, tc.ending, func(r routingdomain.CallResult) { got = append(got, r) })
			read := 0
			for _, err := range wrapped {
				if err != nil {
					t.Logf("stream error: %v", err)
				}
				read++
				if tc.stopAfter > 0 && read >= tc.stopAfter {
					break
				}
			}
			if len(got) != len(tc.want) || (len(got) > 0 && got[0] != tc.want[0]) {
				t.Fatalf("reported %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestJudgeStream_NeverReadReportsNothing(t *testing.T) {
	t.Parallel()
	reported := false
	_ = judgeStream(streamOf("a"), false, false, nil, func(routingdomain.CallResult) { reported = true })
	if reported {
		t.Fatal("a stream nobody read reported a result")
	}
}

func BenchmarkCallResult(b *testing.B) {
	chat := []byte(`{"id":"x","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"` + strings.Repeat("token ", 20000) + `"}}]}`)
	responses := []byte(`{"id":"x","object":"response","error":null,"output":[{"type":"message","content":[{"type":"output_text","text":"` + strings.Repeat("token ", 20000) + `"}]}]}`)
	for _, bc := range []struct {
		name string
		body []byte
	}{{name: "chat_120KiB", body: chat}, {name: "responses_null_error_120KiB", body: responses}} {
		b.Run(bc.name, func(b *testing.B) {
			resp := &ProviderResponse{StatusCode: http.StatusOK, Body: bc.body}
			b.ReportAllocs()
			for b.Loop() {
				callResult(resp, nil, callTraits{})
			}
		})
	}
}
