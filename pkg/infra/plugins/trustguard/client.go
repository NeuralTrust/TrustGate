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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
)

const (
	evaluatePath         = "/v1/evaluate"
	consentEvaluatePath  = "/v2/evaluate"
	consentRoutingHeader = "X-TrustGuard-Verified-Consent"
	// engineHeader is how TrustGuard names the engine that answered: an organisation's collector is
	// served by v1 until the organisation is cut over to v2.
	engineHeader           = "X-TrustGuard-Engine"
	engineV1               = "v1"
	engineV2               = "v2"
	traceIDHeader          = "X-Trace-ID"
	playgroundOriginHeader = "X-AG-Playground"
	// maxResponseBytes is the floor of the answer a call reads, and the most the
	// token endpoint's answer may be. An evaluate answer is sized by what the
	// call sent (answerLimit).
	maxResponseBytes = 1 << 20

	// answerSlackBytes is what an answer may carry beyond the payload echoed
	// back: findings, ids and the rest of the envelope.
	answerSlackBytes = 64 << 10

	// evaluateTimeoutHeader tells TrustGuard how long, in milliseconds, this
	// call will wait. TrustGuard holds its detectors to a little less, so one
	// that runs out of time fails open inside the answer instead of outliving
	// the call and turning into a gateway timeout (ENG-1671).
	evaluateTimeoutHeader = "X-Evaluate-Timeout-Ms"
	// failureModeHeader tells TrustGuard what to do with a detector that cannot
	// run: open or closed. TrustGuard honours it only from TrustGate's token.
	failureModeHeader = "X-Failure-Mode"

	// peerService must match TrustGuard's own service.name, and evaluateSpanName
	// stays a bounded label rather than the request target.
	peerService      = "trustguard"
	evaluateSpanName = "trustguard.evaluate"
)

var errUnauthorized = errors.New("trustguard: unauthorized")

// rateLimitHeaderNames are forwarded from TrustGuard evaluate 429 to the gateway client.
var rateLimitHeaderNames = []string{
	"Retry-After",
	"X-RateLimit-Limit",
	"X-RateLimit-Remaining",
	"X-RateLimit-Reason",
}

// payloadTooLargeError is TrustGuard refusing the body for its size (HTTP 413).
// It is a verdict on the request's own content, so unlike a transport failure
// it is classified as input.
type payloadTooLargeError struct{}

func (e *payloadTooLargeError) Error() string {
	return "trustguard: payload too large"
}

// attachmentRejectedError is TrustGuard answering 400 "invalid attachment": the
// resolver could not fetch or decode an attachment this request carried. Like a
// 413 it is a verdict on the request's own content, so it is classified as
// input. A 400 with any other body says the call itself was malformed, which no
// client input can cause and is not this error.
type attachmentRejectedError struct{}

func (e *attachmentRejectedError) Error() string {
	return "trustguard: invalid attachment"
}

type rateLimitedError struct {
	headers map[string][]string
	body    []byte
}

func (e *rateLimitedError) Error() string {
	return "trustguard: rate limit exceeded"
}

// reason is the plan limit TrustGuard reports in X-RateLimit-Reason.
func (e *rateLimitedError) reason() string {
	if values := e.headers["X-RateLimit-Reason"]; len(values) > 0 {
		return values[0]
	}
	return ""
}

// entitlementsUnavailableError is returned when TrustGuard evaluate cannot
// resolve plan entitlements: a 503 whose JSON error is "rate limit entitlements
// unavailable". Any other 503, such as one from a load balancer or proxy in front
// of TrustGuard, is a transport failure. The plugin records the failure and
// continues: the buffered leg forwards the request, and a streamed block is
// allowed.
type entitlementsUnavailableError struct{}

func (e *entitlementsUnavailableError) Error() string {
	return "trustguard: " + entitlementsUnavailableMessage
}

// authRejectedError is returned when TrustGuard deliberately refuses the
// evaluate call (403, or 401 after token refresh) or the token call (400, 401,
// 403). The plugin records the failure and continues: the buffered leg
// forwards the request, and a streamed block is allowed. The guard is
// reachable and the plugin is misconfigured or unauthorized. code is the OAuth
// error code the token endpoint named, for the operator's log only; it never
// reaches the caller.
type authRejectedError struct {
	status int
	code   string
}

func (e *authRejectedError) Error() string {
	if e == nil {
		return "trustguard: unauthorized"
	}
	if e.code != "" {
		return fmt.Sprintf("trustguard: unauthorized status %d (%s)", e.status, e.code)
	}
	return fmt.Sprintf("trustguard: unauthorized status %d", e.status)
}

type client struct {
	http *http.Client
	// consentHTTP never follows a redirect: a verified-consent call carries the
	// user's own credential, which must reach only the configured endpoint.
	consentHTTP *http.Client
	// v2 sends the asset-based request to /v1/evaluate and reads its answer.
	v2 bool
}

type clientConfig struct {
	baseTransport http.RoundTripper
	v2Engine      bool
}

// Option configures the plugin beyond its required arguments.
type Option func(*clientConfig)

// withV2Engine points the client and the token manager at TrustGuard's /v2 engine.
func withV2Engine() Option {
	return func(cfg *clientConfig) { cfg.v2Engine = true }
}

func withBaseTransport(base http.RoundTripper) Option {
	return func(cfg *clientConfig) { cfg.baseTransport = base }
}

// newClient builds the evaluate client. Its Timeout is only a backstop:
// every call brings its own deadline, the deployment-wide timeout or the stream
// guard timeout, and a shorter client timeout would cap it without saying so.
// The backstop never sits below either.
func newClient(timeout time.Duration, opts ...Option) *client {
	cfg := clientConfig{baseTransport: http.DefaultTransport}
	for _, opt := range opts {
		opt(&cfg)
	}
	span := evaluateSpanName
	if cfg.v2Engine {
		span = v2EvaluateSpanName
	}
	base := &http.Client{
		Timeout:   max(defaultStreamingGuardTimeout, timeout),
		Transport: o11y.InternalTransportOver(cfg.baseTransport, peerService, span),
	}
	consent := *base
	consent.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client{v2: cfg.v2Engine, http: base, consentHTTP: &consent}
}

// answerLimit is the most an evaluate answer is read up to for a call that sent
// payloadBytes. A transform answers with the payload echoed back, attachments
// included, so a fixed limit would turn any masked payload above half of it into
// an answer that is too large; twice the payload plus a slack is what a faithful
// echo and its envelope can come to, and still bounds what a client can make the
// gateway read.
func answerLimit(payloadBytes int) int {
	return max(maxResponseBytes, 2*payloadBytes+answerSlackBytes)
}

func (c *client) Guard(ctx context.Context, baseURL, token, traceID string, body GuardRequest, playground bool) (*GuardResponse, error) {
	var wire any
	if c.v2 {
		wire = toV2Request(body, body.request)
	} else {
		wire = withInventory(body)
	}
	payload, err := marshalNoEscape(wire)
	if err != nil {
		return nil, fmt.Errorf("trustguard: marshal request: %w", err)
	}
	limit := answerLimit(len(payload))
	consent := body.UserToken != ""
	path := evaluatePath
	if consent {
		path = consentEvaluatePath
	}
	endpoint := strings.TrimRight(baseURL, "/") + path
	if consent {
		if err := checkConsentEndpoint(endpoint); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("trustguard: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", contentTypeJSON)
	if traceID != "" {
		req.Header.Set(traceIDHeader, traceID)
	}
	mode := body.FailureMode
	if mode == "" {
		mode = pluginutil.DefaultFailureMode
	}
	req.Header.Set(failureModeHeader, mode)
	if playground {
		req.Header.Set(playgroundOriginHeader, "1")
	}
	if deadline, ok := ctx.Deadline(); ok {
		if ms := time.Until(deadline).Milliseconds(); ms > 0 {
			req.Header.Set(evaluateTimeoutHeader, strconv.FormatInt(ms, 10))
		}
	}
	httpClient := c.http
	if consent {
		req.Header.Set(consentRoutingHeader, "1")
		httpClient = c.consentHTTP
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("trustguard: guard call: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, int64(limit)))
		_ = res.Body.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)))
	if err != nil {
		return nil, fmt.Errorf("trustguard: read response: %w", err)
	}
	plugin := PluginName
	if c.v2 {
		plugin = PluginNameV2
	}
	recordEvaluation(ctx, plugin, res.Header.Get(engineHeader), res.StatusCode)
	if res.StatusCode == http.StatusUnauthorized {
		return nil, errUnauthorized
	}
	if res.StatusCode == http.StatusForbidden {
		return nil, &authRejectedError{status: http.StatusForbidden}
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return nil, &rateLimitedError{
			headers: copyRateLimitHeaders(res.Header),
			body:    append([]byte(nil), raw...),
		}
	}
	if res.StatusCode == http.StatusRequestEntityTooLarge {
		return nil, &payloadTooLargeError{}
	}
	if res.StatusCode == http.StatusBadRequest && isInvalidAttachment(raw) {
		return nil, &attachmentRejectedError{}
	}
	if res.StatusCode == http.StatusServiceUnavailable && isEntitlementsUnavailable(raw) {
		return nil, &entitlementsUnavailableError{}
	}
	if res.StatusCode < http.StatusOK || res.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("trustguard: unexpected status %d", res.StatusCode)
	}
	if len(raw) >= limit {
		return nil, &pluginutil.AnswerTooLargeError{Provider: "trustguard", Limit: limit}
	}
	var out GuardResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("trustguard: decode response: %w", err)
	}
	if consent && (!out.ConsentVerified || out.Shadow) {
		return nil, errConsentNotVerified
	}
	// Any answer may be v2's: TrustGuard answers a collector with v2 once its organisation is cut
	// over. A v1 answer already names its detector, which normalizeV2Response leaves alone.
	normalizeV2Response(&out)
	return &out, nil
}

const (
	invalidAttachmentMessage       = "invalid attachment"
	entitlementsUnavailableMessage = "rate limit entitlements unavailable"
)

func isInvalidAttachment(body []byte) bool {
	return errorEnvelopeIs(body, invalidAttachmentMessage)
}

func isEntitlementsUnavailable(body []byte) bool {
	return errorEnvelopeIs(body, entitlementsUnavailableMessage)
}

func errorEnvelopeIs(body []byte, message string) bool {
	var envelope struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(body, &envelope) == nil && envelope.Error == message
}

func copyRateLimitHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(rateLimitHeaderNames))
	for _, name := range rateLimitHeaderNames {
		values := h.Values(name)
		if len(values) == 0 {
			continue
		}
		out[name] = append([]string(nil), values...)
	}
	return out
}

var (
	errConsentNotVerified      = errors.New("trustguard: tool consent not verified")
	errConsentEndpointInsecure = errors.New("trustguard: verified consent requires an HTTPS endpoint")
)

func checkConsentEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("%w: %w", errConsentEndpointInsecure, err)
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || !consentSchemeAllowed(u) {
		return errConsentEndpointInsecure
	}
	return nil
}

func consentSchemeAllowed(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}
