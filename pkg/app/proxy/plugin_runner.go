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
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

const postResponseTimeout = 30 * time.Second

const maxPostResponseBufferBytes = 8 * 1024 * 1024

func (f *forwarder) runPreRequest(
	ctx context.Context,
	policies []*policy.Policy,
	plan *appplugins.StagePlan,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
) (*ForwardResult, error) {
	if f.executor == nil {
		return nil, nil
	}
	outcome, err := f.executor.RunStage(ctx, appplugins.StageInput{
		Stage:    policy.StagePreRequest,
		Policies: policies,
		Plan:     plan,
		Request:  req,
		Response: resp,
	})
	if err != nil {
		if pe, ok := appplugins.AsPluginError(err); ok {
			return clientErrorResult(req, pe), nil
		}
		return nil, err
	}
	if outcome.ShortCircuit {
		return applyPlanRateLimitDialect(req, &ForwardResult{
			StatusCode: outcome.StatusCode,
			Headers:    outcome.Headers,
			Body:       outcome.Body,
			ErrorCode:  outcome.ShortCircuitErrorCode(),
		}), nil
	}
	return nil, nil
}

// Precheck runs what a request answers before anything routes it: a chat body
// the decoder may read otherwise than the upstream is refused with
// ErrAmbiguousRequestBody, and a messages field that is not an array is
// refused with ErrInvalidRequestPayload. A malformed body never consumes a
// rate-limit token and never reaches a guardrail. Then the gateway plan
// limit is charged.
func (f *forwarder) Precheck(ctx context.Context, gatewayID ids.GatewayID, req *infracontext.RequestContext) (*ForwardResult, error) {
	if ambiguousRequestBody(req) {
		return nil, ErrAmbiguousRequestBody
	}
	if vertexAnthropicBodyNotObject(req) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequestPayload, invalidJSONObjectMessage)
	}
	if malformedChatMessages(req) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequestPayload, invalidMessagesMessage)
	}
	if req.IsBedrockNative() && adapter.HasInvalidText(req.Body) {
		// The view decodes to U+FFFD what a tokenizer given the raw bytes would
		// read as other text, so a body whose text is not valid is refused.
		return nil, fmt.Errorf("%w: request body is not valid UTF-8 text", ErrInvalidRequestPayload)
	}
	if req.IsBedrockNative() && adapter.HasUninspectableDocument(req.Body) {
		// A text document the view cannot read would be read by the model and by no
		// policy: it is refused, not left out.
		return nil, fmt.Errorf("%w: document could not be inspected", ErrInvalidRequestPayload)
	}
	if req.IsBedrockNative() && adapter.HasS3Source(req.Body) {
		return nil, fmt.Errorf("%w: content referenced from S3 cannot be inspected", ErrInvalidRequestPayload)
	}
	return f.checkRateLimit(ctx, gatewayID, req)
}

func vertexAnthropicBodyNotObject(req *infracontext.RequestContext) bool {
	if req == nil || adapter.Format(req.SourceFormat) != adapter.FormatAnthropic {
		return false
	}
	if _, _, ok := adapter.ParseVertexAnthropicPath(req.Path); !ok {
		return false
	}
	body := bytes.TrimLeft(req.Body, " \t\r\n")
	return len(body) == 0 || body[0] != '{'
}

// rateLimitExceededCode is the OpenAI error code of a plan limit. SDKs retry
// on rate_limit_error / rate_limit_exceeded.
const rateLimitExceededCode = "rate_limit_exceeded"

// checkRateLimit enforces the gateway plan burst/quota before the request
// reaches the upstream. An exceeded limit renders a 429 ForwardResult in the
// ingress dialect, with Retry-After when the limiter knows the reset; an
// unavailable plan (unknown/missing tier) propagates as an error so
// mapProxyError maps it to HTTP 503, matching how an unusable guard is treated.
func (f *forwarder) checkRateLimit(ctx context.Context, gatewayID ids.GatewayID, req *infracontext.RequestContext) (*ForwardResult, error) {
	err := f.limiter.Check(ctx, gatewayID)
	if err == nil {
		return nil, nil
	}
	var exceeded *ratelimitapp.Exceeded
	if errors.As(err, &exceeded) {
		headers := cloneResponseHeaders(exceeded.Headers())
		headers["Content-Type"] = []string{"application/json"}
		return &ForwardResult{
			StatusCode: http.StatusTooManyRequests,
			Headers:    headers,
			Body:       planRateLimitBody(req, exceeded),
			ErrorCode:  errcode.PlanRateLimited,
		}, nil
	}
	return nil, err
}

// planRateLimitBody is the 429 a caller of this ingress reads. OpenAI-family
// routes get OpenAI's envelope and the other dialects get theirs. A native
// Bedrock body stays flat: the handler wraps that shape in the AWS envelope.
func planRateLimitBody(req *infracontext.RequestContext, exceeded *ratelimitapp.Exceeded) []byte {
	if req != nil && req.IsBedrockNative() {
		return exceeded.Body()
	}
	format := adapter.FormatOpenAI
	if req != nil {
		format = sourceFormatFromRequest(req)
	}
	message := exceeded.ClientMessage()
	if adapter.OpenAIErrorDialect(format) {
		return adapter.EncodeOpenAIGatewayError(http.StatusTooManyRequests, rateLimitExceededCode, message)
	}
	return adapter.EncodeErrorBody(format, http.StatusTooManyRequests, message)
}

// RewritePlanRateLimit renders a flat plan burst or quota 429 body (such as
// TrustGuard's own plan limit) in the ingress dialect's envelope and, for a
// result the gateway answered, sets the code naming whose plan was reached. A
// result the provider answered gets no code. A body that is not the flat plan
// shape is left unchanged, and native Bedrock keeps the flat body for the AWS
// envelope. Headers are not touched.
func RewritePlanRateLimit(req *infracontext.RequestContext, result *ForwardResult) {
	if result == nil || result.StatusCode != http.StatusTooManyRequests {
		return
	}
	native := req != nil && req.IsBedrockNative()
	if native && result.ErrorCode == "" {
		return
	}
	// On native Bedrock the body is parsed only for the code: it names whose
	// plan was reached, TrustGuard's or this gateway's.
	exceeded, ok := flatPlanExceeded(result.Headers, result.Body)
	if !ok {
		return
	}
	if result.ErrorCode != "" {
		result.ErrorCode = planRateLimitCode(exceeded)
	}
	if native {
		return
	}
	result.Body = planRateLimitBody(req, exceeded)
}

// planRateLimitCode names whose plan a plan limit exhausted: TrustGuard's or
// this gateway's.
func planRateLimitCode(exceeded *ratelimitapp.Exceeded) errcode.Code {
	if exceeded.Source == ratelimitapp.SourceTrustGuard {
		return errcode.GuardRateLimited
	}
	return errcode.PlanRateLimited
}

func applyPlanRateLimitDialect(req *infracontext.RequestContext, result *ForwardResult) *ForwardResult {
	RewritePlanRateLimit(req, result)
	return result
}

// flatPlanExceeded reports a body (*Exceeded).Body writes: error is the string
// "rate limit exceeded" and the reason is the plan's burst or quota. source,
// when present, says whose plan it is. An OpenAI envelope has error as an
// object, so it does not match and is not wrapped again.
func flatPlanExceeded(headers map[string][]string, body []byte) (*ratelimitapp.Exceeded, bool) {
	if len(body) == 0 {
		return nil, false
	}
	var payload struct {
		Error             string `json:"error"`
		Reason            string `json:"reason"`
		Limit             int    `json:"limit"`
		RetryAfterSeconds int    `json:"retry_after_seconds"`
		Source            string `json:"source"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Error != "rate limit exceeded" {
		return nil, false
	}
	reason := payload.Reason
	if reason == "" {
		reason = firstHeader(headers, "X-RateLimit-Reason")
	}
	if reason != ratelimitapp.ReasonBurst && reason != ratelimitapp.ReasonQuota {
		return nil, false
	}
	limit := payload.Limit
	if limit == 0 {
		if n, err := strconv.Atoi(firstHeader(headers, "X-RateLimit-Limit")); err == nil {
			limit = n
		}
	}
	retrySeconds := payload.RetryAfterSeconds
	if retrySeconds <= 0 {
		if n, err := strconv.Atoi(strings.TrimSpace(firstHeader(headers, "Retry-After"))); err == nil && n > 0 {
			retrySeconds = n
		}
	}
	var retry time.Duration
	if retrySeconds > 0 {
		retry = time.Duration(retrySeconds) * time.Second
	}
	return &ratelimitapp.Exceeded{
		Reason:     reason,
		Limit:      limit,
		RetryAfter: retry,
		Source:     payload.Source,
	}, true
}

func firstHeader(headers map[string][]string, name string) string {
	if len(headers) == 0 {
		return ""
	}
	canonical := textproto.CanonicalMIMEHeaderKey(name)
	if values := headers[canonical]; len(values) > 0 {
		return values[0]
	}
	if values := headers[name]; len(values) > 0 {
		return values[0]
	}
	for key, values := range headers {
		if textproto.CanonicalMIMEHeaderKey(key) == canonical && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

// runPreResponseGated runs the pre_response stage and hands back both ways it
// can end the response: a PluginError, and the stage outcome a plugin's own
// StopUpstream result produces.
//
// The outcome has to be returned because only one of the two callers can read
// it off anything else. applyResults writes StatusCode, Body and Headers onto
// the ResponseContext, and finalizeBodyGated renders its ForwardResult from
// exactly that, so on the buffered leg a short circuit is already applied by
// the time this returns. finalizeStream renders from the provider response and
// forwards the upstream iterator, so there the same result reaches nothing:
// without this the stream would be sent unmodified under the provider's own
// status, and only a PluginError would ever stop it.
//
// No plugin in this repository produces that result on a stream today. Every
// output-inspecting plugin skips a streaming pre_response leg outright, and the
// ones that rewrite a body — regexreplace, googlemodelarmor, bedrockguardrail —
// have nothing to rewrite there, because mergeStreamingResponse copies status
// and headers and leaves the body empty. This is therefore a defensive fix with
// no live producer: the stage contract says a pre_response result can end the
// response, and one of the two legs was not honouring it.
func (f *forwarder) runPreResponseGated(
	ctx context.Context,
	policies []*policy.Policy,
	plan *appplugins.StagePlan,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
) (*appplugins.StageOutcome, *appplugins.PluginError) {
	if f.executor == nil {
		return nil, nil
	}
	outcome, err := f.executor.RunStage(ctx, appplugins.StageInput{
		Stage:    policy.StagePreResponse,
		Policies: policies,
		Plan:     plan,
		Request:  req,
		Response: resp,
	})
	if err != nil {
		if pe, ok := appplugins.AsPluginError(err); ok {
			return nil, pe
		}
		f.logger.Warn("pre_response plugin stage failed", slog.String("error", err.Error()))
		if preResponseBlocks(policies, plan) {
			return nil, &appplugins.PluginError{
				StatusCode: http.StatusBadGateway,
				Message:    "pre_response plugin stage failed",
				ErrorCode:  errcode.GuardFailed,
			}
		}
	}
	return outcome, nil
}

func preResponseBlocks(policies []*policy.Policy, plan *appplugins.StagePlan) bool {
	if plan != nil {
		return plan.Blocks(policy.StagePreResponse)
	}
	for _, pol := range policies {
		if pol == nil || !pol.Enabled || !appplugins.Blocks(pol.Mode.Normalize()) {
			continue
		}
		if len(pol.Stages) == 0 {
			return true
		}
		for _, stage := range pol.Stages {
			if stage == policy.StagePreResponse {
				return true
			}
		}
	}
	return false
}

func hasPostResponse(plan *appplugins.StagePlan) bool {
	if plan == nil {
		return true
	}
	return plan.Has(policy.StagePostResponse)
}

func (f *forwarder) firePostResponse(
	ctx context.Context,
	policies []*policy.Policy,
	plan *appplugins.StagePlan,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
) {
	f.firePostResponseAfter(ctx, nil, policies, plan, req, resp)
}

// firePostResponseAfter runs the post_response stage once gate is closed, or
// immediately when there is no gate. The only gate there is today is the
// background drain a mid-stream cut leaves behind, and two things ride on it.
//
// The drain writes req.Metadata["usage"] from its own goroutine, so cloning the
// map before it has finished is a concurrent map read and write, not a stale
// number. And usage rides the last chunk, which on a cut is still upstream when
// the terminator reaches the client, so a token_rate_limiter reading the map
// before the drain ends charges a blocked stream nothing — the outcome the
// drain exists to prevent.
//
// The client never waits for any of this: the terminator was yielded before the
// drain started, and this stage has always been detached with a timeout of its
// own.
func (f *forwarder) firePostResponseAfter(
	ctx context.Context,
	gate <-chan struct{},
	policies []*policy.Policy,
	plan *appplugins.StagePlan,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
) {
	if f.executor == nil || !hasPostResponse(plan) {
		return
	}
	rt := trace.FromContext(ctx)
	respCopy := snapshotResponse(resp)
	var reqCopy *infracontext.RequestContext
	if gate == nil {
		reqCopy = snapshotRequest(req)
	}
	timeout := postResponseTimeout
	if gate != nil {
		timeout += cutDrainDeadline
	}

	if rt != nil {
		rt.AddAsync()
	}
	go func() { // #nosec G118 -- post-response must outlive the request context, which is cancelled once the response is sent; the goroutine owns its own timeout
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		if rt != nil {
			defer rt.Done()
			ctx = trace.NewContext(ctx, rt)
		}
		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
				f.logger.Warn("post_response skipped: the cut drain outlived its deadline")
				return
			}
			reqCopy = snapshotRequest(req)
		}
		if _, err := f.executor.RunStage(ctx, appplugins.StageInput{
			Stage:    policy.StagePostResponse,
			Policies: policies,
			Plan:     plan,
			Request:  reqCopy,
			Response: respCopy,
		}); err != nil {
			f.logger.Warn("post_response plugin stage failed", slog.String("error", err.Error()))
		}
	}()
}

func (f *forwarder) wrapStreamWithPostResponse(
	ctx context.Context,
	policies []*policy.Policy,
	plan *appplugins.StagePlan,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	stream iter.Seq2[[]byte, error],
	gate func() <-chan struct{},
	cut func() bool,
	finalInspected func() bool,
	view func(frame []byte) [][]byte,
) iter.Seq2[[]byte, error] {
	if f.executor == nil || !hasPostResponse(plan) {
		return stream
	}
	return func(yield func([]byte, error) bool) {
		var body []byte
		completed := true
		truncated := false
		for line, err := range stream {
			// view is set when the items are raw eventstream frames: what
			// post_response reads is their decoded lines, not the frame bytes.
			lines := [][]byte{line}
			if view != nil && err == nil {
				lines = view(line)
			}
			for _, l := range lines {
				if err != nil || len(l) == 0 || truncated {
					continue
				}
				if len(body)+len(l)+1 > maxPostResponseBufferBytes {
					truncated = true
				} else {
					body = append(body, l...)
					body = append(body, '\n')
				}
			}
			if !yield(line, err) {
				completed = false
				break
			}
		}

		if truncated {
			f.logger.Warn("post_response skipped: streamed body exceeded buffer cap",
				slog.Int("cap_bytes", maxPostResponseBufferBytes))
			return
		}
		resp.Body = body
		// A stream the client left, or the upstream broke, still spent the
		// prompt and what was sent; only the plugins that charge it run.
		resp.StreamAborted = !completed
		// Set here, from the guard's own state, and nowhere else: post_response
		// reads it to skip the truncated body of a stream the guard cut.
		resp.StreamCut = cut != nil && cut()
		// Same source and same rule: set from the guard's own state so
		// post_response can skip a second full-text pass over a stream whose
		// final block was already evaluated in full.
		resp.StreamFinalInspected = finalInspected != nil && finalInspected()
		// gate is consulted here rather than captured above because a cut
		// decides mid-stream: the guard installs the barrier on the goroutine
		// this loop has just finished draining, so it is readable now and was
		// not when the wrapper was built.
		var drained <-chan struct{}
		if gate != nil {
			drained = gate()
		}
		f.firePostResponseAfter(ctx, drained, policies, plan, req, resp)
	}
}

func drainStream(stream iter.Seq2[[]byte, error]) {
	if stream == nil {
		return
	}
	for range stream {
		break
	}
}

// clientErrorResult is pluginErrorResult in the dialect the caller of req reads.
// A native Bedrock body stays flat: the handler wraps it in the AWS envelope.
func clientErrorResult(req *infracontext.RequestContext, pe *appplugins.PluginError) *ForwardResult {
	result := pluginErrorResult(pe)
	if pe.ClientEnvelope && req != nil && !req.IsBedrockNative() {
		result.Body = adapter.AddErrorEnvelope(sourceFormatFromRequest(req), result.StatusCode, pe.Message, result.ErrorCode, result.Body)
	}
	return applyPlanRateLimitDialect(req, result)
}

func pluginErrorResult(pe *appplugins.PluginError) *ForwardResult {
	body := pe.Body
	if body == nil {
		payload := map[string]string{
			"error":   "plugin_rejected",
			"message": pe.Message,
		}
		if pe.Type != "" {
			payload["type"] = pe.Type
		}
		body, _ = json.Marshal(payload)
	}
	headers := pe.Headers
	if len(body) > 0 && !hasResponseHeader(headers, "Content-Type") {
		headers = cloneResponseHeaders(headers)
		headers["Content-Type"] = []string{"application/json"}
	}
	return &ForwardResult{
		StatusCode: pe.StatusCode,
		Headers:    headers,
		Body:       body,
		ErrorCode:  appplugins.ErrorCodeOf(pe),
	}
}

func hasResponseHeader(headers map[string][]string, name string) bool {
	if len(headers) == 0 {
		return false
	}
	want := textproto.CanonicalMIMEHeaderKey(name)
	for k := range headers {
		if textproto.CanonicalMIMEHeaderKey(k) == want {
			return true
		}
	}
	return false
}

// setResponseHeader replaces name whatever case it was spelled in, so a value
// the gateway is correcting cannot end up beside the one it corrected.
func setResponseHeader(headers map[string][]string, name, value string) {
	deleteResponseHeader(headers, name)
	headers[textproto.CanonicalMIMEHeaderKey(name)] = []string{value}
}

func deleteResponseHeader(headers map[string][]string, name string) {
	want := textproto.CanonicalMIMEHeaderKey(name)
	for k := range headers {
		if textproto.CanonicalMIMEHeaderKey(k) == want {
			delete(headers, k)
		}
	}
}

func cloneResponseHeaders(headers map[string][]string) map[string][]string {
	if len(headers) == 0 {
		return map[string][]string{}
	}
	out := make(map[string][]string, len(headers))
	for k, vs := range headers {
		cp := make([]string, len(vs))
		copy(cp, vs)
		out[k] = cp
	}
	return out
}

func mergeStreamingResponse(resp *infracontext.ResponseContext, provider *ProviderResponse) {
	mergeResponseMeta(resp, provider)
	resp.Streaming = true
}

func mergeBufferedResponse(resp *infracontext.ResponseContext, provider *ProviderResponse) {
	mergeResponseMeta(resp, provider)
	resp.Streaming = false
	resp.Body = provider.Body
}

func mergeResponseMeta(resp *infracontext.ResponseContext, provider *ProviderResponse) {
	resp.StatusCode = provider.StatusCode
	if resp.Headers == nil {
		resp.Headers = make(map[string][]string, len(provider.Headers))
	}
	for name, values := range provider.Headers {
		resp.Headers[name] = append(resp.Headers[name], values...)
	}
}

func snapshotRequest(req *infracontext.RequestContext) *infracontext.RequestContext {
	if req == nil {
		return &infracontext.RequestContext{}
	}
	clone := *req
	clone.Body = append([]byte(nil), req.Body...)
	clone.Metadata = maps.Clone(req.Metadata)
	return &clone
}

func snapshotResponse(resp *infracontext.ResponseContext) *infracontext.ResponseContext {
	if resp == nil {
		return &infracontext.ResponseContext{}
	}
	clone := *resp
	clone.Body = append([]byte(nil), resp.Body...)
	clone.Headers = nil
	clone.Metadata = maps.Clone(resp.Metadata)
	return &clone
}

// cloneHeaders returns a deep copy of the header map so callers can reset a
// response's headers to a known baseline without aliasing the source slices.
func cloneHeaders(headers map[string][]string) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string][]string, len(headers))
	for name, values := range headers {
		out[name] = append([]string(nil), values...)
	}
	return out
}
