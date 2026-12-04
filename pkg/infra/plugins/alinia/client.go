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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil/textchunk"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
)

const (
	defaultTimeout = 10 * time.Second
	// maxResponseBytes bounds one answer. A verdict on one message of at most
	// 10,000 characters, its redacted copy included, is tens of KiB; the bound
	// keeps an endpoint that answers more from costing the gateway more.
	maxResponseBytes = 256 << 10
)

type client struct {
	http *http.Client
}

func newClient() *client {
	// endpoint is a policy setting a tenant controls, so the transport comes
	// from the guarded provider pool: it refuses private, loopback and
	// link-local destinations at dial time. Only the transport is borrowed: the
	// client sets its own CheckRedirect so the bearer key never follows a
	// redirect to another host.
	pooled := providers.NewHTTPClientPool().Get(PluginName, defaultTimeout)
	return &client{http: &http.Client{
		Transport: pooled.Transport,
		Timeout:   defaultTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

const (
	roleUser      = "user"
	roleAssistant = "assistant"
)

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type requestMetadata struct {
	Application    string `json:"application,omitempty"`
	Stage          string `json:"stage,omitempty"`
	ConversationID string `json:"conversation_id,omitempty"`
}

type moderationRequest struct {
	Messages          []message        `json:"messages"`
	DetectionConfigID string           `json:"detection_config_id"`
	Metadata          *requestMetadata `json:"metadata,omitempty"`
}

type moderationResponse struct {
	ID             string            `json:"id"`
	Result         *moderationResult `json:"result"`
	Recommendation recommendation    `json:"recommendation"`
	Warnings       []json.RawMessage `json:"warnings"`
}

// moderationResult is the part of result the plugin reads. result.categories
// is deliberately not decoded: it repeats flagged per detector, nested by
// category and shaped by the detectors a configuration enables, so binding it
// to a type would turn a new detector into an undecodable answer.
type moderationResult struct {
	Flagged           *bool    `json:"flagged"`
	FlaggedCategories []string `json:"flagged_categories"`
	// CategoryDetails is the score of every evaluated guardrail, nested by
	// category (and, for sensitive information, by bucket and leaf), and the
	// per-guardrail rows of custom guardrails.
	CategoryDetails json.RawMessage `json:"category_details"`
}

// customGuardrailRows is the part of category_details that says whether every
// custom guardrail was scored. A row whose error is set was not: its flagged
// (false) and score (0) are placeholders, not a verdict that the content passed.
type customGuardrailRows struct {
	CustomGuardrails []struct {
		MetricName string  `json:"metric_name"`
		Error      *string `json:"error"`
	} `json:"custom_guardrails"`
}

// recommendation is Alinia's suggested action. Output (the redacted text) is
// deliberately not decoded: it carries the evaluated content and has no use
// here, since the verdict is result.flagged.
type recommendation struct {
	Action string `json:"action"`
}

// Bounds on what one answer contributes to the record, so an endpoint that
// answers with thousands of categories or long warnings cannot inflate the span.
const (
	maxRecordedCategories = 32
	maxRecordedScores     = 128
	maxRecordedNameBytes  = 128
	maxRecordedWarnings   = 10
	maxWarningBytes       = 256
)

// verdict is what the plugin keeps of one answer: the decoded answer is
// reduced to it as soon as it arrives, so an evaluation of many chunks holds
// only these.
type verdict struct {
	id         string
	flagged    bool
	action     string
	categories []string
	scores     map[string]float64
	warnings   []string
}

func verdictOf(resp *moderationResponse) *verdict {
	v := &verdict{
		id:      cut(resp.ID, maxRecordedNameBytes),
		flagged: *resp.Result.Flagged,
		action:  cut(resp.Recommendation.Action, maxRecordedNameBytes),
	}
	for _, c := range resp.Result.FlaggedCategories {
		if len(v.categories) == maxRecordedCategories {
			break
		}
		v.categories = append(v.categories, cut(c, maxRecordedNameBytes))
	}
	if len(resp.Result.CategoryDetails) > 0 {
		var details map[string]any
		if json.Unmarshal(resp.Result.CategoryDetails, &details) == nil {
			v.scores = flattenScores(details, maxRecordedScores, maxRecordedNameBytes)
		}
	}
	for _, raw := range resp.Warnings {
		if len(v.warnings) == maxRecordedWarnings {
			break
		}
		var w string
		if json.Unmarshal(raw, &w) == nil && w != "" {
			v.warnings = append(v.warnings, cut(w, maxWarningBytes))
		}
	}
	return v
}

// unscoredGuardrails names the custom guardrails Alinia could not score.
func unscoredGuardrails(details json.RawMessage) []string {
	if len(details) == 0 {
		return nil
	}
	var rows customGuardrailRows
	if json.Unmarshal(details, &rows) != nil {
		return nil
	}
	var names []string
	for _, r := range rows.CustomGuardrails {
		if r.Error != nil && strings.TrimSpace(*r.Error) != "" {
			names = append(names, cut(r.MetricName, maxRecordedNameBytes))
		}
	}
	return names
}

// cut keeps at most n bytes of s, never splitting a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// unscoredError is an answer that flagged nothing while some custom guardrail
// could not be scored: nothing ran for it, so the answer is not a verdict on
// the content. It names the guardrails, which are the configuration's, never
// the content.
type unscoredError struct {
	guardrails []string
}

func (e *unscoredError) Error() string {
	return fmt.Sprintf("%s: custom guardrails not scored: %s", PluginName, strings.Join(e.guardrails, ", "))
}

var errVerdictMissing = errors.New(PluginName + ": response carried no explicit verdict")

// statusError is a non-2xx answer from Alinia. It carries only the status: the
// body can echo the text that was evaluated, and an error string ends up in
// logs.
type statusError struct {
	status     int
	retryAfter time.Duration
	// withoutQuestion is set when the call carried the answer alone, because
	// the request had no user text to send as its context.
	withoutQuestion bool
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s: unexpected status %d", PluginName, e.status)
}

// RetryAfter is the wait the answer asked for, zero when it asked for none.
func (e *statusError) RetryAfter() time.Duration { return e.retryAfter }

// Moderate sends one call and reduces the answer to its verdict. An answer
// without an explicit flag, or one that flagged nothing while a custom guardrail could
// not be scored, is an error: neither is a verdict on the content.
func (c *client) Moderate(ctx context.Context, endpoint, apiKey string, body moderationRequest) (*verdict, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%s: marshal request: %w", PluginName, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%s: build request: %w", PluginName, err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: moderation call: %w", PluginName, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read response: %w", PluginName, err)
	}
	if res.StatusCode < http.StatusOK || res.StatusCode >= http.StatusMultipleChoices {
		return nil, &statusError{
			status:          res.StatusCode,
			retryAfter:      pluginutil.ParseRetryAfter(res.Header.Get("Retry-After"), time.Now()),
			withoutQuestion: !carriesQuestion(body.Messages),
		}
	}
	if len(raw) > maxResponseBytes {
		return nil, &pluginutil.AnswerTooLargeError{Provider: PluginName, Limit: maxResponseBytes}
	}
	var out moderationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: decode response: %w", PluginName, err)
	}
	if out.Result == nil || out.Result.Flagged == nil {
		return nil, errVerdictMissing
	}
	v := verdictOf(&out)
	if !v.flagged {
		if names := unscoredGuardrails(out.Result.CategoryDetails); len(names) > 0 {
			return nil, &unscoredError{guardrails: names}
		}
	}
	return v, nil
}

// carriesQuestion reports whether a call sends a user message: always on a
// request stage, and on a response stage when the request had user text.
func carriesQuestion(messages []message) bool {
	for _, m := range messages {
		if m.Role == roleUser {
			return true
		}
	}
	return false
}

// retryable returns the answer when Alinia said to try again: a usage limit
// (429) or a model server timeout (503).
func retryable(err error) (*statusError, bool) {
	var se *statusError
	if !errors.As(err, &se) {
		return nil, false
	}
	return se, se.status == http.StatusTooManyRequests || se.status == http.StatusServiceUnavailable
}

// moderateWithRetry calls Alinia and, when a call of the first round of a
// chunked evaluation answers 429 or 503, calls it once more after
// textchunk.RetryWait: the Retry-After it asked for when that fits in half of the
// time ctx has left, a short backoff otherwise. A later chunk is not retried, as
// in pluginutil.RetryFirstRoundThrottle: it waited behind the request's own
// chunks, and its throttle is read as that. A wait ctx cannot afford is not
// taken and the first answer is returned as it is.
func (c *client) moderateWithRetry(ctx context.Context, endpoint, apiKey string, body moderationRequest) (*verdict, error) {
	resp, err := c.Moderate(ctx, endpoint, apiKey, body)
	if err == nil || !textchunk.FirstRound(ctx) {
		return resp, err
	}
	se, again := retryable(err)
	if !again {
		return resp, err
	}
	wait := textchunk.RetryWait(ctx, se.retryAfter)
	if !textchunk.Pause(ctx, wait) {
		return resp, err
	}
	return c.Moderate(ctx, endpoint, apiKey, body)
}

// failureOf maps what Alinia answered to the shared failure vocabulary.
//
//   - 400 (the conversation cannot satisfy the detection configuration),
//     401 (key), 403 (moderations not enabled), 404 (configuration unknown to
//     the key's organization) and a redirect (the endpoint is not the API's,
//     and the key never follows one) are the policy's configuration:
//     config_invalid, availability, so failure_mode decides what they cost.
//     The plugin shapes the conversation it sends: a user message, or a user
//     question and an assistant answer. The one shape a request decides is an
//     answer sent alone, when the request had no user text, so a 400 on that
//     call is the input's: refused in a mode that blocks, so stripping the
//     question cannot make a configuration that needs it fail open.
//   - 413 (the text does not fit the model) and 422 (a message over the limit,
//     too many messages, an empty list) are the content's: input, refused in a
//     mode that blocks whatever failure_mode says, so padding cannot skip the
//     guardrail.
//   - 429 is a throttle and 503 a model timeout, both availability (retried
//     once before they get here).
//   - an answer with no result is verdict_incomplete, availability. One that
//     flagged nothing while a custom guardrail could not be scored is
//     verdict_incomplete with filter_not_executed, which the shared vocabulary
//     reads as the content's (a scope can need a turn the request left out):
//     refused in a mode that blocks.
//   - 502 and every other status, a network error, a timeout, an answer above
//     maxResponseBytes and an undecodable answer are availability.
func failureOf(err error) (appplugins.FailureReason, string) {
	var se *statusError
	if errors.As(err, &se) {
		switch st := se.status; {
		case st == http.StatusBadRequest && se.withoutQuestion,
			st == http.StatusRequestEntityTooLarge, st == http.StatusUnprocessableEntity:
			return appplugins.FailureInputTooLarge, appplugins.DetailProviderRejectedInput
		case st >= http.StatusMultipleChoices && st < http.StatusBadRequest,
			st == http.StatusBadRequest, st == http.StatusUnauthorized,
			st == http.StatusForbidden, st == http.StatusNotFound:
			return appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected
		case st == http.StatusTooManyRequests:
			return appplugins.FailureTransport, appplugins.DetailThrottled
		case st == http.StatusServiceUnavailable, st == http.StatusGatewayTimeout:
			return appplugins.FailureTransport, appplugins.DetailTimeout
		}
		return appplugins.FailureTransport, ""
	}
	if errors.Is(err, errVerdictMissing) {
		return appplugins.FailureVerdictIncomplete, ""
	}
	var unscored *unscoredError
	if errors.As(err, &unscored) {
		return appplugins.FailureVerdictIncomplete, appplugins.DetailFilterNotExecuted
	}
	var tooLarge *pluginutil.AnswerTooLargeError
	if errors.As(err, &tooLarge) {
		// Alinia does not echo the evaluated text back in a verdict the plugin
		// reads, so an oversized answer is the provider's, not the input's.
		return appplugins.FailureTransport, ""
	}
	if isTimeout(err) {
		return appplugins.FailureTransport, appplugins.DetailTimeout
	}
	return appplugins.FailureTransport, ""
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
