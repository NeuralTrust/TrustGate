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
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil/textchunk"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
)

const (
	defaultTimeout   = 10 * time.Second
	maxResponseBytes = 1 << 20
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
	Flagged           bool     `json:"flagged"`
	FlaggedCategories []string `json:"flagged_categories"`
	// CategoryDetails is the score of every evaluated guardrail, nested by
	// category (and, for sensitive information, by bucket and leaf).
	CategoryDetails map[string]any `json:"category_details"`
}

// recommendation is Alinia's suggested action. Output (the redacted text) is
// deliberately not decoded: it carries the evaluated content and has no use
// here, since the verdict is result.flagged.
type recommendation struct {
	Action string `json:"action"`
}

// statusError is a non-2xx answer from Alinia. It carries only the status: the
// body can echo the text that was evaluated, and an error string ends up in
// logs.
type statusError struct {
	status     int
	retryAfter time.Duration
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s: unexpected status %d", PluginName, e.status)
}

// RetryAfter is the wait the answer asked for, zero when it asked for none.
func (e *statusError) RetryAfter() time.Duration { return e.retryAfter }

func (c *client) Moderate(ctx context.Context, endpoint, apiKey string, body moderationRequest) (*moderationResponse, error) {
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
			status:     res.StatusCode,
			retryAfter: pluginutil.ParseRetryAfter(res.Header.Get("Retry-After"), time.Now()),
		}
	}
	if len(raw) > maxResponseBytes {
		return nil, &pluginutil.AnswerTooLargeError{Provider: PluginName, Limit: maxResponseBytes}
	}
	var out moderationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s: decode response: %w", PluginName, err)
	}
	return &out, nil
}

// retryable reports whether Alinia said to try again: a usage limit (429) or a
// model server timeout (503).
func retryable(err error) bool {
	var se *statusError
	if !errors.As(err, &se) {
		return false
	}
	return se.status == http.StatusTooManyRequests || se.status == http.StatusServiceUnavailable
}

// moderateWithRetry calls Alinia and, when a call of the first round of a
// chunked evaluation answers 429 or 503, calls it once more after
// textchunk.RetryWait: the Retry-After it asked for when that fits in half of the
// time ctx has left, a short backoff otherwise. A later chunk is not retried, as
// in pluginutil.RetryFirstRoundThrottle: it waited behind the request's own
// chunks, and its throttle is read as that. A wait ctx cannot afford is not
// taken and the first answer is returned as it is.
func (c *client) moderateWithRetry(ctx context.Context, endpoint, apiKey string, body moderationRequest) (*moderationResponse, error) {
	resp, err := c.Moderate(ctx, endpoint, apiKey, body)
	if err == nil || !retryable(err) || !textchunk.FirstRound(ctx) {
		return resp, err
	}
	var se *statusError
	_ = errors.As(err, &se)
	wait := textchunk.RetryWait(ctx, se.retryAfter)
	if !textchunk.Pause(ctx, wait) {
		return resp, err
	}
	return c.Moderate(ctx, endpoint, apiKey, body)
}

// failureOf maps what Alinia answered to the shared failure vocabulary.
//
//   - 400 (the conversation cannot satisfy the detection configuration),
//     401 (key), 403 (moderations not enabled) and 404 (configuration unknown
//     to the key's organization) are the policy's configuration:
//     config_invalid, availability, so failure_mode decides what they cost.
//     The plugin shapes every conversation it sends (a user message, or a user
//     question and an assistant answer), so no request content can change them.
//   - 413 (the text does not fit the model) and 422 (a message over the limit,
//     too many messages, an empty list) are the content's: input, refused in a
//     mode that blocks whatever failure_mode says, so padding cannot skip the
//     guardrail.
//   - 429 is a throttle and 503 a model timeout, both availability (retried
//     once before they get here).
//   - 502 and every other status, a network error, a timeout and an
//     undecodable answer are availability.
func failureOf(err error) (appplugins.FailureReason, string) {
	var se *statusError
	if errors.As(err, &se) {
		switch se.status {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			return appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected
		case http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
			return appplugins.FailureInputTooLarge, appplugins.DetailProviderRejectedInput
		case http.StatusTooManyRequests:
			return appplugins.FailureTransport, appplugins.DetailThrottled
		case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return appplugins.FailureTransport, appplugins.DetailTimeout
		}
		return appplugins.FailureTransport, ""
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
