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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil/textchunk"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

// The tests stub Alinia with httptest, which listens on loopback; the client
// refuses that unless the operator opts in. The guard itself is covered by
// TestModerateRefusesPrivateEndpoint.
func init() { providers.SetAllowPrivateNetworks(true) }

const testAPIKey = "test-key" // #nosec G101 -- fixture, not a credential

// Alinia identifies a detection configuration by UUID.
const (
	testConfigID         = "3f2b8c1e-5d4a-4e6b-9c7d-1a2b3c4d5e6f"
	testResponseConfigID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
)

// fakeAlinia answers each call with the next status of statuses (200 once they
// run out), or with statusFor's status for the evaluated message when it gives
// one, and records what it was sent.
type fakeAlinia struct {
	mu        sync.Mutex
	statuses  []int
	statusFor func(evaluated string) (int, bool)
	headers   map[string]string
	response  string
	// errorBody is the envelope a non-200 answer carries; empty is one that
	// echoes the text, which the plugin must never log.
	errorBody string
	calls     []moderationRequest
	auth      []string
}

const cleanResponse = `{"id":"mod-clean","result":{"flagged":false,"flagged_categories":[],"categories":{"security":{"adversarial":false}},"category_details":{"security":{"adversarial":0.02}}},"recommendation":{"action":"pass","output":"x"},"warnings":[]}`

// The fixtures use the shape Alinia answers with: result.categories nested per
// detector, recommendation.output carrying the evaluated text.
const flaggedResponse = `{"id":"mod-flag","result":{"flagged":true,"flagged_categories":["compliance"],"categories":{"compliance":{"investment_advice":true,"tax_advice":false}},"category_details":{"compliance":{"investment_advice":0.93,"tax_advice":0.1}}},"recommendation":{"action":"log","output":"SENSITIVE-OUTPUT"},"warnings":["the conversation does not provide a guardrail's ideal input"]}`

func (f *fakeAlinia) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var body moderationRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.calls = append(f.calls, body)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		status := http.StatusOK
		evaluated := ""
		if n := len(body.Messages); n > 0 {
			evaluated = body.Messages[n-1].Content
		}
		if st, ok := statusOf(f.statusFor, evaluated); ok {
			status = st
		} else if len(f.statuses) > 0 {
			status, f.statuses = f.statuses[0], f.statuses[1:]
		}
		for k, v := range f.headers {
			w.Header().Set(k, v)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusOK {
			body := f.errorBody
			if body == "" {
				body = `{"detail":{"description":"echo of the evaluated text"}}`
			}
			_, _ = w.Write([]byte(body))
			return
		}
		resp := f.response
		if resp == "" {
			resp = cleanResponse
		}
		_, _ = w.Write([]byte(resp))
	}
}

func statusOf(statusFor func(string) (int, bool), evaluated string) (int, bool) {
	if statusFor == nil {
		return 0, false
	}
	return statusFor(evaluated)
}

func (f *fakeAlinia) sent() []moderationRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]moderationRequest(nil), f.calls...)
}

func newServer(t *testing.T, f *fakeAlinia) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	return srv
}

func settings(endpoint string, extra ...string) map[string]any {
	s := map[string]any{
		"api_key":             testAPIKey,
		"endpoint":            endpoint,
		"detection_config_id": testConfigID,
	}
	for i := 0; i+1 < len(extra); i += 2 {
		s[extra[i]] = extra[i+1]
	}
	return s
}

const chatRequest = `{"model":"gpt-4o","messages":[{"role":"system","content":"be helpful"},{"role":"user","content":"first question"},{"role":"assistant","content":"first answer"},{"role":"user","content":"latest question"}]}`

func chatResponse(content string) []byte {
	raw, _ := json.Marshal(map[string]any{
		"id": "resp-1", "object": "chat.completion", "model": "gpt-4o",
		"choices": []any{map[string]any{
			"index": 0, "finish_reason": "stop",
			"message": map[string]any{"role": "assistant", "content": content},
		}},
	})
	return raw
}

func requestContext(body string) *infracontext.RequestContext {
	return &infracontext.RequestContext{
		Provider:     "openai",
		SourceFormat: "openai",
		ConsumerID:   "consumer-1",
		ConsumerName: "support-bot",
		Body:         []byte(body),
	}
}

type run struct {
	in   appplugins.ExecInput
	span *trace.Span
}

func newRun(stage policy.Stage, mode policy.Mode, set map[string]any, req *infracontext.RequestContext, resp *infracontext.ResponseContext) run {
	span := trace.New("t", trace.Metadata{}).StartSpan(trace.SpanPlugin, PluginName)
	return run{
		span: span,
		in: appplugins.ExecInput{
			Stage:    stage,
			Mode:     mode,
			Config:   policy.PluginConfig{Name: "alinia-request-policy", Slug: "alinia", Settings: set},
			Request:  req,
			Response: resp,
			Event:    metrics.NewEventContext(span),
		},
	}
}

func (r run) data(t *testing.T) Data {
	t.Helper()
	raw, err := json.Marshal(r.span.PluginAttrsCopy().Extras)
	require.NoError(t, err)
	var d Data
	require.NoError(t, json.Unmarshal(raw, &d))
	return d
}

func sessionCtx() context.Context {
	return infracontext.WithSession(context.Background(), infracontext.Session{ID: "conv-42", Exposed: true})
}

func newPlugin() *Plugin { return New(adapter.NewRegistry(), nil) }

func TestRequestStageSendsOnlyTheLastUserMessageWithMetadata(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)

	res, err := newPlugin().Execute(sessionCtx(), r.in)
	require.NoError(t, err)
	require.NotNil(t, res)

	calls := f.sent()
	require.Len(t, calls, 1)
	assert.Equal(t, []message{{Role: "user", Content: "latest question"}}, calls[0].Messages)
	assert.Equal(t, testConfigID, calls[0].DetectionConfigID)
	require.NotNil(t, calls[0].Metadata)
	assert.Equal(t, requestMetadata{Application: "support-bot", Stage: "request", ConversationID: "conv-42"}, *calls[0].Metadata)
	assert.Equal(t, "Bearer "+testAPIKey, f.auth[0])

	d := r.data(t)
	assert.Equal(t, decisionAllowed, d.Decision)
	assert.Equal(t, "mod-clean", d.ModerationID)
	assert.Equal(t, "pass", d.RecommendedAction)
	assert.InDelta(t, 0.02, d.CategoryScores["security.adversarial"], 1e-9)
}

func TestMetadataFallsBackToTheConsumerIDAndOmitsAHiddenSession(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	req := requestContext(chatRequest)
	req.ConsumerName = ""
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), req, nil)
	ctx := infracontext.WithSession(context.Background(), infracontext.Session{ID: "hidden", Exposed: false})

	_, err := newPlugin().Execute(ctx, r.in)
	require.NoError(t, err)
	md := f.sent()[0].Metadata
	assert.Equal(t, "consumer-1", md.Application)
	assert.Empty(t, md.ConversationID, "a hidden generated session id is never sent")
}

func TestResponseStageSendsQuestionAndAnswerInOneCall(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("the answer")}
	r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), resp)

	_, err := newPlugin().Execute(sessionCtx(), r.in)
	require.NoError(t, err)
	calls := f.sent()
	require.Len(t, calls, 1)
	assert.Equal(t, []message{
		{Role: "user", Content: "latest question"},
		{Role: "assistant", Content: "the answer"},
	}, calls[0].Messages)
	assert.Equal(t, "response", calls[0].Metadata.Stage)
}

// A long question is sent as its end only, so the context and the answer fit
// a guard's context window together.
func TestALongQuestionIsSentAsItsEnd(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	question := strings.Repeat("q", 9000) + "THE END"
	body, err := json.Marshal(map[string]any{
		"model":    "gpt-4o",
		"messages": []map[string]string{{"role": "user", "content": question}},
	})
	require.NoError(t, err)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("the answer")}
	r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), requestContext(string(body)), resp)

	_, err = newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	calls := f.sent()
	require.Len(t, calls, 1)
	sent := calls[0].Messages[0].Content
	assert.Equal(t, maxQuestionChars, utf16Len(sent))
	assert.True(t, strings.HasSuffix(sent, "THE END"))
}

func TestFlaggedInEnforceBlocksNamingThePolicy(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: flaggedResponse}
	srv := newServer(t, f)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("buy now")}
	r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), resp)

	res, err := newPlugin().Execute(context.Background(), r.in)
	assert.Nil(t, res)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok, "want a PluginError, got %v", err)
	assert.Equal(t, http.StatusForbidden, pe.StatusCode)
	assert.Equal(t, typeContentFlagged, pe.Type)

	var body struct {
		Error struct {
			Type       string   `json:"type"`
			Message    string   `json:"message"`
			Policy     string   `json:"policy"`
			Categories []string `json:"categories"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(pe.Body, &body))
	assert.Equal(t, typeContentFlagged, body.Error.Type)
	assert.Equal(t, appplugins.DefaultBlockMessage, body.Error.Message)
	assert.Equal(t, "alinia-request-policy", body.Error.Policy)
	assert.Equal(t, []string{"compliance"}, body.Error.Categories)
	assert.NotContains(t, string(pe.Body), "mod-flag", "Alinia's ids stay on the trace")
	assert.NotContains(t, string(pe.Body), "0.93", "scores stay on the trace")

	d := r.data(t)
	assert.Equal(t, decisionBlocked, d.Decision)
	assert.True(t, d.Flagged)
	assert.Equal(t, "mod-flag", d.ModerationID)
	assert.Equal(t, []string{"compliance"}, d.FlaggedCategories)
	assert.Equal(t, "log", d.RecommendedAction)
	assert.InDelta(t, 0.93, d.CategoryScores["compliance.investment_advice"], 1e-9)
	assert.Len(t, d.Warnings, 1)

	attrs := r.span.PluginAttrsCopy()
	require.NotNil(t, attrs.Score)
	assert.Equal(t, "compliance.investment_advice", attrs.ScoreLabel)
	assert.InDelta(t, 0.93, *attrs.Score, 1e-9)
}

func TestFlaggedInObservePassesAndReports(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: flaggedResponse}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeObserve, settings(srv.URL), requestContext(chatRequest), nil)

	res, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	d := r.data(t)
	assert.Equal(t, decisionReported, d.Decision)
	assert.True(t, d.Flagged)
}

// result.flagged decides, whatever recommendation.action says.
func TestRecommendationDoesNotDecide(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: `{"id":"m","result":{"flagged":false},"recommendation":{"action":"block"}}`}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	d := r.data(t)
	assert.Equal(t, decisionAllowed, d.Decision)
	assert.Equal(t, "block", d.RecommendedAction)
}

// recommendation.output carries the evaluated text, so it is never recorded.
func TestRecommendationOutputIsNeverRecorded(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: flaggedResponse}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeObserve, settings(srv.URL), requestContext(chatRequest), nil)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	raw, err := json.Marshal(r.span.PluginAttrsCopy().Extras)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "SENSITIVE-OUTPUT")
	assert.NotContains(t, string(raw), testAPIKey)
}

func TestCustomBlockMessage(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: flaggedResponse}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL, "message", "not allowed here"), requestContext(chatRequest), nil)

	_, err := newPlugin().Execute(context.Background(), r.in)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, "not allowed here", pe.Message)
}

// configError is the envelope of Alinia's documented 400.
const configError = `{"detail":{"description":"The conversation cannot satisfy the requested detection config."}}`

// The error table: what each status costs in enforce under failure_mode open
// and closed, and how it is recorded.
func TestErrorStatuses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		statuses   []int
		errorBody  string
		reason     appplugins.FailureReason
		detail     string
		class      appplugins.FailureClass
		wantCalls  int
		openBlocks bool
	}{
		{"400 configuration the conversation cannot satisfy", []int{400}, configError, appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected, appplugins.FailureClassAvailability, 1, false},
		{"400 whatever its envelope says", []int{400}, "", appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected, appplugins.FailureClassAvailability, 1, false},
		{"400 unreadable envelope", []int{400}, "not json", appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected, appplugins.FailureClassAvailability, 1, false},
		{"401 bad key", []int{401}, "", appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected, appplugins.FailureClassAvailability, 1, false},
		{"403 moderations disabled", []int{403}, "", appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected, appplugins.FailureClassAvailability, 1, false},
		{"404 unknown configuration", []int{404}, "", appplugins.FailureConfigInvalid, appplugins.DetailProviderConfigRejected, appplugins.FailureClassAvailability, 1, false},
		{"413 too long for the model", []int{413}, "", appplugins.FailureInputTooLarge, appplugins.DetailProviderRejectedInput, appplugins.FailureClassInput, 1, true},
		{"422 validation", []int{422}, "", appplugins.FailureInputTooLarge, appplugins.DetailProviderRejectedInput, appplugins.FailureClassInput, 1, true},
		{"429 twice", []int{429, 429}, "", appplugins.FailureTransport, appplugins.DetailThrottled, appplugins.FailureClassAvailability, 2, false},
		{"502 guardrail rejected", []int{502}, "", appplugins.FailureTransport, "", appplugins.FailureClassAvailability, 1, false},
		{"503 twice", []int{503, 503}, "", appplugins.FailureTransport, appplugins.DetailTimeout, appplugins.FailureClassAvailability, 2, false},
		{"500", []int{500}, "", appplugins.FailureTransport, "", appplugins.FailureClassAvailability, 1, false},
	}
	for _, tc := range cases {
		for _, failureMode := range []string{"open", "closed"} {
			t.Run(tc.name+"/"+failureMode, func(t *testing.T) {
				t.Parallel()
				f := &fakeAlinia{statuses: append([]int(nil), tc.statuses...), errorBody: tc.errorBody}
				srv := newServer(t, f)
				r := newRun(policy.StagePreRequest, policy.ModeEnforce,
					settings(srv.URL, "failure_mode", failureMode), requestContext(chatRequest), nil)

				res, err := newPlugin().Execute(context.Background(), r.in)
				assert.Len(t, f.sent(), tc.wantCalls)

				blocks := tc.openBlocks || failureMode == "closed"
				if blocks {
					assert.Nil(t, res)
					pe, ok := appplugins.AsPluginError(err)
					require.True(t, ok, "want a refusal, got %v", err)
					assert.Equal(t, http.StatusForbidden, pe.StatusCode)
					assert.Equal(t, appplugins.TypeGuardrailInputUninspectable, pe.Type)
					assert.NotContains(t, string(pe.Body), "echo of the evaluated text")
				} else {
					require.NoError(t, err)
					require.NotNil(t, res)
					assert.Equal(t, http.StatusOK, res.StatusCode)
				}

				d := r.data(t)
				assert.Equal(t, string(tc.reason), d.FailureReason)
				assert.Equal(t, tc.detail, d.FailureDetail)
				assert.Equal(t, string(tc.class), d.FailureClass)
				if blocks {
					assert.Equal(t, appplugins.DecisionFailedClosed, d.Decision)
				} else {
					assert.Equal(t, appplugins.DecisionFailedOpen, d.Decision)
				}
				if failureMode == "closed" {
					assert.Equal(t, "closed", d.FailureMode)
				}
			})
		}
	}
}

// In observe nothing is refused, whatever failed.
func TestErrorsInObservePass(t *testing.T) {
	t.Parallel()
	for _, status := range []int{401, 422, 502} {
		f := &fakeAlinia{statuses: []int{status}}
		srv := newServer(t, f)
		r := newRun(policy.StagePreRequest, policy.ModeObserve,
			settings(srv.URL, "failure_mode", "closed"), requestContext(chatRequest), nil)
		res, err := newPlugin().Execute(context.Background(), r.in)
		require.NoError(t, err, "status %d", status)
		require.NotNil(t, res)
	}
}

func TestRetryableStatusesAreRetriedOnce(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		f := &fakeAlinia{statuses: []int{status}, response: flaggedResponse}
		srv := newServer(t, f)
		r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)

		_, err := newPlugin().Execute(context.Background(), r.in)
		pe, ok := appplugins.AsPluginError(err)
		require.True(t, ok, "status %d: the retry's verdict decides", status)
		assert.Equal(t, typeContentFlagged, pe.Type)
		assert.Len(t, f.sent(), 2, "status %d", status)
	}
}

func TestRetryHonoursRetryAfter(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{statuses: []int{http.StatusTooManyRequests}, headers: map[string]string{"Retry-After": "0"}}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)
	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	assert.Len(t, f.sent(), 2)
}

func TestAMissingResultIsAnIncompleteVerdict(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: `{"id":"m"}`}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)
	res, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	require.NotNil(t, res)
	d := r.data(t)
	assert.Equal(t, string(appplugins.FailureVerdictIncomplete), d.FailureReason)
	assert.Equal(t, appplugins.DecisionFailedOpen, d.Decision)
}

func TestAnUndecodableAnswerIsAvailability(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: `not json`}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)
	res, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, string(appplugins.FailureTransport), r.data(t).FailureReason)
}

func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

// An answer above one message is split, every part within Alinia's limit, and
// the evaluation is flagged when any part is.
func TestALongAnswerIsSplitWithinTheMessageLimit(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	long := strings.Repeat("word ", 5000) // 25,000 characters
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse(long)}
	r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), resp)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	calls := f.sent()
	require.GreaterOrEqual(t, len(calls), 3)
	for _, c := range calls {
		require.Len(t, c.Messages, 2)
		assert.Equal(t, "latest question", c.Messages[0].Content, "every part carries the question as context")
		assert.LessOrEqual(t, utf16Len(c.Messages[1].Content), maxMessageChars)
	}
	assert.Equal(t, len(calls), r.data(t).ChunkCount)
}

func TestAnyFlaggedPartFlagsTheAnswer(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		i := n
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if i == 2 {
			_, _ = w.Write([]byte(flaggedResponse))
			return
		}
		_, _ = w.Write([]byte(cleanResponse))
	}))
	t.Cleanup(srv.Close)
	long := strings.Repeat("word ", 5000)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse(long)}
	r := newRun(policy.StagePreResponse, policy.ModeObserve, settings(srv.URL), requestContext(chatRequest), resp)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	d := r.data(t)
	assert.True(t, d.Flagged)
	assert.Equal(t, decisionReported, d.Decision)
	assert.Equal(t, "mod-flag", d.ModerationID, "the flagged part's moderation decides")
	assert.NotEmpty(t, d.ModerationIDs)
}

// A text that splits into more parts than the budget evaluates is refused
// before any call, in a mode that blocks.
func TestAPaddedRequestIsRefusedBeforeAnyCall(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	huge := strings.Repeat("a", maxMessageChars*(maxChunks+2))
	body, _ := json.Marshal(map[string]any{"model": "gpt-4o", "messages": []any{map[string]any{"role": "user", "content": huge}}})
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(string(body)), nil)

	_, err := newPlugin().Execute(context.Background(), r.in)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, appplugins.TypeGuardrailInputUninspectable, pe.Type)
	assert.Empty(t, f.sent())
	assert.Equal(t, appplugins.DetailChunkLimit, r.data(t).FailureDetail)
}

func TestAResponseWithoutAQuestionSendsTheAnswerAlone(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("an answer")}
	req := requestContext(`{"model":"gpt-4o","messages":[{"role":"system","content":"only a system prompt"}]}`)
	r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), req, resp)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	assert.Equal(t, []message{{Role: "assistant", Content: "an answer"}}, f.sent()[0].Messages)
}

func TestNothingToEvaluateMakesNoCall(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	cases := map[string]run{
		"no user message": newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL),
			requestContext(`{"model":"gpt-4o","messages":[{"role":"assistant","content":"hi"}]}`), nil),
		"streamed response": newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL),
			requestContext(chatRequest), &infracontext.ResponseContext{Streaming: true}),
		"upstream error": newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL),
			requestContext(chatRequest), &infracontext.ResponseContext{StatusCode: 500, Body: []byte(`{"error":"x"}`)}),
		"empty answer": newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL),
			requestContext(chatRequest), &infracontext.ResponseContext{StatusCode: 200, Body: chatResponse("  ")}),
		"post_response": newRun(policy.StagePostResponse, policy.ModeEnforce, settings(srv.URL),
			requestContext(chatRequest), &infracontext.ResponseContext{StatusCode: 200, Body: chatResponse("x")}),
	}
	for name, r := range cases {
		res, err := newPlugin().Execute(context.Background(), r.in)
		require.NoError(t, err, name)
		require.NotNil(t, res, name)
	}
	assert.Empty(t, f.sent())
}

func TestUndecodableBufferedAnswerFollowsFailureMode(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name        string
		capability  string
		mode        policy.Mode
		failureMode string
		decision    string
	}{
		{"enforce closed", "chat", policy.ModeEnforce, "closed", appplugins.DecisionFailedClosed},
		{"enforce open", "chat", policy.ModeEnforce, "open", appplugins.DecisionFailedOpen},
		{"observe closed", "chat", policy.ModeObserve, "closed", appplugins.DecisionFailedOpen},
		{"non-chat", "audio_speech", policy.ModeEnforce, "closed", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeAlinia{}
			server := newServer(t, fake)
			req := requestContext(chatRequest)
			req.ProxyCapability = tt.capability
			resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: []byte("binary response")}
			r := newRun(policy.StagePreResponse, tt.mode, settings(server.URL, "failure_mode", tt.failureMode), req, resp)

			res, err := newPlugin().Execute(context.Background(), r.in)
			if tt.decision == appplugins.DecisionFailedClosed {
				require.Error(t, err)
				require.Nil(t, res)
			} else {
				require.NoError(t, err)
				require.NotNil(t, res)
			}
			if tt.decision != "" {
				d := r.data(t)
				assert.Equal(t, tt.decision, d.Decision)
				assert.Equal(t, string(appplugins.FailureVerdictIncomplete), d.FailureReason)
				assert.Equal(t, appplugins.DetailUndecodableResponse, d.FailureDetail)
			}
			assert.Empty(t, fake.sent())
		})
	}
}

func TestInvalidSettingsAreAConfigFailure(t *testing.T) {
	t.Parallel()
	set := map[string]any{"api_key": testAPIKey, "failure_mode": "closed"}
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, set, requestContext(chatRequest), nil)
	_, err := newPlugin().Execute(context.Background(), r.in)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok, "a closed policy whose settings do not parse refuses in enforce")
	assert.Equal(t, http.StatusForbidden, pe.StatusCode)
	assert.Equal(t, string(appplugins.FailureConfigInvalid), r.data(t).FailureReason)

	set["failure_mode"] = "open"
	r = newRun(policy.StagePreRequest, policy.ModeEnforce, set, requestContext(chatRequest), nil)
	res, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	require.NotNil(t, res)
}

func TestModerateRefusesPrivateEndpoint(t *testing.T) {
	// Not parallel: it flips the process-wide private-network switch.
	providers.SetAllowPrivateNetworks(false)
	t.Cleanup(func() { providers.SetAllowPrivateNetworks(true) })
	f := &fakeAlinia{}
	srv := newServer(t, f)

	_, err := newClient().Moderate(context.Background(), srv.URL, testAPIKey, moderationRequest{
		Messages: []message{{Role: "user", Content: "x"}}, DetectionConfigID: "c",
	})
	require.Error(t, err)
	assert.Empty(t, f.sent(), "the key never reaches a loopback address")
}

func TestModerateDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	target := newServer(t, f)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)

	_, err := newClient().Moderate(context.Background(), redirect.URL, testAPIKey, moderationRequest{
		Messages: []message{{Role: "user", Content: "x"}}, DetectionConfigID: "c",
	})
	require.Error(t, err)
	assert.Empty(t, f.sent(), "the bearer key never follows a redirect")
}

func TestStatusErrorDoesNotCarryTheBody(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{statuses: []int{422}}
	srv := newServer(t, f)
	_, err := newClient().Moderate(context.Background(), srv.URL, testAPIKey, moderationRequest{
		Messages: []message{{Role: "user", Content: "x"}}, DetectionConfigID: "c",
	})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "echo of the evaluated text")
	assert.Contains(t, err.Error(), "422")
}

// One policy can apply different criteria per stage: the response uses
// response_detection_config_id when it is set, and detection_config_id
// otherwise.
func TestEachStageUsesItsOwnDetectionConfig(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	set := settings(srv.URL, "response_detection_config_id", testResponseConfigID)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("the answer")}

	req := newRun(policy.StagePreRequest, policy.ModeEnforce, set, requestContext(chatRequest), nil)
	_, err := newPlugin().Execute(context.Background(), req.in)
	require.NoError(t, err)
	res := newRun(policy.StagePreResponse, policy.ModeEnforce, set, requestContext(chatRequest), resp)
	_, err = newPlugin().Execute(context.Background(), res.in)
	require.NoError(t, err)

	calls := f.sent()
	require.Len(t, calls, 2)
	assert.Equal(t, testConfigID, calls[0].DetectionConfigID, "the request uses detection_config_id")
	assert.Equal(t, testResponseConfigID, calls[1].DetectionConfigID, "the response uses its own configuration")
	assert.Equal(t, testConfigID, req.data(t).DetectionConfigID)
	assert.Equal(t, testResponseConfigID, res.data(t).DetectionConfigID, "the trace names the configuration that decided")
}

func TestTheResponseFallsBackToTheDetectionConfig(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("the answer")}
	r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), resp)
	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	assert.Equal(t, testConfigID, f.sent()[0].DetectionConfigID)
}

// Alinia may add detectors and fields; the plugin reads only what decides and
// what it records, so an answer with unknown shapes still decodes.
func TestAnAnswerWithUnknownShapesStillDecodes(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{response: `{"id":"m","model":["x"],"timing_ms":{"security":12},` +
		`"result":{"flagged":true,"flagged_categories":["security"],` +
		`"categories":{"security":{"adversarial":true},"custom_guardrails":{"g":true},"new_detector":[1,2]},` +
		`"category_details":{"security":{"adversarial":0.98},"custom_guardrails":[{"name":"g","score":0.7}]}},` +
		`"recommendation":null,"warnings":null}`}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeObserve, settings(srv.URL), requestContext(chatRequest), nil)
	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	d := r.data(t)
	assert.Equal(t, decisionReported, d.Decision)
	assert.Empty(t, d.FailureReason)
	assert.InDelta(t, 0.98, d.CategoryScores["security.adversarial"], 1e-9)
}

// The request stage evaluates the newest user message only. When that message
// carries no text, nothing is evaluated: an older turn, screened when it was
// sent, never stands in for content that would then pass unseen.
func TestANewestUserTurnWithoutTextIsSkippedNotReplaced(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	body := `{"model":"gpt-4o","messages":[{"role":"user","content":"an older question"},` +
		`{"role":"assistant","content":"an answer"},` +
		`{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]}`
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(body), nil)

	res, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Empty(t, f.sent(), "the older turn is not evaluated in place of the new one")
	raw, err := json.Marshal(r.span.PluginAttrsCopy().Extras)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "no_inspectable_input")
}

// Only the newest user message is evaluated: an earlier turn is context the
// request stage does not screen, which the catalog states.
func TestOnlyTheNewestUserMessageIsEvaluated(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	body := `{"model":"gpt-4o","messages":[{"role":"system","content":"system text"},` +
		`{"role":"user","content":"earlier turn"},{"role":"assistant","content":"ok"},` +
		`{"role":"user","content":"continue"}]}`
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(body), nil)
	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	assert.Equal(t, []message{{Role: "user", Content: "continue"}}, f.sent()[0].Messages)
}

// A throttle on a chunk after the first round (chunk 0, then chunks 1 through
// evalParallel) waited behind the request's own chunks, so it is not retried:
// one call per chunk, and the throttle is read as the request's own size.
func TestALaterChunkThrottleIsNotRetried(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for i := 0; i < 10000; i++ {
		fmt.Fprintf(&b, "w%05d ", i) // 70,000 characters, 9 distinct chunks
	}
	long := b.String()
	// Chunks run in parallel, so the throttle is keyed to the chunk, not to the
	// order calls arrive in: every chunk after the first round is throttled.
	later := map[string]bool{}
	for _, c := range textchunk.Split(long, chunkSpec)[1+evalParallel:] {
		later[c.Text] = true
	}
	f := &fakeAlinia{statusFor: func(evaluated string) (int, bool) {
		if later[evaluated] {
			return http.StatusTooManyRequests, true
		}
		return http.StatusOK, true
	}}
	srv := newServer(t, f)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse(long)}
	r := newRun(policy.StagePreResponse, policy.ModeObserve, settings(srv.URL), requestContext(chatRequest), resp)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	d := r.data(t)
	require.Greater(t, d.ChunkCount, 1+evalParallel)
	assert.Len(t, f.sent(), d.ChunkCount, "no chunk was retried")
	assert.Equal(t, appplugins.DetailThrottledOversize, d.FailureDetail)
}
