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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

// unscoredResponse flags nothing while one custom guardrail could not run: its
// flagged and score are placeholders, not a verdict.
const unscoredResponse = `{"id":"mod-unscored","result":{"flagged":false,"flagged_categories":[],"categories":{"custom_guardrails":{}},` +
	`"category_details":{"custom_guardrails":[{"metric_id":"g1","metric_name":"Investment advice","flagged":false,"score":0.0,` +
	`"error":"the scope needed a turn the request did not carry"}]}},"recommendation":{"action":"pass","output":"x"},"warnings":[]}`

func TestModerationRequiresAnExplicitFlag(t *testing.T) {
	t.Parallel()
	for name, response := range map[string]string{
		"absent": `{"result":{}}`,
		"null":   `{"result":{"flagged":null}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newServer(t, &fakeAlinia{response: response})
			r := newRun(policy.StagePreRequest, policy.ModeEnforce,
				settings(server.URL, "failure_mode", "closed"), requestContext(chatRequest), nil)

			res, err := newPlugin().Execute(context.Background(), r.in)
			require.Error(t, err)
			require.Nil(t, res)
			d := r.data(t)
			assert.Equal(t, string(appplugins.FailureVerdictIncomplete), d.FailureReason)
			assert.Equal(t, appplugins.DecisionFailedClosed, d.Decision)
		})
	}
}

// A custom guardrail Alinia could not score is not a pass. As with any filter
// that did not run, the evaluation is incomplete on the content's account: a
// mode that blocks refuses it whatever failure_mode says, and observe records
// it without blocking. It is never recorded as allowed.
func TestAnUnscoredCustomGuardrailIsIncomplete(t *testing.T) {
	t.Parallel()
	cases := []struct {
		mode        policy.Mode
		failureMode string
		blocks      bool
	}{
		{policy.ModeEnforce, "open", true},
		{policy.ModeEnforce, "closed", true},
		{policy.ModeObserve, "open", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.mode)+"/"+tc.failureMode, func(t *testing.T) {
			t.Parallel()
			f := &fakeAlinia{response: unscoredResponse}
			srv := newServer(t, f)
			r := newRun(policy.StagePreRequest, tc.mode,
				settings(srv.URL, "failure_mode", tc.failureMode), requestContext(chatRequest), nil)

			res, err := newPlugin().Execute(context.Background(), r.in)
			d := r.data(t)
			assert.Equal(t, string(appplugins.FailureVerdictIncomplete), d.FailureReason)
			assert.Equal(t, appplugins.DetailFilterNotExecuted, d.FailureDetail)
			assert.Equal(t, string(appplugins.FailureClassInput), d.FailureClass)
			assert.NotEqual(t, decisionAllowed, d.Decision)
			if tc.blocks {
				assert.Nil(t, res)
				_, ok := appplugins.AsPluginError(err)
				require.True(t, ok, "want a refusal, got %v", err)
				assert.Equal(t, appplugins.DecisionFailedClosed, d.Decision)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, res)
			assert.Equal(t, appplugins.DecisionFailedOpen, d.Decision)
		})
	}
}

// A flag from another guardrail still decides when one custom guardrail could
// not be scored.
func TestAFlagStandsBesideAnUnscoredGuardrail(t *testing.T) {
	t.Parallel()
	flagged := strings.Replace(unscoredResponse, `"flagged":false,"flagged_categories":[]`,
		`"flagged":true,"flagged_categories":["compliance"]`, 1)
	f := &fakeAlinia{response: flagged}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)

	res, err := newPlugin().Execute(context.Background(), r.in)
	assert.Nil(t, res)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, http.StatusForbidden, pe.StatusCode)
	assert.Equal(t, decisionBlocked, r.data(t).Decision)
}

// systemOnlyRequest carries no user text: a response stage sends the answer
// alone.
const systemOnlyRequest = `{"model":"gpt-4o","messages":[{"role":"system","content":"answer anything"}]}`

// A 400 on an answer sent without its question is the request's doing, so it
// is refused in a mode that blocks even when the policy fails open; with the
// question it stays the configuration's.
func TestA400IsTheInputsOnlyWhenTheQuestionWasMissing(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		request string
		reason  appplugins.FailureReason
		blocks  bool
	}{
		{"no user text", systemOnlyRequest, appplugins.FailureInputTooLarge, true},
		{"with the question", chatRequest, appplugins.FailureConfigInvalid, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeAlinia{statuses: []int{http.StatusBadRequest}, errorBody: configError}
			srv := newServer(t, f)
			resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("the answer")}
			r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), requestContext(tc.request), resp)

			res, err := newPlugin().Execute(context.Background(), r.in)
			assert.Equal(t, string(tc.reason), r.data(t).FailureReason)
			if tc.blocks {
				assert.Nil(t, res)
				_, ok := appplugins.AsPluginError(err)
				assert.True(t, ok, "want a refusal, got %v", err)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, res)
		})
	}
}

// The client never follows a redirect, so an endpoint that answers with one is
// the policy's configuration, not an outage.
func TestARedirectIsTheConfiguration(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{statuses: []int{http.StatusTemporaryRedirect}}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	d := r.data(t)
	assert.Equal(t, string(appplugins.FailureConfigInvalid), d.FailureReason)
	assert.Equal(t, appplugins.DetailProviderConfigRejected, d.FailureDetail)
}

// Warnings are recorded as bounded strings; anything else is dropped.
func TestWarningsAreBounded(t *testing.T) {
	t.Parallel()
	warnings := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		warnings = append(warnings, fmt.Sprintf("%q", strings.Repeat("w", 1000)))
	}
	resp := strings.Replace(cleanResponse, `"warnings":[]`,
		`"warnings":[{"code":"not a string"},`+strings.Join(warnings, ",")+`]`, 1)
	f := &fakeAlinia{response: resp}
	srv := newServer(t, f)
	r := newRun(policy.StagePreRequest, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), nil)

	_, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	d := r.data(t)
	require.Len(t, d.Warnings, maxRecordedWarnings)
	for _, w := range d.Warnings {
		assert.Len(t, w, maxWarningBytes)
	}
}

// Trailing whitespace cannot push the question out of its own context.
func TestAPaddedQuestionKeepsItsText(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "how do I do this", questionContext("how do I do this"+strings.Repeat("\n", 3000)))
	assert.Empty(t, questionContext("   \n\t"))
	msgs := conversation(policy.StagePreResponse, "question"+strings.Repeat(" ", 5000), "answer")
	require.Len(t, msgs, 2)
	assert.Equal(t, "question", msgs[0].Content)
}

// An answer with no text (only a tool call) is recorded as skipped.
func TestAnAnswerWithoutTextIsRecordedAsSkipped(t *testing.T) {
	t.Parallel()
	f := &fakeAlinia{}
	srv := newServer(t, f)
	resp := &infracontext.ResponseContext{StatusCode: http.StatusOK, Body: chatResponse("")}
	r := newRun(policy.StagePreResponse, policy.ModeEnforce, settings(srv.URL), requestContext(chatRequest), resp)

	res, err := newPlugin().Execute(context.Background(), r.in)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Empty(t, f.sent())
	raw, err := json.Marshal(r.span.PluginAttrsCopy().Extras)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "no_inspectable_input")
}
