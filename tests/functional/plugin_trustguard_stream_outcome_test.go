//go:build functional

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

package functional_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// outcomeEvent is what the console reads to label a request: the stored
// outcome, the flag, the labels and each policy's decision.
type outcomeEvent struct {
	Status struct {
		Code    int    `json:"code"`
		Outcome string `json:"outcome"`
	} `json:"status"`
	IsFlagged   bool     `json:"is_flagged"`
	Security    []string `json:"security"`
	PolicyChain []struct {
		Stage    string `json:"stage"`
		Decision string `json:"decision"`
		Extras   struct {
			FindingsCount int `json:"findings_count"`
		} `json:"extras"`
	} `json:"policy_chain"`
	Attempts []struct {
		Outcome string `json:"outcome"`
	} `json:"attempts"`
}

// responseEntry is the policy entry that decided on the response. A streamed
// request also carries the buffered pass of the same policy, which leaves the
// response to the stream and decides nothing.
func (e outcomeEvent) responseEntry(t *testing.T) (decision string, findings int) {
	t.Helper()
	decided := 0
	for _, entry := range e.PolicyChain {
		if entry.Stage == "pre_response" && entry.Decision != "" {
			decision, findings = entry.Decision, entry.Extras.FindingsCount
			decided++
		}
	}
	require.Equal(t, 1, decided, "chain: %+v", e.PolicyChain)
	return decision, findings
}

// trustGuardOutcomeUpstream answers the same text as a paced stream or as one
// JSON body, whichever the request asks for. words is keyed by the marker each
// one rides with.
func trustGuardOutcomeUpstream(t *testing.T, stream bool, words map[int]string) *fakeUpstream {
	t.Helper()
	texts := make([]string, 0, len(trustGuardStreamMarkers))
	for i, marker := range trustGuardStreamMarkers {
		texts = append(texts, words[i]+" "+trustGuardStreamChunkText(marker))
	}
	if stream {
		events := []string{trustGuardStreamChunk(`{"role":"assistant"}`)}
		for _, text := range texts {
			events = append(events, trustGuardStreamChunk(fmt.Sprintf(`{"content":%q}`, text)))
		}
		events = append(events, trustGuardStreamChunk(`{}`, `"finish_reason":"stop"`), "data: [DONE]\n\n")
		return newPacedStreamUpstream(t, events, trustGuardStreamGap)
	}
	body := mustJSON(t, map[string]any{
		"id": "chatcmpl-tg", "object": "chat.completion", "model": "gpt-4o-mini",
		"choices": []map[string]any{{
			"index": 0, "finish_reason": "stop",
			"message": map[string]string{"role": "assistant", "content": strings.Join(texts, "")},
		}},
	})
	u := &fakeUpstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.record(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, string(body))
	}))
	t.Cleanup(u.server.Close)
	return u
}

// TestPluginE2E_TrustGuard_ResponseOutcome reads the stored event of one
// response per action, streamed and not. A stream that was cut already answered
// 200 and its provider attempt succeeded, so only the stored outcome can say it
// was blocked, and a control in Monitor leaves the response as it was, so only
// the policy's decision can say it found something.
func TestPluginE2E_TrustGuard_ResponseOutcome(t *testing.T) {
	defer Track(t, "PluginTrustGuard")()
	require.NotNil(t, TrustGuardFunctionalStub, "TrustGuard stub must be started in TestMain")
	tg := TrustGuardFunctionalStub

	const provider = "success"
	tests := []struct {
		name         string
		stream       bool
		words        map[int]string
		blockOnCall  int
		wantCode     int
		wantOutcome  string
		wantDecision string
		wantFlagged  bool
		wantSecurity []string
		wantFindings int
		wantCut      bool
	}{
		{name: "clean, streamed", stream: true, wantCode: 200, wantOutcome: provider, wantDecision: "allowed"},
		{name: "clean, buffered", wantCode: 200, wantOutcome: provider, wantDecision: "allowed"},
		{name: "monitored, streamed", stream: true, words: map[int]string{1: trustGuardReportWord}, wantCode: 200,
			wantOutcome: provider, wantDecision: "reported", wantFlagged: true, wantSecurity: []string{trustGuardReportSignal}, wantFindings: 1},
		{name: "monitored, buffered", words: map[int]string{1: trustGuardReportWord}, wantCode: 200,
			wantOutcome: provider, wantDecision: "reported", wantFlagged: true, wantSecurity: []string{trustGuardReportSignal}, wantFindings: 1},
		{name: "cut, streamed", stream: true, blockOnCall: 3, wantCode: 200,
			wantOutcome: "blocked", wantDecision: "block", wantFlagged: true, wantSecurity: []string{trustGuardBlockReason}, wantCut: true},
		{name: "cut at the head, streamed", stream: true, blockOnCall: 1, wantCode: 200,
			wantOutcome: "blocked", wantDecision: "block", wantFlagged: true, wantSecurity: []string{trustGuardBlockReason}, wantCut: true},
		{name: "monitored and then cut, streamed", stream: true, words: map[int]string{0: trustGuardReportWord}, blockOnCall: 3, wantCode: 200,
			wantOutcome: "blocked", wantDecision: "block", wantFlagged: true, wantSecurity: []string{trustGuardBlockReason}, wantFindings: 1, wantCut: true},
		{name: "monitored and then masked, streamed", stream: true, words: map[int]string{0: trustGuardReportWord, 4: trustGuardMaskWord}, wantCode: 200,
			wantOutcome: provider, wantDecision: "transformed", wantFindings: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tg.Reset()
			tg.SetGuardDelay(trustGuardStreamGuardDelay)
			tg.BlockOnCall(tt.blockOnCall)

			up := trustGuardOutcomeUpstream(t, tt.stream, tt.words)
			gatewaySlug, consumerSlug, path := setupStreamPlaygroundRoute(t, up, trustGuardStreamCutPolicySettings())
			request := trustGuardChatRequest("stream the padded markers")
			request["stream"] = tt.stream
			status, headers, raw := playgroundPost(t, gatewaySlug, mintPlaygroundToken(t, consumerSlug), path, request)
			require.Equal(t, tt.wantCode, status, "body: %s", raw)

			last := trustGuardStreamMarkers[len(trustGuardStreamMarkers)-1]
			if tt.wantCut {
				assert.NotContains(t, string(raw), last)
			} else {
				assert.Equal(t, 1, strings.Count(string(raw), last), "the whole response is delivered, once")
			}

			body := pollPlaygroundTrace(t, headers.Get(traceIDHeader))
			var evt outcomeEvent
			require.NoError(t, json.Unmarshal(body, &evt), "trace body: %s", body)
			assert.Equal(t, tt.wantOutcome, evt.Status.Outcome)
			decision, findings := evt.responseEntry(t)
			assert.Equal(t, tt.wantDecision, decision)
			assert.Equal(t, tt.wantFindings, findings)
			assert.Equal(t, tt.wantFlagged, evt.IsFlagged)
			assert.Equal(t, tt.wantSecurity, evt.Security)
			require.Len(t, evt.Attempts, 1)
			assert.Equal(t, provider, evt.Attempts[0].Outcome, "the provider did answer")
		})
	}
}
