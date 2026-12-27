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

package tokenratelimit

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"testing"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openAIDelta(content string) string {
	return `data: {"id":"c-1","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":` + strconv.Quote(content) + `}}]}` + "\n"
}

func remainingAfter(t *testing.T, p *Plugin, settings map[string]any) string {
	t.Helper()
	next := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(4, ""))
	require.Equal(t, http.StatusOK, next.status)
	next.done.Run()
	return next.headers["X-Ratelimit-Remaining-Tokens"][0]
}

func TestPlugin_AbortedStreamIsCharged(t *testing.T) {
	delivered := openAIDelta("Hello there, ") + openAIDelta("how are you?")
	deliveredTokens := int(tokensForBytes(len("Hello there, how are you?")))
	tests := []struct {
		name     string
		counting string
		status   int
		observed *adapter.CanonicalUsage
		want     int
	}{
		{name: "prompt and delivered output", counting: countingTotal, status: http.StatusOK, want: 80 - 15 - deliveredTokens},
		{name: "input only", counting: countingInput, status: http.StatusOK, want: 80 - 15},
		{name: "output only", counting: countingOutput, status: http.StatusOK, want: 80 - deliveredTokens},
		{
			name: "the usage the provider reported before it stopped", counting: countingTotal, status: http.StatusOK,
			observed: &adapter.CanonicalUsage{InputTokens: 30, OutputTokens: 1, TotalTokens: 31},
			want:     80 - 30 - deliveredTokens,
		},
		{
			name: "output the provider counted beyond what was sent", counting: countingOutput, status: http.StatusOK,
			observed: &adapter.CanonicalUsage{InputTokens: 30, OutputTokens: 40, TotalTokens: 70},
			want:     80 - 40,
		},
		{name: "an error answer", counting: countingTotal, status: http.StatusBadGateway, want: 80},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, _, _ := newReservingPlugin(t)
			settings := budgetSettings(tt.counting, 80, "5m")
			admitted := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, `,"stream":true`))
			require.Equal(t, http.StatusOK, admitted.status)
			snapshot := *admitted.req
			snapshot.Metadata = maps.Clone(snapshot.Metadata)
			if tt.observed != nil {
				snapshot.Metadata[adapter.MetadataUsageKey] = tt.observed
			}

			_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, &snapshot, &infracontext.ResponseContext{
				StatusCode:    tt.status,
				Streaming:     true,
				StreamAborted: true,
				Body:          []byte(delivered),
			}))
			require.NoError(t, err)
			admitted.done.Run()

			assert.Equal(t, strconv.Itoa(tt.want), remainingAfter(t, p, settings))
		})
	}
}

func TestPlugin_AbortedStreamBeforeAnyEventChargesThePrompt(t *testing.T) {
	p, _, _ := newReservingPlugin(t)
	settings := budgetSettings(countingTotal, 80, "5m")
	admitted := admitRequest(t, p, settings, policy.ModeEnforce, promptBody(15, `,"stream":true`))
	require.Equal(t, http.StatusOK, admitted.status)
	snapshot := *admitted.req

	_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, &snapshot,
		&infracontext.ResponseContext{StatusCode: http.StatusOK, Streaming: true, StreamAborted: true}))
	require.NoError(t, err)
	admitted.done.Run()

	assert.Equal(t, "65", remainingAfter(t, p, settings))
}

func TestPlugin_ChargesAbortedStreams(t *testing.T) {
	assert.True(t, appplugins.ChargesAbortedStreams(New(nil, adapter.NewRegistry(), nil)))
	assert.True(t, appplugins.ChargesAbortedStreams(&GroupBudget{}))
}
