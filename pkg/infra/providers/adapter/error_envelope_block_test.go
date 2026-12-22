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

package adapter

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	flatBlock     = `{"status":"block","message":"m","type":"trustguard_blocked","reason":"runaway_execution"}`
	flatBlockCode = "trustgate_policy_blocked"
)

func TestAddErrorEnvelope(t *testing.T) {
	t.Parallel()

	const openAI = `{"status":"block","message":"stop","type":"trustguard_blocked","reason":"runaway_execution",
		"error":{"status":"block","message":"stop","type":"trustguard_blocked","reason":"runaway_execution","code":"trustgate_policy_blocked"}}`
	tests := []struct {
		name   string
		source Format
		want   string
	}{
		{name: "openai chat", source: FormatOpenAI, want: openAI},
		{name: "openai responses", source: FormatOpenAIResponses, want: openAI},
		{name: "unknown source", source: Format("unknown"), want: openAI},
		{name: "anthropic", source: FormatAnthropic, want: `{"status":"block","message":"stop","type":"error","reason":"runaway_execution",
			"error":{"type":"permission_error","message":"stop"}}`},
		{name: "gemini", source: FormatGemini, want: `{"status":"block","message":"stop","type":"trustguard_blocked","reason":"runaway_execution",
			"error":{"code":403,"message":"stop","status":"PERMISSION_DENIED"}}`},
		{name: "cohere", source: FormatCohere, want: `{"status":"block","message":"stop","type":"trustguard_blocked","reason":"runaway_execution"}`},
		{name: "bedrock", source: FormatBedrock, want: `{"status":"block","message":"stop","type":"trustguard_blocked","reason":"runaway_execution",
			"__type":"AccessDeniedException"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := AddErrorEnvelope(tt.source, http.StatusForbidden, "stop", flatBlockCode, []byte(flatBlock))
			assert.JSONEq(t, tt.want, string(got))
		})
	}
}

func TestAddErrorEnvelopeOmitsAnEmptyCode(t *testing.T) {
	t.Parallel()

	got := AddErrorEnvelope(FormatOpenAI, http.StatusForbidden, "stop", "", []byte(`{}`))
	assert.JSONEq(t, `{"message":"stop","error":{"message":"stop"}}`, string(got))
}

func TestAddErrorEnvelopeWithoutAMessage(t *testing.T) {
	t.Parallel()

	for body, want := range map[string]string{`{"message":"own"}`: "own", `{}`: "Forbidden"} {
		got := AddErrorEnvelope(FormatAnthropic, http.StatusForbidden, "", flatBlockCode, []byte(body))
		assert.JSONEq(t, `{"type":"error","message":"`+want+`","error":{"type":"permission_error","message":"`+want+`"}}`, string(got))
	}
}

func TestAddErrorEnvelopeIsNotOpenAIsForTheOtherDialects(t *testing.T) {
	t.Parallel()

	for _, format := range []Format{FormatAnthropic, FormatGemini, FormatCohere, FormatBedrock, FormatGeminiEmbed, FormatGeminiBatchEmbed, FormatVertexPredictEmbed} {
		require.True(t, NeedsAdaptedError(format), format)
		got := AddErrorEnvelope(format, http.StatusForbidden, "stop", flatBlockCode, []byte(flatBlock))
		assert.NotContains(t, string(got), flatBlockCode, format)
	}
}

func TestAddErrorEnvelopeKeepsABodyItCannotExtend(t *testing.T) {
	t.Parallel()

	for _, body := range []string{``, `null`, `not json`, `["a"]`, `{"error":{"message":"own"}}`, `{"error":"plugin_rejected"}`} {
		got := AddErrorEnvelope(FormatOpenAI, http.StatusForbidden, "stop", flatBlockCode, []byte(body))
		assert.Equal(t, body, string(got))
	}
}
