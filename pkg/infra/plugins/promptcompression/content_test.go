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

package promptcompression

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContentCharsCountsPromptTextOnly(t *testing.T) {
	t.Parallel()
	schema := map[string]any{"type": "object"}
	rawSchema, err := json.Marshal(schema)
	require.NoError(t, err)
	creq := &adapter.CanonicalRequest{
		Model:  "gpt-4o",
		System: "sys",
		Messages: []adapter.CanonicalMessage{
			{Role: "user", Content: "hello"},
			{Role: "assistant", ToolCalls: []adapter.CanonicalToolCall{{ID: "call-1", Name: "find", Arguments: `{"q":1}`}}},
		},
		Tools: []adapter.CanonicalTool{{Name: "find", Description: "search", Schema: schema}},
	}

	got := contentChars(creq)

	want := len("sys") + len("hello") + len("find") + len(`{"q":1}`) + len("find") + len("search") + len(rawSchema)
	assert.Equal(t, want, got)
	assert.Zero(t, contentChars(nil))
}

func TestTextCharsCountsRunesAndOneCharPerWhitespaceRun(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		in   string
		want int
	}{
		"plain":            {in: "hello", want: 5},
		"inner run":        {in: "a    b", want: 3},
		"mixed whitespace": {in: "a \n\t\n b", want: 3},
		"trailing padding": {in: "hi" + strings.Repeat(" ", 100000), want: 3},
		"multibyte":        {in: "日本語", want: 3},
		"empty":            {in: "", want: 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, textChars(tc.in))
		})
	}
}

func TestPaddingTheCompressorStripsDoesNotWidenTheRatio(t *testing.T) {
	t.Parallel()
	padded := &adapter.CanonicalRequest{Messages: []adapter.CanonicalMessage{{Role: "user", Content: "hi" + strings.Repeat(" ", 1<<20)}}}
	trimmed := &adapter.CanonicalRequest{Messages: []adapter.CanonicalMessage{{Role: "user", Content: "hi  "}}}

	assert.Equal(t, contentChars(trimmed), contentChars(padded))
}

func spanEvent() (*trace.Span, *metrics.EventContext) {
	tr := trace.New("", trace.Metadata{})
	span := tr.StartSpan(trace.SpanPlugin, PluginName)
	return span, metrics.NewEventContext(span)
}

func recordedData(t *testing.T, span *trace.Span) Data {
	t.Helper()
	raw, err := json.Marshal(span.PluginAttrsCopy().Extras)
	require.NoError(t, err)
	var data Data
	require.NoError(t, json.Unmarshal(raw, &data))
	return data
}

func TestExecuteRecordsContentCharsBeforeAndAfter(t *testing.T) {
	t.Parallel()
	verboseJSON := "{\n  \"results\": [\n    {\"file\": \"a.go\", \"line\": 10}\n  ]\n}"
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			p := New(adapter.NewRegistry(), nil)
			body := openAIRequest(t, "You are helpful.", verboseJSON)
			span, event := spanEvent()

			_, err := p.Execute(context.Background(), execInput(policy.StagePreRequest, mode, defaultSettings(), reqCtx(openAIProvider, "", body), event))
			require.NoError(t, err)

			data := recordedData(t, span)
			assert.Equal(t, textChars("You are helpful.")+textChars(verboseJSON), data.ContentCharsIn)
			assert.Less(t, data.ContentCharsOut, data.ContentCharsIn)
			assert.Positive(t, data.ContentCharsOut)
			assert.Equal(t, string(mode), data.Mode)
		})
	}
}

func TestExecuteNoChangeRecordsNoContentChars(t *testing.T) {
	t.Parallel()
	p := New(adapter.NewRegistry(), nil)
	body := openAIRequest(t, "short system", "plain prose question")
	span, event := spanEvent()

	_, err := p.Execute(context.Background(), execInput(policy.StagePreRequest, policy.ModeEnforce, defaultSettings(), reqCtx(openAIProvider, "", body), event))
	require.NoError(t, err)

	data := recordedData(t, span)
	assert.Equal(t, decisionNoChange, data.Decision)
	assert.Zero(t, data.ContentCharsIn)
	assert.Zero(t, data.ContentCharsOut)
}

// The metrics builder reads these decision values from the policy chain to tell
// a saving of zero from no saving, so renaming one changes the telemetry contract.
func TestDecisionValuesAreReadByTheCostSavings(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "compressed", decisionCompressed)
	assert.Equal(t, "no_change", decisionNoChange)
	for _, skipped := range []string{decisionSkipped, decisionSkippedLossy, decisionSkippedFormat} {
		assert.True(t, strings.HasPrefix(skipped, "skipped_"), skipped)
	}
	assert.False(t, strings.HasPrefix(decisionObserved, "skipped_"))
}
