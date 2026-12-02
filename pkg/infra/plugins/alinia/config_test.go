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
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func TestParseConfigDefaults(t *testing.T) {
	t.Parallel()
	cfg, err := parseConfig(map[string]any{"api_key": "k", "detection_config_id": " cfg-1 "})
	require.NoError(t, err)
	assert.Equal(t, DefaultEndpoint, cfg.Endpoint)
	assert.Equal(t, "cfg-1", cfg.DetectionConfigID)
	assert.Equal(t, "open", cfg.FailureMode)
	assert.Equal(t, maxStreamWindowBytes, cfg.Streaming.MaxAccumulatedBytes)
}

func TestParseConfigRejects(t *testing.T) {
	t.Parallel()
	base := func() map[string]any {
		return map[string]any{"api_key": "k", "detection_config_id": "cfg"}
	}
	cases := map[string]func(map[string]any){
		"missing api_key":             func(s map[string]any) { delete(s, "api_key") },
		"blank api_key":               func(s map[string]any) { s["api_key"] = "  " },
		"missing config id":           func(s map[string]any) { delete(s, "detection_config_id") },
		"overlong config id":          func(s map[string]any) { s["detection_config_id"] = strings.Repeat("x", 257) },
		"overlong response config id": func(s map[string]any) { s["response_detection_config_id"] = strings.Repeat("x", 257) },
		"relative endpoint":           func(s map[string]any) { s["endpoint"] = "/v1/chat/moderations" },
		"non-http endpoint":           func(s map[string]any) { s["endpoint"] = "ftp://example.com/x" },
		"endpoint with user info":     func(s map[string]any) { s["endpoint"] = "https://user:pw@example.com/x" },
		"endpoint with fragment":      func(s map[string]any) { s["endpoint"] = "https://example.com/x#frag" },
		"bad failure_mode":            func(s map[string]any) { s["failure_mode"] = "sometimes" },
		"bad streaming window":        func(s map[string]any) { s["streaming"] = map[string]any{"head_chars": 999999} },
	}
	for name, mutate := range cases {
		s := base()
		mutate(s)
		_, err := parseConfig(s)
		assert.Error(t, err, name)
	}
}

func TestValidateSettingsWriteRequiresHTTPSForANewEndpoint(t *testing.T) {
	t.Parallel()
	p := newPlugin()
	plain := map[string]any{"api_key": "k", "detection_config_id": testConfigID, "endpoint": "http://example.com/v1/chat/moderations"}
	require.Error(t, p.ValidateSettingsWrite(plain, nil))

	secure := map[string]any{"api_key": "k", "detection_config_id": testConfigID, "endpoint": "https://example.com/v1/chat/moderations"}
	require.NoError(t, p.ValidateSettingsWrite(secure, nil))
	require.NoError(t, p.ValidateSettingsWrite(map[string]any{"api_key": "k", "detection_config_id": testConfigID}, nil),
		"the default endpoint is https")

	for _, host := range []string{"127.0.0.1:8080", "localhost", "[::1]:9000"} {
		local := map[string]any{"api_key": "k", "detection_config_id": testConfigID, "endpoint": "http://" + host + "/v1/chat/moderations"}
		require.NoError(t, p.ValidateSettingsWrite(local, nil), "a loopback endpoint never leaves the machine: %s", host)
	}
	for _, host := range []string{"10.0.0.5", "localhost.example.com", "127.0.0.1.example.com"} {
		remote := map[string]any{"api_key": "k", "detection_config_id": testConfigID, "endpoint": "http://" + host + "/x"}
		require.Error(t, p.ValidateSettingsWrite(remote, nil), host)
	}

	edited := map[string]any{"api_key": "k", "detection_config_id": testResponseConfigID, "endpoint": "http://example.com/v1/chat/moderations"}
	require.NoError(t, p.ValidateSettingsWrite(edited, plain), "a stored http endpoint stays editable")
}

// Alinia accepts only a UUID: a configuration's name, saved by mistake, would
// be refused on every call as a validation error the plugin reads as content.
func TestValidateSettingsWriteRequiresUUIDConfigIDs(t *testing.T) {
	t.Parallel()
	p := newPlugin()
	require.NoError(t, p.ValidateSettingsWrite(map[string]any{
		"api_key": "k", "detection_config_id": testConfigID, "response_detection_config_id": testResponseConfigID,
	}, nil))
	err := p.ValidateSettingsWrite(map[string]any{"api_key": "k", "detection_config_id": "prod-safety"}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "detection_config_id must be the UUID")
	err = p.ValidateSettingsWrite(map[string]any{
		"api_key": "k", "detection_config_id": testConfigID, "response_detection_config_id": "answers",
	}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "response_detection_config_id must be the UUID")
	_, err = parseConfig(map[string]any{"api_key": "k", "detection_config_id": "prod-safety"})
	require.NoError(t, err, "a stored policy keeps loading")
}

func TestCredentialDeclarations(t *testing.T) {
	t.Parallel()
	p := newPlugin()
	assert.Equal(t, []string{"api_key"}, p.CredentialPaths())
	assert.Equal(t, []string{"endpoint"}, p.CredentialDestinations())
	assert.Equal(t, []string{DefaultEndpoint}, p.CredentialHosts(map[string]any{"api_key": "k"}))
	assert.Equal(t, []string{"https://example.com/x"}, p.CredentialHosts(map[string]any{"endpoint": "https://example.com/x"}))
}

func TestStagesAreThePolicys(t *testing.T) {
	t.Parallel()
	p := newPlugin()
	assert.Empty(t, p.MandatoryStages(), "a response-only policy must be possible")
	assert.ElementsMatch(t, []policy.Stage{policy.StagePreRequest, policy.StagePreResponse}, p.SupportedStages())
	assert.ElementsMatch(t, []policy.Mode{policy.ModeEnforce, policy.ModeObserve}, p.SupportedModes())
	assert.False(t, p.MutatesRequestBody())
	assert.False(t, p.MutatesResponseBody())
	assert.True(t, p.ReadsContent())
}

func TestTailWithinKeepsWholeCharacters(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "abc", tailWithin("abc", 10))
	assert.Equal(t, "bc", tailWithin("abc", 2))
	// An astral character is two UTF-16 units and is never cut.
	assert.Equal(t, "b", tailWithin("a\U0001F600b", 2))
	assert.Equal(t, "\U0001F600b", tailWithin("a\U0001F600b", 3))
}

func TestFlattenScores(t *testing.T) {
	t.Parallel()
	got := flattenScores(map[string]any{
		"compliance":            map[string]any{"investment_advice": 0.93},
		"sensitive_information": map[string]any{"financial_and_account": map[string]any{"cvv": 0.4, "pin": true}},
		"security":              true,
		"ignored":               "text",
	}, maxRecordedScores, maxRecordedNameBytes)
	assert.Equal(t, map[string]float64{
		"compliance.investment_advice":                    0.93,
		"sensitive_information.financial_and_account.cvv": 0.4,
		"sensitive_information.financial_and_account.pin": 1,
		"security": 1,
	}, got)
	assert.Nil(t, flattenScores(nil, maxRecordedScores, maxRecordedNameBytes))
}

// category_details can carry the matched text: raw spans for sensitive
// information, the words or patterns a custom detector found. Only numeric and
// boolean leaves are scores, so text and lists never reach the trace.
func TestFlattenScoresDropsSpansAndText(t *testing.T) {
	t.Parallel()
	got := flattenScores(map[string]any{
		"sensitive_information": map[string]any{
			"contact_and_location": map[string]any{
				"email": 0.97,
				"spans": []any{map[string]any{"text": "alice@example.com", "start": 3.0, "end": 20.0}},
			},
		},
		"custom":            map[string]any{"deny_list": []any{"forbidden phrase"}},
		"custom_guardrails": []any{map[string]any{"name": "g", "score": 0.5, "justification": "quoted input"}},
	}, maxRecordedScores, maxRecordedNameBytes)
	assert.Equal(t, map[string]float64{"sensitive_information.contact_and_location.email": 0.97}, got)
}

// An answer with thousands of scores or very long paths records a bounded number.
func TestFlattenScoresIsBounded(t *testing.T) {
	t.Parallel()
	details := map[string]any{}
	for i := 0; i < 1000; i++ {
		details[fmt.Sprintf("category_%d", i)] = 0.5
	}
	details[strings.Repeat("k", 500)] = 0.9
	got := flattenScores(details, maxRecordedScores, maxRecordedNameBytes)
	assert.Len(t, got, maxRecordedScores)
	for k := range got {
		assert.LessOrEqual(t, len(k), maxRecordedNameBytes)
	}
}

// category_details scores every evaluated guardrail, flagged or not: only a
// flagged category may name the recorded score.
func TestRecordScoreNamesOnlyAFlaggedCategory(t *testing.T) {
	t.Parallel()
	span := trace.New("t", trace.Metadata{}).StartSpan(trace.SpanPlugin, PluginName)
	recordScore(metrics.NewEventContext(span), &Data{
		Flagged:           true,
		FlaggedCategories: []string{"compliance"},
		CategoryScores:    map[string]float64{"compliance.investment_advice": 0.6, "security.adversarial": 0.9},
	})
	attrs := span.PluginAttrsCopy()
	require.NotNil(t, attrs.Score)
	assert.Equal(t, "compliance.investment_advice", attrs.ScoreLabel)
	assert.InDelta(t, 0.6, *attrs.Score, 1e-9)
}
