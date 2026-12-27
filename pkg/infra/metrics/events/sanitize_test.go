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

package events_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactHeaders_RedactsSensitiveHeaders(t *testing.T) {
	headers := map[string][]string{
		"Authorization":         {"Bearer secret"},
		"X-AG-Api-Key":          {"super-secret-key"},
		"X-TG-Api-Key":          {"tgk_gateway_secret"},
		"X-AG-Playground-Token": {"eyJhbGciOiJIUzI1NiJ9.playground.jwt"},
		"Content-Type":          {"application/json"},
	}

	out := events.RedactHeaders(headers)

	assert.Equal(t, []string{"Bearer [REDACTED]"}, out["Authorization"])
	assert.Equal(t, []string{"[REDACTED]"}, out["X-AG-Api-Key"])
	assert.Equal(t, []string{"[REDACTED]"}, out["X-TG-Api-Key"])
	assert.Equal(t, []string{"[REDACTED]"}, out["X-AG-Playground-Token"])
	assert.Equal(t, []string{"application/json"}, out["Content-Type"])
}

func TestRedactHeaders_NilReturnsNil(t *testing.T) {
	assert.Nil(t, events.RedactHeaders(nil))
}

func TestRedactHeaders_RedactsProviderAPIKeySuffix(t *testing.T) {
	out := events.RedactHeaders(map[string][]string{
		"X-OpenAI-Api-Key": {"sk-live"},
	})
	assert.Equal(t, []string{"[REDACTED]"}, out["X-OpenAI-Api-Key"])
}

func TestSanitizeBody_HidesJSONCredentialKeys(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"api_key":"sk-secret"}`)
	got := events.SanitizeBody(body, map[string][]string{"Content-Type": {"application/json"}})

	assert.NotContains(t, got, "sk-secret")
	assert.Contains(t, got, "[REDACTED]")
	assert.Contains(t, got, "gpt-4o")
}

func TestSanitizeBody_HidesJSONCredentialsWithoutContentType(t *testing.T) {
	body := []byte(`{"openai_api_key":"sk-secret","input":"hello"}`)
	got := events.SanitizeBody(body, nil)

	assert.NotContains(t, got, "sk-secret")
	assert.Contains(t, got, "[REDACTED]")
	assert.Contains(t, got, "hello")
}

func TestSanitizeExtras_RedactsCredentialKeys(t *testing.T) {
	out, ok := events.SanitizeExtras(map[string]any{
		"findings_count": 2,
		"api_key":        "sk-leak",
		"matched":        []any{map[string]any{"type": "pii"}},
	}).(map[string]any)
	assert.True(t, ok)
	assert.Equal(t, float64(2), out["findings_count"])
	assert.Equal(t, "[REDACTED]", out["api_key"])
	assert.NotNil(t, out["matched"])
}

func TestSanitizeBody_PreservesPlainTextWithoutCredentials(t *testing.T) {
	got := events.SanitizeBody([]byte("plain user text"), map[string][]string{"Content-Type": {"text/plain"}})
	assert.Equal(t, "plain user text", got)
	assert.False(t, strings.Contains(got, "[REDACTED]"))
}

func TestSanitizeBody_JSONSafeCapKeepsParseableMessages(t *testing.T) {
	msgs := make([]map[string]any, 0, 40)
	msgs = append(msgs, map[string]any{"role": "system", "content": "Be concise."})
	for i := 0; i < 38; i++ {
		msgs = append(msgs, map[string]any{
			"role":    "user",
			"content": strings.Repeat("x", 30_000) + "-" + string(rune('a'+i%26)),
		})
	}
	msgs = append(msgs, map[string]any{"role": "user", "content": "Fetch https://neuraltrust.ai and summarize."})

	raw, err := json.Marshal(map[string]any{
		"model":    "gpt-5-mini-2025-08-07",
		"messages": msgs,
	})
	require.NoError(t, err)
	require.Greater(t, len(raw), events.MaxSanitizedBodyBytes)

	got := events.SanitizeBody(raw, map[string][]string{"Content-Type": {"application/json"}})
	require.LessOrEqual(t, len(got), events.MaxSanitizedBodyBytes)
	require.True(t, json.Valid([]byte(got)), "sanitized body must stay valid JSON")

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(got), &parsed))
	require.Equal(t, true, parsed["_nt_truncated"])

	outMsgs, ok := parsed["messages"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, outMsgs)

	last, ok := outMsgs[len(outMsgs)-1].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, last["content"], "neuraltrust.ai")
}

func TestSanitizeBody_JSONSafeCapKeepsParseableGeminiContents(t *testing.T) {
	contents := make([]map[string]any, 0, 40)
	contents = append(contents, map[string]any{
		"role":  "user",
		"parts": []any{map[string]any{"text": "system-like first turn"}},
	})
	for i := 0; i < 38; i++ {
		contents = append(contents, map[string]any{
			"role":  "user",
			"parts": []any{map[string]any{"text": strings.Repeat("y", 30_000) + "-" + string(rune('a'+i%26))}},
		})
	}
	contents = append(contents, map[string]any{
		"role":  "user",
		"parts": []any{map[string]any{"text": "Summarize https://neuraltrust.ai"}},
	})

	raw, err := json.Marshal(map[string]any{
		"model":    "gemini-2.0-flash",
		"contents": contents,
	})
	require.NoError(t, err)
	require.Greater(t, len(raw), events.MaxSanitizedBodyBytes)

	got := events.SanitizeBody(raw, map[string][]string{"Content-Type": {"application/json"}})
	require.LessOrEqual(t, len(got), events.MaxSanitizedBodyBytes)
	require.True(t, json.Valid([]byte(got)), "sanitized body must stay valid JSON")

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(got), &parsed))
	require.Equal(t, true, parsed["_nt_truncated"])

	outContents, ok := parsed["contents"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, outContents)

	last, ok := outContents[len(outContents)-1].(map[string]any)
	require.True(t, ok)
	parts, ok := last["parts"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, parts)
	part, ok := parts[0].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, part["text"], "neuraltrust.ai")
}

func TestSanitizeBody_JSONSafeCapNonJSONFallsBackToByteTruncate(t *testing.T) {
	body := []byte(strings.Repeat("plain-", 200_000))
	got := events.SanitizeBody(body, map[string][]string{"Content-Type": {"text/plain"}})
	assert.True(t, strings.HasSuffix(got, "...[truncated]"))
	assert.LessOrEqual(t, len(got), events.MaxSanitizedBodyBytes+len("...[truncated]"))
}

func TestRedactHeaders_RedactsDiagnosticsToken(t *testing.T) {
	for _, key := range []string{"X-AG-Diagnostics-Token", "x-ag-diagnostics-token", "X-Ag-Diagnostics-Token"} {
		t.Run(key, func(t *testing.T) {
			out := events.RedactHeaders(map[string][]string{key: {"eyJhbGciOiJFUzI1NiJ9.diag.jwt"}})
			assert.Equal(t, []string{"[REDACTED]"}, out[key])
		})
	}
}

func TestSanitizeBody_HidesOAuthTokenFields(t *testing.T) {
	fields := []string{"refresh_token", "id_token", "code_verifier", "subject_token", "actor_token", "client_assertion", "password"}
	for _, field := range fields {
		t.Run(field, func(t *testing.T) {
			body := []byte(`{"grant_type":"urn:example","nested":{"` + field + `":"sensitive-value-123"},"` + field + `":"sensitive-value-456"}`)
			got := events.SanitizeBody(body, map[string][]string{"Content-Type": {"application/json"}})

			assert.NotContains(t, got, "sensitive-value-123")
			assert.NotContains(t, got, "sensitive-value-456")
			assert.Contains(t, got, "urn:example")

			var parsed map[string]any
			require.NoError(t, json.Unmarshal([]byte(got), &parsed))
			assert.Equal(t, "[REDACTED]", parsed[field])
			nested, ok := parsed["nested"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, "[REDACTED]", nested[field])
		})
	}
}

func TestSanitizeExtras_RedactsOAuthTokenFields(t *testing.T) {
	out, ok := events.SanitizeExtras(map[string]any{
		"id_token":         "idt-leak",
		"client_assertion": "assertion-leak",
		"subject":          "user-42",
	}).(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "[REDACTED]", out["id_token"])
	assert.Equal(t, "[REDACTED]", out["client_assertion"])
	assert.Equal(t, "user-42", out["subject"])
}

func TestRedactHeaders_RedactsTheUserToken(t *testing.T) {
	for _, key := range []string{"X-NeuralTrust-User-Token", "x-neuraltrust-user-token"} {
		out := events.RedactHeaders(map[string][]string{key: {"test-user-token"}})
		assert.Equal(t, []string{"[REDACTED]"}, out[key])
	}
}

func TestIsCredentialHeader(t *testing.T) {
	credentials := []string{
		"Authorization", "proxy-authorization", "Cookie", "X-Api-Key", "api-key", "X-Goog-Api-Key",
		"X-Auth-Token", "X-Session-Token", "X-Client-Secret", "X-Upstream-Password", "X-Signature",
		"X-Tenant-Key", "OAuth-Bearer", " Authorization ",
	}
	for _, name := range credentials {
		assert.True(t, events.IsCredentialHeader(name), name)
	}
	plain := []string{"X-QA-Tenant", "X-User-Id", "X-Team", "X-Request-Id", "Content-Type"}
	for _, name := range plain {
		assert.False(t, events.IsCredentialHeader(name), name)
	}
}
