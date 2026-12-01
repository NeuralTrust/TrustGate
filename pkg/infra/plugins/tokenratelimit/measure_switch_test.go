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
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tokenPolicy(max int, window string) map[string]any {
	return map[string]any{"aggregate": map[string]any{"max": max, "time_window": window}}
}

func dollarPolicy(max float64, window string) map[string]any {
	return map[string]any{"unit": "dollars", "aggregate": map[string]any{"max": max, "time_window": window}}
}

func TestPlugin_UnitSwitch_TokensToDollarsToTokens(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, _ := newClockedPlugin(t, &now)

	tokens := tokenPolicy(300, "10m")
	spend(t, p, tokens, aliceScope, llmRequest("", nil), 320)
	require.Equal(t, http.StatusTooManyRequests, admit(p, tokens, aliceScope, llmRequest("", nil)))

	now = now.Add(time.Minute)
	dollars := dollarPolicy(1, "10m")
	got := preRequestHeaders(t, p, dollars, aliceScope)
	assert.Equal(t, []string{"1.000000"}, got[headerBudgetRemainingUSD], "320 tokens are not read as $0.000320")
	assert.Equal(t, []string{"600s"}, got[headerBudgetReset], "the dollar budget opens its own window")

	spend(t, p, dollars, aliceScope, registryPriced("gpt-4o-mini"), 3)
	assert.Equal(t, []string{"0.997000"}, preRequestHeaders(t, p, dollars, aliceScope)[headerBudgetRemainingUSD])

	back := tokenPolicy(1000, "10m")
	require.Equal(t, http.StatusOK, admit(p, back, aliceScope, llmRequest("", nil)), "3000 µ$ are not read as 3000 tokens")
	assert.Equal(t, []string{"680"}, preRequestHeaders(t, p, back, aliceScope)["X-Ratelimit-Remaining-Tokens"],
		"back in tokens, the window counts the tokens it already counted")
}

func TestPlugin_UnitSwitch_ExhaustedDollarsDoNotBlockTokens(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, _ := newClockedPlugin(t, &now)

	dollars := dollarPolicy(0.002, "10m")
	spend(t, p, dollars, aliceScope, registryPriced("gpt-4o-mini"), 3)
	require.Equal(t, http.StatusTooManyRequests, admit(p, dollars, aliceScope, registryPriced("gpt-4o-mini")))

	tokens := tokenPolicy(1000, "10m")
	assert.Equal(t, http.StatusOK, admit(p, tokens, aliceScope, llmRequest("", nil)))
	got := preRequestHeaders(t, p, tokens, aliceScope)
	assert.Equal(t, []string{"1000"}, got["X-Ratelimit-Remaining-Tokens"])
	assert.Equal(t, []string{"600s"}, got["X-Ratelimit-Reset-Tokens"])
}

func TestPlugin_CountingSwitch(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)

	t.Run("a token budget starts afresh", func(t *testing.T) {
		p, _ := newClockedPlugin(t, &now)
		total := tokenPolicy(100, "10m")
		spend(t, p, total, aliceScope, llmRequest("", nil), 100)
		require.Equal(t, http.StatusTooManyRequests, admit(p, total, aliceScope, llmRequest("", nil)))

		input := tokenPolicy(100, "10m")
		input["counting"] = countingInput
		assert.Equal(t, http.StatusOK, admit(p, input, aliceScope, llmRequest("", nil)))
	})

	t.Run("a dollar budget keeps its spend", func(t *testing.T) {
		p, _ := newClockedPlugin(t, &now)
		total := dollarPolicy(1, "10m")
		spend(t, p, total, aliceScope, registryPriced("gpt-4o-mini"), 3)

		input := dollarPolicy(1, "10m")
		input["counting"] = countingInput
		assert.Equal(t, []string{"0.997000"}, preRequestHeaders(t, p, input, aliceScope)[headerBudgetRemainingUSD])
	})
}

func TestPlugin_WindowSwitch_StartsAFreshWindow(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, mr := newClockedPlugin(t, &now)

	long := tokenPolicy(100, "10m")
	spend(t, p, long, aliceScope, llmRequest("", nil), 100)
	require.Equal(t, http.StatusTooManyRequests, admit(p, long, aliceScope, llmRequest("", nil)))

	short := tokenPolicy(100, "1m")
	require.Equal(t, http.StatusOK, admit(p, short, aliceScope, llmRequest("", nil)), "the shorter window applies at once")
	spend(t, p, short, aliceScope, llmRequest("", nil), 10)
	assert.Equal(t, time.Minute, mr.TTL("trl:tk-1:tokens:total:global:gw-1:w:60"), "with its own length")
}

func TestPlugin_MaxSwitch_KeepsUsage(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	p, _ := newClockedPlugin(t, &now)

	spend(t, p, tokenPolicy(100, "10m"), aliceScope, llmRequest("", nil), 80)

	raised := tokenPolicy(1000, "10m")
	assert.Equal(t, []string{"920"}, preRequestHeaders(t, p, raised, aliceScope)["X-Ratelimit-Remaining-Tokens"])
	lowered := tokenPolicy(50, "10m")
	assert.Equal(t, http.StatusTooManyRequests, admit(p, lowered, aliceScope, llmRequest("", nil)))
}
