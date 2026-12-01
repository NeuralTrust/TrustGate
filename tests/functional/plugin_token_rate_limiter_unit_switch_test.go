//go:build functional

package functional_test

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPluginE2E_TokenRateLimiter_UnitSwitchStartsAFreshCounter edits the unit
// of a budget in place: the policy keeps its ID, and its counter must not be
// read in the new unit.
func TestPluginE2E_TokenRateLimiter_UnitSwitchStartsAFreshCounter(t *testing.T) {
	defer Track(t, "PluginTokenRateLimiter")()

	up := newUsageUpstream(t, "token-unit-switch", 8)
	gatewayID, backendID := setupGatewayBackend(t, up)
	policyID := createScopedPolicy(t, gatewayID, "token_rate_limiter", map[string]any{
		"aggregate": map[string]any{"max": 5, "time_window": "10m"},
	}, 0, false)
	path, apiKey := addConsumerRoute(t, gatewayID, backendID, policyID)
	body := mustJSON(t, chatRequest(false))
	policyURL := fmt.Sprintf("%s/v1/gateways/%s/policies/%s", AdminURL, gatewayID, policyID)
	edit := func(settings map[string]any) {
		status, res := sendRequest(t, http.MethodPut, policyURL, nil, map[string]any{"settings": settings})
		require.Equal(t, http.StatusOK, status, "body=%v", res)
	}
	until := func(applied func(http.Header) bool, what string) (int, http.Header) {
		var status int
		var headers http.Header
		require.Eventually(t, func() bool {
			status, headers, _ = proxyRequest(t, http.MethodPost, apiKey, path, nil, body)
			return applied(headers)
		}, 10*time.Second, 100*time.Millisecond, "the proxy never applied the %s", what)
		return status, headers
	}

	status, _, raw := proxyRequest(t, http.MethodPost, apiKey, path, nil, body)
	require.Equal(t, http.StatusOK, status, "body: %s", raw)
	require.Eventually(t, func() bool {
		s, _, _ := proxyRequest(t, http.MethodPost, apiKey, path, nil, body)
		return s == http.StatusTooManyRequests
	}, 5*time.Second, 100*time.Millisecond, "the token budget never filled")

	edit(map[string]any{
		"unit":           "dollars",
		"custom_pricing": map[string]any{"gpt-4o-mini": map[string]any{"input": 0.001, "output": 0}},
		"aggregate":      map[string]any{"max": 1, "time_window": "10m"},
	})
	status, headers := until(func(h http.Header) bool { return h.Get("X-Budget-Unit") == "dollars" }, "dollar budget")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "1.000000", headers.Get("X-Budget-Remaining-Usd"), "the tokens already counted are not read as dollars")

	edit(map[string]any{"aggregate": map[string]any{"max": 1000, "time_window": "10m"}})
	status, headers = until(func(h http.Header) bool { return h.Get("X-Ratelimit-Limit-Tokens") == "1000" }, "1000 token budget")
	require.Equal(t, http.StatusOK, status, "the micro-dollars already counted are not read as tokens")
	// Requests sent before the first accrual landed passed too, 8 tokens each.
	remaining, err := strconv.Atoi(headers.Get("X-Ratelimit-Remaining-Tokens"))
	require.NoError(t, err)
	assert.Zero(t, (1000-remaining)%8, "remaining %d", remaining)
	assert.Less(t, remaining, 1000)
	assert.Greater(t, remaining, 1000-8*10)
}
