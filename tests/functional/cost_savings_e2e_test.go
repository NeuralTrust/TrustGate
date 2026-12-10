//go:build functional

package functional_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type costSavingsTraceEvent struct {
	Usage *struct {
		PromptTokens int `json:"prompt_tokens"`
	} `json:"usage"`
	Cost *struct {
		TotalUsd              float64  `json:"total_usd"`
		SavingsUsd            *float64 `json:"savings_usd"`
		CompressionSavingsUsd *float64 `json:"compression_savings_usd"`
		CacheSavingsUsd       *float64 `json:"cache_savings_usd"`
	} `json:"cost"`
}

func setupPricedPolicyPlayground(
	t *testing.T,
	up *fakeUpstream,
	model string,
	input, output float64,
	pluginEntries ...map[string]any,
) (gatewaySlug, consumerSlug, path string) {
	t.Helper()
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("savings-gw")})
	host, ok := gatewayHosts.Load(gatewayID)
	require.True(t, ok, "gateway host missing for %s", gatewayID)
	gatewaySlug = strings.TrimSuffix(host.(string), "."+gatewayBaseDomain())

	backendID := CreateRegistry(t, gatewayID, pricedBackendPayload(uniqueName("be"), up.URL(), model, input, output))
	coID := CreateConsumerWithRegistries(t, gatewayID, uniqueName("savings-cons"), backendID)
	for _, entry := range pluginEntries {
		payload := map[string]any{"name": uniqueName("pol")}
		for k, v := range entry {
			payload[k] = v
		}
		AttachPolicy(t, gatewayID, coID, CreatePolicy(t, gatewayID, payload))
	}
	return gatewaySlug, ConsumerSlug(t, coID), chatCompletionsPath(t, coID)
}

func costSavingsTraceFor(t *testing.T, gatewaySlug, consumerSlug, path string, body any) (costSavingsTraceEvent, http.Header) {
	t.Helper()
	status, headers, raw := playgroundPost(t, gatewaySlug, mintPlaygroundToken(t, consumerSlug), path, body)
	require.Equal(t, http.StatusOK, status, "body: %s", raw)
	traceID := headers.Get(traceIDHeader)
	require.NotEmpty(t, traceID)

	var evt costSavingsTraceEvent
	trace := pollPlaygroundTrace(t, traceID)
	require.NoError(t, json.Unmarshal(trace, &evt), "trace body: %s", trace)
	return evt, headers
}

func TestCostSavingsE2E_CompressionAndCache(t *testing.T) {
	defer Track(t, "CostSavingsE2E")()

	const (
		model      = "gpt-4o-mini"
		promptTok  = 900
		outputTok  = 100
		inputRate  = 0.000001
		outputRate = 0.000002
	)
	avoided := promptTok*inputRate + outputTok*outputRate

	t.Run("a compressed request records saved input tokens at the input rate", func(t *testing.T) {
		up := newSplitUsageUpstream(t, "compressed-answer", promptTok, outputTok)
		compression := policyPlugin("prompt_compression", map[string]any{"compress_json": true, "normalize_whitespace": true, "min_length": 0})
		compression["stages"] = []string{"pre_request"}
		gatewaySlug, consumerSlug, path := setupPricedPolicyPlayground(t, up, model, inputRate, outputRate, compression)
		verbose := "{\n    \"results\": [\n        {\"file\": \"a.go\",    \"line\": 10},\n        {\"file\": \"b.go\",    \"line\": 20}\n    ]\n}"

		evt, _ := costSavingsTraceFor(t, gatewaySlug, consumerSlug, path, map[string]any{
			"model":    model,
			"messages": []map[string]string{{"role": "user", "content": verbose}},
		})

		require.NotNil(t, evt.Cost)
		require.NotNil(t, evt.Cost.CompressionSavingsUsd, "an enforced rewrite must record its saving")
		assert.Greater(t, *evt.Cost.CompressionSavingsUsd, 0.0)
		assert.Less(t, *evt.Cost.CompressionSavingsUsd, promptTok*inputRate, "only part of the prompt was removed")
		assert.Nil(t, evt.Cost.CacheSavingsUsd)
	})

	t.Run("a served exact hit records the avoided call at zero cost", func(t *testing.T) {
		up := newSplitUsageUpstream(t, "cached-answer", promptTok, outputTok)
		gatewaySlug, consumerSlug, path := setupPricedPolicyPlayground(t, up, model, inputRate, outputRate,
			policyPlugin("semantic_cache", map[string]any{"mode": "exact", "similarity_threshold": 0.9, "ttl": "10m"}),
		)
		ask := map[string]any{
			"model":    model,
			"messages": []map[string]string{{"role": "user", "content": uniqueName("what is the capital of France")}},
		}

		miss, _ := costSavingsTraceFor(t, gatewaySlug, consumerSlug, path, ask)
		require.NotNil(t, miss.Cost)
		require.NotNil(t, miss.Cost.CacheSavingsUsd, "a miss on an enforced cache saved nothing, which is an answer")
		assert.InDelta(t, 0, *miss.Cost.CacheSavingsUsd, 1e-12)
		assert.InDelta(t, avoided, miss.Cost.TotalUsd, 1e-12)

		var hit costSavingsTraceEvent
		var headers http.Header
		require.Eventually(t, func() bool {
			hit, headers = costSavingsTraceFor(t, gatewaySlug, consumerSlug, path, ask)
			return headers.Get("X-Cache-Status") == "HIT"
		}, 10*time.Second, 250*time.Millisecond, "the stored response must be served")

		assert.Equal(t, 1, up.Hits(), "a hit must not reach the upstream")
		require.NotNil(t, hit.Cost)
		assert.InDelta(t, 0, hit.Cost.TotalUsd, 1e-12)
		require.NotNil(t, hit.Cost.CacheSavingsUsd)
		assert.InDelta(t, avoided, *hit.Cost.CacheSavingsUsd, 1e-12)
		assert.Nil(t, hit.Cost.CompressionSavingsUsd)
		assert.Nil(t, hit.Cost.SavingsUsd)
		assert.Nil(t, hit.Usage, "a hit consumed no tokens")
	})
}
