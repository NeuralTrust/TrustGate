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

package metrics

import (
	"context"
	"testing"
	"time"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/promptcompression"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/semanticcache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const compressionInputRate = 0.0000025

func compressionPricing() map[string]appcatalog.Pricing {
	return map[string]appcatalog.Pricing{
		"openai:gpt-4o": {Found: true, InputPrice: compressionInputRate, OutputPrice: 0.00001},
	}
}

func compressionTrace(promptTokens int, extras any) *trace.RequestTrace {
	rt := trace.New("trace-compression", trace.Metadata{GatewayID: "gw-1"})
	if extras != nil {
		_ = rt.AddSpan(pluginSpan(pluginCompression,
			&trace.PluginAttrs{Stage: "pre_request", Extras: extras}, 200, time.Millisecond, ""))
	}
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		Provider:  "openai",
		SentModel: "gpt-4o",
		Model:     "gpt-4o",
		Attempt:   1,
		Outcome:   "success",
		Usage:     &adapter.CanonicalUsage{InputTokens: promptTokens, OutputTokens: 50, TotalTokens: promptTokens + 50},
	}, 200, 300*time.Millisecond, ""))
	return rt
}

func compressionExtras(mode, decision string, charsIn, charsOut int) *promptcompression.Data {
	return &promptcompression.Data{
		Stage:           "pre_request",
		Mode:            mode,
		Decision:        decision,
		ContentCharsIn:  charsIn,
		ContentCharsOut: charsOut,
	}
}

func buildCompression(t *testing.T, b *Builder, rt *trace.RequestTrace) *events.Event {
	t.Helper()
	return b.Build(context.Background(), rt, savingsRequest(), savingsResponse(), time.UnixMilli(1), time.UnixMilli(2))
}

func TestCompressionSavingsScalesPromptTokensByContentRatio(t *testing.T) {
	t.Parallel()
	b := newBuilderWithPricing(compressionPricing())

	evt := buildCompression(t, b, compressionTrace(900, compressionExtras("enforce", "compressed", 12000, 9000)))

	require.NotNil(t, evt.Cost)
	require.NotNil(t, evt.Cost.CompressionSavingsUsd)
	assert.InDelta(t, 300*compressionInputRate, float64(*evt.Cost.CompressionSavingsUsd), 1e-12)
	assert.Nil(t, evt.Cost.CacheSavingsUsd)
	assert.Nil(t, evt.Cost.SavingsUsd)
}

func TestCompressionSavingsStates(t *testing.T) {
	t.Parallel()
	zero := 0.0
	tests := []struct {
		name         string
		promptTokens int
		extras       any
		want         *float64
	}{
		{name: "plugin not in the chain", promptTokens: 900, extras: nil, want: nil},
		{name: "observe mode never saves", promptTokens: 900, extras: compressionExtras("observe", "observed", 12000, 9000), want: nil},
		{name: "observe no change", promptTokens: 900, extras: compressionExtras("observe", "no_change", 0, 0), want: nil},
		{name: "enforce no change is zero", promptTokens: 900, extras: compressionExtras("enforce", "no_change", 0, 0), want: &zero},
		{name: "enforce skipped format is zero", promptTokens: 900, extras: compressionExtras("enforce", "skipped_unsupported_format", 0, 0), want: &zero},
		{name: "enforce skipped lossy is zero", promptTokens: 900, extras: compressionExtras("enforce", "skipped_lossy_roundtrip", 0, 0), want: &zero},
		{name: "enforce skipped too large is zero", promptTokens: 900, extras: compressionExtras("enforce", "skipped_too_large", 0, 0), want: &zero},
		{name: "content did not shrink is zero", promptTokens: 900, extras: compressionExtras("enforce", "compressed", 9000, 9000), want: &zero},
		{name: "no content measured is absent", promptTokens: 900, extras: compressionExtras("enforce", "compressed", 0, 0), want: nil},
		{name: "no prompt tokens is absent", promptTokens: 0, extras: compressionExtras("enforce", "compressed", 12000, 9000), want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newBuilderWithPricing(compressionPricing())

			evt := buildCompression(t, b, compressionTrace(tc.promptTokens, tc.extras))

			require.NotNil(t, evt.Cost)
			if tc.want == nil {
				assert.Nil(t, evt.Cost.CompressionSavingsUsd)
				return
			}
			require.NotNil(t, evt.Cost.CompressionSavingsUsd)
			assert.InDelta(t, *tc.want, float64(*evt.Cost.CompressionSavingsUsd), 1e-12)
		})
	}
}

func TestCompressionSavingsAbsentWhenRequestUnpriced(t *testing.T) {
	t.Parallel()
	b := newBuilderWithPricing(map[string]appcatalog.Pricing{})

	evt := buildCompression(t, b, compressionTrace(900, compressionExtras("enforce", "compressed", 12000, 9000)))

	assert.Nil(t, evt.Cost)
}

func TestCompressionSavingsUsesServedRegistryOverlay(t *testing.T) {
	t.Parallel()
	b := newBuilderWithPricing(compressionPricing())
	req := savingsRequest()
	req.RegistryPricing = &domain.Pricing{Discount: 0.2}

	evt := b.Build(context.Background(), compressionTrace(900, compressionExtras("enforce", "compressed", 12000, 9000)),
		req, savingsResponse(), time.UnixMilli(1), time.UnixMilli(2))

	require.NotNil(t, evt.Cost)
	require.NotNil(t, evt.Cost.CompressionSavingsUsd)
	assert.InDelta(t, 300*compressionInputRate*0.8, float64(*evt.Cost.CompressionSavingsUsd), 1e-12)
}

func TestPolicyExtrasKeepsTheChainOrderOfThePluginAtTheStage(t *testing.T) {
	t.Parallel()
	chain := []events.PolicyEntry{
		{Name: pluginCompression, Stage: "pre_request", Extras: map[string]any{"decision": "no_change"}},
		{Name: "other", Stage: "pre_request", Extras: map[string]any{"decision": "allow"}},
		{Name: pluginCompression, Stage: "pre_request", Extras: map[string]any{"decision": "compressed"}},
		{Name: pluginCompression, Stage: "post_response", Extras: map[string]any{"decision": "later"}},
	}

	entries := policyExtras(chain, pluginCompression, policy.StagePreRequest)

	require.Len(t, entries, 2)
	assert.Equal(t, "no_change", entries[0]["decision"])
	assert.Equal(t, "compressed", entries[1]["decision"])
	assert.Empty(t, policyExtras(chain, "missing", policy.StagePreRequest))
}

func TestCompressionSavingsSpanEveryEnforcedRewrite(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		first  *promptcompression.Data
		second *promptcompression.Data
		want   *float64
	}{
		{
			name:   "two enforced rewrites span both",
			first:  compressionExtras("enforce", "compressed", 12000, 9000),
			second: compressionExtras("enforce", "compressed", 9000, 6000),
			want:   avoided(900 * 6000 / 6000 * compressionInputRate),
		},
		{
			name:   "an observing policy after a rewrite keeps the rewrite",
			first:  compressionExtras("enforce", "compressed", 12000, 9000),
			second: compressionExtras("observe", "observed", 9000, 8000),
			want:   avoided(300 * compressionInputRate),
		},
		{
			name:   "a no-change policy after a rewrite keeps the rewrite",
			first:  compressionExtras("enforce", "compressed", 12000, 9000),
			second: compressionExtras("enforce", "no_change", 0, 0),
			want:   avoided(300 * compressionInputRate),
		},
		{
			name:   "only observing policies saved nothing they own",
			first:  compressionExtras("observe", "observed", 12000, 9000),
			second: compressionExtras("observe", "no_change", 0, 0),
			want:   nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := compressionTrace(900, tc.first)
			_ = rt.AddSpan(pluginSpan(pluginCompression,
				&trace.PluginAttrs{Stage: "pre_request", Extras: tc.second}, 200, time.Millisecond, ""))

			evt := buildCompression(t, newBuilderWithPricing(compressionPricing()), rt)

			require.NotNil(t, evt.Cost)
			if tc.want == nil {
				assert.Nil(t, evt.Cost.CompressionSavingsUsd)
				return
			}
			require.NotNil(t, evt.Cost.CompressionSavingsUsd)
			assert.InDelta(t, *tc.want, float64(*evt.Cost.CompressionSavingsUsd), 1e-12)
		})
	}
}

func TestPluginNameConstantsMatchThePlugins(t *testing.T) {
	t.Parallel()
	assert.Equal(t, promptcompression.PluginName, pluginCompression)
}

func avoided(usd float64) *float64 { return &usd }

func servedHitExtras(policyMode string, avoidedUsd *float64) semanticcache.SemanticCacheData {
	return semanticcache.SemanticCacheData{CacheHit: true, Served: true, PolicyMode: policyMode, AvoidedUsd: avoidedUsd, MatchType: "semantic"}
}

func cacheHitTrace(extras any, compression any) *trace.RequestTrace {
	rt := trace.New("trace-cache-hit", trace.Metadata{GatewayID: "gw-1"})
	if compression != nil {
		_ = rt.AddSpan(pluginSpan(pluginCompression,
			&trace.PluginAttrs{Stage: "pre_request", Extras: compression}, 200, time.Millisecond, ""))
	}
	_ = rt.AddSpan(pluginSpan(pluginCache,
		&trace.PluginAttrs{Stage: "pre_request", Extras: extras}, 200, time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan(pluginCache,
		&trace.PluginAttrs{Stage: "post_response", Extras: semanticcache.SemanticCacheData{CacheHit: true}}, 200, time.Millisecond, ""))
	return rt
}

// buildHit builds the event of a served hit the way the proxy reports it: no
// upstream call, so no LLM span and no route stamped on the request the
// metrics middleware captured.
func buildHit(t *testing.T, b *Builder, rt *trace.RequestTrace) *events.Event {
	t.Helper()
	return b.Build(context.Background(), rt, savingsRequest(), savingsResponse(), time.UnixMilli(1), time.UnixMilli(2))
}

func TestCacheHitRecordsTheAvoidedCallAtZeroCost(t *testing.T) {
	t.Parallel()

	evt := buildHit(t, newBuilderWithPricing(compressionPricing()), cacheHitTrace(servedHitExtras("enforce", avoided(0.00027)), nil))

	require.NotNil(t, evt.Cost)
	assert.Zero(t, float64(evt.Cost.TotalUsd))
	assert.Zero(t, float64(evt.Cost.PromptUsd))
	assert.Zero(t, float64(evt.Cost.CompletionUsd))
	assert.Equal(t, "USD", evt.Cost.Currency)
	require.NotNil(t, evt.Cost.CacheSavingsUsd)
	assert.InDelta(t, 0.00027, float64(*evt.Cost.CacheSavingsUsd), 1e-12)
	assert.Nil(t, evt.Usage, "a hit consumed no tokens")
	assert.Nil(t, evt.Cost.SavingsUsd, "routing made no call to save on")
	assert.Nil(t, evt.Cost.CompressionSavingsUsd)
}

func TestCacheHitKeepsCompressionAbsent(t *testing.T) {
	t.Parallel()

	evt := buildHit(t, newBuilderWithPricing(compressionPricing()),
		cacheHitTrace(servedHitExtras("enforce", avoided(0.00027)), compressionExtras("enforce", "compressed", 12000, 9000)))

	require.NotNil(t, evt.Cost)
	require.NotNil(t, evt.Cost.CacheSavingsUsd)
	assert.Nil(t, evt.Cost.CompressionSavingsUsd)
}

func TestCacheHitTheCacheCouldNotPriceEmitsNoCost(t *testing.T) {
	t.Parallel()
	for name, extras := range map[string]semanticcache.SemanticCacheData{
		"unpriced served hit":       servedHitExtras("enforce", nil),
		"observe hit is not served": servedHitExtras("observe", avoided(0.00027)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			evt := buildHit(t, newBuilderWithPricing(compressionPricing()), cacheHitTrace(extras, nil))

			assert.Nil(t, evt.Cost)
			assert.Nil(t, evt.Usage)
		})
	}
}

func TestCacheThatDidNotAnswerSavedNothing(t *testing.T) {
	t.Parallel()
	zero := 0.0
	tests := []struct {
		name   string
		extras semanticcache.SemanticCacheData
		want   *float64
	}{
		{name: "enforce miss", extras: semanticcache.SemanticCacheData{PolicyMode: "enforce"}, want: &zero},
		{name: "enforce bypass", extras: semanticcache.SemanticCacheData{PolicyMode: "enforce", Bypassed: true}, want: &zero},
		{name: "enforce skip", extras: semanticcache.SemanticCacheData{PolicyMode: "enforce", SkipReason: "tools"}, want: &zero},
		{name: "observe miss", extras: semanticcache.SemanticCacheData{PolicyMode: "observe"}, want: nil},
		{name: "observe hit", extras: semanticcache.SemanticCacheData{PolicyMode: "observe", CacheHit: true}, want: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := compressionTrace(900, nil)
			_ = rt.AddSpan(pluginSpan(pluginCache,
				&trace.PluginAttrs{Stage: "pre_request", Extras: tc.extras}, 200, time.Millisecond, ""))

			evt := buildCompression(t, newBuilderWithPricing(compressionPricing()), rt)

			require.NotNil(t, evt.Cost)
			if tc.want == nil {
				assert.Nil(t, evt.Cost.CacheSavingsUsd)
				return
			}
			require.NotNil(t, evt.Cost.CacheSavingsUsd)
			assert.InDelta(t, *tc.want, float64(*evt.Cost.CacheSavingsUsd), 1e-12)
		})
	}
}

func TestCacheMissOnAnUnpricedRequestEmitsNoCost(t *testing.T) {
	t.Parallel()
	rt := compressionTrace(900, nil)
	_ = rt.AddSpan(pluginSpan(pluginCache,
		&trace.PluginAttrs{Stage: "pre_request", Extras: semanticcache.SemanticCacheData{PolicyMode: "enforce"}}, 200, time.Millisecond, ""))

	evt := buildCompression(t, newBuilderWithPricing(map[string]appcatalog.Pricing{}), rt)

	assert.Nil(t, evt.Cost)
}

func TestCachePluginNameMatchesThePlugin(t *testing.T) {
	t.Parallel()
	assert.Equal(t, semanticcache.PluginName, pluginCache)
}
