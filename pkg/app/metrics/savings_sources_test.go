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
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/promptcompression"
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

func TestPolicyExtraReadsTheLastEntryOfThePlugin(t *testing.T) {
	t.Parallel()
	chain := []events.PolicyEntry{
		{Name: pluginCompression, Extras: map[string]any{"decision": "no_change"}},
		{Name: "other", Extras: map[string]any{"decision": "allow"}},
		{Name: pluginCompression, Extras: map[string]any{"decision": "compressed"}},
	}

	extras, ok := policyExtra(chain, pluginCompression)

	require.True(t, ok)
	assert.Equal(t, "compressed", extras["decision"])
	_, ok = policyExtra(chain, "missing")
	assert.False(t, ok)
}

func TestPluginNameConstantsMatchThePlugins(t *testing.T) {
	t.Parallel()
	assert.Equal(t, promptcompression.PluginName, pluginCompression)
}
