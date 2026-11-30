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
	"bytes"
	"cmp"
	"testing"

	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelectRule(t *testing.T) {
	rules := []budgetRule{
		{Model: "gpt-5", Max: 100, TimeWindow: "1h"},
		{Model: "claude-opus-*", Max: 200, TimeWindow: "1h"},
		{Model: "claude-opus-4", Max: 300, TimeWindow: "1h"},
	}
	cfg := &config{Rules: rules}

	tests := []struct {
		name      string
		model     string
		wantFound bool
		wantModel string
	}{
		{name: "exact match", model: "gpt-5", wantFound: true, wantModel: "gpt-5"},
		{name: "exact beats glob", model: "claude-opus-4", wantFound: true, wantModel: "claude-opus-4"},
		{name: "glob match", model: "claude-opus-4-1", wantFound: true, wantModel: "claude-opus-*"},
		{name: "no match", model: "gemini-2", wantFound: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, ok := selectRule(cfg, tt.model)
			assert.Equal(t, tt.wantFound, ok)
			if tt.wantFound {
				assert.Equal(t, tt.wantModel, r.Model)
			}
		})
	}
}

func TestSelectRule_NoRules(t *testing.T) {
	_, ok := selectRule(&config{}, "gpt-5")
	assert.False(t, ok)
}

func TestWindowsFor(t *testing.T) {
	base := counterBase{key: "trl:cfg-1:tokens:total:consumer:co-9", legacy: "trl:cfg-1:consumer:co-9"}

	t.Run("aggregate only", func(t *testing.T) {
		cfg := &config{Aggregate: &aggregateConfig{Max: 1000, TimeWindow: "1h"}}
		windows := windowsFor(cfg, base, "gpt-5", budgetClock{})
		require.Len(t, windows, 1)
		assert.Equal(t, base.key+":w:3600", windows[0].key)
		assert.Equal(t, base.legacy, windows[0].legacyKey)
		assert.Equal(t, float64(1000), windows[0].max)
		assert.Equal(t, 3600, windows[0].windowSec)
		assert.True(t, windows[0].aggregate)
	})

	t.Run("per-model match keys by rule slug", func(t *testing.T) {
		cfg := &config{
			PerModel: true,
			Rules: []budgetRule{
				{Model: "gpt-5", Max: 100, TimeWindow: "30m"},
			},
		}
		windows := windowsFor(cfg, base, "gpt-5", budgetClock{})
		require.Len(t, windows, 1)
		assert.Equal(t, base.key+":w:1800:model:gpt-5", windows[0].key)
		assert.Equal(t, base.legacy+":model:gpt-5", windows[0].legacyKey)
		assert.Equal(t, float64(100), windows[0].max)
		assert.Equal(t, 1800, windows[0].windowSec)
		assert.False(t, windows[0].aggregate)
	})

	t.Run("per-model glob shares rule counter", func(t *testing.T) {
		cfg := &config{
			PerModel: true,
			Rules:    []budgetRule{{Model: "claude-opus-*", Max: 200, TimeWindow: "1h"}},
		}
		windows := windowsFor(cfg, base, "claude-opus-4", budgetClock{})
		require.Len(t, windows, 1)
		assert.Equal(t, base.key+":w:3600:model:claude-opus-*", windows[0].key)
	})

	t.Run("per-model and aggregate together", func(t *testing.T) {
		cfg := &config{
			PerModel:  true,
			Rules:     []budgetRule{{Model: "gpt-5", Max: 100, TimeWindow: "1h"}},
			Aggregate: &aggregateConfig{Max: 1000, TimeWindow: "1h"},
		}
		windows := windowsFor(cfg, base, "gpt-5", budgetClock{})
		require.Len(t, windows, 2)
		primary := windows[primaryWindowIndex(windows)]
		assert.Equal(t, base.key+":w:3600", primary.key)
		assert.True(t, primary.aggregate)
	})

	t.Run("per-model no rule match yields no window", func(t *testing.T) {
		cfg := &config{
			PerModel: true,
			Rules:    []budgetRule{{Model: "gpt-5", Max: 100, TimeWindow: "1h"}},
		}
		windows := windowsFor(cfg, base, "gemini-2", budgetClock{})
		assert.Empty(t, windows)
	})
}

func TestRuleWindowSeconds_FallsBackToLegacy(t *testing.T) {
	cfg := &config{Window: windowConfig{Unit: "day"}}
	assert.Equal(t, 86400, ruleWindowSeconds(cfg, budgetRule{Model: "gpt-5", Max: 1}))
	assert.Equal(t, 3600, ruleWindowSeconds(cfg, budgetRule{Model: "gpt-5", Max: 1, TimeWindow: "1h"}))
}

func TestAggregateWindowSeconds(t *testing.T) {
	assert.Equal(t, 1800, aggregateWindowSeconds(&config{Aggregate: &aggregateConfig{Max: 1, TimeWindow: "30m"}}))
	assert.Equal(t, 60, aggregateWindowSeconds(&config{Window: windowConfig{Unit: "minute"}, Aggregate: &aggregateConfig{Max: 1}}))
}

func TestCounterMax(t *testing.T) {
	dollars := &config{Unit: unitDollars}
	tokens := &config{Unit: unitTokens}
	tests := []struct {
		name string
		cfg  *config
		raw  float64
		want float64
	}{
		{name: "tiny positive dollar max never scales to zero", cfg: dollars, raw: 0.0000004, want: 1},
		{name: "zero dollar max stays zero", cfg: dollars, raw: 0, want: 0},
		{name: "dollar max scales to micro-USD", cfg: dollars, raw: 0.025, want: 25000},
		{name: "token max is unscaled", cfg: tokens, raw: 1000, want: 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, counterMax(tt.cfg, tt.raw))
		})
	}
}

func TestCountedTokens(t *testing.T) {
	usage := &adapter.CanonicalUsage{InputTokens: 600, OutputTokens: 300, TotalTokens: 900, CachedInputTokens: 100}
	tests := []struct {
		name            string
		counting        string
		countCacheReads bool
		usage           *adapter.CanonicalUsage
		want            int
	}{
		{name: "total", counting: countingTotal, usage: usage, want: 800},
		{name: "input", counting: countingInput, usage: usage, want: 500},
		{name: "output", counting: countingOutput, usage: usage, want: 300},
		{name: "nil usage", counting: countingTotal, usage: nil, want: 0},
		{name: "total with cache reads", counting: countingTotal, countCacheReads: true, usage: usage, want: 900},
		{name: "input with cache reads", counting: countingInput, countCacheReads: true, usage: usage, want: 600},
		{name: "output ignores cache reads", counting: countingOutput, countCacheReads: true, usage: usage, want: 300},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config{Counting: tt.counting, CountCacheReads: tt.countCacheReads}
			assert.Equal(t, tt.want, countedTokens(cfg, tt.usage))
		})
	}
}

func TestValidate_FractionalTokenMaxRejected(t *testing.T) {
	tests := []struct {
		name     string
		settings map[string]any
	}{
		{
			name:     "aggregate fractional token max",
			settings: map[string]any{"aggregate": map[string]any{"max": 0.5, "time_window": "1m"}},
		},
		{
			name: "rule fractional token max",
			settings: map[string]any{
				"per_model": true,
				"rules":     []map[string]any{{"model": "gpt-5", "max": 1.5, "time_window": "1m"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseConfig(tt.settings)
			require.Error(t, err, "a fractional token max must be rejected so it cannot collapse to a phantom 0 limit")
		})
	}
}

func TestValidate_WholeTokenMaxAccepted(t *testing.T) {
	_, err := parseConfig(map[string]any{"aggregate": map[string]any{"max": 1, "time_window": "1m"}})
	require.NoError(t, err)
}

func TestValidate_FractionalDollarMaxAllowed(t *testing.T) {
	_, err := parseConfig(map[string]any{
		"unit":      "dollars",
		"aggregate": map[string]any{"max": 0.5, "time_window": "1m"},
	})
	require.NoError(t, err, "dollar budgets may be fractional")
}

func TestModelFor(t *testing.T) {
	keyed := &config{Partition: partitionKey}
	unpartitioned := &config{}
	t.Run("from body", func(t *testing.T) {
		req := &infracontext.RequestContext{Body: []byte(`{"model":"gpt-5"}`), DefaultModel: "gpt-4o"}
		assert.Equal(t, "gpt-5", modelFor(keyed, req))
		assert.Equal(t, "gpt-5", modelFor(unpartitioned, req))
	})
	t.Run("from requested model when body has none", func(t *testing.T) {
		req := &infracontext.RequestContext{Body: []byte(`{"messages":[]}`), RequestedModel: "claude-opus-4", DefaultModel: "gpt-4o"}
		assert.Equal(t, "claude-opus-4", modelFor(keyed, req))
		assert.Equal(t, "claude-opus-4", modelFor(unpartitioned, req))
	})
	for _, ref := range []string{"", "auto", "pool:fast"} {
		t.Run("routed default for "+cmp.Or(ref, "no model")+" only under partition key", func(t *testing.T) {
			req := &infracontext.RequestContext{Body: []byte(`{"messages":[]}`), RequestedModel: ref, DefaultModel: "gpt-4o"}
			assert.Equal(t, "gpt-4o", modelFor(keyed, req))
			assert.Equal(t, ref, modelFor(unpartitioned, req), "a policy without partition counts as it always has")
		})
	}
	t.Run("nil request", func(t *testing.T) {
		assert.Equal(t, "", modelFor(keyed, nil))
	})
}

func TestCountedTokens_CrossFormatClientBodyExcludesCacheReads(t *testing.T) {
	registry := adapter.NewRegistry()
	p := New(nil, registry, nil)
	inputOnly := &config{Counting: countingInput}
	total := &config{Counting: countingTotal}

	upstreams := []struct {
		format adapter.Format
		body   string
	}{
		{
			format: adapter.FormatAnthropic,
			body: `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"text","text":"ok"}],
				"stop_reason":"end_turn","usage":{"input_tokens":200,"output_tokens":10,"cache_read_input_tokens":1000}}`,
		},
		{
			format: adapter.FormatBedrock,
			body: `{"output":{"message":{"role":"assistant","content":[{"text":"ok"}]}},"stopReason":"end_turn",
				"usage":{"inputTokens":200,"outputTokens":10,"totalTokens":210,"cacheReadInputTokens":1000}}`,
		},
	}
	clients := []adapter.Format{adapter.FormatOpenAI, adapter.FormatOpenAIResponses, adapter.FormatCohere}

	for _, up := range upstreams {
		for _, client := range clients {
			t.Run(string(up.format)+" to "+string(client), func(t *testing.T) {
				clientBody, err := registry.AdaptResponse([]byte(up.body), client, up.format)
				require.NoError(t, err)

				usage := p.extractUsage(
					&infracontext.RequestContext{SourceFormat: string(client)},
					&infracontext.ResponseContext{Body: clientBody},
				)
				require.NotNil(t, usage)
				assert.Equal(t, 1000, usage.CachedInputTokens)
				assert.Equal(t, 200, countedTokens(inputOnly, usage))
				assert.Equal(t, 210, countedTokens(total, usage))
			})
		}
	}
}

func TestCountedTokens_BedrockStreamExcludesCacheReads(t *testing.T) {
	registry := adapter.NewRegistry()
	p := New(nil, registry, nil)
	metadata := []byte(`{"metadata":{"usage":{"inputTokens":200,"outputTokens":10,"totalTokens":210,"cacheReadInputTokens":1000}}}`)

	observed, err := registry.DecodeStreamChunkFor(metadata, adapter.FormatBedrock)
	require.NoError(t, err)
	require.NotNil(t, observed)

	usage := p.extractUsage(
		&infracontext.RequestContext{
			SourceFormat: string(adapter.FormatOpenAI),
			Metadata:     map[string]interface{}{adapter.MetadataUsageKey: observed.Usage},
		},
		&infracontext.ResponseContext{Streaming: true},
	)
	require.NotNil(t, usage)
	assert.Equal(t, 200, countedTokens(&config{Counting: countingInput}, usage))

	for _, client := range []adapter.Format{adapter.FormatOpenAI, adapter.FormatCohere} {
		t.Run(string(client)+" client chunk", func(t *testing.T) {
			lines, err := registry.AdaptStreamChunk(metadata, client, adapter.FormatBedrock)
			require.NoError(t, err)
			var reencoded *adapter.CanonicalUsage
			for _, line := range lines {
				payload, ok := bytes.CutPrefix(line, []byte("data: "))
				if !ok {
					continue
				}
				chunk, err := registry.DecodeStreamChunkFor(payload, client)
				require.NoError(t, err)
				if chunk != nil {
					reencoded = adapter.MergeUsage(reencoded, chunk.Usage)
				}
			}
			require.NotNil(t, reencoded)
			assert.Equal(t, 200, countedTokens(&config{Counting: countingInput}, reencoded))
		})
	}
}
