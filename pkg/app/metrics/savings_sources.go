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
	"math"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

const (
	pluginCompression = "prompt_compression"
	pluginCache       = "semantic_cache"

	compressionDecisionCompressed = "compressed"
	compressionDecisionNoChange   = "no_change"
	compressionDecisionSkipped    = "skipped_"
)

func (b *Builder) fillSavingSources(
	ctx context.Context,
	evt *events.Event,
	served *trace.LLMAttrs,
	req *infracontext.RequestContext,
	chain []events.PolicyEntry,
) {
	if extras, ok := policyExtra(chain, pluginCompression, policy.StagePreRequest); ok {
		b.fillCompressionSavings(ctx, evt, served, req, extras)
	}
	if extras, ok := policyExtra(chain, pluginCache, policy.StagePreRequest); ok {
		fillCacheSavings(evt, served, extras)
	}
}

// fillCacheSavings records what a served cache hit avoided, as the cache
// priced it. The hit made no upstream call, so it carries a cost object of
// zero: the cost group is only emitted, and only projected downstream, when
// total_usd is present. Usage stays empty, since no tokens were consumed. A
// request the cache did not answer saved nothing.
func fillCacheSavings(evt *events.Event, served *trace.LLMAttrs, extras map[string]any) {
	if !plugins.Blocks(policy.Mode(extraString(extras, "policy_mode"))) {
		return
	}
	if served != nil || !extraBool(extras, "served") {
		if evt.Cost != nil {
			evt.Cost.CacheSavingsUsd = decimalPtr(0)
		}
		return
	}
	avoided, ok := extras["avoided_usd"].(float64)
	if !ok {
		return
	}
	evt.Cost = &events.Cost{
		Currency:        costCurrencyUSD,
		CacheSavingsUsd: decimalPtr(avoided),
	}
}

// fillCompressionSavings prices the input tokens prompt compression removed.
// The provider reports the compressed prompt, so the tokens it would have
// billed without the rewrite are scaled up by the content the plugin measured
// before and after, and priced at the served model's plain input rate: routing
// chose the model, compression saved tokens at its price.
func (b *Builder) fillCompressionSavings(
	ctx context.Context,
	evt *events.Event,
	served *trace.LLMAttrs,
	req *infracontext.RequestContext,
	extras map[string]any,
) {
	if evt.Cost == nil || served == nil || served.Usage == nil {
		return
	}
	if !plugins.Blocks(policy.Mode(extraString(extras, "mode"))) {
		return
	}
	decision := extraString(extras, "decision")
	if decision != compressionDecisionCompressed {
		if decision == compressionDecisionNoChange || strings.HasPrefix(decision, compressionDecisionSkipped) {
			evt.Cost.CompressionSavingsUsd = decimalPtr(0)
		}
		return
	}
	charsIn := extraInt(extras, "content_chars_in")
	charsOut := extraInt(extras, "content_chars_out")
	promptTokens := served.Usage.InputTokens
	if charsOut <= 0 || promptTokens <= 0 {
		return
	}
	if charsOut >= charsIn {
		evt.Cost.CompressionSavingsUsd = decimalPtr(0)
		return
	}
	rates, found := b.resolveServedRates(ctx, evt, served, req)
	if !found {
		return
	}
	saved := math.Round(float64(promptTokens) * float64(charsIn-charsOut) / float64(charsOut))
	evt.Cost.CompressionSavingsUsd = decimalPtr(saved * rates.Input)
}

// policyExtra returns the extras of the last chain entry the plugin wrote at
// the stage, already reduced to JSON values by the sanitizer.
func policyExtra(chain []events.PolicyEntry, plugin string, stage policy.Stage) (map[string]any, bool) {
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].Name != plugin || chain[i].Stage != string(stage) {
			continue
		}
		extras, ok := chain[i].Extras.(map[string]any)
		return extras, ok
	}
	return nil, false
}

func extraString(extras map[string]any, key string) string {
	value, _ := extras[key].(string)
	return value
}

func extraInt(extras map[string]any, key string) int {
	switch value := extras[key].(type) {
	case float64:
		return int(value)
	case int:
		return value
	default:
		return 0
	}
}

func extraBool(extras map[string]any, key string) bool {
	value, _ := extras[key].(bool)
	return value
}

func decimalPtr(value float64) *events.DecimalFloat {
	d := events.DecimalFloat(value)
	return &d
}
