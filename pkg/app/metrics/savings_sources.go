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
	if entries := policyExtras(chain, pluginCompression, policy.StagePreRequest); len(entries) > 0 {
		b.fillCompressionSavings(ctx, evt, served, req, entries)
	}
	if entries := policyExtras(chain, pluginCache, policy.StagePreRequest); len(entries) > 0 {
		fillCacheSavings(evt, served, entries[len(entries)-1])
	}
}

// The cost group is only emitted, and only projected downstream, when total_usd
// is present, so a served hit carries a cost object of zero to keep its saving.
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

// Several compression policies can run on one request, each rewriting what the
// previous one left, so the saving spans the content before the first enforced
// rewrite and after the last.
func (b *Builder) fillCompressionSavings(
	ctx context.Context,
	evt *events.Event,
	served *trace.LLMAttrs,
	req *infracontext.RequestContext,
	entries []map[string]any,
) {
	if evt.Cost == nil || served == nil || served.Usage == nil {
		return
	}
	charsIn, charsOut := 0, 0
	rewrote, decided := false, false
	for _, extras := range entries {
		if !plugins.Blocks(policy.Mode(extraString(extras, "mode"))) {
			continue
		}
		switch decision := extraString(extras, "decision"); {
		case decision == compressionDecisionCompressed:
			if !rewrote {
				charsIn = extraInt(extras, "content_chars_in")
			}
			charsOut = extraInt(extras, "content_chars_out")
			rewrote, decided = true, true
		case decision == compressionDecisionNoChange || strings.HasPrefix(decision, compressionDecisionSkipped):
			decided = true
		}
	}
	if !rewrote {
		if decided {
			evt.Cost.CompressionSavingsUsd = decimalPtr(0)
		}
		return
	}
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

func policyExtras(chain []events.PolicyEntry, plugin string, stage policy.Stage) []map[string]any {
	var entries []map[string]any
	for i := range chain {
		if chain[i].Name != plugin || chain[i].Stage != string(stage) {
			continue
		}
		if extras, ok := chain[i].Extras.(map[string]any); ok {
			entries = append(entries, extras)
		}
	}
	return entries
}

func extraString(extras map[string]any, key string) string {
	value, _ := extras[key].(string)
	return value
}

func extraInt(extras map[string]any, key string) int {
	value, _ := extras[key].(float64)
	return int(value)
}

func extraBool(extras map[string]any, key string) bool {
	value, _ := extras[key].(bool)
	return value
}

func decimalPtr(value float64) *events.DecimalFloat {
	d := events.DecimalFloat(value)
	return &d
}
