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
	"sort"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pluginutil"
)

// Data is what one evaluation records on the plugin's span.
type Data struct {
	Endpoint          string `json:"endpoint,omitempty"`
	DetectionConfigID string `json:"detection_config_id,omitempty"`
	Stage             string `json:"stage,omitempty"`
	Mode              string `json:"mode,omitempty"`
	// ModerationID is Alinia's id of the moderation that decided: the first
	// flagged one, or the first answered when none was flagged.
	// ModerationIDs lists every moderation when the text took more than one.
	ModerationID  string   `json:"moderation_id,omitempty"`
	ModerationIDs []string `json:"moderation_ids,omitempty"`
	Flagged       bool     `json:"flagged"`
	// FlaggedCategories is result.flagged_categories, merged over every call.
	FlaggedCategories []string `json:"flagged_categories,omitempty"`
	// CategoryScores is result.category_details flattened to dotted paths
	// (compliance.investment_advice), the highest score over every call.
	CategoryScores map[string]float64 `json:"category_scores,omitempty"`
	// RecommendedAction is recommendation.action (pass, log, redact, block) of
	// the deciding moderation. It is recorded only: result.flagged decides.
	RecommendedAction string `json:"recommended_action,omitempty"`
	// Warnings are Alinia's notices (deprecation, usage, missing context),
	// at most maxRecordedWarnings of at most maxWarningBytes each.
	Warnings  []string `json:"warnings,omitempty"`
	Decision  string   `json:"decision,omitempty"`
	LatencyMS int64    `json:"latency_ms,omitempty"`
	// ChunkCount is how many calls the evaluated text was split into; it is
	// set only when that is more than one.
	ChunkCount int `json:"chunk_count,omitempty"`
	// FailureReason, FailureDetail and FailureClass are set on a failed
	// evaluation, in the vocabulary every external guardrail shares.
	FailureReason string `json:"failure_reason,omitempty"`
	FailureDetail string `json:"failure_detail,omitempty"`
	FailureClass  string `json:"failure_class,omitempty"`
	// FailureMode is "closed" when the policy fails closed, empty otherwise.
	FailureMode string `json:"failure_mode,omitempty"`
	// Streaming is present only on a streamed response leg, written once when
	// the stream closes.
	Streaming *pluginutil.StreamData `json:"streaming,omitempty"`
}

func setExtras(event *metrics.EventContext, data *Data) {
	if event == nil || data == nil {
		return
	}
	event.SetExtras(data)
}

// recordScore surfaces the highest score of a flagged category on the metrics
// span so it feeds the analytics Security Engine breakdown. category_details
// scores every evaluated guardrail, flagged or not, so a score counts only
// under a category in flagged_categories. A guardrail configured as true
// (Alinia's own threshold) may report no score, in which case the first flagged
// category is recorded at 1.
func recordScore(event *metrics.EventContext, data *Data) {
	if event == nil || data == nil || !data.Flagged {
		return
	}
	flagged := make(map[string]struct{}, len(data.FlaggedCategories))
	for _, c := range data.FlaggedCategories {
		flagged[c] = struct{}{}
	}
	best, bestScore := "", -1.0
	for _, key := range sortedKeys(data.CategoryScores) {
		category, _, _ := strings.Cut(key, ".")
		if _, ok := flagged[category]; !ok {
			continue
		}
		if score := data.CategoryScores[key]; score > bestScore {
			best, bestScore = key, score
		}
	}
	if best == "" && len(data.FlaggedCategories) > 0 {
		best, bestScore = data.FlaggedCategories[0], 1
	}
	if best == "" {
		return
	}
	event.SetScore(bestScore, best)
}

// flattenScores turns category_details into dotted paths with a numeric score,
// at most maxKeys of them, each path at most maxKeyBytes. A leaf that is not a
// number (a boolean detection) is recorded as 1 when true and 0 when false;
// anything else (a string, a list of spans) is skipped, so no content reaches
// the record.
func flattenScores(details map[string]any, maxKeys, maxKeyBytes int) map[string]float64 {
	out := map[string]float64{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		if len(out) >= maxKeys || len(prefix) > maxKeyBytes {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				key := k
				if prefix != "" {
					key = prefix + "." + k
				}
				walk(key, child)
			}
		case float64:
			out[prefix] = t
		case bool:
			if t {
				out[prefix] = 1
			} else {
				out[prefix] = 0
			}
		}
	}
	walk("", details)
	if len(out) == 0 {
		return nil
	}
	return out
}

func sortedKeys(m map[string]float64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
