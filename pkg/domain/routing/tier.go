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

package routing

// TierReason says why smart routing chose the tier a route belongs to.
type TierReason string

const (
	// TierByScore is the tier the request's difficulty score maps to: a
	// request outside a conversation, or the turn that starts or restarts one.
	TierByScore TierReason = "score"
	// TierBySession is the tier the conversation committed to on an earlier
	// turn, kept while the conversation stays warm.
	TierBySession TierReason = "session"
	// TierByEscalation is one tier above the conversation's commitment: a new
	// user turn scored higher and the policy allows one upgrade.
	TierByEscalation TierReason = "escalation"
	// TierByFallback is the strongest available tier at or above the
	// conversation's commitment, served when no tier could be decided.
	TierByFallback TierReason = "fallback"
)

// TierFallback says why smart routing could not decide a tier.
type TierFallback string

const (
	TierFallbackRequestUnavailable TierFallback = "request_unavailable"
	TierFallbackStateUnavailable   TierFallback = "state_unavailable"
	TierFallbackInvalidScope       TierFallback = "invalid_scope"
	TierFallbackInputUnavailable   TierFallback = "input_unavailable"
	TierFallbackScorerUnavailable  TierFallback = "scorer_unavailable"
	TierFallbackScoreUnavailable   TierFallback = "score_unavailable"
)

// TierChoice is the smart routing tier a route was chosen from and why. Tier,
// Tiers and Requested count positions in the tier table ordered by min_score,
// from 1 for the lowest. A zero Tier means smart routing chose no tier.
// Requested is set only when the decided tier had no available route and a
// higher one served. Score is the difficulty score when this selection
// computed one; Fallback is set with TierByFallback.
type TierChoice struct {
	Tier      int
	Tiers     int
	Requested int
	Reason    TierReason
	Score     *float64
	Fallback  TierFallback
}

// Chosen reports whether smart routing chose a tier.
func (c TierChoice) Chosen() bool {
	return c.Tier > 0
}
