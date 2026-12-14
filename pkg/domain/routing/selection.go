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

import "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"

// SelectionReason says why a latency-aware strategy picked a route, or why an
// attempt went to the route it went to.
type SelectionReason string

const (
	// SelectionFastest is a pick among the routes within the tolerance band of
	// the fastest one, weighted by the inverse of their latency.
	SelectionFastest SelectionReason = "fastest"
	// SelectionExploration is a pick outside the band, or of a route with
	// stale or no data, so it is measured again.
	SelectionExploration SelectionReason = "exploration"
	// SelectionWarmup is a rotation while no route has samples yet.
	SelectionWarmup SelectionReason = "warmup"
	// SelectionHalfOpen is the single probe sent to a route whose circuit
	// breaker cooldown has passed, to decide whether it rejoins the pool.
	SelectionHalfOpen SelectionReason = "half_open"
	// SelectionLastResort is the route ejected longest ago, tried when every
	// route is ejected and the consumer has no fallback left.
	SelectionLastResort SelectionReason = "last_resort"
	// SelectionRetry is a further call to the route the request just tried.
	SelectionRetry SelectionReason = "retry"
)

// Selection is a route with the reason it was chosen and the latency estimate
// it was chosen on, in Metric's units: milliseconds for e2e and ttfb,
// milliseconds per output token for tpot. Estimate is zero when the route had
// no data. A strategy that does not explain its choices leaves Reason empty.
type Selection struct {
	Route    *Route
	Reason   SelectionReason
	Estimate float64
	Metric   latency.Metric
}
