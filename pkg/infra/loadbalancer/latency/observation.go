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

package latency

import (
	"time"

	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
)

// Observation is what the forwarder saw of one upstream call. The strategy
// turns it into a sample of the metric it routes by.
type Observation struct {
	// Model is the model sent upstream.
	Model string
	// Elapsed runs from sending the request to the last byte of the answer.
	Elapsed time.Duration
	// TTFB is the time to the first byte; it is only set on a streamed call.
	TTFB         time.Duration
	Streamed     bool
	OutputTokens int
	// TimedOut marks a call that never answered in time. It carries no
	// measurement; the strategy records a penalty instead.
	TimedOut bool
}

// Sample is the observation expressed in metric's units, or false when the
// observation does not measure it: ttfb needs a streamed call and tpot needs
// output tokens.
func (o Observation) Sample(metric latencydomain.Metric) (float64, bool) {
	if o.TimedOut {
		return 0, false
	}
	switch metric {
	case latencydomain.MetricE2E:
		if o.Elapsed <= 0 {
			return 0, false
		}
		return milliseconds(o.Elapsed), true
	case latencydomain.MetricTTFB:
		if !o.Streamed || o.TTFB <= 0 {
			return 0, false
		}
		return milliseconds(o.TTFB), true
	case latencydomain.MetricTPOT:
		if o.OutputTokens <= 0 || o.Elapsed <= 0 {
			return 0, false
		}
		return milliseconds(o.Elapsed) / float64(o.OutputTokens), true
	}
	return 0, false
}

func milliseconds(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}
