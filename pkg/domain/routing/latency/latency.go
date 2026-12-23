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

// Package latency holds the settings of the lowest-latency routing strategy.
package latency

import "time"

// Metric is what the lowest-latency strategy compares routes by.
type Metric string

const (
	// MetricE2E is the time from sending the request to the last byte of the
	// answer, streamed or not.
	MetricE2E Metric = "e2e"
	// MetricTTFB is the time to the first byte of a streamed answer.
	MetricTTFB Metric = "ttfb"
	// MetricTPOT is the end-to-end time divided by the output tokens.
	MetricTPOT Metric = "tpot"
)

// IsValid reports whether m names a supported metric.
func (m Metric) IsValid() bool {
	switch m {
	case MetricE2E, MetricTTFB, MetricTPOT:
		return true
	}
	return false
}

const (
	DefaultMetric         = MetricE2E
	DefaultWindow         = 300 * time.Second
	DefaultTolerancePct   = 20.0
	DefaultExplorationPct = 2.0
)

// Config tunes the lowest-latency strategy. Window is the half-life of the
// moving average; TolerancePct is how far behind the fastest route a route may
// be and still share traffic; ExplorationPct is the share of requests sent to
// routes outside that band or with stale data so they are measured again. A
// route outside the band also takes one request whenever it has gone
// RemeasureAfter without a measurement, however little traffic the pool gets.
type Config struct {
	Metric         Metric
	Window         time.Duration
	TolerancePct   float64
	ExplorationPct float64
}

// RemeasureAfter is how long a route outside the band goes without a
// measurement before it takes the next request: a tenth of Window.
func (c Config) RemeasureAfter() time.Duration {
	return c.Window / 10
}

// DefaultConfig is the configuration used when an Application sets none.
func DefaultConfig() Config {
	return Config{
		Metric:         DefaultMetric,
		Window:         DefaultWindow,
		TolerancePct:   DefaultTolerancePct,
		ExplorationPct: DefaultExplorationPct,
	}
}

// WithDefaults returns c with every unset or out-of-range field replaced by
// its default, so a partial configuration never disables the strategy.
func (c Config) WithDefaults() Config {
	out := c
	if !out.Metric.IsValid() {
		out.Metric = DefaultMetric
	}
	if out.Window <= 0 {
		out.Window = DefaultWindow
	}
	if out.TolerancePct < 0 {
		out.TolerancePct = DefaultTolerancePct
	}
	if out.ExplorationPct < 0 || out.ExplorationPct > 100 {
		out.ExplorationPct = DefaultExplorationPct
	}
	return out
}
