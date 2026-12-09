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

package consumer

import (
	"fmt"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
)

// Bounds of the lowest-latency settings an Application may store.
const (
	MinLatencyWindowSeconds  = 10
	MaxLatencyWindowSeconds  = 3600
	MaxLatencyTolerancePct   = 1000.0
	MaxLatencyExplorationPct = 50.0
)

// LBLatency holds the lowest-latency settings of an Application. PreferCheaper
// and ExposeRouteHeader are stored here; the strategy and the proxy read them.
type LBLatency struct {
	Metric            latency.Metric `json:"metric"`
	WindowSeconds     int            `json:"window_seconds"`
	TolerancePct      float64        `json:"tolerance_pct"`
	ExplorationPct    float64        `json:"exploration_pct"`
	PreferCheaper     bool           `json:"prefer_cheaper"`
	ExposeRouteHeader bool           `json:"expose_route_header"`
}

// DefaultLBLatency is what an Application on lowest-latency gets when it sets
// no latency block.
func DefaultLBLatency() LBLatency {
	return LBLatency{
		Metric:            latency.DefaultMetric,
		WindowSeconds:     int(latency.DefaultWindow / time.Second),
		TolerancePct:      latency.DefaultTolerancePct,
		ExplorationPct:    latency.DefaultExplorationPct,
		PreferCheaper:     false,
		ExposeRouteHeader: true,
	}
}

// Config is the strategy configuration these settings describe.
func (l LBLatency) Config() latency.Config {
	return latency.Config{
		Metric:         l.Metric,
		Window:         time.Duration(l.WindowSeconds) * time.Second,
		TolerancePct:   l.TolerancePct,
		ExplorationPct: l.ExplorationPct,
	}.WithDefaults()
}

// Validate checks every field against its bounds.
func (l LBLatency) Validate() error {
	if !l.Metric.IsValid() {
		return fmt.Errorf("%w: latency.metric %q must be one of %s, %s or %s",
			ErrInvalidLBConfig, l.Metric, latency.MetricE2E, latency.MetricTTFB, latency.MetricTPOT)
	}
	if l.WindowSeconds < MinLatencyWindowSeconds || l.WindowSeconds > MaxLatencyWindowSeconds {
		return fmt.Errorf("%w: latency.window_seconds %d is out of range [%d,%d]",
			ErrInvalidLBConfig, l.WindowSeconds, MinLatencyWindowSeconds, MaxLatencyWindowSeconds)
	}
	if l.TolerancePct < 0 || l.TolerancePct > MaxLatencyTolerancePct {
		return fmt.Errorf("%w: latency.tolerance_pct %g is out of range [0,%g]",
			ErrInvalidLBConfig, l.TolerancePct, MaxLatencyTolerancePct)
	}
	if l.ExplorationPct < 0 || l.ExplorationPct > MaxLatencyExplorationPct {
		return fmt.Errorf("%w: latency.exploration_pct %g is out of range [0,%g]",
			ErrInvalidLBConfig, l.ExplorationPct, MaxLatencyExplorationPct)
	}
	return nil
}
