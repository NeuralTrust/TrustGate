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

package request

import (
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
)

// LBLatencyRequest is the lowest-latency settings block of lb_config.
type LBLatencyRequest struct {
	// Metric compares routes by e2e (whole request), ttfb (first streamed byte)
	// or tpot (time per output token). Defaults to e2e.
	Metric *string `json:"metric,omitempty" enums:"e2e,ttfb,tpot" example:"e2e"`
	// WindowSeconds is the half-life of the moving average. Defaults to 300.
	WindowSeconds *int `json:"window_seconds,omitempty" example:"300" minimum:"10" maximum:"3600"`
	// TolerancePct is how far behind the fastest route a route may be and still
	// share traffic. Defaults to 20.
	TolerancePct *float64 `json:"tolerance_pct,omitempty" example:"20" minimum:"0" maximum:"1000"`
	// ExplorationPct is the share of requests sent to routes outside the band
	// or with stale data, so they are measured again. Defaults to 2.
	ExplorationPct *float64 `json:"exploration_pct,omitempty" example:"2" minimum:"0" maximum:"50"`
	// PreferCheaper gives cheaper routes more weight inside the band. Defaults
	// to false.
	PreferCheaper *bool `json:"prefer_cheaper,omitempty" example:"false"`
	// ExposeRouteHeader returns the provider, model and selection reason in
	// response headers (X-Selected-Provider, X-Selected-Model,
	// X-Selected-Reason). Defaults to true. Anyone holding the Application's
	// key can read them, and the reasons retry and last_resort tell that the
	// pool's routes are failing; set it to false to hide all three.
	ExposeRouteHeader *bool `json:"expose_route_header,omitempty" example:"true"`
}

// ToDomain fills every omitted field with its default. Ranges are checked by
// the domain.
func (r *LBLatencyRequest) ToDomain() *domain.LBLatency {
	if r == nil {
		return nil
	}
	out := domain.DefaultLBLatency()
	if r.Metric != nil {
		out.Metric = latency.Metric(*r.Metric)
	}
	if r.WindowSeconds != nil {
		out.WindowSeconds = *r.WindowSeconds
	}
	if r.TolerancePct != nil {
		out.TolerancePct = *r.TolerancePct
	}
	if r.ExplorationPct != nil {
		out.ExplorationPct = *r.ExplorationPct
	}
	if r.PreferCheaper != nil {
		out.PreferCheaper = *r.PreferCheaper
	}
	if r.ExposeRouteHeader != nil {
		out.ExposeRouteHeader = *r.ExposeRouteHeader
	}
	return &out
}
