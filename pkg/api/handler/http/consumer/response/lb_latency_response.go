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

package response

import (
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
)

// LBLatencyResponse is the lowest-latency settings block of lb_config, with
// defaults applied.
type LBLatencyResponse struct {
	Metric            string  `json:"metric" enums:"e2e,ttfb,tpot" example:"e2e"`
	WindowSeconds     int     `json:"window_seconds" example:"300"`
	TolerancePct      float64 `json:"tolerance_pct" example:"20"`
	ExplorationPct    float64 `json:"exploration_pct" example:"2"`
	PreferCheaper     bool    `json:"prefer_cheaper" example:"false"`
	ExposeRouteHeader bool    `json:"expose_route_header" example:"true"`
}

func fromLatency(config *domain.LBLatency) *LBLatencyResponse {
	if config == nil {
		return nil
	}
	return &LBLatencyResponse{
		Metric:            string(config.Metric),
		WindowSeconds:     config.WindowSeconds,
		TolerancePct:      config.TolerancePct,
		ExplorationPct:    config.ExplorationPct,
		PreferCheaper:     config.PreferCheaper,
		ExposeRouteHeader: config.ExposeRouteHeader,
	}
}
