// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package response_test

import (
	"encoding/json"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/consumer/response"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/stretchr/testify/require"
)

func TestFromConsumer_LatencySettings(t *testing.T) {
	t.Parallel()
	c := domain.Rehydrate(domain.RehydrateParams{
		ID: ids.New[ids.ConsumerKind](), GatewayID: ids.New[ids.GatewayKind](), Name: "latency", Type: domain.TypeLLM,
		LBConfig: &domain.LBConfig{Enabled: true, Algorithm: algorithm.LowestLatency, Latency: &domain.LBLatency{
			Metric: latency.MetricTPOT, WindowSeconds: 45, TolerancePct: 0, ExplorationPct: 0, PreferCheaper: true, ExposeRouteHeader: false,
		}},
	})
	raw, err := json.Marshal(response.FromConsumer(c))
	require.NoError(t, err)
	var got struct {
		LBConfig struct {
			Latency json.RawMessage `json:"latency"`
		} `json:"lb_config"`
	}
	require.NoError(t, json.Unmarshal(raw, &got))
	require.JSONEq(t,
		`{"metric":"tpot","window_seconds":45,"tolerance_pct":0,"exploration_pct":0,"prefer_cheaper":true,"expose_route_header":false}`,
		string(got.LBConfig.Latency))
}

func TestFromConsumer_OmitsAbsentLatency(t *testing.T) {
	t.Parallel()
	c := domain.Rehydrate(domain.RehydrateParams{
		ID: ids.New[ids.ConsumerKind](), GatewayID: ids.New[ids.GatewayKind](), Name: "rr", Type: domain.TypeLLM,
		LBConfig: &domain.LBConfig{Enabled: true, Algorithm: algorithm.RoundRobin},
	})
	raw, err := json.Marshal(response.FromConsumer(c))
	require.NoError(t, err)
	require.NotContains(t, string(raw), `"latency"`)
}
