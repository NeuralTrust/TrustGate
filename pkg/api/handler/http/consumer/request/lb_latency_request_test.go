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

package request

import (
	"encoding/json"
	"testing"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLBLatencyRequest_ToDomain(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		want *domain.LBLatency
	}{
		{name: "absent block", body: `null`, want: nil},
		{name: "empty block takes every default", body: `{}`, want: func() *domain.LBLatency {
			d := domain.DefaultLBLatency()
			return &d
		}()},
		{name: "partial block keeps the other defaults", body: `{"tolerance_pct":0,"expose_route_header":false}`, want: &domain.LBLatency{
			Metric: latency.MetricE2E, WindowSeconds: 300, TolerancePct: 0, ExplorationPct: 2, ExposeRouteHeader: false,
		}},
		{name: "full block", body: `{"metric":"tpot","window_seconds":60,"tolerance_pct":35.5,"exploration_pct":0,"prefer_cheaper":true,"expose_route_header":true}`, want: &domain.LBLatency{
			Metric: latency.MetricTPOT, WindowSeconds: 60, TolerancePct: 35.5, ExplorationPct: 0, PreferCheaper: true, ExposeRouteHeader: true,
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var req *LBLatencyRequest
			require.NoError(t, json.Unmarshal([]byte(tc.body), &req))
			assert.Equal(t, tc.want, req.ToDomain())
		})
	}
}

func TestLBConfigRequest_ToDomainCarriesLatency(t *testing.T) {
	t.Parallel()
	var req LBConfigRequest
	require.NoError(t, json.Unmarshal([]byte(`{"enabled":true,"algorithm":"lowest-latency","latency":{"metric":"ttfb"}}`), &req))
	got, err := req.ToDomain()
	require.NoError(t, err)
	require.NotNil(t, got.Latency)
	assert.Equal(t, latency.MetricTTFB, got.Latency.Metric)
	assert.Equal(t, 300, got.Latency.WindowSeconds)
}
