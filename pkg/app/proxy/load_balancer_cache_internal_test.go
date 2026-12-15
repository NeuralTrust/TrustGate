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

package proxy

import (
	"testing"
	"time"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func latencyRoutableConsumer(algo string, enabled bool, settings *domainconsumer.LBLatency) *appconsumer.RoutableConsumer {
	reg := baselineRegistry("openai", nil)
	return &appconsumer.RoutableConsumer{
		Consumer: &domainconsumer.Consumer{
			ID:        ids.New[ids.ConsumerKind](),
			GatewayID: ids.New[ids.GatewayKind](),
			LBConfig: &domainconsumer.LBConfig{
				Enabled:   enabled,
				Algorithm: algo,
				Members:   []domainconsumer.LBPoolMember{{RegistryID: reg.ID}},
				Latency:   settings,
			},
		},
		Registries: []*registrydomain.Registry{reg},
	}
}

func TestLoadBalancerCache_PoolCarriesLatencySettings(t *testing.T) {
	t.Parallel()
	settings := domainconsumer.LBLatency{
		Metric:         latency.MetricTTFB,
		WindowSeconds:  60,
		TolerancePct:   0,
		ExplorationPct: 0,
	}
	c := &loadBalancerCache{}

	got := c.pool(latencyRoutableConsumer(algorithm.LowestLatency, true, &settings), "k").LatencyConfig
	require.NotNil(t, got)
	assert.Equal(t, latency.Config{Metric: latency.MetricTTFB, Window: time.Minute}, *got)
}

func TestLoadBalancerCache_PoolLeavesLatencyDefaults(t *testing.T) {
	t.Parallel()
	settings := domainconsumer.DefaultLBLatency()
	c := &loadBalancerCache{}
	tests := []struct {
		name string
		rc   *appconsumer.RoutableConsumer
	}{
		{name: "no settings stored", rc: latencyRoutableConsumer(algorithm.LowestLatency, true, nil)},
		{name: "other algorithm", rc: latencyRoutableConsumer(algorithm.RoundRobin, true, &settings)},
		{name: "disabled pool", rc: latencyRoutableConsumer(algorithm.LowestLatency, false, &settings)},
		{name: "no lb config", rc: &appconsumer.RoutableConsumer{Consumer: &domainconsumer.Consumer{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Nil(t, lbLatencyConfig(tc.rc))
		})
	}
	assert.Nil(t, c.pool(latencyRoutableConsumer(algorithm.LowestLatency, true, nil), "k").LatencyConfig)
}
