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
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func latencyPool(registryID ids.RegistryID, algo string, settings *LBLatency) *LBConfig {
	return &LBConfig{
		Enabled:   true,
		Algorithm: algo,
		Members:   []LBPoolMember{{RegistryID: registryID, Models: []string{"gpt-4o"}}},
		Latency:   settings,
	}
}

func TestDefaultLBLatency(t *testing.T) {
	t.Parallel()
	got := DefaultLBLatency()
	assert.Equal(t, LBLatency{
		Metric:            latency.MetricE2E,
		WindowSeconds:     300,
		TolerancePct:      20,
		ExplorationPct:    2,
		PreferCheaper:     false,
		ExposeRouteHeader: true,
	}, got)
	assert.Equal(t, latency.DefaultConfig(), got.Config())
	require.NoError(t, got.Validate())
}

func TestLBLatency_Config(t *testing.T) {
	t.Parallel()
	got := LBLatency{Metric: latency.MetricTPOT, WindowSeconds: 60, TolerancePct: 0, ExplorationPct: 0}.Config()
	assert.Equal(t, latency.Config{Metric: latency.MetricTPOT, Window: time.Minute}, got)
}

func TestLBLatency_Validate(t *testing.T) {
	t.Parallel()
	valid := DefaultLBLatency()
	tests := []struct {
		name    string
		mutate  func(*LBLatency)
		wantErr bool
	}{
		{name: "defaults", mutate: func(*LBLatency) {}},
		{name: "ttfb", mutate: func(l *LBLatency) { l.Metric = latency.MetricTTFB }},
		{name: "tpot", mutate: func(l *LBLatency) { l.Metric = latency.MetricTPOT }},
		{name: "zero tolerance and exploration", mutate: func(l *LBLatency) { l.TolerancePct, l.ExplorationPct = 0, 0 }},
		{name: "upper bounds", mutate: func(l *LBLatency) {
			l.WindowSeconds, l.TolerancePct, l.ExplorationPct = MaxLatencyWindowSeconds, MaxLatencyTolerancePct, MaxLatencyExplorationPct
		}},
		{name: "lower window bound", mutate: func(l *LBLatency) { l.WindowSeconds = MinLatencyWindowSeconds }},
		{name: "unknown metric", mutate: func(l *LBLatency) { l.Metric = "p99" }, wantErr: true},
		{name: "empty metric", mutate: func(l *LBLatency) { l.Metric = "" }, wantErr: true},
		{name: "window too short", mutate: func(l *LBLatency) { l.WindowSeconds = MinLatencyWindowSeconds - 1 }, wantErr: true},
		{name: "window too long", mutate: func(l *LBLatency) { l.WindowSeconds = MaxLatencyWindowSeconds + 1 }, wantErr: true},
		{name: "negative tolerance", mutate: func(l *LBLatency) { l.TolerancePct = -1 }, wantErr: true},
		{name: "tolerance too high", mutate: func(l *LBLatency) { l.TolerancePct = MaxLatencyTolerancePct + 1 }, wantErr: true},
		{name: "negative exploration", mutate: func(l *LBLatency) { l.ExplorationPct = -0.5 }, wantErr: true},
		{name: "exploration too high", mutate: func(l *LBLatency) { l.ExplorationPct = MaxLatencyExplorationPct + 0.1 }, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			settings := valid
			tc.mutate(&settings)
			err := settings.Validate()
			if tc.wantErr {
				assert.ErrorIs(t, err, ErrInvalidLBConfig)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestLBConfig_ValidateLowestLatency(t *testing.T) {
	t.Parallel()
	registryID := ids.New[ids.RegistryKind]()
	policies := ModelPolicies{registryID: {Allowed: []string{"gpt-4o"}}}
	settings := DefaultLBLatency()
	outOfRange := DefaultLBLatency()
	outOfRange.ExplorationPct = 80
	tests := []struct {
		name    string
		config  *LBConfig
		wantErr bool
	}{
		{name: "without settings", config: latencyPool(registryID, algorithm.LowestLatency, nil)},
		{name: "with settings", config: latencyPool(registryID, algorithm.LowestLatency, &settings)},
		{name: "settings out of range", config: latencyPool(registryID, algorithm.LowestLatency, &outOfRange), wantErr: true},
		{name: "embedding config", wantErr: true, config: func() *LBConfig {
			c := latencyPool(registryID, algorithm.LowestLatency, nil)
			c.EmbeddingConfig = &registry.EmbeddingConfig{Provider: "openai", Model: "text-embedding-3-small"}
			return c
		}()},
		{name: "smart routing", wantErr: true, config: func() *LBConfig {
			c := latencyPool(registryID, algorithm.LowestLatency, nil)
			c.SmartRouting = &registry.SmartRoutingConfig{}
			return c
		}()},
		{name: "latency on round robin", config: latencyPool(registryID, algorithm.RoundRobin, &settings), wantErr: true},
		{name: "latency on default algorithm", config: latencyPool(registryID, "", &settings), wantErr: true},
		{name: "latency on a disabled pool is not checked", config: func() *LBConfig {
			c := latencyPool(registryID, algorithm.RoundRobin, &settings)
			c.Enabled = false
			return c
		}()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.config.Validate(policies)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidLBConfig) {
					t.Fatalf("err = %v, want ErrInvalidLBConfig", err)
				}
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestLBConfig_Normalize(t *testing.T) {
	t.Parallel()
	registryID := ids.New[ids.RegistryKind]()
	custom := LBLatency{Metric: latency.MetricTTFB, WindowSeconds: 60, ExposeRouteHeader: false}

	pool := latencyPool(registryID, algorithm.LowestLatency, nil)
	pool.Normalize()
	require.NotNil(t, pool.Latency)
	assert.Equal(t, DefaultLBLatency(), *pool.Latency)

	disabled := latencyPool(registryID, algorithm.LowestLatency, nil)
	disabled.Enabled = false
	disabled.Normalize()
	assert.NotNil(t, disabled.Latency, "a disabled pool keeps the settings it will run with once enabled")

	kept := latencyPool(registryID, algorithm.LowestLatency, &custom)
	kept.Normalize()
	assert.Equal(t, custom, *kept.Latency, "explicit settings are never overwritten")

	other := latencyPool(registryID, algorithm.RoundRobin, nil)
	other.Normalize()
	assert.Nil(t, other.Latency)

	var none *LBConfig
	none.Normalize()
}

func TestLBConfig_KeepLatencyFrom(t *testing.T) {
	t.Parallel()
	registryID := ids.New[ids.RegistryKind]()
	tuned := LBLatency{Metric: latency.MetricTTFB, WindowSeconds: 60, TolerancePct: 5, ExplorationPct: 1, ExposeRouteHeader: true}
	explicit := DefaultLBLatency()
	tests := []struct {
		name string
		next *LBConfig
		prev *LBConfig
		want *LBLatency
	}{
		{name: "omitted block keeps the previous settings", next: latencyPool(registryID, algorithm.LowestLatency, nil), prev: latencyPool(registryID, algorithm.LowestLatency, &tuned), want: &tuned},
		{name: "explicit block wins", next: latencyPool(registryID, algorithm.LowestLatency, &explicit), prev: latencyPool(registryID, algorithm.LowestLatency, &tuned), want: &explicit},
		{name: "switching to lowest-latency starts from scratch", next: latencyPool(registryID, algorithm.LowestLatency, nil), prev: latencyPool(registryID, algorithm.RoundRobin, &tuned)},
		{name: "leaving lowest-latency drops the block", next: latencyPool(registryID, algorithm.RoundRobin, nil), prev: latencyPool(registryID, algorithm.LowestLatency, &tuned)},
		{name: "no previous pool", next: latencyPool(registryID, algorithm.LowestLatency, nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.next.KeepLatencyFrom(tc.prev)
			assert.Equal(t, tc.want, tc.next.Latency)
			if tc.want != nil && tc.prev != nil && tc.prev.Latency != nil && tc.next.Latency != nil {
				assert.NotSame(t, tc.prev.Latency, tc.next.Latency, "the kept block is a copy")
			}
		})
	}
}

func TestLBConfig_UsesLowestLatency(t *testing.T) {
	t.Parallel()
	registryID := ids.New[ids.RegistryKind]()
	assert.True(t, latencyPool(registryID, algorithm.LowestLatency, nil).UsesLowestLatency())
	assert.False(t, latencyPool(registryID, algorithm.RoundRobin, nil).UsesLowestLatency())
	disabled := latencyPool(registryID, algorithm.LowestLatency, nil)
	disabled.Enabled = false
	assert.False(t, disabled.UsesLowestLatency())
	var none *LBConfig
	assert.False(t, none.UsesLowestLatency())
}

func TestLBConfig_LatencyJSONRoundTrip(t *testing.T) {
	t.Parallel()
	in := LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Latency: &LBLatency{
			Metric:            latency.MetricTPOT,
			WindowSeconds:     45,
			TolerancePct:      0,
			ExplorationPct:    0,
			PreferCheaper:     true,
			ExposeRouteHeader: false,
		},
	}
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	assert.JSONEq(t,
		`{"enabled":true,"algorithm":"lowest-latency","latency":{"metric":"tpot","window_seconds":45,"tolerance_pct":0,"exploration_pct":0,"prefer_cheaper":true,"expose_route_header":false}}`,
		string(raw))
	var out LBConfig
	require.NoError(t, json.Unmarshal(raw, &out))
	assert.Equal(t, in, out)
}

func TestConsumerValidate_AppliesLatencyDefaults(t *testing.T) {
	t.Parallel()
	registryID := ids.New[ids.RegistryKind]()
	c, err := New(CreateParams{
		GatewayID:     ids.New[ids.GatewayKind](),
		Name:          "latency",
		Type:          TypeLLM,
		RegistryIDs:   []ids.RegistryID{registryID},
		ModelPolicies: ModelPolicies{registryID: {Allowed: []string{"gpt-4o"}}},
		LBConfig:      latencyPool(registryID, algorithm.LowestLatency, nil),
	})
	require.NoError(t, err)
	require.NotNil(t, c.LBConfig.Latency)
	assert.Equal(t, DefaultLBLatency(), *c.LBConfig.Latency)
}
