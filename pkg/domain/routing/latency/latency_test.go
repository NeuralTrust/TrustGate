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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestDefaultConfig(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	assert.Equal(t, MetricE2E, cfg.Metric)
	assert.Equal(t, 300*time.Second, cfg.Window)
	assert.InDelta(t, 20.0, cfg.TolerancePct, 0)
	assert.InDelta(t, 2.0, cfg.ExplorationPct, 0)
}

func TestConfig_WithDefaults(t *testing.T) {
	t.Parallel()
	got := Config{}.WithDefaults()
	assert.Equal(t, Config{Metric: MetricE2E, Window: DefaultWindow, TolerancePct: 0, ExplorationPct: 0}, got,
		"zero tolerance and zero exploration are valid choices and are kept")

	got = Config{Metric: "p50", Window: -time.Second, TolerancePct: -1, ExplorationPct: 101}.WithDefaults()
	assert.Equal(t, DefaultConfig(), got)

	custom := Config{Metric: MetricTPOT, Window: time.Minute, TolerancePct: 5, ExplorationPct: 10}
	assert.Equal(t, custom, custom.WithDefaults())
}

func TestMetric_IsValid(t *testing.T) {
	t.Parallel()
	for _, m := range []Metric{MetricE2E, MetricTTFB, MetricTPOT} {
		assert.True(t, m.IsValid(), m)
	}
	assert.False(t, Metric("").IsValid())
	assert.False(t, Metric("p99").IsValid())
}
