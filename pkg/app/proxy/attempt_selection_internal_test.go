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

	"github.com/stretchr/testify/assert"

	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
)

func TestAttemptSelection(t *testing.T) {
	explored := routingdomain.Selection{Reason: routingdomain.SelectionExploration, Estimate: 640, Metric: latency.MetricTTFB}
	fastest := routingdomain.Selection{Reason: routingdomain.SelectionFastest, Estimate: 120, Metric: latency.MetricE2E}
	offered := routingdomain.Selection{Reason: routingdomain.SelectionHalfOpen, Estimate: 500, Metric: latency.MetricE2E}
	reason := func(r routingdomain.SelectionReason) routingdomain.Selection {
		return routingdomain.Selection{Reason: r}
	}
	cases := []struct {
		name         string
		pick         routingdomain.Selection
		explains     bool
		fromFallback bool
		lastResort   bool
		probe        bool
		retry        int
		want         routingdomain.Selection
	}{
		{name: "a balancer that does not explain", pick: explored, explains: false, lastResort: true, probe: true, retry: 1, want: routingdomain.Selection{}},
		{name: "the balancer's pick", pick: explored, explains: true, want: explored},
		{name: "consumer fallback", pick: explored, explains: true, fromFallback: true, probe: true, retry: 1, want: routingdomain.Selection{}},
		{name: "same-route retry", pick: explored, explains: true, retry: 1, want: reason(routingdomain.SelectionRetry)},
		{name: "retry of a last resort", pick: explored, explains: true, lastResort: true, retry: 2, want: reason(routingdomain.SelectionRetry)},
		{name: "last resort", pick: explored, explains: true, lastResort: true, want: reason(routingdomain.SelectionLastResort)},
		{name: "a half_open pick admitted as the probe", pick: offered, explains: true, probe: true, want: offered},
		{name: "any pick admitted as the probe is half_open", pick: fastest, explains: true, probe: true,
			want: routingdomain.Selection{Reason: routingdomain.SelectionHalfOpen, Estimate: 120, Metric: latency.MetricE2E}},
		{name: "a half_open pick not admitted as the probe is exploration", pick: offered, explains: true,
			want: routingdomain.Selection{Reason: routingdomain.SelectionExploration, Estimate: 500, Metric: latency.MetricE2E}},
		{name: "a probe that is the last resort", pick: offered, explains: true, lastResort: true, probe: true, want: reason(routingdomain.SelectionLastResort)},
		{name: "a retry of a probe", pick: offered, explains: true, probe: true, retry: 1, want: reason(routingdomain.SelectionRetry)},
		{name: "a probe on the consumer fallback", pick: offered, explains: true, fromFallback: true, probe: true, want: routingdomain.Selection{}},
		{name: "a probe behind a balancer that does not explain", pick: offered, explains: false, probe: true, want: routingdomain.Selection{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := attemptSelection(tc.explains, candidate{fromFallback: tc.fromFallback, lastResort: tc.lastResort, selection: tc.pick}, tc.probe, tc.retry)
			assert.Equal(t, tc.want, got)
			assert.Nil(t, got.Route, "an attempt's selection never holds a route")
		})
	}
}

func TestAttemptSelectionKeepsTheBreakerProbe(t *testing.T) {
	probe := routingdomain.Selection{Reason: routingdomain.SelectionHalfOpen, Estimate: 900, Metric: latency.MetricE2E}

	assert.Equal(t, probe, attemptSelection(true, candidate{selection: probe}, true, 0),
		"a probe the breaker admitted keeps half_open and the estimate it was picked on")
	assert.Equal(t, routingdomain.Selection{Reason: routingdomain.SelectionExploration, Estimate: 900, Metric: latency.MetricE2E},
		attemptSelection(true, candidate{selection: probe}, false, 0),
		"a half_open pick the breaker did not admit as its probe is exploration")
	assert.Equal(t, routingdomain.Selection{Reason: routingdomain.SelectionRetry}, attemptSelection(true, candidate{selection: probe}, true, 1),
		"a further call to the probed route is a retry")
	assert.Equal(t, routingdomain.Selection{Reason: routingdomain.SelectionLastResort}, attemptSelection(true, candidate{selection: probe, lastResort: true}, true, 0),
		"a probe taken because no serving route was left is the last resort")
}
