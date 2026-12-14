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
	picked := routingdomain.Selection{Reason: routingdomain.SelectionExploration, Estimate: 640, Metric: latency.MetricTTFB}
	reason := func(r routingdomain.SelectionReason) routingdomain.Selection {
		return routingdomain.Selection{Reason: r}
	}
	cases := []struct {
		name         string
		explains     bool
		fromFallback bool
		lastResort   bool
		retry        int
		want         routingdomain.Selection
	}{
		{name: "a balancer that does not explain", explains: false, lastResort: true, retry: 1, want: routingdomain.Selection{}},
		{name: "the balancer's pick", explains: true, want: picked},
		{name: "consumer fallback", explains: true, fromFallback: true, retry: 1, want: routingdomain.Selection{}},
		{name: "same-route retry", explains: true, retry: 1, want: reason(routingdomain.SelectionRetry)},
		{name: "retry of a last resort", explains: true, lastResort: true, retry: 2, want: reason(routingdomain.SelectionRetry)},
		{name: "last resort", explains: true, lastResort: true, want: reason(routingdomain.SelectionLastResort)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := attemptSelection(tc.explains, candidate{fromFallback: tc.fromFallback, lastResort: tc.lastResort, selection: picked}, tc.retry)
			assert.Equal(t, tc.want, got)
			assert.Nil(t, got.Route, "an attempt's selection never holds a route")
		})
	}
}

func TestAttemptSelectionKeepsTheBreakerProbe(t *testing.T) {
	probe := routingdomain.Selection{Reason: routingdomain.SelectionHalfOpen, Estimate: 900, Metric: latency.MetricE2E}

	assert.Equal(t, probe, attemptSelection(true, candidate{selection: probe}, 0),
		"a probe the balancer picked keeps half_open and the estimate it was picked on")
	assert.Equal(t, routingdomain.Selection{Reason: routingdomain.SelectionRetry}, attemptSelection(true, candidate{selection: probe}, 1),
		"a further call to the probed route is a retry")
	assert.Equal(t, routingdomain.Selection{Reason: routingdomain.SelectionLastResort}, attemptSelection(true, candidate{selection: probe, lastResort: true}, 0),
		"a probe taken because no serving route was left is the last resort")
}
