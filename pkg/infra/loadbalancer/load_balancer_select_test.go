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

package loadbalancer_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

func TestLoadBalancer_SelectExplainsALowestLatencyPick(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "slow", "fast")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	require.True(t, lb.Explains())
	lb.ReportLatency(pool.routes[0], latency.Observation{Elapsed: 900 * time.Millisecond})
	lb.ReportLatency(pool.routes[1], latency.Observation{Elapsed: 100 * time.Millisecond})

	sel, err := lb.Select(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	require.NotNil(t, sel.Route)
	assert.Equal(t, "fast", sel.Route.Registry.Name)
	assert.Equal(t, routingdomain.SelectionFastest, sel.Reason)
	assert.InDelta(t, 100.0, sel.Estimate, 0.001)
	assert.Equal(t, latencydomain.MetricE2E, sel.Metric)
}

func TestLoadBalancer_SelectWarmupCarriesNoEstimate(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "a", "b")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)

	sel, err := lb.Select(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	require.NotNil(t, sel.Route)
	assert.Equal(t, routingdomain.SelectionWarmup, sel.Reason)
	assert.Zero(t, sel.Estimate)
}

func TestLoadBalancer_SelectSkipsUnhealthyRoutesAndExplainsThePick(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "down", "up")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	lb.ReportLatency(pool.routes[0], latency.Observation{Elapsed: 10 * time.Millisecond})
	lb.ReportLatency(pool.routes[1], latency.Observation{Elapsed: 900 * time.Millisecond})
	pool.markDown(t, pool.routes[0].Registry, time.Now())

	sel, err := lb.Select(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	assert.Equal(t, "up", sel.Route.Registry.Name)
	assert.Equal(t, routingdomain.SelectionFastest, sel.Reason)
	assert.InDelta(t, 900.0, sel.Estimate, 0.001)
}

func TestLoadBalancer_SelectWithNoHealthyRouteIsNotTerminal(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "only")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	pool.markDown(t, pool.routes[0].Registry, time.Now())

	sel, err := lb.Select(context.Background(), &infracontext.RequestContext{}, nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, routingdomain.ErrNoHealthyRoute))
	assert.Nil(t, sel.Route)
	assert.Empty(t, sel.Reason)
}

func TestLoadBalancer_SelectCarriesOnlyTheRouteForOtherAlgorithms(t *testing.T) {
	t.Parallel()
	for _, algo := range []string{
		loadbalancer.AlgorithmRoundRobin,
		loadbalancer.AlgorithmRandom,
		loadbalancer.AlgorithmWeightedRoundRobin,
		loadbalancer.AlgorithmLeastConnections,
	} {
		t.Run(algo, func(t *testing.T) {
			t.Parallel()
			pool := newLatencyPool(t, "a", "b")
			lb := pool.build(t, algo)
			assert.False(t, lb.Explains())

			sel, err := lb.Select(context.Background(), &infracontext.RequestContext{}, nil)
			require.NoError(t, err)
			require.NotNil(t, sel.Route)
			assert.Empty(t, sel.Reason)
			assert.Zero(t, sel.Estimate)
			assert.Empty(t, sel.Metric)

			route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
			require.NoError(t, err)
			assert.NotNil(t, route)
		})
	}
}

type plainExplainer struct{ routes []routingdomain.Route }

func (s plainExplainer) Next(context.Context, *infracontext.RequestContext, map[routingdomain.RouteKey]struct{}) *routingdomain.Route {
	return &s.routes[0]
}

func (s plainExplainer) Name() string { return "plain-explainer" }

func (s plainExplainer) Select(map[routingdomain.RouteKey]struct{}) routingdomain.Selection {
	return routingdomain.Selection{Route: &s.routes[0], Reason: routingdomain.SelectionExploration, Estimate: 42, Metric: latencydomain.MetricTTFB}
}

type plainExplainerFactory struct{}

func (plainExplainerFactory) CreateStrategy(in loadbalancer.StrategyInput) (loadbalancer.Strategy, error) {
	return plainExplainer{routes: in.Routes}, nil
}

func TestLoadBalancer_SelectExplainsAStrategyThatIsNotHealthAware(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "only")
	lb, err := loadbalancer.NewLoadBalancer(plainExplainerFactory{}, loadbalancer.Pool{ID: "plain", Routes: pool.routes, Algorithm: "plain-explainer"}, newTestLogger(), pool.cache)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	require.True(t, lb.Explains())

	sel, err := lb.Select(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	assert.Equal(t, routingdomain.SelectionExploration, sel.Reason, "Explains and Select agree on every branch")
	assert.Equal(t, 42.0, sel.Estimate)
	assert.Equal(t, latencydomain.MetricTTFB, sel.Metric)
}

func TestLoadBalancer_SelectNamesAnUnhealthyFallbackALastResort(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "down")
	lb, err := loadbalancer.NewLoadBalancer(plainExplainerFactory{}, loadbalancer.Pool{ID: "plain-down", Routes: pool.routes, Algorithm: "plain-explainer"}, newTestLogger(), pool.cache)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	pool.markDown(t, pool.routes[0].Registry, time.Now())

	sel, err := lb.Select(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	require.NotNil(t, sel.Route)
	assert.Equal(t, routingdomain.SelectionLastResort, sel.Reason, "a route used although it is down was not chosen on its average")
	assert.Zero(t, sel.Estimate)
	assert.Empty(t, sel.Metric)

	rr := pool.build(t, loadbalancer.AlgorithmRoundRobin)
	sel, err = rr.Select(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	assert.Empty(t, sel.Reason, "a balancer that does not explain gives no reason, even for its unhealthy fallback")
}
