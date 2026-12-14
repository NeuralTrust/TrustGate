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

package loadbalancer

import (
	"context"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/embedding"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

const (
	AlgorithmRoundRobin         = algorithm.RoundRobin
	AlgorithmRandom             = algorithm.Random
	AlgorithmWeightedRoundRobin = algorithm.WeightedRoundRobin
	AlgorithmLeastConnections   = algorithm.LeastConnections
	AlgorithmSemantic           = algorithm.Semantic
	AlgorithmSmartRouting       = algorithm.SmartRouting
	AlgorithmLowestLatency      = algorithm.LowestLatency
)

// Excluding a route by key removes only that (registry, model) pair, never the registry.
type Strategy interface {
	Next(
		ctx context.Context,
		req *infracontext.RequestContext,
		exclude map[routingdomain.RouteKey]struct{},
	) *routingdomain.Route
	Name() string
}

// HealthAware strategies choose among healthy routes only: the load balancer
// adds every unhealthy route to the exclusions it passes them, and returns
// NoRouteError when they find nothing.
type HealthAware interface {
	NoRouteError() error
}

// LatencyObserver strategies learn from what the forwarder observed of each
// upstream call to a route.
type LatencyObserver interface {
	Observe(route routingdomain.Route, obs latency.Observation)
}

// Explainer strategies report why they picked a route and the latency
// estimate they picked it on. The load balancer reads it only from a strategy
// that is also HealthAware.
type Explainer interface {
	Select(exclude map[routingdomain.RouteKey]struct{}) routingdomain.Selection
}

// Ejector strategies take failing routes out of the pool on their own, from
// the call results their caller reports.
type Ejector interface {
	ObserveResult(route routingdomain.Route, result routingdomain.CallResult) latency.Transition
	EjectedSince(route routingdomain.Route) (time.Time, bool)
	AdmitCall(route routingdomain.Route, lastResort bool) (uint64, bool)
}

type StrategyInput struct {
	Algorithm          string
	Routes             []routingdomain.Route
	EmbeddingConfig    *embedding.Config
	SmartRoutingConfig *registry.SmartRoutingConfig
	// LatencyConfig tunes lowest-latency; nil means the defaults.
	LatencyConfig *latencydomain.Config
}

type Factory interface {
	CreateStrategy(input StrategyInput) (Strategy, error)
}

func Algorithms() []string { return algorithm.Names() }

func IsValidAlgorithm(name string) bool { return algorithm.IsValid(name) }
