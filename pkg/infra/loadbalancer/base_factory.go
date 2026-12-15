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
	"fmt"
	"log/slog"

	"github.com/NeuralTrust/TrustGate/pkg/domain/embedding"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/embedding/factory"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/strategies"
)

var _ Factory = (*BaseFactory)(nil)

type BaseFactory struct {
	embeddingRepo  embedding.Repository
	serviceLocator factory.EmbeddingServiceLocator
	complexity     strategies.ComplexityScorer
	logger         *slog.Logger
	sr1State       strategies.SR1Store
	latency        strategies.LatencyStore
	breaker        strategies.RouteBreaker
}

// FactoryOption configures a BaseFactory.
type FactoryOption func(*BaseFactory)

// WithLatencyStore shares store across every lowest-latency strategy the
// factory builds, in place of the one it creates by default.
func WithLatencyStore(store strategies.LatencyStore) FactoryOption {
	return func(f *BaseFactory) {
		if store != nil {
			f.latency = store
		}
	}
}

// WithRouteBreaker shares breaker across every lowest-latency strategy the
// factory builds, in place of the one it creates by default.
func WithRouteBreaker(breaker strategies.RouteBreaker) FactoryOption {
	return func(f *BaseFactory) {
		if breaker != nil {
			f.breaker = breaker
		}
	}
}

// NewBaseFactory builds strategies with the shared stores required by smart
// routing and lowest-latency. The factory outlives every load balancer it
// builds, so the latency averages and the circuit breaker survive a load
// balancer rebuild.
func NewBaseFactory(
	embeddingRepo embedding.Repository,
	serviceLocator factory.EmbeddingServiceLocator,
	complexity strategies.ComplexityScorer,
	state strategies.SR1Store,
	logger *slog.Logger,
	opts ...FactoryOption,
) Factory {
	f := &BaseFactory{
		embeddingRepo:  embeddingRepo,
		serviceLocator: serviceLocator,
		complexity:     complexity,
		logger:         logger,
		sr1State:       state,
		latency:        latency.NewStore(),
		breaker:        latency.NewBreaker(),
	}
	for _, opt := range opts {
		opt(f)
	}
	return f
}

func (f *BaseFactory) CreateStrategy(input StrategyInput) (Strategy, error) {
	switch input.Algorithm {
	case algorithm.RoundRobin:
		return strategies.NewRoundRobin(input.Routes), nil
	case algorithm.Random:
		return strategies.NewRandom(input.Routes), nil
	case algorithm.WeightedRoundRobin:
		return strategies.NewWeightedRoundRobin(input.Routes), nil
	case algorithm.LeastConnections:
		return strategies.NewLeastConnections(input.Routes), nil
	case algorithm.Semantic:
		return strategies.NewSemantic(input.EmbeddingConfig, input.Routes, f.embeddingRepo, f.serviceLocator), nil
	case algorithm.SmartRouting:
		if f.sr1State == nil {
			return nil, fmt.Errorf("smart routing requires a shared conversation store")
		}
		if err := input.SmartRoutingConfig.Validate(); err != nil {
			return nil, fmt.Errorf("invalid smart routing configuration: %w", err)
		}
		return strategies.NewSmartRouting(input.Routes, input.SmartRoutingConfig, f.complexity, f.sr1State, f.logger), nil
	case algorithm.LowestLatency:
		cfg := latencydomain.DefaultConfig()
		if input.LatencyConfig != nil {
			cfg = *input.LatencyConfig
		}
		return strategies.NewLowestLatency(input.Routes, cfg, f.latency, strategies.WithBreaker(f.breaker)), nil
	default:
		return nil, fmt.Errorf("unsupported load balancing algorithm: %s", input.Algorithm)
	}
}
