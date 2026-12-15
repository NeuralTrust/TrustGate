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

import "github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/strategies"

var (
	_ Strategy = (*strategies.RoundRobin)(nil)
	_ Strategy = (*strategies.Random)(nil)
	_ Strategy = (*strategies.WeightedRoundRobin)(nil)
	_ Strategy = (*strategies.LeastConnections)(nil)
	_ Strategy = (*strategies.Semantic)(nil)
	_ Strategy = (*strategies.SmartRouting)(nil)
	_ Strategy = (*strategies.LowestLatency)(nil)

	_ HealthAware = (*strategies.SmartRouting)(nil)
	_ HealthAware = (*strategies.LowestLatency)(nil)

	_ LatencyObserver = (*strategies.LowestLatency)(nil)

	_ Explainer = (*strategies.LowestLatency)(nil)
	_ Ejector   = (*strategies.LowestLatency)(nil)
)
