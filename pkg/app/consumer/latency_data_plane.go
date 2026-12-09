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
	"context"
	"fmt"
	"time"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/dataplane"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
)

// InstanceLister reads the data-plane instances recorded for one config-sync
// scope, which for a gateway with its own data plane is the gateway id.
type InstanceLister interface {
	ListInstances(ctx context.Context, scope string) ([]dataplane.Instance, error)
}

// LatencyDataPlaneGate refuses a lowest-latency pool on a gateway whose data
// plane would not run it.
//
//go:generate mockery --name=LatencyDataPlaneGate --dir=. --output=./mocks --filename=consumer_latency_data_plane_gate_mock.go --case=underscore --with-expecter
type LatencyDataPlaneGate interface {
	RequireLowestLatency(ctx context.Context, gatewayID ids.GatewayID) error
}

type latencyDataPlaneGate struct {
	gateways  gatewayFinder
	instances InstanceLister
	now       func() time.Time
}

// NewLatencyDataPlaneGate builds the gate. now defaults to time.Now.
func NewLatencyDataPlaneGate(gateways gatewayFinder, instances InstanceLister, now func() time.Time) LatencyDataPlaneGate {
	if now == nil {
		now = time.Now
	}
	return &latencyDataPlaneGate{gateways: gateways, instances: instances, now: now}
}

// RequireLowestLatency lets hosted and dedicated gateways through, since they
// run the control plane's own release. A hybrid gateway passes when every live
// data-plane instance reports MinLowestLatencyVersion or later, or when none is
// live yet. An instance with no semver version is refused like an old one.
func (g *latencyDataPlaneGate) RequireLowestLatency(ctx context.Context, gatewayID ids.GatewayID) error {
	gw, err := g.gateways.FindByID(ctx, gatewayID)
	if err != nil {
		return fmt.Errorf("consumer: load gateway: %w", err)
	}
	if !gw.ServedByHybridDataPlane() {
		return nil
	}
	instances, err := g.instances.ListInstances(ctx, gatewayID.String())
	if err != nil {
		return fmt.Errorf("consumer: list data-plane instances: %w", err)
	}
	got := dataplane.ResolveVersionAvailability(instances, g.now(), dataplane.MinLowestLatencyVersion)
	switch got.Reason {
	case dataplane.StoreDataPlaneOutdated:
		return fmt.Errorf("%w (needs %s or later, lowest running is %s)",
			domain.ErrDataPlaneTooOld, got.MinVersion, got.LowestVersion)
	case dataplane.StoreVersionUnknown:
		return fmt.Errorf("%w (needs %s or later, a live instance reports no release version)",
			domain.ErrDataPlaneTooOld, got.MinVersion)
	default:
		return nil
	}
}

func requireLowestLatency(ctx context.Context, gate LatencyDataPlaneGate, gatewayID ids.GatewayID, pool *domain.LBConfig) error {
	if gate == nil || !pool.UsesLowestLatency() {
		return nil
	}
	return gate.RequireLowestLatency(ctx, gatewayID)
}
