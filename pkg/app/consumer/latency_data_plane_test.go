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

package consumer_test

import (
	"context"
	"errors"
	"testing"
	"time"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appconsumermocks "github.com/NeuralTrust/TrustGate/pkg/app/consumer/mocks"
	authmocks "github.com/NeuralTrust/TrustGate/pkg/domain/auth/mocks"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	repomocks "github.com/NeuralTrust/TrustGate/pkg/domain/consumer/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/dataplane"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/domain/gateway/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	registrymocks "github.com/NeuralTrust/TrustGate/pkg/domain/registry/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/event"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type fakeInstances struct {
	instances []dataplane.Instance
	err       error
	calls     int
}

func (f *fakeInstances) ListInstances(_ context.Context, _ string) ([]dataplane.Instance, error) {
	f.calls++
	return f.instances, f.err
}

type fakeGateways struct {
	gw  *gatewaydomain.Gateway
	err error
}

func (f fakeGateways) FindByID(_ context.Context, _ ids.GatewayID) (*gatewaydomain.Gateway, error) {
	return f.gw, f.err
}

var gateNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func liveInstance(version string) dataplane.Instance {
	return dataplane.Instance{ID: "dp-" + version, State: "connected", LastSeen: gateNow.Add(-time.Minute), Version: version}
}

func hybridGateway() *gatewaydomain.Gateway {
	return &gatewaydomain.Gateway{
		ID:           ids.New[ids.GatewayKind](),
		Entitlements: gatewaydomain.Entitlements{DataPlane: gatewaydomain.DataPlaneHybrid},
	}
}

func TestLatencyDataPlaneGate(t *testing.T) {
	t.Parallel()
	hosted := &gatewaydomain.Gateway{ID: ids.New[ids.GatewayKind]()}
	dedicated := &gatewaydomain.Gateway{
		ID:           ids.New[ids.GatewayKind](),
		Entitlements: gatewaydomain.Entitlements{DataPlane: gatewaydomain.DataPlaneDedicated},
	}
	old := liveInstance("v1.4.0")
	stale := dataplane.Instance{ID: "gone", State: "connected", LastSeen: gateNow.Add(-time.Hour), Version: "v1.0.0"}
	tests := []struct {
		name       string
		gw         *gatewaydomain.Gateway
		instances  []dataplane.Instance
		wantErr    bool
		wantDetail string
		wantLookup bool
	}{
		{name: "hosted gateway with outdated instances", gw: hosted, instances: []dataplane.Instance{old}},
		{name: "dedicated gateway", gw: dedicated, instances: []dataplane.Instance{old}},
		{name: "hybrid at the minimum", gw: hybridGateway(), instances: []dataplane.Instance{liveInstance(dataplane.MinLowestLatencyVersion)}, wantLookup: true},
		{name: "hybrid above the minimum without the leading v", gw: hybridGateway(), instances: []dataplane.Instance{liveInstance("2.0.0")}, wantLookup: true},
		{name: "hybrid without a live data plane", gw: hybridGateway(), instances: []dataplane.Instance{stale}, wantLookup: true},
		{
			name: "hybrid with one outdated instance", gw: hybridGateway(),
			instances: []dataplane.Instance{liveInstance(dataplane.MinLowestLatencyVersion), old},
			wantErr:   true, wantDetail: "lowest running is v1.4.0", wantLookup: true,
		},
		{
			name: "hybrid with an instance without a release version", gw: hybridGateway(),
			instances: []dataplane.Instance{liveInstance("dev")},
			wantErr:   true, wantDetail: "reports no release version", wantLookup: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lister := &fakeInstances{instances: tc.instances}
			gate := appconsumer.NewLatencyDataPlaneGate(fakeGateways{gw: tc.gw}, lister, func() time.Time { return gateNow })
			err := gate.RequireLowestLatency(context.Background(), tc.gw.ID)
			assert.Equal(t, tc.wantLookup, lister.calls > 0)
			if !tc.wantErr {
				assert.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, domain.ErrDataPlaneTooOld)
			assert.Contains(t, err.Error(), dataplane.MinLowestLatencyVersion)
			assert.Contains(t, err.Error(), tc.wantDetail)
		})
	}
}

func TestLatencyDataPlaneGate_PropagatesLookupErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	gate := appconsumer.NewLatencyDataPlaneGate(fakeGateways{err: boom}, &fakeInstances{}, nil)
	assert.ErrorIs(t, gate.RequireLowestLatency(context.Background(), ids.New[ids.GatewayKind]()), boom)

	gate = appconsumer.NewLatencyDataPlaneGate(fakeGateways{gw: hybridGateway()}, &fakeInstances{err: boom}, nil)
	assert.ErrorIs(t, gate.RequireLowestLatency(context.Background(), ids.New[ids.GatewayKind]()), boom)
}

func latencyLBConfig(registryID ids.RegistryID, algo string) *domain.LBConfig {
	return &domain.LBConfig{
		Enabled:   true,
		Algorithm: algo,
		Members:   []domain.LBPoolMember{{RegistryID: registryID, Models: []string{"gpt-4o"}}},
	}
}

func TestCreator_Create_LowestLatencyGate(t *testing.T) {
	t.Parallel()
	gwID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	tests := []struct {
		name      string
		algo      string
		gateErr   error
		wantCalls int
		wantErr   bool
	}{
		{name: "lowest-latency on a recent data plane", algo: algorithm.LowestLatency, wantCalls: 1},
		{name: "lowest-latency on an outdated data plane", algo: algorithm.LowestLatency, gateErr: domain.ErrDataPlaneTooOld, wantCalls: 1, wantErr: true},
		{name: "another algorithm skips the gate", algo: algorithm.RoundRobin, gateErr: domain.ErrDataPlaneTooOld},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := repomocks.NewRepository(t)
			registryRepo := registrymocks.NewRepository(t)
			registryRepo.EXPECT().FindByIDs(mock.Anything, gwID, []ids.RegistryID{registryID}).
				Return([]*registrydomain.Registry{{ID: registryID, GatewayID: gwID}}, nil).Once()
			publisher := cachemocks.NewEventPublisher(t)
			if !tc.wantErr {
				repo.EXPECT().Save(mock.Anything, mock.MatchedBy(func(c *domain.Consumer) bool {
					return tc.algo != algorithm.LowestLatency ||
						(c.LBConfig.Latency != nil && *c.LBConfig.Latency == domain.DefaultLBLatency())
				})).Return(nil).Once()
				publisher.EXPECT().Publish(mock.Anything, event.InvalidateGatewayDataEvent{GatewayID: gwID.String()}).Return(nil).Once()
			}
			gate := appconsumermocks.NewLatencyDataPlaneGate(t)
			if tc.wantCalls > 0 {
				gate.EXPECT().RequireLowestLatency(mock.Anything, gwID).Return(tc.gateErr).Times(tc.wantCalls)
			}
			creator := appconsumer.NewCreator(repo, registryRepo, gatewaymocks.NewRepository(t), newCacheManager(), publisher, newTestLogger(), nil,
				appconsumer.WithLatencyDataPlaneGate(gate))

			_, err := creator.Create(context.Background(), appconsumer.CreateInput{
				GatewayID:     gwID,
				Name:          "latency",
				Type:          domain.TypeLLM,
				RegistryIDs:   []ids.RegistryID{registryID},
				ModelPolicies: domain.ModelPolicies{registryID: {Allowed: []string{"gpt-4o"}}},
				LBConfig:      latencyLBConfig(registryID, tc.algo),
			})
			if tc.wantErr {
				assert.ErrorIs(t, err, domain.ErrDataPlaneTooOld)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestUpdater_Update_LowestLatencyGate(t *testing.T) {
	t.Parallel()
	gwID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()

	t.Run("an lb_config write on an outdated data plane is refused", func(t *testing.T) {
		t.Parallel()
		existing := existingConsumer(gwID, registryID)
		repo := repomocks.NewRepository(t)
		repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
		gate := appconsumermocks.NewLatencyDataPlaneGate(t)
		gate.EXPECT().RequireLowestLatency(mock.Anything, gwID).Return(domain.ErrDataPlaneTooOld).Once()
		updater := appconsumer.NewUpdater(repo, registrymocks.NewRepository(t), authmocks.NewRepository(t), newCacheManager(),
			cachemocks.NewEventPublisher(t), newTestLogger(), nil, appconsumer.WithLatencyDataPlaneGate(gate))

		_, err := updater.Update(context.Background(), appconsumer.UpdateInput{
			ID:            existing.ID,
			LBConfig:      latencyLBConfig(registryID, algorithm.LowestLatency),
			ModelPolicies: ptr(domain.ModelPolicies{registryID: {Allowed: []string{"gpt-4o"}}}),
		})
		assert.ErrorIs(t, err, domain.ErrDataPlaneTooOld)
	})

	t.Run("an lb_config write that omits latency keeps the stored settings", func(t *testing.T) {
		t.Parallel()
		tuned := domain.LBLatency{Metric: "ttfb", WindowSeconds: 60, TolerancePct: 5, ExplorationPct: 1}
		existing := existingConsumer(gwID, registryID)
		existing.ModelPolicies = domain.ModelPolicies{registryID: {Allowed: []string{"gpt-4o"}}}
		existing.LBConfig = latencyLBConfig(registryID, algorithm.LowestLatency)
		existing.LBConfig.Latency = &tuned
		repo := repomocks.NewRepository(t)
		repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
		repo.EXPECT().Update(mock.Anything, mock.MatchedBy(func(c *domain.Consumer) bool {
			return c.LBConfig.Latency != nil && *c.LBConfig.Latency == tuned
		}), mock.Anything, mock.Anything).Return(nil).Once()
		publisher := cachemocks.NewEventPublisher(t)
		publisher.EXPECT().Publish(mock.Anything, event.InvalidateGatewayDataEvent{GatewayID: gwID.String()}).Return(nil).Once()
		gate := appconsumermocks.NewLatencyDataPlaneGate(t)
		gate.EXPECT().RequireLowestLatency(mock.Anything, gwID).Return(nil).Once()
		updater := appconsumer.NewUpdater(repo, registrymocks.NewRepository(t), authmocks.NewRepository(t), newCacheManager(),
			publisher, newTestLogger(), nil, appconsumer.WithLatencyDataPlaneGate(gate))

		_, err := updater.Update(context.Background(), appconsumer.UpdateInput{
			ID:       existing.ID,
			LBConfig: latencyLBConfig(registryID, algorithm.LowestLatency),
		})
		require.NoError(t, err)
	})

	t.Run("an edit without lb_config skips the gate", func(t *testing.T) {
		t.Parallel()
		existing := existingConsumer(gwID, registryID)
		existing.ModelPolicies = domain.ModelPolicies{registryID: {Allowed: []string{"gpt-4o"}}}
		existing.LBConfig = latencyLBConfig(registryID, algorithm.LowestLatency)
		repo := repomocks.NewRepository(t)
		repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
		repo.EXPECT().Update(mock.Anything, mock.MatchedBy(func(c *domain.Consumer) bool {
			return c.Name == "renamed"
		}), mock.Anything, mock.Anything).Return(nil).Once()
		publisher := cachemocks.NewEventPublisher(t)
		publisher.EXPECT().Publish(mock.Anything, event.InvalidateGatewayDataEvent{GatewayID: gwID.String()}).Return(nil).Once()
		gate := appconsumermocks.NewLatencyDataPlaneGate(t)
		updater := appconsumer.NewUpdater(repo, registrymocks.NewRepository(t), authmocks.NewRepository(t), newCacheManager(),
			publisher, newTestLogger(), nil, appconsumer.WithLatencyDataPlaneGate(gate))

		name := "renamed"
		_, err := updater.Update(context.Background(), appconsumer.UpdateInput{ID: existing.ID, Name: &name})
		require.NoError(t, err, "the mock fails the test on any gate call")
	})
}
