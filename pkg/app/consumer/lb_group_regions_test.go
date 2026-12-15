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

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	authmocks "github.com/NeuralTrust/TrustGate/pkg/domain/auth/mocks"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	repomocks "github.com/NeuralTrust/TrustGate/pkg/domain/consumer/mocks"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/domain/gateway/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	registrymocks "github.com/NeuralTrust/TrustGate/pkg/domain/registry/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/event"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	westProfileARN    = "arn:aws:bedrock:eu-west-1:123456789012:application-inference-profile/test-west"
	centralProfileARN = "arn:aws:bedrock:eu-central-1:123456789012:application-inference-profile/test-central"
)

func bedrockRegistry(id ids.RegistryID, gwID ids.GatewayID, region string) *registrydomain.Registry {
	return &registrydomain.Registry{
		ID:        id,
		GatewayID: gwID,
		LLMTarget: &registrydomain.LLMTarget{
			Provider: provider.Bedrock,
			Auth: &registrydomain.TargetAuth{
				Type: registrydomain.AuthTypeAWS,
				AWS:  &registrydomain.AWSAuth{Region: region},
			},
		},
	}
}

type groupRegionsFixture struct {
	gwID          ids.GatewayID
	west, central ids.RegistryID
	policies      domain.ModelPolicies
	registries    []*registrydomain.Registry
}

func newGroupRegionsFixture() groupRegionsFixture {
	gwID := ids.New[ids.GatewayKind]()
	west := ids.New[ids.RegistryKind]()
	central := ids.New[ids.RegistryKind]()
	return groupRegionsFixture{
		gwID:    gwID,
		west:    west,
		central: central,
		policies: domain.ModelPolicies{
			west:    {Allowed: []string{westProfileARN, centralProfileARN}},
			central: {Allowed: []string{centralProfileARN}},
		},
		registries: []*registrydomain.Registry{
			bedrockRegistry(west, gwID, "eu-west-1"),
			bedrockRegistry(central, gwID, "eu-central-1"),
		},
	}
}

func (f groupRegionsFixture) pool(centralRegistry ids.RegistryID, centralModel string) *domain.LBConfig {
	return &domain.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members: []domain.LBPoolMember{
			{RegistryID: f.west, Model: westProfileARN, Group: "sonnet"},
			{RegistryID: centralRegistry, Model: centralModel, Group: "sonnet"},
		},
	}
}

func TestCreator_Create_GroupRegions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		pool    func(f groupRegionsFixture) *domain.LBConfig
		wantErr bool
	}{
		{
			name: "each ARN on a registry of its region",
			pool: func(f groupRegionsFixture) *domain.LBConfig { return f.pool(f.central, centralProfileARN) },
		},
		{
			name:    "an ARN of another region than its registry",
			pool:    func(f groupRegionsFixture) *domain.LBConfig { return f.pool(f.west, centralProfileARN) },
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newGroupRegionsFixture()
			all := []ids.RegistryID{f.west, f.central}
			repo := repomocks.NewRepository(t)
			registryRepo := registrymocks.NewRepository(t)
			registryRepo.EXPECT().FindByIDs(mock.Anything, f.gwID, all).Return(f.registries, nil).Once()
			pool := tc.pool(f)
			publisher := cachemocks.NewEventPublisher(t)
			if !tc.wantErr {
				repo.EXPECT().Save(mock.Anything, mock.MatchedBy(func(c *domain.Consumer) bool {
					return c.LBConfig.Members[1].Group == "sonnet"
				})).Return(nil).Once()
				publisher.EXPECT().Publish(mock.Anything, event.InvalidateGatewayDataEvent{GatewayID: f.gwID.String()}).
					Return(nil).Once()
			}
			creator := appconsumer.NewCreator(repo, registryRepo, gatewaymocks.NewRepository(t), newCacheManager(),
				publisher, newTestLogger(), nil)

			_, err := creator.Create(context.Background(), appconsumer.CreateInput{
				GatewayID:     f.gwID,
				Name:          "grouped",
				Type:          domain.TypeLLM,
				RegistryIDs:   all,
				ModelPolicies: f.policies,
				LBConfig:      pool,
			})
			if tc.wantErr {
				require.ErrorIs(t, err, domain.ErrInvalidLBConfig)
				assert.Contains(t, err.Error(), "members[1].model is a Bedrock ARN in region eu-central-1")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestCreator_Create_RefusesAGroupedMemberThatIsNotABedrockModelID(t *testing.T) {
	t.Parallel()
	f := newGroupRegionsFixture()
	all := []ids.RegistryID{f.west, f.central}
	f.policies[f.central] = domain.ModelPolicy{Allowed: []string{"claude sonnet"}}
	repo := repomocks.NewRepository(t)
	registryRepo := registrymocks.NewRepository(t)
	registryRepo.EXPECT().FindByIDs(mock.Anything, f.gwID, all).Return(f.registries, nil).Once()
	creator := appconsumer.NewCreator(repo, registryRepo, gatewaymocks.NewRepository(t), newCacheManager(),
		cachemocks.NewEventPublisher(t), newTestLogger(), nil)

	_, err := creator.Create(context.Background(), appconsumer.CreateInput{
		GatewayID:     f.gwID,
		Name:          "grouped",
		Type:          domain.TypeLLM,
		RegistryIDs:   all,
		ModelPolicies: f.policies,
		LBConfig:      f.pool(f.central, "claude sonnet"),
	})
	require.ErrorIs(t, err, domain.ErrInvalidLBConfig)
	assert.Contains(t, err.Error(), "members[1].model")
}

func TestCreator_Create_GroupRegionsSkipsLookupWithoutARNs(t *testing.T) {
	t.Parallel()
	gwID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	repo := repomocks.NewRepository(t)
	registryRepo := registrymocks.NewRepository(t)
	registryRepo.EXPECT().FindByIDs(mock.Anything, gwID, []ids.RegistryID{registryID}).
		Return([]*registrydomain.Registry{{ID: registryID, GatewayID: gwID}}, nil).Once()
	repo.EXPECT().Save(mock.Anything, mock.Anything).Return(nil).Once()
	publisher := cachemocks.NewEventPublisher(t)
	publisher.EXPECT().Publish(mock.Anything, event.InvalidateGatewayDataEvent{GatewayID: gwID.String()}).Return(nil).Once()
	creator := appconsumer.NewCreator(repo, registryRepo, gatewaymocks.NewRepository(t), newCacheManager(),
		publisher, newTestLogger(), nil)

	_, err := creator.Create(context.Background(), appconsumer.CreateInput{
		GatewayID:     gwID,
		Name:          "grouped",
		Type:          domain.TypeLLM,
		RegistryIDs:   []ids.RegistryID{registryID},
		ModelPolicies: domain.ModelPolicies{registryID: {Allowed: []string{"gpt-4o"}}},
		LBConfig: &domain.LBConfig{
			Enabled:   true,
			Algorithm: algorithm.LowestLatency,
			Members:   []domain.LBPoolMember{{RegistryID: registryID, Model: "gpt-4o", Group: "gpt"}},
		},
	})
	require.NoError(t, err, "the registry mock fails the test on a second lookup")
}

func TestUpdater_Update_GroupRegions(t *testing.T) {
	t.Parallel()

	t.Run("an ARN of another region than its registry is refused", func(t *testing.T) {
		t.Parallel()
		f := newGroupRegionsFixture()
		existing := existingConsumer(f.gwID, f.west)
		existing.RegistryIDs = []ids.RegistryID{f.west, f.central}
		existing.ModelPolicies = f.policies
		repo := repomocks.NewRepository(t)
		repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
		registryRepo := registrymocks.NewRepository(t)
		registryRepo.EXPECT().FindByIDs(mock.Anything, f.gwID, []ids.RegistryID{f.west}).
			Return(f.registries[:1], nil).Once()
		updater := appconsumer.NewUpdater(repo, registryRepo, authmocks.NewRepository(t), newCacheManager(),
			cachemocks.NewEventPublisher(t), newTestLogger(), nil)

		_, err := updater.Update(context.Background(), appconsumer.UpdateInput{
			ID:       existing.ID,
			LBConfig: f.pool(f.west, centralProfileARN),
		})
		require.ErrorIs(t, err, domain.ErrInvalidLBConfig)
	})

	t.Run("a write that also sends registries checks them without a second read", func(t *testing.T) {
		t.Parallel()
		f := newGroupRegionsFixture()
		all := []ids.RegistryID{f.west, f.central}
		existing := existingConsumer(f.gwID, f.west)
		existing.RegistryIDs = all
		existing.ModelPolicies = f.policies
		repo := repomocks.NewRepository(t)
		repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
		registryRepo := registrymocks.NewRepository(t)
		registryRepo.EXPECT().FindByIDs(mock.Anything, f.gwID, all).Return(f.registries, nil).Once()
		updater := appconsumer.NewUpdater(repo, registryRepo, authmocks.NewRepository(t), newCacheManager(),
			cachemocks.NewEventPublisher(t), newTestLogger(), nil)

		_, err := updater.Update(context.Background(), appconsumer.UpdateInput{
			ID:            existing.ID,
			Registries:    &domain.RegistryBindings{IDs: all},
			ModelPolicies: ptr(f.policies),
			LBConfig:      f.pool(f.west, centralProfileARN),
		})
		require.ErrorIs(t, err, domain.ErrInvalidLBConfig, "the registry mock fails the test on a second lookup")
	})

	t.Run("a registry lookup failure is reported", func(t *testing.T) {
		t.Parallel()
		f := newGroupRegionsFixture()
		existing := existingConsumer(f.gwID, f.west)
		existing.RegistryIDs = []ids.RegistryID{f.west, f.central}
		existing.ModelPolicies = f.policies
		repo := repomocks.NewRepository(t)
		repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
		registryRepo := registrymocks.NewRepository(t)
		lookupErr := errors.New("db down")
		registryRepo.EXPECT().FindByIDs(mock.Anything, f.gwID, []ids.RegistryID{f.west, f.central}).
			Return(nil, lookupErr).Once()
		updater := appconsumer.NewUpdater(repo, registryRepo, authmocks.NewRepository(t), newCacheManager(),
			cachemocks.NewEventPublisher(t), newTestLogger(), nil)

		_, err := updater.Update(context.Background(), appconsumer.UpdateInput{
			ID:       existing.ID,
			LBConfig: f.pool(f.central, centralProfileARN),
		})
		require.ErrorIs(t, err, lookupErr)
	})
}
