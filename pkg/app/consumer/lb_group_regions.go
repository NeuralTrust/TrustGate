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

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

func validateGroupMembers(
	ctx context.Context,
	registryRepo registrydomain.Repository,
	gatewayID ids.GatewayID,
	pool *domain.LBConfig,
	loaded []*registrydomain.Registry,
) error {
	registryIDs := pool.GroupedRegistries()
	if len(registryIDs) == 0 {
		return nil
	}
	registries := loaded
	if !coversRegistries(loaded, registryIDs) {
		found, err := registryRepo.FindByIDs(ctx, gatewayID, registryIDs)
		if err != nil {
			return fmt.Errorf("consumer: load grouped registries: %w", err)
		}
		registries = found
	}
	regions := make(map[ids.RegistryID]string, len(registries))
	bedrock := make(map[ids.RegistryID]struct{}, len(registries))
	for _, reg := range registries {
		if reg == nil || reg.Provider() != provider.Bedrock {
			continue
		}
		bedrock[reg.ID] = struct{}{}
		if region, ok := bedrockRegion(reg); ok {
			regions[reg.ID] = region
		}
	}
	if err := pool.ValidateGroupBedrockModels(func(id ids.RegistryID) bool {
		_, ok := bedrock[id]
		return ok
	}); err != nil {
		return err
	}
	return pool.ValidateGroupRegions(func(id ids.RegistryID) (string, bool) {
		region, ok := regions[id]
		return region, ok
	})
}

func coversRegistries(loaded []*registrydomain.Registry, want []ids.RegistryID) bool {
	have := make(map[ids.RegistryID]struct{}, len(loaded))
	for _, reg := range loaded {
		if reg != nil {
			have[reg.ID] = struct{}{}
		}
	}
	for _, id := range want {
		if _, ok := have[id]; !ok {
			return false
		}
	}
	return true
}

func bedrockRegion(reg *registrydomain.Registry) (string, bool) {
	if reg == nil || reg.Provider() != provider.Bedrock {
		return "", false
	}
	auth := reg.Auth()
	if auth == nil || auth.AWS == nil || auth.AWS.Region == "" {
		return "", false
	}
	return auth.AWS.Region, true
}
