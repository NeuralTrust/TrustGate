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

package modules

import (
	"github.com/NeuralTrust/TrustGate/pkg/container"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/adapters"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
)

func CoreData(c *container.Container) error {
	if err := provideRuntimeBase(c); err != nil {
		return err
	}
	if err := provideNilConnection(c); err != nil {
		return err
	}
	if err := provideSnapshotRepositories(c); err != nil {
		return err
	}
	return provideSnapshotServices(c)
}

func provideNilConnection(c *container.Container) error {
	return c.Provide(func() *database.Connection { return nil })
}

func provideSnapshotRepositories(c *container.Container) error {
	// The tenant caps ride the snapshot, so the rate limiter reads them from
	// memory on a DB-less plane.
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) *adapters.TenantCapsSource {
		return adapters.NewTenantCapsSource(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) gatewaydomain.Repository {
		return adapters.NewGatewayRepository(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) registrydomain.Repository {
		return adapters.NewRegistryRepository(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) consumerdomain.Repository {
		return adapters.NewConsumerRepository(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) policydomain.Repository {
		return adapters.NewPolicyRepository(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) authdomain.Repository {
		return adapters.NewAuthRepository(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) catalogdomain.Repository {
		return adapters.NewCatalogRepository(store)
	}); err != nil {
		return err
	}
	// MCP Store access grants, per-principal policies and agent access ride the
	// snapshot; the data plane reads them here.
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) storeaccessdomain.Reader {
		return adapters.NewStoreGrantReader(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) storeaccessdomain.PolicyReader {
		return adapters.NewStorePolicyReader(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) storeaccessdomain.AgentAccessReader {
		return adapters.NewStoreAgentAccessReader(store)
	}); err != nil {
		return err
	}
	// Group budgets ride the snapshot too, so a group key is held to its
	// group's budget on a plane with no database.
	if err := c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) keygroupdomain.Reader {
		return adapters.NewKeyGroupBudgetReader(store)
	}); err != nil {
		return err
	}
	// So do the confidential OAuth clients, which the token endpoint of a plane
	// with no database authenticates.
	return c.Provide(func(store configsync.ConfigStore[*readmodel.Snapshot]) oauthclientdomain.Finder {
		return adapters.NewOAuthClientFinder(store)
	})
}

func provideSnapshotServices(c *container.Container) error {
	if err := provideGatewayServices(c); err != nil {
		return err
	}
	if err := provideRegistryServices(c); err != nil {
		return err
	}
	if err := provideConsumerServices(c); err != nil {
		return err
	}
	if err := providePolicyServices(c); err != nil {
		return err
	}
	if err := provideAuthServices(c); err != nil {
		return err
	}
	return provideCatalogServices(c)
}
