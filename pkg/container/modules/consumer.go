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
	"log/slog"

	appsecretref "github.com/NeuralTrust/TrustGate/pkg/app/secretref"

	consumerhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/consumer"
	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	apppolicy "github.com/NeuralTrust/TrustGate/pkg/app/policy"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	configsyncconnrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/configsyncconn"
	consumerrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/consumer"
	outboxrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/outbox"
	"go.uber.org/dig"
)

func Consumer(c *container.Container) error {
	if err := provideConsumerRepository(c); err != nil {
		return err
	}
	return provideConsumerServices(c)
}

func provideConsumerRepository(c *container.Container) error {
	if err := c.Provide(func(conn *database.Connection, appender outboxrepo.Appender) *consumerrepo.Repository {
		return consumerrepo.NewRepository(conn, appender)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(r *consumerrepo.Repository) domain.Repository { return r }); err != nil {
		return err
	}
	return c.Provide(func(r *consumerrepo.Repository) domain.LinkReader { return r })
}

// provideConsumerRepositoryViews exposes the consumer repository under its
// segregated role interfaces so use cases can depend on the narrow view they
// need (dig resolves by exact type, so each view is registered explicitly).
func provideConsumerRepositoryViews(c *container.Container) error {
	if err := c.Provide(func(r domain.Repository) domain.Reader { return r }); err != nil {
		return err
	}
	if err := c.Provide(func(r domain.Repository) domain.Writer { return r }); err != nil {
		return err
	}
	return c.Provide(func(r domain.Repository) domain.Associator { return r })
}

func provideConsumerServices(c *container.Container) error {
	if err := provideConsumerRepositoryViews(c); err != nil {
		return err
	}
	if err := c.Provide(func(p latencyGateParams) appconsumer.LatencyDataPlaneGate {
		if p.Conns == nil {
			return nil
		}
		return appconsumer.NewLatencyDataPlaneGate(p.Gateways, p.Conns, nil)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(repo domain.Repository, registryRepo registrydomain.Repository, gateways gatewaydomain.Repository, manager *cache.TTLMapManager, publisher cache.EventPublisher, logger *slog.Logger, sig snapshotSignalParams, refs secretRefsParams, gate appconsumer.LatencyDataPlaneGate) appconsumer.Creator {
		opts := append(refs.consumerOptions(), appconsumer.WithLatencyDataPlaneGate(gate))
		return appconsumer.NewCreator(repo, registryRepo, gateways, manager, publisher, logger, sig.Signaler, opts...)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(repo domain.Repository, registryRepo registrydomain.Repository, authRepo authdomain.Repository, manager *cache.TTLMapManager, publisher cache.EventPublisher, logger *slog.Logger, sig snapshotSignalParams, refs secretRefsParams, gate appconsumer.LatencyDataPlaneGate) appconsumer.Updater {
		opts := append(refs.consumerOptions(), appconsumer.WithLatencyDataPlaneGate(gate))
		return appconsumer.NewUpdater(repo, registryRepo, authRepo, manager, publisher, logger, sig.Signaler, opts...)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(repo domain.Repository, manager *cache.TTLMapManager, publisher cache.EventPublisher, logger *slog.Logger, sig snapshotSignalParams) appconsumer.LabelSetUpdater {
		return appconsumer.NewLabelSetUpdater(repo, manager, publisher, logger, sig.Signaler)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(repo domain.Repository, manager *cache.TTLMapManager, publisher cache.EventPublisher, logger *slog.Logger, sig snapshotSignalParams) appconsumer.Deleter {
		return appconsumer.NewDeleter(repo, manager, publisher, logger, sig.Signaler)
	}); err != nil {
		return err
	}
	if err := c.Provide(appconsumer.NewFinder); err != nil {
		return err
	}
	if err := c.Provide(provideDataFinder); err != nil {
		return err
	}
	if err := c.Provide(appconsumer.NewPathResolver); err != nil {
		return err
	}
	// What an api key reaches, which is how a client learns its own consumers
	// instead of being configured with their slugs.
	if err := c.Provide(provideAPIKeyConsumers); err != nil {
		return err
	}
	// The same question backwards: which consumers hold a given key, which is
	// what an admin is really asking before revoking one.
	if err := c.Provide(appconsumer.NewAuthConsumers); err != nil {
		return err
	}
	if err := c.Provide(func(apiKeys appauth.APIKeyFinder) appconsumer.StoreKeyResolver {
		return appconsumer.NewStoreKeyResolver(apiKeys, utcNow)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(repo domain.Repository, links domain.LinkReader, registryRepo registrydomain.Repository, authRepo authdomain.Repository, policyRepo policydomain.Repository, policyLevels apppolicy.LevelGuard, manager *cache.TTLMapManager, publisher cache.EventPublisher, logger *slog.Logger, sig snapshotSignalParams, resolver *appplugins.ProtocolResolver) appconsumer.Associator {
		return appconsumer.NewAssociator(repo, links, registryRepo, authRepo, policyRepo, policyLevels, manager, publisher, logger, sig.Signaler, resolver)
	}); err != nil {
		return err
	}

	if err := c.Provide(consumerhttp.NewCreateConsumerHandler); err != nil {
		return err
	}
	if err := c.Provide(consumerhttp.NewGetConsumerHandler); err != nil {
		return err
	}
	if err := c.Provide(consumerhttp.NewListConsumerHandler); err != nil {
		return err
	}
	if err := c.Provide(consumerhttp.NewUpdateConsumerHandler); err != nil {
		return err
	}
	if err := c.Provide(consumerhttp.NewUpdateConsumerLabelSetsHandler); err != nil {
		return err
	}
	if err := c.Provide(consumerhttp.NewDeleteConsumerHandler); err != nil {
		return err
	}
	if err := c.Provide(consumerhttp.NewAssociationHandler); err != nil {
		return err
	}
	return nil
}

// latencyGateParams takes the connection repository as optional because only
// the control plane registers it; a graph without it has no gate.
type latencyGateParams struct {
	dig.In
	Gateways gatewaydomain.Repository
	Conns    *configsyncconnrepo.Repository `optional:"true"`
}

// apiKeyConsumersParams takes the vault as optional because a plane can be
// built without one. The answer then leaves the upstream accounts out rather
// than claiming everything is connected — a gateway that did not look must not
// say it did.
type apiKeyConsumersParams struct {
	dig.In
	Consumers appconsumer.DataFinder
	APIKeys   appauth.APIKeyFinder
	Vault     vaultdomain.Repository `optional:"true"`
}

func provideAPIKeyConsumers(p apiKeyConsumersParams) (appconsumer.APIKeyConsumers, error) {
	return appconsumer.NewAPIKeyConsumers(p.Consumers, p.APIKeys, p.Vault)
}

type dataFinderParams struct {
	dig.In
	Consumers      domain.Reader
	Registries     registrydomain.Repository
	Policies       policydomain.Repository
	Auths          authdomain.Repository
	PluginRegistry appplugins.Registry
	Manager        *cache.TTLMapManager
	Logger         *slog.Logger
	// Budgets is the group budgets' read side: Postgres on the full plane,
	// the config snapshot on a data plane with no database.
	Budgets keygroupdomain.Reader `optional:"true"`
	// SecretRefs resolves the secret references of a gateway's registries
	// into its runtime data.
	SecretRefs appsecretref.Materializer `optional:"true"`
}

func provideDataFinder(p dataFinderParams) appconsumer.DataFinder {
	opts := []appconsumer.DataFinderOption{appconsumer.WithKeyGroupBudgets(p.Budgets), appconsumer.WithAgents()}
	if p.SecretRefs != nil {
		opts = append(opts, appconsumer.WithSecretReferences(p.SecretRefs))
	}
	return appconsumer.NewDataFinder(p.Consumers, p.Registries, p.Policies, p.Auths, p.PluginRegistry, p.Manager, p.Logger, opts...)
}
