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
	"errors"
	"fmt"
	"log/slog"

	"github.com/NeuralTrust/TrustGate/pkg/app/configsyncport"
	"github.com/NeuralTrust/TrustGate/pkg/app/invalidation"
	apppolicy "github.com/NeuralTrust/TrustGate/pkg/app/policy"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
)

//go:generate mockery --name=Associator --dir=. --output=./mocks --filename=consumer_associator_mock.go --case=underscore --with-expecter
type Associator interface {
	AttachRegistry(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, registryID ids.RegistryID, weight *int) error
	DetachRegistry(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, registryID ids.RegistryID) error
	AttachAuth(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, authID ids.AuthID, link *domain.AuthLink) error
	DetachAuth(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, authID ids.AuthID) error
	AttachPolicy(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, policyID ids.PolicyID) error
	DetachPolicy(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, policyID ids.PolicyID) error
}

var _ Associator = (*associator)(nil)

type associator struct {
	repo         domain.Repository
	links        domain.LinkReader
	registryRepo registrydomain.Repository
	authRepo     authdomain.Repository
	policyRepo   policydomain.Repository
	policyLevels apppolicy.LevelGuard
	memoryCache  *cache.TTLMap
	policyCache  *cache.TTLMap
	publisher    cache.EventPublisher
	logger       *slog.Logger
	signaler     configsyncport.SnapshotSignaler
	resolver     pluginProtocolResolver
}

func NewAssociator(
	repo domain.Repository,
	links domain.LinkReader,
	registryRepo registrydomain.Repository,
	authRepo authdomain.Repository,
	policyRepo policydomain.Repository,
	policyLevels apppolicy.LevelGuard,
	manager *cache.TTLMapManager,
	publisher cache.EventPublisher,
	logger *slog.Logger,
	signaler configsyncport.SnapshotSignaler,
	resolver pluginProtocolResolver,
) Associator {
	return &associator{
		repo:         repo,
		links:        links,
		registryRepo: registryRepo,
		authRepo:     authRepo,
		policyRepo:   policyRepo,
		policyLevels: policyLevels,
		memoryCache:  manager.GetTTLMap(cache.ConsumerTTLName),
		policyCache:  manager.GetTTLMap(cache.PolicyTTLName),
		publisher:    publisher,
		logger:       logger,
		signaler:     signaler,
		resolver:     resolver,
	}
}

func (a *associator) AttachRegistry(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, registryID ids.RegistryID, weight *int) error {
	cons, err := a.consumerSummaryInGateway(ctx, gatewayID, consumerID)
	if err != nil {
		return err
	}
	reg, err := a.registryInGateway(ctx, gatewayID, registryID)
	if err != nil {
		return err
	}
	if string(reg.Type) != string(cons.Type) {
		return fmt.Errorf("%w: registry of type %s cannot be attached to a consumer of type %s",
			registrydomain.ErrInvalidRegistryID, reg.Type, cons.Type)
	}
	if err := validatePerUserURLBinding(cons, reg); err != nil {
		return err
	}
	if err := a.repo.AttachRegistry(ctx, consumerID, registryID, weight); err != nil {
		return err
	}
	a.invalidate(ctx, cons)
	return nil
}

func (a *associator) DetachRegistry(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, registryID ids.RegistryID) error {
	cons, err := a.repo.DetachRegistryIfUnreferenced(ctx, gatewayID, consumerID, registryID)
	if errors.Is(err, commonerrors.ErrConflict) {
		return a.explainDetachConflict(ctx, gatewayID, consumerID, registryID, err)
	}
	if err != nil {
		return err
	}
	a.invalidate(ctx, cons)
	return nil
}

func (a *associator) explainDetachConflict(
	ctx context.Context,
	gatewayID ids.GatewayID,
	consumerID ids.ConsumerID,
	registryID ids.RegistryID,
	conflict error,
) error {
	current, err := a.repo.FindByID(ctx, consumerID)
	if err != nil || current.GatewayID != gatewayID {
		return conflict
	}
	if err := current.ValidateRegistryDetach(registryID); err != nil {
		return err
	}
	return conflict
}

func (a *associator) AttachAuth(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, authID ids.AuthID, link *domain.AuthLink) error {
	cons, err := a.consumerSummaryInGateway(ctx, gatewayID, consumerID)
	if err != nil {
		return err
	}
	if err := refuseUserTokenOnPersonal(ctx, cons); err != nil {
		return err
	}
	au, err := a.authInGateway(ctx, gatewayID, authID)
	if err != nil {
		return err
	}
	if err := domain.ValidateAuthConfig(cons, au); err != nil {
		return err
	}
	if err := cons.ValidateAuthLink(link); err != nil {
		return err
	}
	if err := a.repo.AttachAuth(ctx, consumerID, authID, link); err != nil {
		return err
	}
	a.invalidate(ctx, cons)
	return nil
}

func (a *associator) DetachAuth(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, authID ids.AuthID) error {
	cons, err := a.consumerSummaryInGateway(ctx, gatewayID, consumerID)
	if err != nil {
		return err
	}
	if err := refuseUserTokenOnPersonal(ctx, cons); err != nil {
		return err
	}
	if err := a.repo.DetachAuth(ctx, consumerID, authID); err != nil {
		return err
	}
	a.invalidate(ctx, cons)
	return nil
}

func (a *associator) AttachPolicy(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, policyID ids.PolicyID) error {
	cons, err := a.consumerSummaryInGateway(ctx, gatewayID, consumerID)
	if err != nil {
		return err
	}
	pol, err := a.policyInGateway(ctx, gatewayID, policyID)
	if err != nil {
		return err
	}
	if pol.MCPWide {
		return domain.ErrPolicyMCPWide
	}
	if err := a.validatePolicyScope(cons, pol); err != nil {
		return err
	}
	if err := a.validatePolicyProtocol(cons, pol); err != nil {
		return err
	}
	if err := a.policyLevels.Check(ctx, attachedTo(pol, consumerID), func(ctx context.Context) error {
		return a.repo.AttachPolicy(ctx, consumerID, policyID)
	}, consumerID); err != nil {
		return err
	}
	a.invalidate(ctx, cons)
	a.policyCache.Delete(policyID.String())
	return nil
}

// validatePolicyScope delegates to the domain rule, which every path that can
// put a scope next to a consumer shares — see consumer.ScopeRefusal.
func (a *associator) validatePolicyScope(cons *domain.Consumer, pol *policydomain.Policy) error {
	return domain.ScopeRefusal(cons, pol, a.resolver.InertSafe(pol.Slug))
}

// attachedTo is the policy as the attach would store it: the levels the write
// takes are the ones this consumer adds, not the ones the policy already holds
// through the consumers it is attached to.
func attachedTo(pol *policydomain.Policy, consumerID ids.ConsumerID) *policydomain.Policy {
	attached := *pol
	attached.ConsumerIDs = []ids.ConsumerID{consumerID}
	return &attached
}

func (a *associator) validatePolicyProtocol(cons *domain.Consumer, pol *policydomain.Policy) error {
	if pol.IsGlobal() {
		return nil
	}
	protocols, ok := a.resolver.SupportedProtocols(pol.Slug)
	if !ok {
		return nil
	}
	for _, protocol := range protocols {
		if protocol == string(cons.Type) {
			return a.validatePolicySettings(cons, pol)
		}
	}
	return fmt.Errorf("%w: plugin %s does not support consumer protocol %s", domain.ErrPolicyProtocolMismatch, pol.Slug, cons.Type)
}

func (a *associator) validatePolicySettings(cons *domain.Consumer, pol *policydomain.Policy) error {
	if err := a.resolver.ValidateSettingsForProtocol(pol.Slug, string(cons.Type), pol.Settings); err != nil {
		return fmt.Errorf("%w: %s", domain.ErrPolicyProtocolMismatch, err)
	}
	return nil
}

func (a *associator) DetachPolicy(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID, policyID ids.PolicyID) error {
	cons, err := a.consumerSummaryInGateway(ctx, gatewayID, consumerID)
	if err != nil {
		return err
	}
	if err := a.repo.DetachPolicy(ctx, consumerID, policyID); err != nil {
		return err
	}
	a.invalidate(ctx, cons)
	a.policyCache.Delete(policyID.String())
	return nil
}

// refuseUserTokenOnPersonal refuses a user token on a personal consumer's keys.
// Other callers, including a tenant service token, are not restricted here.
func refuseUserTokenOnPersonal(ctx context.Context, cons *domain.Consumer) error {
	if cons.IsPersonal() && UserScopedFromContext(ctx) {
		return fmt.Errorf("a user token cannot change the keys of a personal consumer: %w", commonerrors.ErrForbidden)
	}
	return nil
}

// consumerSummaryInGateway reads only the identity, gateway, type, audience and
// active flag of a consumer: its registries, policies, model policies and auth
// ids come back empty, so no rule here may read them.
func (a *associator) consumerSummaryInGateway(ctx context.Context, gatewayID ids.GatewayID, consumerID ids.ConsumerID) (*domain.Consumer, error) {
	cons, err := a.links.FindSummaryByID(ctx, consumerID)
	if err != nil {
		return nil, err
	}
	if cons.GatewayID != gatewayID {
		return nil, domain.ErrNotFound
	}
	return cons, nil
}

func (a *associator) registryInGateway(ctx context.Context, gatewayID ids.GatewayID, registryID ids.RegistryID) (*registrydomain.Registry, error) {
	reg, err := a.registryRepo.FindByID(ctx, registryID)
	if err != nil {
		return nil, err
	}
	if reg.GatewayID != gatewayID {
		return nil, registrydomain.ErrNotFound
	}
	return reg, nil
}

func (a *associator) authInGateway(ctx context.Context, gatewayID ids.GatewayID, authID ids.AuthID) (*authdomain.Auth, error) {
	au, err := a.authRepo.FindByID(ctx, authID)
	if err != nil {
		return nil, err
	}
	if au.GatewayID != gatewayID {
		return nil, authdomain.ErrNotFound
	}
	return au, nil
}

func (a *associator) policyInGateway(ctx context.Context, gatewayID ids.GatewayID, policyID ids.PolicyID) (*policydomain.Policy, error) {
	pol, err := a.policyRepo.FindByID(ctx, policyID)
	if err != nil {
		return nil, err
	}
	if pol.GatewayID != gatewayID {
		return nil, policydomain.ErrNotFound
	}
	return pol, nil
}

func (a *associator) invalidate(ctx context.Context, cons *domain.Consumer) {
	a.memoryCache.Delete(cons.ID.String())
	invalidation.GatewayData(ctx, a.publisher, a.logger, cons.GatewayID)
	if a.signaler != nil {
		a.signaler.Signal(ctx)
	}
}

// validatePerUserURLBinding no longer refuses anything.
//
// It used to refuse binding a server whose URL carries required per-user
// variables to a consumer that acts as itself: those values live on a caller's
// own Store installation, an application that acts as itself has none, and
// every call would die at dial time with a missing-placeholder error nobody
// could act on. The refusal could be made at admin time because the consumer
// declared, in advance, whether it had users.
//
// It does not any more: the same application serves a person on one request and
// nobody on the next, so whether the values exist is a property of the caller.
// The dial-time error is the one that can still tell the truth, and it names
// the variables that are missing.
func validatePerUserURLBinding(cons *domain.Consumer, reg *registrydomain.Registry) error {
	_, _ = cons, reg
	return nil
}
