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

	appsecretref "github.com/NeuralTrust/TrustGate/pkg/app/secretref"

	"github.com/NeuralTrust/TrustGate/pkg/app/configsyncport"
	"github.com/NeuralTrust/TrustGate/pkg/app/invalidation"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
)

type CreateInput struct {
	GatewayID       ids.GatewayID
	Name            string
	Description     string
	Type            domain.Type
	Audience        domain.Audience
	LBConfig        *domain.LBConfig
	Headers         map[string]string
	Active          *bool
	Fallback        *domain.Fallback
	RegistryIDs     []ids.RegistryID
	RegistryWeights map[ids.RegistryID]int
	ModelPolicies   domain.ModelPolicies
	MCP             *domain.MCPPolicy
	Identity        *domain.Identity
	AuthBinding     *domain.AuthBinding
}

type gatewayFinder interface {
	FindByID(ctx context.Context, id ids.GatewayID) (*gatewaydomain.Gateway, error)
}

//go:generate mockery --name=Creator --dir=. --output=./mocks --filename=consumer_creator_mock.go --case=underscore --with-expecter
type Creator interface {
	Create(ctx context.Context, in CreateInput) (*domain.Consumer, error)
}

var _ Creator = (*creator)(nil)

type creator struct {
	repo         domain.Writer
	registryRepo registrydomain.Repository
	gateways     gatewayFinder
	memoryCache  *cache.TTLMap
	publisher    cache.EventPublisher
	logger       *slog.Logger
	signaler     configsyncport.SnapshotSignaler
	secretRefs   appsecretref.EntityValidator
	latencyGate  LatencyDataPlaneGate
}

func NewCreator(
	repo domain.Writer,
	registryRepo registrydomain.Repository,
	gateways gatewayFinder,
	manager *cache.TTLMapManager,
	publisher cache.EventPublisher,
	logger *slog.Logger,
	signaler configsyncport.SnapshotSignaler,
	opts ...SaveOption,
) Creator {
	o := applySaveOptions(opts)
	return &creator{
		secretRefs:   o.secretRefs,
		latencyGate:  o.latencyGate,
		repo:         repo,
		registryRepo: registryRepo,
		gateways:     gateways,
		memoryCache:  manager.GetTTLMap(cache.ConsumerTTLName),
		publisher:    publisher,
		logger:       logger,
		signaler:     signaler,
	}
}

const maxSlugCollisionRetries = 3

func (c *creator) Create(ctx context.Context, in CreateInput) (*domain.Consumer, error) {
	if err := validateLegacyRoutingWrite(in.LBConfig, nil); err != nil {
		return nil, err
	}
	cons, err := domain.New(domain.CreateParams{
		GatewayID:       in.GatewayID,
		Name:            in.Name,
		Description:     in.Description,
		Type:            in.Type,
		Audience:        in.Audience,
		LBConfig:        in.LBConfig,
		Headers:         in.Headers,
		Active:          in.Active,
		Fallback:        in.Fallback,
		RegistryIDs:     in.RegistryIDs,
		RegistryWeights: in.RegistryWeights,
		ModelPolicies:   in.ModelPolicies,
		MCP:             in.MCP,
		Identity:        in.Identity,
		AuthBinding:     in.AuthBinding,
	})
	if err != nil {
		return nil, err
	}
	if err := validateRegistryRefsAssociated(cons); err != nil {
		return nil, err
	}
	if err := c.ensurePersonalGateway(ctx, cons); err != nil {
		return nil, err
	}
	if err := validateSmartRoutingWrite(cons); err != nil {
		return nil, err
	}
	registries, err := ensureRegistriesInGateway(ctx, c.registryRepo, in.GatewayID, in.RegistryIDs)
	if err != nil {
		return nil, err
	}
	if err := requireLowestLatency(ctx, c.latencyGate, cons.GatewayID, cons.LBConfig); err != nil {
		return nil, err
	}
	if err := validateGroupRegions(ctx, c.registryRepo, cons.GatewayID, cons.LBConfig, registries); err != nil {
		return nil, err
	}
	audit := func() {}
	if c.secretRefs != nil {
		var err error
		if audit, err = c.secretRefs.ValidateEntity(ctx, appsecretref.ConsumerRefs(cons), nil); err != nil {
			return nil, err
		}
	}
	if err := c.saveWithSlugRetry(ctx, cons); err != nil {
		return nil, err
	}
	audit()
	c.memoryCache.Set(cons.ID.String(), cons)
	invalidation.GatewayData(ctx, c.publisher, c.logger, cons.GatewayID)
	if c.signaler != nil {
		c.signaler.Signal(ctx)
	}
	return cons, nil
}

func (c *creator) ensurePersonalGateway(ctx context.Context, cons *domain.Consumer) error {
	if !cons.IsPersonal() {
		return nil
	}
	_, err := c.gateways.FindByID(ctx, cons.GatewayID)
	return err
}

func (c *creator) saveWithSlugRetry(ctx context.Context, cons *domain.Consumer) error {
	for attempt := 0; ; attempt++ {
		err := c.repo.Save(ctx, cons)
		if !errors.Is(err, domain.ErrSlugAlreadyExists) || attempt == maxSlugCollisionRetries-1 {
			return err
		}
		slug, slugErr := domain.NewSlug()
		if slugErr != nil {
			return slugErr
		}
		cons.Slug = slug
	}
}

func ensureRegistriesInGateway(
	ctx context.Context,
	registryRepo registrydomain.Repository,
	gatewayID ids.GatewayID,
	registryIDs []ids.RegistryID,
) ([]*registrydomain.Registry, error) {
	if len(registryIDs) == 0 {
		return nil, nil
	}
	found, err := registryRepo.FindByIDs(ctx, gatewayID, registryIDs)
	if err != nil {
		return nil, err
	}
	if len(found) != len(registryIDs) {
		return nil, fmt.Errorf("%w: one or more registries do not belong to the gateway", registrydomain.ErrInvalidRegistryID)
	}
	return found, nil
}
