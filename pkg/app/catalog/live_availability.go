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

package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	providerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"golang.org/x/sync/singleflight"
)

const (
	liveModelsCacheTTL = 10 * time.Minute
	// liveModelsTransientTTL caches a listing that is likely to change soon:
	// one that is empty or still has a model being created. Where the listing
	// is the only answer, ten minutes of it would hide a deployment the user
	// has just made.
	liveModelsTransientTTL = 30 * time.Second
	// liveModelsTimeout bounds the provider GET so a slow provider cannot hold
	// the admin API request open.
	liveModelsTimeout = 8 * time.Second
	// Source recorded on a model that exists only in the provider's live
	// listing, so a reader can tell it apart from a synced catalog row.
	liveCatalogSource = "live"
)

//go:generate mockery --name=LiveAvailabilityFilter --dir=. --output=./mocks --filename=catalog_live_availability_filter_mock.go --case=underscore --with-expecter
type LiveAvailabilityFilter interface {
	// Filter narrows in.Models to what the registry serves. It fails only for
	// a provider whose listing is authoritative (see LiveModelSource), where
	// catalog ids are never valid request models; every other provider falls
	// back to the unnarrowed catalog.
	Filter(ctx context.Context, in ServerlessFilterInput) ([]domain.Model, error)
}

// LiveCatalogLister answers what a registry serves when the stored catalog
// knows nothing about it.
//
// A self-hosted openai_compatible endpoint (and an Azure resource naming its
// own deployments) has no rows in `models_catalog` by design — routing already
// treats those references as unknown rather than absent. A picker cannot: an
// empty list left the model select disabled on a registry whose connection test
// had just listed hundreds of models, with nothing on screen saying why
// (RUN-1552). Listing is only ever additive — it answers when the catalog had
// nothing to say.
//
//go:generate mockery --name=LiveCatalogLister --dir=. --output=./mocks --filename=catalog_live_catalog_lister_mock.go --case=underscore --with-expecter
type LiveCatalogLister interface {
	List(ctx context.Context, in ServerlessFilterInput) []domain.Model
}

// LiveDeploymentLookup reports whether a registry's live listing names a
// deployment. known is false when the listing cannot be read.
type LiveDeploymentLookup interface {
	DeploymentListed(ctx context.Context, gatewayID, registryID, providerCode, deployment string) (listed, known bool)
}

type LiveModel struct {
	ID          string
	DisplayName string
	// ProviderModel is the model a deployment serves, when the provider names
	// one (Azure: a deployment called "prod-chat" serving gpt-4o).
	ProviderModel string
	// Pending marks a model the provider lists but does not serve yet.
	Pending bool
	// Capabilities are the catalog flags the provider's listing states for
	// the model, used when the catalog has no row of its own for it.
	Capabilities map[string]any
}

// ErrLiveListingMisconfigured marks a listing that failed because of the
// registry's own endpoint or credentials, not because the provider was down.
var ErrLiveListingMisconfigured = errors.New("live model listing misconfigured")

type LiveModelSource interface {
	Supports(providerCode string) bool
	// Authoritative reports whether the provider's listing replaces the
	// catalog instead of narrowing it: its ids are what a request must name,
	// and a catalog id is never one of them.
	Authoritative(providerCode string) bool
	List(ctx context.Context, providerCode string, auth *registrydomain.TargetAuth, options map[string]any) ([]LiveModel, error)
}

type cachedLiveModels struct {
	models  []LiveModel
	expires time.Time
}

var (
	_ LiveAvailabilityFilter = (*liveAvailabilityFilter)(nil)
	_ LiveCatalogLister      = (*liveAvailabilityFilter)(nil)
	_ LiveDeploymentLookup   = (*liveAvailabilityFilter)(nil)
)

type liveAvailabilityFilter struct {
	finder appregistry.Finder
	source LiveModelSource
	logger *slog.Logger
	mu     sync.RWMutex
	cache  map[string]cachedLiveModels
	flight singleflight.Group
}

func NewLiveAvailabilityFilter(
	finder appregistry.Finder,
	source LiveModelSource,
	logger *slog.Logger,
) LiveAvailabilityFilter {
	return newLiveCatalog(finder, source, logger)
}

// NewLiveCatalog builds the one instance that both narrows a stored catalog and
// lists a registry that has none, so the two share a cache and a timeout budget.
func NewLiveCatalog(
	finder appregistry.Finder,
	source LiveModelSource,
	logger *slog.Logger,
) (LiveAvailabilityFilter, LiveCatalogLister, LiveDeploymentLookup) {
	live := newLiveCatalog(finder, source, logger)
	return live, live, live
}

func newLiveCatalog(
	finder appregistry.Finder,
	source LiveModelSource,
	logger *slog.Logger,
) *liveAvailabilityFilter {
	return &liveAvailabilityFilter{
		finder: finder,
		source: source,
		cache:  make(map[string]cachedLiveModels),
		logger: logger,
	}
}

func (f *liveAvailabilityFilter) Filter(ctx context.Context, in ServerlessFilterInput) ([]domain.Model, error) {
	if in.ProviderCode == providerdomain.Bedrock {
		return in.Models, nil
	}
	if in.GatewayID.IsNil() || in.RegistryID.IsNil() {
		return in.Models, nil
	}
	if f.source != nil && f.source.Authoritative(in.ProviderCode) {
		return f.authoritativeModels(ctx, in)
	}
	if len(in.Models) == 0 {
		return in.Models, nil
	}

	live, ok := f.listRegistryModels(ctx, in)
	if !ok || len(live) == 0 {
		return in.Models, nil
	}

	liveIDs := make(map[string]struct{}, len(live))
	for _, model := range live {
		liveIDs[strings.ToLower(model.ID)] = struct{}{}
	}

	kept := make([]domain.Model, 0, len(in.Models))
	for _, model := range in.Models {
		if _, ok := liveIDs[strings.ToLower(model.Slug)]; ok {
			kept = append(kept, model)
			continue
		}
		if model.ExternalID != "" {
			if _, ok := liveIDs[strings.ToLower(model.ExternalID)]; ok {
				kept = append(kept, model)
			}
		}
	}

	// An empty intersection may indicate mismatched provider naming.
	if len(kept) == 0 {
		f.logger.Warn("no catalog model matched the provider's live listing, listing unfiltered catalog",
			slog.String("provider", in.ProviderCode),
			slog.String("registry_id", in.RegistryID.String()),
			slog.Int("live_models", len(live)))
		return in.Models, nil
	}

	f.logger.Debug("catalog narrowed to live provider models",
		slog.String("provider", in.ProviderCode),
		slog.String("registry_id", in.RegistryID.String()),
		slog.Int("before", len(in.Models)),
		slog.Int("after", len(kept)))
	return kept, nil
}

// authoritativeModels never falls back to the catalog: a catalog id such as
// gpt-5.6-terra names a model family, the request must name a deployment, and
// offering one answers DeploymentNotFound (RUN-1144).
func (f *liveAvailabilityFilter) authoritativeModels(ctx context.Context, in ServerlessFilterInput) ([]domain.Model, error) {
	live, err := f.registryModels(ctx, in)
	if err != nil {
		return nil, err
	}
	return deploymentModels(in.Models, live), nil
}

// List returns the registry's live models as catalog entries. It answers only
// when the caller has nothing stored: a registry that does resolve against the
// catalog keeps going through Filter, so a listing never widens a catalog the
// gateway already knows.
func (f *liveAvailabilityFilter) List(ctx context.Context, in ServerlessFilterInput) []domain.Model {
	if len(in.Models) > 0 || in.ProviderCode == providerdomain.Bedrock {
		return nil
	}
	if in.GatewayID.IsNil() || in.RegistryID.IsNil() {
		return nil
	}

	live, ok := f.listRegistryModels(ctx, in)
	if !ok || len(live) == 0 {
		return nil
	}

	out := make([]domain.Model, 0, len(live))
	for _, model := range live {
		if model.ID == "" || model.Pending {
			continue
		}
		displayName := model.DisplayName
		if displayName == "" {
			displayName = model.ID
		}
		// Priced and dated by nobody: the gateway has no catalog row for these,
		// and inventing one would put a number on screen that no source backs.
		out = append(out, domain.Model{
			Slug:         model.ID,
			ExternalID:   model.ID,
			DisplayName:  displayName,
			Capabilities: model.Capabilities,
			Enabled:      true,
			Source:       liveCatalogSource,
		})
	}

	f.logger.Debug("listed the registry's live models for a provider with no catalog",
		slog.String("provider", in.ProviderCode),
		slog.String("registry_id", in.RegistryID.String()),
		slog.Int("models", len(out)))
	return out
}

// listRegistryModels resolves the registry and asks the provider what it
// serves. The bool is false when the question could not be asked at all, which
// every caller reads as "leave the catalog as it is".
func (f *liveAvailabilityFilter) listRegistryModels(
	ctx context.Context,
	in ServerlessFilterInput,
) ([]LiveModel, bool) {
	live, err := f.registryModels(ctx, in)
	if err != nil {
		return nil, false
	}
	live = servingModels(live)
	if len(live) == 0 {
		return nil, false
	}
	return live, true
}

func servingModels(live []LiveModel) []LiveModel {
	serving := make([]LiveModel, 0, len(live))
	for _, model := range live {
		if !model.Pending {
			serving = append(serving, model)
		}
	}
	return serving
}

func (f *liveAvailabilityFilter) registryModels(
	ctx context.Context,
	in ServerlessFilterInput,
) ([]LiveModel, error) {
	if f.source == nil || !f.source.Supports(in.ProviderCode) {
		f.debugSkip(in, "provider has no live listing", nil)
		return nil, fmt.Errorf("no live model listing is wired for provider %s", in.ProviderCode)
	}

	reg, err := f.finder.FindByID(ctx, in.GatewayID, in.RegistryID)
	if err != nil {
		f.debugSkip(in, "find registry", err)
		return nil, fmt.Errorf("find registry: %w", err)
	}
	if reg.Provider() != in.ProviderCode {
		f.debugSkip(in, "registry provider mismatch", nil)
		return nil, fmt.Errorf("%w: registry serves provider %s, not %s", commonerrors.ErrValidation, reg.Provider(), in.ProviderCode)
	}
	if reg.CredentialUnavailable() {
		f.debugSkip(in, "credential unavailable", nil)
		return nil, registrydomain.ErrSecretUnavailable
	}
	auth := reg.EffectiveAuth()
	if auth == nil || auth.Type == registrydomain.AuthTypeOAuth2 {
		f.debugSkip(in, "unsupported auth for live listing", nil)
		return nil, fmt.Errorf("%w: the registry's credentials cannot list its models", commonerrors.ErrInvalidConfig)
	}

	live, err := f.liveModels(ctx, in.ProviderCode, auth, reg.ProviderOptions())
	if err != nil {
		f.logger.Warn("live model listing failed",
			slog.String("provider", in.ProviderCode),
			slog.String("registry_id", in.RegistryID.String()),
			slog.String("error", err.Error()))
		// The provider's own error stays in the log: it can carry the upstream
		// body, which must not reach an API response.
		if errors.Is(err, ErrLiveListingMisconfigured) {
			return nil, fmt.Errorf("%w: the %s provider rejected this registry's endpoint or credentials", commonerrors.ErrInvalidConfig, in.ProviderCode)
		}
		return nil, fmt.Errorf("%w: the %s provider did not list this registry's models", commonerrors.ErrUpstreamUnavailable, in.ProviderCode)
	}
	if len(live) == 0 {
		f.debugSkip(in, "provider reported no models", nil)
	}
	return live, nil
}

// deploymentModels turns an authoritative listing into catalog entries keyed
// by the deployment name, borrowing pricing and capabilities from the catalog
// row of the model each deployment serves.
func deploymentModels(catalogModels []domain.Model, live []LiveModel) []domain.Model {
	capHint := len(catalogModels)
	if capHint <= math.MaxInt/2 {
		capHint *= 2
	}
	byProviderModel := make(map[string]domain.Model, capHint)
	for _, model := range catalogModels {
		for _, candidate := range SlugCandidates(model.Slug, model.ExternalID) {
			byProviderModel[strings.ToLower(candidate)] = model
		}
	}

	seen := make(map[string]struct{}, len(live))
	out := make([]domain.Model, 0, len(live))
	for _, model := range live {
		deployment := strings.TrimSpace(model.ID)
		if deployment == "" || model.Pending {
			continue
		}
		key := strings.ToLower(deployment)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}

		entry, matched := byProviderModel[strings.ToLower(strings.TrimSpace(model.ProviderModel))]
		if !matched {
			entry = domain.Model{Enabled: true, Source: liveCatalogSource}
		}
		if len(entry.Capabilities) == 0 && len(model.Capabilities) > 0 {
			entry.Capabilities = model.Capabilities
		}
		entry.Slug = deployment
		entry.ExternalID = deployment
		entry.DisplayName = strings.TrimSpace(model.DisplayName)
		if entry.DisplayName == "" {
			entry.DisplayName = deployment
		}
		out = append(out, entry)
	}
	return out
}

func (f *liveAvailabilityFilter) DeploymentListed(
	ctx context.Context,
	gatewayID, registryID, providerCode, deployment string,
) (bool, bool) {
	if f == nil {
		return false, false
	}
	gw, err := ids.Parse[ids.GatewayKind](strings.TrimSpace(gatewayID))
	if err != nil || gw.IsNil() {
		return false, false
	}
	regID, err := ids.Parse[ids.RegistryKind](strings.TrimSpace(registryID))
	if err != nil || regID.IsNil() {
		return false, false
	}
	providerCode = strings.ToLower(strings.TrimSpace(providerCode))
	deployment = strings.TrimSpace(deployment)
	if providerCode == "" || deployment == "" {
		return false, false
	}
	live, err := f.registryModels(ctx, ServerlessFilterInput{
		ProviderCode: providerCode,
		GatewayID:    gw,
		RegistryID:   regID,
	})
	if err != nil {
		return false, false
	}
	for _, model := range servingModels(live) {
		if strings.TrimSpace(model.ID) == deployment {
			return true, true
		}
	}
	return false, true
}

func (f *liveAvailabilityFilter) liveModels(
	ctx context.Context,
	providerCode string,
	auth *registrydomain.TargetAuth,
	options map[string]any,
) ([]LiveModel, error) {
	key := liveModelsCacheKey(providerCode, auth, options)
	f.mu.RLock()
	cached, ok := f.cache[key]
	f.mu.RUnlock()
	if ok && time.Now().Before(cached.expires) {
		return cached.models, nil
	}
	result := f.flight.DoChan(key, func() (any, error) {
		f.mu.RLock()
		cached, ok := f.cache[key]
		f.mu.RUnlock()
		if ok && time.Now().Before(cached.expires) {
			return cached.models, nil
		}
		listCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), liveModelsTimeout)
		defer cancel()
		models, err := f.source.List(listCtx, providerCode, auth, options)
		if err != nil {
			return nil, err
		}
		f.mu.Lock()
		f.cache[key] = cachedLiveModels{models: models, expires: time.Now().Add(liveModelsTTL(models))}
		f.mu.Unlock()
		return models, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case completed := <-result:
		if completed.Err != nil {
			return nil, completed.Err
		}
		return completed.Val.([]LiveModel), nil
	}
}

func liveModelsTTL(models []LiveModel) time.Duration {
	if len(models) == 0 {
		return liveModelsTransientTTL
	}
	for _, model := range models {
		if model.Pending {
			return liveModelsTransientTTL
		}
	}
	return liveModelsCacheTTL
}

func (f *liveAvailabilityFilter) debugSkip(in ServerlessFilterInput, reason string, err error) {
	attrs := []any{
		slog.String("provider", in.ProviderCode),
		slog.String("registry_id", in.RegistryID.String()),
		slog.String("reason", reason),
	}
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	f.logger.Debug("live availability filter skipped", attrs...)
}

func liveModelsCacheKey(providerCode string, auth *registrydomain.TargetAuth, options map[string]any) string {
	digest := sha256.New()
	digest.Write([]byte(providerCode))
	digest.Write([]byte{0})
	if raw, err := json.Marshal(auth); err == nil {
		digest.Write(raw)
	}
	digest.Write([]byte{0})
	if raw, err := json.Marshal(options); err == nil {
		digest.Write(raw)
	}
	return providerCode + "|" + hex.EncodeToString(digest.Sum(nil)[:16])
}
