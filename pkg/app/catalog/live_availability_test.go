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

package catalog_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	regmocks "github.com/NeuralTrust/TrustGate/pkg/app/registry/mocks"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type stubLiveModelSource struct {
	models      []appcatalog.LiveModel
	err         error
	unsupported bool
	calls       int
}

func (s *stubLiveModelSource) Supports(string) bool { return !s.unsupported }

func (s *stubLiveModelSource) Authoritative(providerCode string) bool {
	return providerCode == providers.ProviderAzure || providerCode == providers.ProviderWatsonx
}

func (s *stubLiveModelSource) List(context.Context, string, *registrydomain.TargetAuth, map[string]any) ([]appcatalog.LiveModel, error) {
	s.calls++
	return s.models, s.err
}

func openaiRegistry(auth *registrydomain.TargetAuth) *registrydomain.Registry {
	return &registrydomain.Registry{
		ID: ids.New[ids.RegistryKind](),
		LLMTarget: &registrydomain.LLMTarget{
			Provider: providers.ProviderOpenAI,
			Auth:     auth,
		},
	}
}

func azureRegistry(auth *registrydomain.TargetAuth) *registrydomain.Registry {
	return &registrydomain.Registry{
		ID: ids.New[ids.RegistryKind](),
		LLMTarget: &registrydomain.LLMTarget{
			Provider: providers.ProviderAzure,
			Auth:     auth,
		},
	}
}

func apiKeyAuth(key string) *registrydomain.TargetAuth {
	return &registrydomain.TargetAuth{
		Type:   registrydomain.AuthTypeAPIKey,
		APIKey: &registrydomain.APIKeyAuth{APIKey: key},
	}
}

func liveIDs(ids ...string) []appcatalog.LiveModel {
	out := make([]appcatalog.LiveModel, 0, len(ids))
	for _, id := range ids {
		out = append(out, appcatalog.LiveModel{ID: id})
	}
	return out
}

func TestLiveAvailabilityFilter_NarrowsToLiveModels(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: liveIDs("GPT-5.6", "gpt-4o-mini")}

	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(openaiRegistry(apiKeyAuth("sk-restricted")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAI,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models: []catalogdomain.Model{
			{Slug: "gpt-5.6"},
			{Slug: "gpt-4o-mini"},
			{Slug: "o4", ExternalID: "o4-preview"},
		},
	})
	require.NoError(t, err)

	// Case-insensitive match on slug; the model the key cannot use is dropped.
	assert.Equal(t, []string{"gpt-5.6", "gpt-4o-mini"}, slugsOf(got))
}

func TestLiveAvailabilityFilter_MatchesExternalID(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: liveIDs("o4-preview")}

	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(openaiRegistry(apiKeyAuth("sk-restricted")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAI,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models: []catalogdomain.Model{
			{Slug: "o4", ExternalID: "o4-preview"},
			{Slug: "gpt-4o"},
		},
	})
	require.NoError(t, err)

	assert.Equal(t, []string{"o4"}, slugsOf(got))
}

func TestLiveAvailabilityFilter_FallsBackWhenListingFails(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{err: errors.New("provider down")}

	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(openaiRegistry(apiKeyAuth("sk-any")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	models := catalogModels("gpt-5.6", "gpt-4o")
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAI,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models:       models,
	})
	require.NoError(t, err)

	assert.Equal(t, slugsOf(models), slugsOf(got))
}

func TestLiveAvailabilityFilter_FallsBackOnEmptyIntersection(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: liveIDs("ft:gpt-4o:custom")}

	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(openaiRegistry(apiKeyAuth("sk-any")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	models := catalogModels("gpt-5.6", "gpt-4o")
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAI,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models:       models,
	})
	require.NoError(t, err)

	// A naming mismatch must not empty the picker.
	assert.Equal(t, slugsOf(models), slugsOf(got))
}

func TestLiveAvailabilityFilter_AzureReturnsDeploymentNames(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: []appcatalog.LiveModel{
		{ID: "sonnet-prod", DisplayName: "sonnet-prod", ProviderModel: "claude-sonnet-4-6"},
		{ID: "codex-prod", DisplayName: "codex-prod", ProviderModel: "gpt-5-codex"},
	}}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models: []catalogdomain.Model{
			{Slug: "claude-sonnet-4-6", DisplayName: "Claude Sonnet", InputPrice: "3", Enabled: true},
			{Slug: "gpt-5-codex", DisplayName: "Codex", InputPrice: "2", Enabled: true},
		},
	})
	require.NoError(t, err)

	require.Len(t, got, 2)
	assert.Equal(t, "sonnet-prod", got[0].Slug)
	assert.Equal(t, "sonnet-prod", got[0].ExternalID)
	assert.Equal(t, "sonnet-prod", got[0].DisplayName)
	assert.Equal(t, "3", got[0].InputPrice)
	assert.Equal(t, "codex-prod", got[1].Slug)
	assert.Equal(t, "2", got[1].InputPrice)
}

func TestLiveAvailabilityFilter_WatsonxListsTheRegionWithCatalogPrices(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: []appcatalog.LiveModel{
		{ID: "ibm/granite-4-h-small", DisplayName: "granite-4-h-small", ProviderModel: "ibm/granite-4-h-small", Capabilities: map[string]any{"chat": true}},
		{ID: "mistralai/mistral-medium-2505", DisplayName: "mistral-medium-2505", ProviderModel: "mistralai/mistral-medium-2505", Capabilities: map[string]any{"chat": true}},
		{ID: "intfloat/multilingual-e5-large", DisplayName: "multilingual-e5-large", ProviderModel: "intfloat/multilingual-e5-large", Capabilities: map[string]any{"embed": true}},
	}}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(&registrydomain.Registry{
			ID: registryID,
			LLMTarget: &registrydomain.LLMTarget{
				Provider:        providers.ProviderWatsonx,
				Auth:            apiKeyAuth("ibm-cloud-key"),
				ProviderOptions: map[string]any{"region": "eu-de", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13"},
			},
		}, nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderWatsonx,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models: []catalogdomain.Model{
			{Slug: "ibm/granite-4-h-small", ExternalID: "watsonx/ibm/granite-4-h-small", InputPrice: "0.0000000636", Capabilities: map[string]any{"chat": true, "tool_call": true}, Enabled: true},
			{Slug: "openai/gpt-oss-120b", ExternalID: "watsonx/openai/gpt-oss-120b", InputPrice: "0.000000159", Enabled: true},
		},
	})
	require.NoError(t, err)

	require.Len(t, got, 3, "the region's listing is the list, not the models.dev catalog")
	assert.Equal(t, "ibm/granite-4-h-small", got[0].Slug)
	assert.Equal(t, "0.0000000636", got[0].InputPrice, "a priced model keeps its models.dev price")
	assert.Equal(t, map[string]any{"chat": true, "tool_call": true}, got[0].Capabilities, "a catalog row keeps its own flags")
	assert.Equal(t, "mistralai/mistral-medium-2505", got[1].Slug)
	assert.Empty(t, got[1].InputPrice, "a model models.dev does not price is listed without a price")
	assert.Equal(t, "intfloat/multilingual-e5-large", got[2].Slug)
	assert.Equal(t, map[string]any{"embed": true}, got[2].Capabilities, "a model the catalog lacks takes the flags the provider listed")
}

func TestLiveAvailabilityFilter_AzureFailsInsteadOfListingTheCatalog(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{err: errors.New(`404 {"error":{"code":"404","message":"Resource not found"}}`)}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models:       catalogModels("gpt-5.6-terra", "gpt-4o"),
	})

	require.ErrorIs(t, err, commonerrors.ErrUpstreamUnavailable)
	assert.NotContains(t, err.Error(), "Resource not found", "the upstream body stays in the log")
	assert.Empty(t, got, "a catalog name is not a deployment and would answer DeploymentNotFound")
}

func TestLiveAvailabilityFilter_AzureWithoutCredentialsIsAConfigError(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: liveIDs("never-asked")}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(nil), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	_, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models:       catalogModels("gpt-4o"),
	})

	require.ErrorIs(t, err, commonerrors.ErrInvalidConfig)
	assert.Zero(t, source.calls)
}

func TestLiveAvailabilityFilter_AzureListsDeploymentsWithoutCatalogRows(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: []appcatalog.LiveModel{
		{ID: "gpt-6-luna", DisplayName: "gpt-6-luna", ProviderModel: "gpt-6-luna"},
	}}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
	})

	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "gpt-6-luna", got[0].Slug)
	assert.True(t, got[0].Enabled)
}

func TestLiveAvailabilityFilter_AzureRejectedCredentialsAreAConfigError(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{err: fmt.Errorf("%w: provider returned status 401", appcatalog.ErrLiveListingMisconfigured)}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("rotated-key")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	_, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
	})

	require.ErrorIs(t, err, commonerrors.ErrInvalidConfig)
	assert.NotErrorIs(t, err, commonerrors.ErrUpstreamUnavailable)
}

func TestLiveAvailabilityFilter_AzureWithoutAListerIsNotBlamedOnTheProvider(t *testing.T) {
	t.Parallel()

	filter := appcatalog.NewLiveAvailabilityFilter(regmocks.NewFinder(t), &stubLiveModelSource{unsupported: true}, discardLogger())
	_, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    ids.New[ids.GatewayKind](),
		RegistryID:   ids.New[ids.RegistryKind](),
	})

	require.Error(t, err)
	assert.NotErrorIs(t, err, commonerrors.ErrUpstreamUnavailable)
	assert.NotErrorIs(t, err, commonerrors.ErrInvalidConfig)
}

func TestLiveAvailabilityFilter_AzureLeavesOutPendingDeployments(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: []appcatalog.LiveModel{
		{ID: "gpt-6-luna", ProviderModel: "gpt-6-luna"},
		{ID: "gpt-6-sol", ProviderModel: "gpt-6-sol", Pending: true},
	}}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"gpt-6-luna"}, slugsOf(got))
}

func TestLiveAvailabilityFilter_AzureWithNoDeploymentsListsNothing(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, &stubLiveModelSource{}, discardLogger())
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models:       catalogModels("gpt-4o"),
	})

	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestLiveAvailabilityFilter_LeavesBedrockToServerlessFilter(t *testing.T) {
	t.Parallel()
	filter := appcatalog.NewLiveAvailabilityFilter(
		regmocks.NewFinder(t),
		&stubLiveModelSource{},
		discardLogger(),
	)
	models := catalogModels("amazon.nova-pro-v1:0")
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderBedrock,
		GatewayID:    ids.New[ids.GatewayKind](),
		RegistryID:   ids.New[ids.RegistryKind](),
		Models:       models,
	})
	require.NoError(t, err)
	assert.Equal(t, slugsOf(models), slugsOf(got))
}

func TestLiveAvailabilityFilter_SkipsProvidersWithoutLister(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	source := &stubLiveModelSource{unsupported: true, err: errors.New("unsupported")}

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	models := catalogModels("gemini-2.5-pro")
	got, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: "vertex",
		GatewayID:    ids.New[ids.GatewayKind](),
		RegistryID:   ids.New[ids.RegistryKind](),
		Models:       models,
	})
	require.NoError(t, err)
	assert.Equal(t, slugsOf(models), slugsOf(got))
}

func TestLiveAvailabilityFilter_CachesLiveListingPerCredentials(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: liveIDs("gpt-5.6")}
	registry := openaiRegistry(apiKeyAuth("sk-stable"))

	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).Return(registry, nil).Twice()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	in := appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAI,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models:       catalogModels("gpt-5.6", "gpt-4o"),
	}

	first, err := filter.Filter(context.Background(), in)
	require.NoError(t, err)
	second, err := filter.Filter(context.Background(), in)
	require.NoError(t, err)

	assert.Equal(t, []string{"gpt-5.6"}, slugsOf(first))
	assert.Equal(t, []string{"gpt-5.6"}, slugsOf(second))
	assert.Equal(t, 1, source.calls, "second render must reuse the cached provider listing")
}

func compatibleRegistry(auth *registrydomain.TargetAuth) *registrydomain.Registry {
	return &registrydomain.Registry{
		ID: ids.New[ids.RegistryKind](),
		LLMTarget: &registrydomain.LLMTarget{
			Provider: providers.ProviderOpenAICompatible,
			Auth:     auth,
		},
	}
}

// A self-hosted endpoint has no catalog rows by design, so narrowing had
// nothing to narrow and the picker was handed an empty list for a registry
// whose connection test had just listed its models (RUN-1552).
func TestLiveCatalog_ListsARegistryTheCatalogDoesNotCarry(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{
		models: []appcatalog.LiveModel{
			{ID: "my-private-finetune", DisplayName: "My private finetune"},
			{ID: "llama-3.1-70b"},
		},
	}

	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(compatibleRegistry(apiKeyAuth("sk-local")), nil).Once()

	_, lister, _ := appcatalog.NewLiveCatalog(finder, source, discardLogger())
	got := lister.List(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAICompatible,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
	})

	assert.Len(t, got, 2)
	assert.Equal(t, "my-private-finetune", got[0].Slug)
	assert.Equal(t, "my-private-finetune", got[0].ExternalID)
	assert.Equal(t, "My private finetune", got[0].DisplayName)
	assert.True(t, got[0].Enabled)
	// A model with no name of its own is still selectable under its id.
	assert.Equal(t, "llama-3.1-70b", got[1].DisplayName)
}

func TestLiveCatalog_NeverWidensACatalogThatAnswered(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	source := &stubLiveModelSource{models: liveIDs("gpt-4o-mini", "gpt-5.6")}

	_, lister, _ := appcatalog.NewLiveCatalog(finder, source, discardLogger())
	got := lister.List(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAI,
		GatewayID:    ids.New[ids.GatewayKind](),
		RegistryID:   ids.New[ids.RegistryKind](),
		Models:       []catalogdomain.Model{{Slug: "gpt-4o-mini"}},
	})

	assert.Nil(t, got, "narrowing owns a catalog that has rows; listing only answers when it has none")
	assert.Zero(t, source.calls, "the provider must not be called to answer a question the catalog answered")
}

func TestLiveCatalog_StaysSilentWithoutARegistryToAsk(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	source := &stubLiveModelSource{models: liveIDs("whatever")}

	_, lister, _ := appcatalog.NewLiveCatalog(finder, source, discardLogger())

	assert.Nil(t, lister.List(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAICompatible,
	}), "an unscoped listing has no credentials to list against")
}

func TestLiveCatalog_LeavesBedrockAlone(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	source := &stubLiveModelSource{models: liveIDs("anthropic.claude")}

	_, lister, _ := appcatalog.NewLiveCatalog(finder, source, discardLogger())
	got := lister.List(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderBedrock,
		GatewayID:    ids.New[ids.GatewayKind](),
		RegistryID:   ids.New[ids.RegistryKind](),
	})

	assert.Nil(t, got, "Bedrock is listed through the AWS control plane, not this path")
	assert.Zero(t, source.calls)
}

func TestLiveCatalog_ReportsNothingWhenTheProviderCannotBeAsked(t *testing.T) {
	t.Parallel()
	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{err: errors.New("connection refused")}

	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(compatibleRegistry(apiKeyAuth("sk-local")), nil).Once()

	_, lister, _ := appcatalog.NewLiveCatalog(finder, source, discardLogger())
	got := lister.List(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderOpenAICompatible,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
	})

	assert.Nil(t, got, "an unreachable endpoint leaves the empty catalog as it was")
}

func TestLiveAvailabilityFilter_UnresolvedSecretNeverReachesTheProvider(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: liveIDs("never-asked")}
	reg := azureRegistry(apiKeyAuth(""))
	reg.MarkCredentialUnavailable()
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).Return(reg, nil).Once()

	filter := appcatalog.NewLiveAvailabilityFilter(finder, source, discardLogger())
	_, err := filter.Filter(context.Background(), appcatalog.ServerlessFilterInput{
		ProviderCode: providers.ProviderAzure,
		GatewayID:    gatewayID,
		RegistryID:   registryID,
		Models:       catalogModels("gpt-4o"),
	})

	require.ErrorIs(t, err, registrydomain.ErrSecretUnavailable)
	assert.Zero(t, source.calls, "a blank credential must never be sent to the provider")
}

func TestLiveDeploymentLookup_AzureMatchesDeploymentNameVerbatim(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: []appcatalog.LiveModel{
		{ID: "gpt-5.4-mini-std", ProviderModel: "gpt-4o-mini"},
		{ID: "gpt-4o-mini-prod", ProviderModel: "gpt-4o-mini"},
	}}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Times(2)

	_, _, lookup := appcatalog.NewLiveCatalog(finder, source, discardLogger())

	listed, known := lookup.DeploymentListed(context.Background(), gatewayID.String(), registryID.String(), providers.ProviderAzure, "gpt-4o-mini-prod")
	assert.True(t, known)
	assert.True(t, listed)

	listed, known = lookup.DeploymentListed(context.Background(), gatewayID.String(), registryID.String(), providers.ProviderAzure, "gpt-4o-mini")
	assert.True(t, known)
	assert.False(t, listed, "a model family name is not a deployment name")
}

func TestLiveDeploymentLookup_AzureReportsAbsentWhenListingOmitsTheTarget(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{models: liveIDs("gpt-5.4-mini-std")}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Once()

	_, _, lookup := appcatalog.NewLiveCatalog(finder, source, discardLogger())
	listed, known := lookup.DeploymentListed(context.Background(), gatewayID.String(), registryID.String(), providers.ProviderAzure, "gpt-4o-mini")
	assert.True(t, known)
	assert.False(t, listed)
}

func TestLiveDeploymentLookup_UnknownWhenListingFails(t *testing.T) {
	t.Parallel()

	finder := regmocks.NewFinder(t)
	gatewayID := ids.New[ids.GatewayKind]()
	registryID := ids.New[ids.RegistryKind]()
	source := &stubLiveModelSource{err: errors.New("provider unavailable")}
	finder.EXPECT().FindByID(mock.Anything, gatewayID, registryID).
		Return(azureRegistry(apiKeyAuth("azure-key")), nil).Once()

	_, _, lookup := appcatalog.NewLiveCatalog(finder, source, discardLogger())
	listed, known := lookup.DeploymentListed(context.Background(), gatewayID.String(), registryID.String(), providers.ProviderAzure, "gpt-4o-mini")
	assert.False(t, known)
	assert.False(t, listed)
}

func TestLiveDeploymentLookup_UnknownWithoutRegistryID(t *testing.T) {
	t.Parallel()

	_, _, lookup := appcatalog.NewLiveCatalog(regmocks.NewFinder(t), &stubLiveModelSource{models: liveIDs("gpt-4o-mini")}, discardLogger())
	listed, known := lookup.DeploymentListed(context.Background(), ids.New[ids.GatewayKind]().String(), "", providers.ProviderAzure, "gpt-4o-mini")
	assert.False(t, known)
	assert.False(t, listed)
}
