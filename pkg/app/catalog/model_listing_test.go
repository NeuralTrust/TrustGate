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
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type listingRepo struct {
	*fakeRepo
	byProvider map[string][]domain.Model
	err        error
	mu         sync.Mutex
	calls      map[string]int
}

func newListingRepo(byProvider map[string][]domain.Model) *listingRepo {
	return &listingRepo{
		fakeRepo:   newFakeRepo(),
		byProvider: byProvider,
		calls:      make(map[string]int),
	}
}

func (r *listingRepo) ListModelsByProviderCode(_ context.Context, providerCode string) ([]domain.Model, error) {
	r.mu.Lock()
	r.calls[providerCode]++
	r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return r.byProvider[providerCode], nil
}

func (r *listingRepo) callsFor(providerCode string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[providerCode]
}

func newModelListing(repo domain.Repository) ModelListing {
	mgr := cache.NewTTLMapManager(cache.CatalogListingCacheTTL)
	mgr.CreateTTLMap(cache.CatalogListingTTLName, cache.CatalogListingCacheTTL)
	return NewModelListing(repo, mgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func enabledModel(slug string) domain.Model {
	return domain.Model{Slug: slug, Enabled: true}
}

func TestModelListing_Lists(t *testing.T) {
	t.Parallel()

	catalogModels := map[string][]domain.Model{
		providers.ProviderOpenAI: {enabledModel("gpt-4.1"), enabledModel("gpt-4o-mini")},
		providers.ProviderVertex: {enabledModel("gemini-3-flash-preview")},
		providers.ProviderBedrock: {
			enabledModel("anthropic.claude-sonnet-4"),
			enabledModel("anthropic.claude-opus-4-2026-05-01"),
		},
		providers.ProviderAzure:            {enabledModel("gpt-4.1")},
		providers.ProviderOpenAICompatible: {},
		providers.ProviderWatsonx:          {enabledModel("ibm/granite-4-h-small")},
		providers.ProviderSageMaker:        {enabledModel("example-model")},
	}

	for _, tc := range []struct {
		name     string
		provider string
		model    string
		want     Verdict
	}{
		{"listed model", providers.ProviderOpenAI, "gpt-4.1", VerdictListed},
		{"model of another provider", providers.ProviderOpenAI, "gemini-3-flash-preview", VerdictAbsent},
		{"listed on its own provider", providers.ProviderVertex, "gemini-3-flash-preview", VerdictListed},
		{"cross-region inference profile", providers.ProviderBedrock, "eu.anthropic.claude-sonnet-4", VerdictListed},
		{"dated deployment suffix", providers.ProviderBedrock, "anthropic.claude-opus-4-2026-05-01", VerdictListed},
		{"unlisted model on a listed provider", providers.ProviderBedrock, "gpt-4.1", VerdictAbsent},
		{"provider with no listing", providers.ProviderCohere, "command-r", VerdictUnknown},
		{"azure deployment names are account specific", providers.ProviderAzure, "my-deployment", VerdictUnknown},
		{"openai compatible endpoints are opaque", providers.ProviderOpenAICompatible, "gpt-4.1", VerdictUnknown},
		{"watsonx models models.dev does not price", providers.ProviderWatsonx, "mistralai/mistral-medium-2505", VerdictUnknown},
		{"sagemaker serves whatever its endpoint hosts", providers.ProviderSageMaker, "org/other-model", VerdictUnknown},
		{"bedrock arn is an opaque reference", providers.ProviderBedrock, "arn:aws:bedrock:eu-west-1::foundation-model/x", VerdictUnknown},
		{"empty provider", "", "gpt-4.1", VerdictUnknown},
		{"empty model", providers.ProviderOpenAI, "", VerdictUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			subject := newModelListing(newListingRepo(catalogModels))
			assert.Equal(t, tc.want, subject.Lists(context.Background(), tc.provider, tc.model))
		})
	}
}

func TestModelListing_Capabilities(t *testing.T) {
	t.Parallel()
	repo := newListingRepo(map[string][]domain.Model{
		providers.ProviderOpenAI: {
			{Slug: "gpt-4.1", Enabled: true, Capabilities: map[string]any{"chat": true}},
			{Slug: "text-embedding-3-small", Enabled: true, Capabilities: map[string]any{"embed": true}},
			{Slug: "gpt-image-1.5", Enabled: true, Capabilities: map[string]any{"image": true}},
			{Slug: "legacy-model", Enabled: true},
			{Slug: "retired-embed", Enabled: false, Capabilities: map[string]any{"embed": true}},
		},
		providers.ProviderAzure: {
			{Slug: "text-embedding-3-small", Enabled: true, Capabilities: map[string]any{"embed": true}},
		},
	})
	subject := newModelListing(repo)

	flags, known := subject.Capabilities(context.Background(), providers.ProviderOpenAI, "text-embedding-3-small")
	require.True(t, known)
	assert.Equal(t, true, flags["embed"])

	flags, known = subject.Capabilities(context.Background(), providers.ProviderOpenAI, "gpt-image-1.5")
	require.True(t, known)
	assert.Equal(t, true, flags["image"])

	flags, known = subject.Capabilities(context.Background(), providers.ProviderOpenAI, "gpt-4.1")
	require.True(t, known)
	assert.Equal(t, true, flags["chat"])

	_, known = subject.Capabilities(context.Background(), providers.ProviderOpenAI, "legacy-model")
	assert.False(t, known, "a catalog row with no flags is unknown and must pass through")

	_, known = subject.Capabilities(context.Background(), providers.ProviderOpenAI, "retired-embed")
	assert.False(t, known)

	_, known = subject.Capabilities(context.Background(), providers.ProviderOpenAI, "not-in-catalog")
	assert.False(t, known)

	flags, known = subject.Capabilities(context.Background(), providers.ProviderAzure, "text-embedding-3-small")
	require.True(t, known)
	assert.Equal(t, true, flags["embed"])

	_, known = subject.Capabilities(context.Background(), providers.ProviderAzure, "my-deployment")
	assert.False(t, known, "an account-specific deployment name stays unknown")

	_, known = subject.Capabilities(context.Background(), providers.ProviderBedrock, "arn:aws:bedrock:eu-west-1::foundation-model/x")
	assert.False(t, known)
}

func TestModelListing_DisabledModelsAreNotListed(t *testing.T) {
	t.Parallel()
	repo := newListingRepo(map[string][]domain.Model{
		providers.ProviderOpenAI: {enabledModel("gpt-4.1"), {Slug: "gpt-3.5-turbo", Enabled: false}},
	})
	subject := newModelListing(repo)

	assert.Equal(t, VerdictAbsent, subject.Lists(context.Background(), providers.ProviderOpenAI, "gpt-3.5-turbo"))
}

func TestModelListing_RepositoryErrorIsUnknown(t *testing.T) {
	t.Parallel()
	repo := newListingRepo(nil)
	repo.err = errors.New("snapshot not loaded")
	subject := newModelListing(repo)

	assert.Equal(t, VerdictUnknown, subject.Lists(context.Background(), providers.ProviderOpenAI, "gpt-4.1"),
		"a catalog that cannot answer must never be read as a verified absence")
}

func TestModelListing_OpenAICompatibleDoesNotInheritOpenAICatalog(t *testing.T) {
	t.Parallel()
	repo := newListingRepo(map[string][]domain.Model{
		providers.ProviderOpenAI: {enabledModel("gpt-4.1")},
	})
	subject := newModelListing(repo)

	assert.Equal(t, VerdictUnknown,
		subject.Lists(context.Background(), providers.ProviderOpenAICompatible, "my-private-finetune"),
		"a self-hosted endpoint serves models OpenAI's catalog knows nothing about")
}

func TestModelListing_CachesTheProviderListing(t *testing.T) {
	t.Parallel()
	repo := newListingRepo(map[string][]domain.Model{
		providers.ProviderOpenAI: {enabledModel("gpt-4.1")},
	})
	subject := newModelListing(repo)

	require.Equal(t, VerdictListed, subject.Lists(context.Background(), providers.ProviderOpenAI, "gpt-4.1"))
	require.Equal(t, VerdictAbsent, subject.Lists(context.Background(), providers.ProviderOpenAI, "gpt-4o"))

	assert.Equal(t, 1, repo.callsFor(providers.ProviderOpenAI),
		"the listing is read once per provider and served from memory afterwards")
}

func TestModelListing_ConcurrentCallersShareOneLookup(t *testing.T) {
	t.Parallel()
	repo := newListingRepo(map[string][]domain.Model{
		providers.ProviderVertex: {enabledModel("gemini-3-flash-preview")},
	})
	subject := newModelListing(repo)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.Equal(t, VerdictListed,
				subject.Lists(context.Background(), providers.ProviderVertex, "gemini-3-flash-preview"))
		}()
	}
	wg.Wait()

	assert.Equal(t, 1, repo.callsFor(providers.ProviderVertex))
}

func TestModelListing_InvalidateCacheRereadsTheListing(t *testing.T) {
	t.Parallel()
	repo := newListingRepo(map[string][]domain.Model{
		providers.ProviderOpenAI: {enabledModel("gpt-4.1")},
	})
	subject := newModelListing(repo)

	require.Equal(t, VerdictAbsent, subject.Lists(context.Background(), providers.ProviderOpenAI, "gpt-5"))
	repo.byProvider[providers.ProviderOpenAI] = append(repo.byProvider[providers.ProviderOpenAI], enabledModel("gpt-5"))

	require.Equal(t, VerdictAbsent, subject.Lists(context.Background(), providers.ProviderOpenAI, "gpt-5"))
	subject.InvalidateCache()

	assert.Equal(t, VerdictListed, subject.Lists(context.Background(), providers.ProviderOpenAI, "gpt-5"),
		"a catalog sync must be visible to routing without waiting out the cache TTL")
}
