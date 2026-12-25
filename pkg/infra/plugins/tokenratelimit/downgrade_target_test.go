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

package tokenratelimit

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/llmcost"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

type providerCatalog map[string][]string

func (c providerCatalog) Lists(_ context.Context, provider, model string) appcatalog.Verdict {
	models, known := c[provider]
	switch {
	case !known:
		return appcatalog.VerdictUnknown
	case slices.Contains(models, model):
		return appcatalog.VerdictListed
	default:
		return appcatalog.VerdictAbsent
	}
}

var qaCatalog = providerCatalog{
	"openai":  {"gpt-4o", "gpt-4o-mini"},
	"groq":    {"openai/gpt-oss-20b"},
	"mistral": {"mistral-small-latest", "mistral-embed"},
	"bedrock": {"amazon.nova-micro-v1:0"},
}

func newCatalogPlugin(t *testing.T, catalog llmcost.ModelCatalog) *Plugin {
	t.Helper()
	return newCatalogPluginWithLive(t, catalog, nil)
}

func newCatalogPluginWithLive(t *testing.T, catalog llmcost.ModelCatalog, live llmcost.LiveDeployments) *Plugin {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	opts := []Option{WithModelCatalog(catalog)}
	if live != nil {
		opts = append(opts, WithLiveDeployments(live))
	}
	return New(rdb, adapter.NewRegistry(), nil, opts...)
}

type stubLiveDeployments struct {
	deployments []string
	unavailable bool
}

func (s stubLiveDeployments) DeploymentListed(_ context.Context, _, _, _, deployment string) (bool, bool) {
	if s.unavailable {
		return false, false
	}
	return slices.Contains(s.deployments, deployment), true
}

func downgradeBudgetSettings() map[string]any {
	return map[string]any{
		"aggregate":            map[string]any{"max": 10, "time_window": "1m"},
		"behavior_on_exceeded": "downgrade_model",
		"downgrade_to":         "gpt-4o-mini",
	}
}

func exhaustBudget(t *testing.T, p *Plugin, settings map[string]any) {
	t.Helper()
	spent := &infracontext.RequestContext{Provider: "openai", SourceFormat: "openai", Body: []byte(`{"model":"gpt-4o"}`)}
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: usageResponseBody()}
	_, err := p.Execute(context.Background(), input(policy.StagePostResponse, settings, spent, resp))
	require.NoError(t, err)
}

func requireBudgetRefusal(t *testing.T, res *appplugins.Result, err error, req *infracontext.RequestContext, body string) {
	t.Helper()
	require.Error(t, err, "the downgrade cannot apply, so the exceeded budget refuses")
	assert.Nil(t, res)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, 429, pe.StatusCode)
	var parsed budgetErrorBody
	require.NoError(t, json.Unmarshal(pe.Body, &parsed))
	assert.Equal(t, tokenBudgetExceeded, parsed.Error.Type)
	assert.Equal(t, body, string(req.Body), "a refused downgrade leaves the body alone")
}

func TestPlugin_Budget_DowngradeRefusedForNonChatCalls(t *testing.T) {
	p := newTestPlugin(t)
	settings := downgradeBudgetSettings()
	exhaustBudget(t, p, settings)

	body := `{"model":"mistral-embed","input":"hi"}`
	req := &infracontext.RequestContext{
		Provider:        "mistral",
		SourceFormat:    "openai_embeddings",
		ProxyCapability: "embeddings",
		Body:            []byte(body),
	}
	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{}))
	requireBudgetRefusal(t, res, err, req, body)
}

func TestPlugin_Budget_DowngradeRefusedWhenTheProviderDoesNotListTheTarget(t *testing.T) {
	for provider, model := range map[string]string{
		"groq":    "openai/gpt-oss-20b",
		"mistral": "mistral-small-latest",
		"bedrock": "amazon.nova-micro-v1:0",
	} {
		t.Run(provider, func(t *testing.T) {
			p := newCatalogPlugin(t, qaCatalog)
			settings := downgradeBudgetSettings()
			exhaustBudget(t, p, settings)

			body := `{"model":"` + model + `","messages":[{"role":"user","content":"hi"}]}`
			req := &infracontext.RequestContext{Provider: provider, SourceFormat: "openai", ProxyCapability: "chat", Body: []byte(body)}
			res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{}))
			requireBudgetRefusal(t, res, err, req, body)
		})
	}
}

func TestPlugin_Budget_DowngradeAppliesWhenTheProviderMayServeTheTarget(t *testing.T) {
	for _, provider := range []string{"openai", "azure"} {
		t.Run(provider, func(t *testing.T) {
			p := newCatalogPlugin(t, qaCatalog)
			settings := downgradeBudgetSettings()
			exhaustBudget(t, p, settings)

			req := &infracontext.RequestContext{Provider: provider, SourceFormat: "openai", ProxyCapability: "chat", Body: []byte(`{"model":"gpt-4o"}`)}
			res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{}))
			require.NoError(t, err)
			require.NotNil(t, res)
			assert.Equal(t, []string{"gpt-4o→gpt-4o-mini"}, res.Headers[llmcost.DowngradeHeader])
			assert.Contains(t, string(res.RequestBody), `"model":"gpt-4o-mini"`)
		})
	}
}

func azureDowngradeRequest() *infracontext.RequestContext {
	return &infracontext.RequestContext{
		Provider:        "azure",
		SourceFormat:    "openai",
		ProxyCapability: "chat",
		GatewayID:       "gw",
		RegistryID:      "reg",
		Body:            []byte(`{"model":"gpt-5.4-mini-std"}`),
	}
}

func TestPlugin_Budget_AzureDowngradeAppliesWhenTheLiveListingNamesTheTarget(t *testing.T) {
	p := newCatalogPluginWithLive(t, qaCatalog, stubLiveDeployments{deployments: []string{"gpt-4o-mini"}})
	settings := downgradeBudgetSettings()
	exhaustBudget(t, p, settings)

	req := azureDowngradeRequest()
	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{}))
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, []string{"gpt-5.4-mini-std→gpt-4o-mini"}, res.Headers[llmcost.DowngradeHeader])
	assert.Contains(t, string(res.RequestBody), `"model":"gpt-4o-mini"`)
}

func TestPlugin_Budget_AzureDowngradeRefusedWhenTheLiveListingOmitsTheTarget(t *testing.T) {
	p := newCatalogPluginWithLive(t, qaCatalog, stubLiveDeployments{deployments: []string{"gpt-5.4-mini-std"}})
	settings := downgradeBudgetSettings()
	exhaustBudget(t, p, settings)

	req := azureDowngradeRequest()
	body := string(req.Body)
	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{}))
	requireBudgetRefusal(t, res, err, req, body)
}

func TestPlugin_Budget_AzureDowngradeAppliesWhenTheLiveListingIsUnavailable(t *testing.T) {
	p := newCatalogPluginWithLive(t, qaCatalog, stubLiveDeployments{unavailable: true})
	settings := downgradeBudgetSettings()
	exhaustBudget(t, p, settings)

	req := azureDowngradeRequest()
	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{}))
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, []string{"gpt-5.4-mini-std→gpt-4o-mini"}, res.Headers[llmcost.DowngradeHeader])
	assert.Contains(t, string(res.RequestBody), `"model":"gpt-4o-mini"`)
}

func TestPlugin_CostCap_DowngradeRefusedWhenTheProviderDoesNotListTheTarget(t *testing.T) {
	p := newCatalogPlugin(t, qaCatalog)
	settings := map[string]any{
		"pricing_table":  "custom",
		"custom_pricing": map[string]any{"mistral-small-latest": map[string]any{"input": 0.001, "output": 0.002}},
		"cost_cap": map[string]any{
			"enabled":                      true,
			"max_input_cost_per_1k_tokens": 0.0005,
			"behavior_on_violation":        "downgrade",
			"downgrade_to":                 "gpt-4o-mini",
		},
	}
	body := `{"model":"mistral-small-latest"}`
	req := &infracontext.RequestContext{Provider: "mistral", SourceFormat: "openai", Body: []byte(body)}

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, settings, req, &infracontext.ResponseContext{}))
	require.Error(t, err)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, 403, pe.StatusCode)
	assert.Equal(t, body, string(req.Body))
}

func azureCostCapDowngradeSettings() map[string]any {
	return map[string]any{
		"pricing_table":  "custom",
		"custom_pricing": map[string]any{"gpt-5.4-mini-std": map[string]any{"input": 0.001, "output": 0.002}},
		"cost_cap": map[string]any{
			"enabled":                      true,
			"max_input_cost_per_1k_tokens": 0.5,
			"behavior_on_violation":        "downgrade",
			"downgrade_to":                 "gpt-4o-mini",
		},
	}
}

func TestPlugin_CostCap_AzureDowngradeAppliesWhenTheLiveListingNamesTheTarget(t *testing.T) {
	p := newCatalogPluginWithLive(t, qaCatalog, stubLiveDeployments{deployments: []string{"gpt-4o-mini"}})
	req := azureDowngradeRequest()

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, azureCostCapDowngradeSettings(), req, &infracontext.ResponseContext{}))
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, []string{"gpt-5.4-mini-std→gpt-4o-mini"}, res.Headers[llmcost.DowngradeHeader])
	assert.Contains(t, string(res.RequestBody), `"model":"gpt-4o-mini"`)
}

func TestPlugin_CostCap_AzureDowngradeRefusedWhenTheLiveListingOmitsTheTarget(t *testing.T) {
	p := newCatalogPluginWithLive(t, qaCatalog, stubLiveDeployments{deployments: []string{"gpt-5.4-mini-std"}})
	req := azureDowngradeRequest()
	body := string(req.Body)

	_, err := p.Execute(context.Background(), input(policy.StagePreRequest, azureCostCapDowngradeSettings(), req, &infracontext.ResponseContext{}))
	require.Error(t, err)
	pe, ok := appplugins.AsPluginError(err)
	require.True(t, ok)
	assert.Equal(t, 403, pe.StatusCode)
	assert.Equal(t, body, string(req.Body))
}

func TestPlugin_CostCap_AzureDowngradeAppliesWhenTheLiveListingIsUnavailable(t *testing.T) {
	p := newCatalogPluginWithLive(t, qaCatalog, stubLiveDeployments{unavailable: true})
	req := azureDowngradeRequest()

	res, err := p.Execute(context.Background(), input(policy.StagePreRequest, azureCostCapDowngradeSettings(), req, &infracontext.ResponseContext{}))
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, []string{"gpt-5.4-mini-std→gpt-4o-mini"}, res.Headers[llmcost.DowngradeHeader])
	assert.Contains(t, string(res.RequestBody), `"model":"gpt-4o-mini"`)
}
