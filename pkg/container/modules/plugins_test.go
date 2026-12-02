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
	"io"
	"log/slog"
	"testing"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/alinia"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/openaimoderation"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestPluginRegistry(t *testing.T) appplugins.Registry {
	t.Helper()
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(nil)

	reg, err := newPluginRegistry(pluginParams{
		Cache:    cacheClient,
		Adapters: adapter.NewRegistry(),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Cfg:      &config.Config{},
	})
	require.NoError(t, err)
	return reg
}

func TestNewPluginRegistry_SupportedProtocolsMatrix(t *testing.T) {
	reg := newTestPluginRegistry(t)
	want := map[string][]appplugins.Protocol{
		"request_size_limiter":  {appplugins.ProtocolLLM, appplugins.ProtocolMCP, appplugins.ProtocolA2A},
		"rate_limiter":          {appplugins.ProtocolLLM, appplugins.ProtocolMCP, appplugins.ProtocolA2A},
		"trustguard":            {appplugins.ProtocolLLM, appplugins.ProtocolMCP, appplugins.ProtocolA2A},
		"trustguard_v2":         {appplugins.ProtocolLLM, appplugins.ProtocolMCP, appplugins.ProtocolA2A},
		"per_tool_rate_limiter": {appplugins.ProtocolLLM, appplugins.ProtocolMCP},
		"token_rate_limiter":    {appplugins.ProtocolLLM},
		"model_allowlist":       {appplugins.ProtocolLLM},
		"prompt_template":       {appplugins.ProtocolLLM},
		"tool_injection":        {appplugins.ProtocolLLM},
		"tool_allowlist":        {appplugins.ProtocolLLM, appplugins.ProtocolMCP},
		"openai_moderation":     {appplugins.ProtocolLLM},
		"bedrock_guardrail":     {appplugins.ProtocolLLM},
		"azure_content_safety":  {appplugins.ProtocolLLM},
		"alinia":                {appplugins.ProtocolLLM},
		"semantic_cache":        {appplugins.ProtocolLLM},
	}
	for slug, protocols := range want {
		p, ok := reg.Get(slug)
		require.Truef(t, ok, "plugin %q not registered", slug)
		assert.ElementsMatchf(t, protocols, p.SupportedProtocols(), "slug %q protocol set", slug)
	}
}

func TestNewPluginRegistry_RegistersOpenAIModeration(t *testing.T) {
	reg := newTestPluginRegistry(t)

	plugin, ok := reg.Get(openaimoderation.PluginName)
	require.Truef(t, ok, "plugin %q is not registered", openaimoderation.PluginName)
	assert.Equal(t, openaimoderation.PluginName, plugin.Name())
	assert.Contains(t, reg.Names(), openaimoderation.PluginName)
}

func TestNewPluginRegistry_OpenAIModerationCatalogMetadata(t *testing.T) {
	reg := newTestPluginRegistry(t)

	catalog := appplugins.NewCatalogService(reg).Catalog()

	var entry appplugins.CatalogEntry
	groupType := ""
	found := false
	for _, group := range catalog.Groups {
		for _, item := range group.Items {
			if item.Slug == openaimoderation.PluginName {
				entry = item
				groupType = group.Type
				found = true
			}
		}
	}

	require.Truef(t, found, "catalog has no entry for %q", openaimoderation.PluginName)
	assert.Equal(t, "Guardrails", groupType)
	assert.NotEmpty(t, entry.Name)
	assert.NotEmpty(t, entry.Description)
	assert.NotEmpty(t, entry.SettingsSchema.Fields)
	assert.NotEmpty(t, entry.SupportedStages)
	assert.NotEmpty(t, entry.SupportedModes)

	keys := make([]string, 0, len(entry.SettingsSchema.Fields))
	for _, f := range entry.SettingsSchema.Fields {
		keys = append(keys, f.Key)
	}
	assert.ElementsMatch(t, []string{"api_key", "model", "stages", "categories", "thresholds", "block_on_flagged", "action"}, keys)
}

// TestNewPluginRegistry_ContentReaderSet pins which plugins the planner
// sequences after same-priority rewriters (RUN-1693). Opting a plugin in
// changes where it runs relative to rewriters, so it must be a conscious edit
// here as well as in the plugin.
func TestNewPluginRegistry_ContentReaderSet(t *testing.T) {
	reg := newTestPluginRegistry(t)
	var got []string
	for _, name := range reg.Names() {
		p, ok := reg.Get(name)
		require.True(t, ok)
		if appplugins.IsContentReader(p) {
			got = append(got, name)
		}
	}
	assert.ElementsMatch(t, []string{"alinia", "azure_content_safety", "openai_moderation", "semantic_cache"}, got)
}

// TestNewPluginRegistry_LocalRewriterSet pins which rewriters the planner runs
// ahead of the same-priority rewriters that send content to a third party
// (RUN-1745). A plugin listed here must never send the body it rewrites off the
// box: opting in a remote guard would hand it the text a local mask hides.
func TestNewPluginRegistry_LocalRewriterSet(t *testing.T) {
	reg := newTestPluginRegistry(t)
	var got []string
	for _, name := range reg.Names() {
		p, ok := reg.Get(name)
		require.True(t, ok)
		if appplugins.RewritesLocally(p) {
			got = append(got, name)
		}
	}
	assert.ElementsMatch(t, []string{
		"model_allowlist",
		"per_tool_rate_limiter",
		"prompt_compression",
		"prompt_template",
		"regex_replace",
		"token_rate_limiter",
		"tool_allowlist",
		"tool_injection",
	}, got)
}

// TestNewPluginRegistry_NativeBedrockBehaviours pins what each plugin does on a
// native Amazon Bedrock Runtime call. Every plugin not listed runs and is refused
// if it changes the bytes of the call, so adding a plugin that masks or that
// transforms the request must be a conscious edit here as well as in the plugin.
func TestNewPluginRegistry_NativeBedrockBehaviours(t *testing.T) {
	reg := newTestPluginRegistry(t)
	want := map[string]appplugins.BedrockNativeBehavior{
		"prompt_template":    appplugins.BedrockNativeSkips,
		"tool_injection":     appplugins.BedrockNativeSkips,
		"prompt_compression": appplugins.BedrockNativeSkips,
		"semantic_cache":     appplugins.BedrockNativeSkips,
		"regex_replace":      appplugins.BedrockNativeMasks,
		"trustguard":         appplugins.BedrockNativeMasks,
		"trustguard_v2":      appplugins.BedrockNativeMasks,
		"bedrock_guardrail":  appplugins.BedrockNativeMasks,
		"google_model_armor": appplugins.BedrockNativeMasks,
	}
	got := map[string]appplugins.BedrockNativeBehavior{}
	for _, name := range reg.Names() {
		p, ok := reg.Get(name)
		require.True(t, ok)
		if behavior := appplugins.BedrockNativeOf(p); behavior != appplugins.BedrockNativeRuns {
			got[name] = behavior
		}
	}
	assert.Equal(t, want, got)

	catalog := appplugins.NewCatalogService(reg).Catalog()
	for _, group := range catalog.Groups {
		for _, item := range group.Items {
			for _, f := range item.SettingsSchema.Fields {
				assert.NotEqual(t, "on_mask_failure", f.Key, "%s: a mask that cannot be applied always blocks in a mode that blocks", item.Slug)
			}
		}
	}
}

// TestNewPluginRegistry_RetiredSettingsSet pins which plugins refuse to store
// which keys, by running the registry's own strip over a settings object that
// carries every key a guardrail ignores. A plugin missing from the table
// stores them all.
func TestNewPluginRegistry_RetiredSettingsSet(t *testing.T) {
	reg := newTestPluginRegistry(t)
	stale := func() map[string]any {
		return map[string]any{
			"on_error": "fail_closed", "on_timeout": "fail_closed", "timeout": "1ms",
			"on_mask_failure": "block",
			"streaming":       map[string]any{"enabled": true, "on_error": "fail_closed", "guard_timeout": "1s"},
		}
	}
	kept := map[string][]string{
		"trustguard":           {"streaming"},
		"trustguard_v2":        {"streaming"},
		"bedrock_guardrail":    {"timeout", "on_timeout", "streaming"},
		"google_model_armor":   {"timeout", "on_timeout", "streaming"},
		"openai_moderation":    {"timeout", "on_timeout", "on_mask_failure", "streaming"},
		"azure_content_safety": {"timeout", "on_timeout", "on_mask_failure", "streaming"},
		"alinia":               {"timeout", "on_timeout", "on_mask_failure", "streaming"},
		"regex_replace":        {"on_error", "on_timeout", "timeout", "streaming"},
	}
	for slug, want := range kept {
		t.Run(slug, func(t *testing.T) {
			got := appplugins.StripRetiredSettings(reg, slug, stale())
			keys := make([]string, 0, len(got))
			for k := range got {
				keys = append(keys, k)
			}
			assert.ElementsMatch(t, want, keys)
			streaming, _ := got["streaming"].(map[string]any)
			switch slug {
			case "regex_replace":
				assert.Contains(t, streaming, "on_error", "a rewriter keeps its stream failure policy")
				assert.NotContains(t, streaming, "guard_timeout", "a rewriter has no stream guard timeout")
			case "azure_content_safety":
				assert.Contains(t, streaming, "on_error", "azure has no stream leg and retires only its own keys")
			default:
				assert.NotContains(t, streaming, "on_error")
				assert.NotContains(t, streaming, "guard_timeout")
				assert.Contains(t, streaming, "enabled")
			}
		})
	}
}

// TestNewPluginRegistry_StreamInspectorsRefuseANewStreamingOptOut pins that
// every plugin inspecting streamed responses block by block refuses a new
// streaming.enabled: false and keeps a policy stored with it editable
// (RUN-1661). A new StreamInspector must be added to the fixtures here, which is
// what makes the rule a conscious edit for it.
func TestNewPluginRegistry_StreamInspectorsRefuseANewStreamingOptOut(t *testing.T) {
	reg := newTestPluginRegistry(t)
	fixtures := map[string]func() map[string]any{
		"trustguard": func() map[string]any {
			return map[string]any{"collector_id": "11111111-1111-4111-8111-111111111111"}
		},
		"trustguard_v2": func() map[string]any {
			return map[string]any{"collector_id": "11111111-1111-4111-8111-111111111111"}
		},
		"openai_moderation": func() map[string]any {
			return map[string]any{"api_key": "k", "thresholds": map[string]any{"hate": 0.7}}
		},
		"bedrock_guardrail": func() map[string]any {
			return map[string]any{
				"guardrail_id": "gr1abc",
				"credentials":  map[string]any{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "secret"},
			}
		},
		"google_model_armor": func() map[string]any {
			return map[string]any{"project": "proj", "location": "us-central1", "template": "tmpl-1"}
		},
		"alinia": func() map[string]any {
			return map[string]any{"api_key": "k", "detection_config_id": "3f2b8c1e-5d4a-4e6b-9c7d-1a2b3c4d5e6f"}
		},
		"regex_replace": func() map[string]any {
			return map[string]any{
				"target": "response",
				"rules":  []map[string]any{{"pattern": "a", "replacement": "b"}},
			}
		},
	}

	var inspectors []string
	for _, name := range reg.Names() {
		p, ok := reg.Get(name)
		require.True(t, ok)
		if _, ok := p.(appplugins.StreamInspector); ok {
			inspectors = append(inspectors, name)
		}
	}
	keys := make([]string, 0, len(fixtures))
	for slug := range fixtures {
		keys = append(keys, slug)
	}
	require.ElementsMatch(t, keys, inspectors, "every StreamInspector needs a fixture here")

	withEnabled := func(set map[string]any, v any) map[string]any {
		set["streaming"] = map[string]any{"enabled": v}
		return set
	}
	for slug, base := range fixtures {
		require.NoError(t, reg.ValidateSettingsWrite(slug, base(), nil), "%s: the fixture must be a valid write", slug)

		err := reg.ValidateSettingsWrite(slug, withEnabled(base(), false), nil)
		require.Error(t, err, "%s: a new streaming.enabled: false must be refused", slug)
		assert.Contains(t, err.Error(), "streaming.enabled cannot turn it off", slug)

		assert.NoError(t, reg.ValidateSettingsWrite(slug, withEnabled(base(), false), withEnabled(base(), false)),
			"%s: a policy stored with streaming.enabled: false stays editable", slug)
		assert.NoError(t, reg.ValidateSettingsWrite(slug, withEnabled(base(), true), nil), slug)
	}
}

// TestCredentialPluginsSayWhereTheirCredentialsGo fails when a plugin that
// takes credentials does not tell where it sends them: a store with allowed
// destinations would refuse every reference in its policies.
func TestCredentialPluginsSayWhereTheirCredentialsGo(t *testing.T) {
	reg := newTestPluginRegistry(t)
	checked := 0
	for _, name := range reg.Names() {
		p, _ := reg.Get(name)
		if _, ok := p.(appplugins.CredentialSettings); !ok {
			continue
		}
		checked++
		if _, ok := p.(appplugins.CredentialHosts); !ok {
			t.Errorf("plugin %q takes credentials but does not implement CredentialHosts", name)
		}
	}
	if checked < 5 {
		t.Fatalf("checked %d credential plugins, want every registered one", checked)
	}
}

// The catalog copies Alinia's default endpoint as a literal (pkg/app may not
// import infra), so this ties the two: the console prefills what the plugin
// treats as its default.
func TestAliniaCatalogDefaultEndpointIsThePlugins(t *testing.T) {
	reg := newTestPluginRegistry(t)
	var found bool
	for _, group := range appplugins.NewCatalogService(reg).Catalog().Groups {
		for _, item := range group.Items {
			if item.Slug != alinia.PluginName {
				continue
			}
			for _, f := range item.SettingsSchema.Fields {
				if f.Key == "endpoint" {
					found = true
					assert.Equal(t, alinia.DefaultEndpoint, f.Default)
				}
			}
		}
	}
	require.True(t, found, "the alinia catalog entry has an endpoint field")
}
