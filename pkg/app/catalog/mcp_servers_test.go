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
	"encoding/json"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/app/mcpoauth"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	mcpcatalog "github.com/NeuralTrust/TrustGate/seed/mcp-catalog"
	"github.com/stretchr/testify/require"
)

func TestNewMCPServerCatalog_LoadsCuratedList(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	servers := cat.ListMCPServers()
	require.NotEmpty(t, servers)

	codes := make(map[string]struct{}, len(servers))
	for _, s := range servers {
		require.NotEmpty(t, s.Code, "code must be set")
		require.NotEmpty(t, s.URL, "url must be set for %q", s.Code)
		require.NotEmpty(t, s.Transport, "transport must be set for %q", s.Code)
		require.Equal(t, curatedSource, s.Source)
		require.Contains(t, []string{authHintNone, authHintStatic, authHintOAuth}, s.AuthHint,
			"unexpected auth hint %q for %q", s.AuthHint, s.Code)

		_, dup := codes[s.Code]
		require.Falsef(t, dup, "duplicate code %q", s.Code)
		codes[s.Code] = struct{}{}
	}
}

func TestListMCPServers_SortedByRelevanceDesc(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)
	servers := cat.ListMCPServers()
	require.NotEmpty(t, servers)

	// Relevance must be non-increasing across the list.
	for i := 1; i < len(servers); i++ {
		require.GreaterOrEqualf(t, servers[i-1].Relevance, servers[i].Relevance,
			"relevance not sorted desc at %d (%q=%d before %q=%d)",
			i, servers[i-1].Code, servers[i-1].Relevance, servers[i].Code, servers[i].Relevance)
	}

	// The first entry must be a ranked (relevant) server, not an unranked one.
	require.Greater(t, servers[0].Relevance, 0, "top entry should be a ranked server")
}

func TestParseCuratedMCPServers_RejectsDuplicateCode(t *testing.T) {
	t.Parallel()

	data := []byte(`{"servers":[
		{"name":"com.acme/mcp","transport":"streamable-http","server_url":"https://a.example.com/mcp","self_service":true},
		{"name":"com.acme/mcp","transport":"streamable-http","server_url":"https://b.example.com/mcp","self_service":true}
	]}`)

	_, err := parseCuratedMCPServers(data)
	require.ErrorContains(t, err, "duplicate server code")
	require.ErrorContains(t, err, "com.acme/mcp")
}

func TestParseCuratedMCPServers_RejectsEmptyName(t *testing.T) {
	t.Parallel()

	data := []byte(`{"servers":[
		{"name":"","transport":"streamable-http","server_url":"https://a.example.com/mcp"}
	]}`)

	_, err := parseCuratedMCPServers(data)
	require.ErrorContains(t, err, "empty name")
}

func TestParseCuratedMCPServers_AcceptsUniqueCodes(t *testing.T) {
	t.Parallel()

	data := []byte(`{"servers":[
		{"name":"com.acme/mcp","transport":"streamable-http","server_url":"https://a.example.com/mcp","self_service":true},
		{"name":"com.beta/mcp","transport":"streamable-http","server_url":"https://b.example.com/mcp","self_service":true}
	]}`)

	servers, err := parseCuratedMCPServers(data)
	require.NoError(t, err)
	require.Len(t, servers, 2)
}

func TestParseCuratedMCPServers_OmitsHidden(t *testing.T) {
	t.Parallel()

	data := []byte(`{"servers":[
		{"name":"com.acme/mcp","transport":"streamable-http","server_url":"https://a.example.com/mcp","self_service":true},
		{"name":"com.hidden/mcp","transport":"streamable-http","server_url":"https://h.example.com/mcp","hidden":true,"hidden_reason":"broken","self_service":true},
		{"name":"com.beta/mcp","transport":"streamable-http","server_url":"https://b.example.com/mcp","hidden":false,"self_service":true}
	]}`)

	servers, err := parseCuratedMCPServers(data)
	require.NoError(t, err)
	require.Len(t, servers, 2)
	codes := []string{servers[0].Code, servers[1].Code}
	require.Contains(t, codes, "com.acme/mcp")
	require.Contains(t, codes, "com.beta/mcp")
	require.NotContains(t, codes, "com.hidden/mcp")
}

func TestAuthHint_Classification(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   rawServer
		want string
	}{
		{
			name: "oauth required",
			in:   rawServer{RequiresAuth: true, OAuth: &domain.MCPOAuth{Required: true}},
			want: authHintOAuth,
		},
		{
			name: "auth headers => static",
			in: rawServer{
				RequiresAuth: true,
				AuthHeaders:  []domain.MCPAuthHeader{{Name: "Authorization", Required: true, Secret: true}},
			},
			want: authHintStatic,
		},
		{
			name: "requires auth without headers/oauth => static",
			in:   rawServer{RequiresAuth: true},
			want: authHintStatic,
		},
		{
			name: "public => none",
			in:   rawServer{RequiresAuth: false},
			want: authHintNone,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, authHint(tc.in))
		})
	}
}

func TestNewMCPServerCatalog_DualAuthServers(t *testing.T) {
	t.Parallel()
	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	// These servers accept both an OAuth login and a static Authorization: Bearer
	// token (API key / PAT) on their hosted remote MCP, so the catalog offers both
	// and carries the header the install UI fills for the API-key path.
	for _, code := range []string{
		"com.stripe/mcp", "com.github/copilot-mcp", "app.linear/mcp",
		"com.atlassian/mcp", "com.supabase/mcp", "com.gitlab/mcp",
	} {
		s, ok := cat.GetByCode(code)
		require.Truef(t, ok, "missing %q", code)
		require.Equalf(t, []string{authHintStatic, authHintOAuth}, s.AuthMethods, "auth methods for %q", code)
		// OAuth stays the coarse default/prefill.
		require.Equalf(t, authHintOAuth, s.AuthHint, "auth hint for %q", code)
		require.NotEmptyf(t, s.AuthHeaders, "static header for %q", code)
		require.Equalf(t, "Authorization", s.AuthHeaders[0].Name, "header name for %q", code)
		require.Equalf(t, "Bearer", s.AuthHeaders[0].Scheme, "header scheme for %q", code)
		require.NotNilf(t, s.OAuth, "oauth spec for %q", code)
	}
}

func TestAuthMethods_Classification(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   rawServer
		want []string
	}{
		{
			name: "public => none declared",
			in:   rawServer{RequiresAuth: false},
			want: nil,
		},
		{
			name: "auth headers => static only",
			in: rawServer{
				RequiresAuth: true,
				AuthHeaders:  []domain.MCPAuthHeader{{Name: "Authorization", Required: true, Secret: true}},
			},
			want: []string{authHintStatic},
		},
		{
			name: "oauth spec => oauth only",
			in:   rawServer{OAuth: &domain.MCPOAuth{Required: true}},
			want: []string{authHintOAuth},
		},
		{
			name: "secret url variable => static (the key goes in the url var)",
			in: rawServer{
				RequiresAuth: true,
				URLVariables: []domain.MCPURLVariable{{Name: "token", Required: true, Secret: true, In: "query"}},
			},
			want: []string{authHintStatic},
		},
		{
			name: "requires auth but no credential slot => nothing (no field to fill)",
			in:   rawServer{RequiresAuth: true},
			want: nil,
		},
		{
			name: "headers + oauth => both, static first",
			in: rawServer{
				RequiresAuth: true,
				AuthHeaders:  []domain.MCPAuthHeader{{Name: "Authorization", Required: true, Secret: true}},
				OAuth:        &domain.MCPOAuth{Required: true},
			},
			want: []string{authHintStatic, authHintOAuth},
		},
		{
			name: "explicit override wins and is normalized",
			in: rawServer{
				OAuth:       &domain.MCPOAuth{Required: true},
				AuthMethods: []string{"oauth", "static", "oauth", "bogus"},
			},
			want: []string{authHintStatic, authHintOAuth},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, authMethods(tc.in))
		})
	}
}

func TestRequiresConfig_Classification(t *testing.T) {
	t.Parallel()

	boolPtr := func(b bool) *bool { return &b }

	tests := []struct {
		name string
		in   rawServer
		want bool
	}{
		{
			name: "public, no url vars => connect by default",
			in:   rawServer{RequiresAuth: false},
			want: false,
		},
		{
			name: "oauth auto, no url vars => connect by default",
			in:   rawServer{OAuth: &domain.MCPOAuth{Required: true, Registration: "auto", DCR: boolPtr(true)}},
			want: false,
		},
		{
			name: "oauth manual => needs config",
			in:   rawServer{OAuth: &domain.MCPOAuth{Required: true, Registration: "manual", DCR: boolPtr(false)}},
			want: true,
		},
		{
			name: "oauth unknown registration (tenant) => needs config",
			in:   rawServer{OAuth: &domain.MCPOAuth{Required: true}},
			want: true,
		},
		{
			name: "static secret => needs config",
			in: rawServer{
				RequiresAuth: true,
				AuthHeaders:  []domain.MCPAuthHeader{{Name: "Authorization", Required: true, Secret: true}},
			},
			want: true,
		},
		{
			name: "oauth client_credentials => needs config",
			in: rawServer{OAuth: &domain.MCPOAuth{
				Required:  true,
				GrantType: "client_credentials",
				TokenURL:  "https://idp.example/token",
			}},
			want: true,
		},
		{
			name: "oauth auto but required url var (tenant host) => needs config",
			in: rawServer{
				OAuth:        &domain.MCPOAuth{Required: true, Registration: "auto", DCR: boolPtr(true)},
				URLVariables: []domain.MCPURLVariable{{Name: "domain", Required: true}},
			},
			want: true,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, requiresConfig(tc.in))
		})
	}
}

func TestNewMCPServerCatalog_IncludesSectigoN8nHalo(t *testing.T) {
	t.Parallel()
	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	sectigo, ok := cat.GetByCode("com.sectigo/mcp")
	require.True(t, ok)
	require.Equal(t, "https://mcp.{instance}.sectigo.com/mcp", sectigo.URL)
	require.Equal(t, authHintOAuth, sectigo.AuthHint)
	require.True(t, sectigo.RequiresConfig)
	require.NotNil(t, sectigo.OAuth)
	require.Equal(t, "client_credentials", sectigo.OAuth.GrantType)
	require.Contains(t, sectigo.OAuth.TokenURL, "auth.sso.sectigo.com")

	n8n, ok := cat.GetByCode("io.n8n/mcp")
	require.True(t, ok)
	require.Equal(t, "https://{domain}/mcp-server/http", n8n.URL)
	require.Equal(t, authHintOAuth, n8n.AuthHint)
	require.True(t, n8n.RequiresConfig)
	require.Equal(t, "auto", n8n.OAuth.Registration)

	halo, ok := cat.GetByCode("com.haloitsm/mcp")
	require.True(t, ok)
	require.Equal(t, "https://{instance}/api/mcp", halo.URL)
	require.Equal(t, authHintStatic, halo.AuthHint)
	require.True(t, halo.RequiresConfig)
	require.NotEmpty(t, halo.AuthHeaders)
}

// AWS publishes region-specific OAuth endpoints through protected-resource
// metadata, so the seed carries no authorize_url/token_url/resource of its own:
// discovery resolves them against the region the operator picked. Dynamic
// client registration is rejected for this gateway's redirect URI, so an admin
// registers the OAuth app and the guide names the callback.
func TestNewMCPServerCatalog_IncludesAWSManagedServer(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	server, ok := cat.GetByCode("com.amazon.aws/mcp")
	require.True(t, ok)
	require.Equal(t, "https://aws-mcp.{region}.api.aws/mcp", server.URL)
	require.Equal(t, "AWS", server.Vendor)
	require.Equal(t, authHintOAuth, server.AuthHint)
	require.True(t, server.RequiresConfig)
	require.Len(t, server.URLVariables, 1)
	require.Equal(t, "region", server.URLVariables[0].Name)
	require.True(t, server.URLVariables[0].Required)
	require.False(t, server.SelfService)
	require.NotNil(t, server.OAuth)
	require.Equal(t, "manual", server.OAuth.Registration)
	require.NotNil(t, server.OAuth.DCR)
	require.False(t, *server.OAuth.DCR)
	require.NotNil(t, server.OAuth.PKCE)
	require.True(t, *server.OAuth.PKCE)
	require.Empty(t, server.OAuth.AuthorizeURL)
	require.Empty(t, server.OAuth.TokenURL)
	require.Empty(t, server.OAuth.Resource)
	require.NotNil(t, server.ConfigGuide)
	require.Contains(t, server.ConfigGuide.Steps[0], "AWSMCPSignInOAuthAccessPolicy")
	require.Contains(t, server.ConfigGuide.Steps[2], "redirect URI below")
}

// A templated oauth.resource is stored as the concrete audience when the row
// URL matches one closed option, and a per-user template is fingerprinted
// from that caller's instance config. An open placeholder has nothing safe
// to fill it, so the authorization server would receive a literal "{name}".
// A template is allowed only when every placeholder is a closed variable
// that also appears in the server URL.
func TestCuratedCatalog_TemplatedOAuthResourceIsClosed(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	for _, server := range cat.ListMCPServers() {
		if server.OAuth == nil || !strings.Contains(server.OAuth.Resource, "{") {
			continue
		}
		names := registrydomain.TemplateVariableNames(server.OAuth.Resource)
		require.NotEmptyf(t, names, "catalog entry %q resource has a brace but no placeholder", server.Code)
		declared := make(map[string]domain.MCPURLVariable, len(server.URLVariables))
		for _, variable := range server.URLVariables {
			declared[variable.Name] = variable
		}
		for _, name := range names {
			variable, ok := declared[name]
			require.Truef(t, ok && variable.HasOptions(),
				"catalog entry %q oauth.resource placeholder %q is not a closed url variable", server.Code, name)
			require.Containsf(t, server.URL, "{"+name+"}",
				"catalog entry %q oauth.resource placeholder %q is not in the server URL", server.Code, name)
		}
	}
}

// Own-client rows keep the template vault key. Installation config does not
// choose it. PagerDuty's oauth.resource is a template, so the key changes
// only when the admin URL is one closed host. That is PagerDuty, and only
// PagerDuty.
func TestCuratedCatalog_VaultKeyStableExceptPagerDutyRegion(t *testing.T) {
	t.Parallel()
	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	var perInstance []string
	for _, server := range cat.ListMCPServers() {
		if server.OAuth == nil || server.OAuth.GrantType == "client_credentials" {
			continue
		}
		if strings.Contains(server.OAuth.Resource, "{") {
			perInstance = append(perInstance, server.Code)
		}
		reg := catalogVaultRegistry(t, server)
		if reg == nil {
			continue
		}
		plain := registrydomain.ForwardedVaultProvider(reg)
		reg.MCPTarget.InstanceConfig = firstClosedOptions(server)
		filled := registrydomain.ForwardedVaultProvider(reg)
		require.Equalf(t, plain, filled, "catalog entry %q changed vault key from install config %s -> %s", server.Code, plain, filled)
		if !strings.Contains(server.OAuth.Resource, "{") {
			continue
		}
		concrete, err := registrydomain.ResolveURL(server.URL, reg.MCPTarget.URLVariables, firstClosedOptions(server))
		require.NoError(t, err)
		reg.MCPTarget.URL = concrete
		regional := registrydomain.ForwardedVaultProvider(reg)
		require.NotEqualf(t, plain, regional, "catalog entry %q kept the template key after the admin URL was filled", server.Code)
	}
	require.Equal(t, []string{"com.pagerduty/mcp"}, perInstance)
}

func catalogVaultRegistry(t *testing.T, server domain.MCPServer) *registrydomain.Registry {
	t.Helper()
	resource := strings.TrimSpace(server.OAuth.Resource)
	if resource == "" && server.OAuth.ResourceMetadata {
		resource = strings.TrimSpace(server.URL)
	}
	authorize := strings.TrimSpace(server.OAuth.AuthorizeURL)
	token := strings.TrimSpace(server.OAuth.TokenURL)
	if authorize == "" || token == "" || strings.Contains(authorize, "{") || strings.Contains(token, "{") {
		authorize = "https://auth.example.com/authorize"
		token = "https://auth.example.com/token"
	}
	reg, err := registrydomain.NewMCPRegistry(ids.New[ids.GatewayKind](), server.Code, "", &registrydomain.MCPTarget{
		Code:         server.Code,
		URL:          server.URL,
		URLVariables: catalogVaultVars(server.URLVariables),
		Auth: &registrydomain.MCPAuth{
			Mode:                registrydomain.MCPAuthModeForwarded,
			Provider:            server.Code,
			Registration:        registrydomain.RegistrationManual,
			ClientID:            "own-client",
			AuthorizeURL:        authorize,
			TokenURL:            token,
			Resource:            resource,
			ResourcePerInstance: strings.Contains(server.OAuth.Resource, "{"),
		},
	})
	require.NoError(t, err)
	return reg
}

func catalogVaultVars(vars []domain.MCPURLVariable) []registrydomain.MCPURLVariable {
	out := make([]registrydomain.MCPURLVariable, 0, len(vars))
	for _, variable := range vars {
		converted := registrydomain.MCPURLVariable{Name: variable.Name, Required: variable.Required}
		for _, option := range variable.Options {
			converted.Options = append(converted.Options, registrydomain.MCPURLVariableOption{Value: option.Value, Label: option.Label})
		}
		out = append(out, converted)
	}
	return out
}

func firstClosedOptions(server domain.MCPServer) map[string]string {
	values := map[string]string{}
	for _, variable := range server.URLVariables {
		if len(variable.Options) == 0 {
			continue
		}
		values[variable.Name] = variable.Options[0].Value
	}
	return values
}

func TestCuratedCatalog_ConfigurableServersHaveSetupGuides(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	for _, server := range cat.ListMCPServers() {
		if !server.RequiresConfig {
			continue
		}
		require.NotNil(t, server.ConfigGuide, "catalog entry %q has no config guide", server.Code)
		require.NotEmpty(t, server.ConfigGuide.Summary, "catalog entry %q has no config guide summary", server.Code)
		require.NotEmpty(t, server.ConfigGuide.Steps, "catalog entry %q has no config guide steps", server.Code)
	}
}

func TestNewMCPServerCatalog_IncludesOutlookMail(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	server, ok := cat.GetByCode("com.microsoft/outlook")
	require.True(t, ok)
	require.Equal(t, "https://agent365.svc.cloud.microsoft/agents/tenants/{tenantId}/servers/mcp_MailTools", server.URL)
	require.Equal(t, "Outlook", server.Vendor)
	require.Equal(t, authHintOAuth, server.AuthHint)
	require.True(t, server.RequiresConfig)
	require.Len(t, server.URLVariables, 1)
	require.Equal(t, "tenantId", server.URLVariables[0].Name)
	require.True(t, server.URLVariables[0].Required)
	require.NotNil(t, server.OAuth)
	require.Equal(t, "manual", server.OAuth.Registration)
	require.NotNil(t, server.OAuth.DCR)
	require.False(t, *server.OAuth.DCR)
	require.NotNil(t, server.OAuth.PKCE)
	require.True(t, *server.OAuth.PKCE)
	require.Equal(t, "https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/authorize", server.OAuth.AuthorizeURL)
	require.Equal(t, "https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token", server.OAuth.TokenURL)
	require.Contains(t, server.OAuth.Scopes, "ea9ffc3e-8a23-4a7d-836d-234d7c7565c1/McpServers.Mail.All")
	require.Equal(t, "api://ea9ffc3e-8a23-4a7d-836d-234d7c7565c1", server.OAuth.Resource)
	require.NotNil(t, server.ConfigGuide)
	require.Contains(t, server.ConfigGuide.Note, "Microsoft 365 Copilot")
	require.Contains(t, server.ConfigGuide.Note, "Work IQ API")
	for _, step := range server.ConfigGuide.Steps {
		require.NotContains(t, step, "{gatewayBaseUrl}")
	}
}

func TestNewMCPServerCatalog_IncludesJotformStoryblokAndHolded(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	tests := []struct {
		code           string
		url            string
		authorizeURL   string
		tokenURL       string
		resource       string
		registration   string
		dcr            bool
		requiresConfig bool
		scopes         []string
		tools          []string
		assertTools    bool
	}{
		{
			code:           "com.jotform/mcp",
			url:            "https://mcp.jotform.com/mcp",
			authorizeURL:   "https://oauth2.jotform.com/authorize",
			tokenURL:       "https://oauth2.jotform.com/token",
			resource:       "https://mcp.jotform.com/mcp",
			registration:   "auto",
			dcr:            true,
			requiresConfig: false,
			scopes:         []string{"readOnly"},
			tools:          []string{"form_list", "create_form", "edit_form", "create_submission", "get_submissions"},
			assertTools:    true,
		},
		{
			code:           "com.storyblok/mcp",
			url:            "https://mcp.storyblok.com/mcp",
			authorizeURL:   "https://mcp.storyblok.com/oauth/authorize",
			tokenURL:       "https://mcp.storyblok.com/oauth/token",
			resource:       "https://mcp.storyblok.com/mcp",
			registration:   "manual",
			dcr:            false,
			requiresConfig: true,
			tools:          []string{"search", "describe", "execute_readonly", "execute_mutating", "execute_destructive", "upload_asset", "upload_asset_finish"},
			assertTools:    true,
		},
		{
			code:         "com.holded/mcp",
			url:          "https://mcp.holded.com/mcp",
			authorizeURL: "https://app.holded.com/api/v2/mcp/oauth/authorize",
			tokenURL:     "https://app.holded.com/api/v2/mcp/oauth/token",
			resource:     "https://mcp.holded.com/mcp",
			registration: "auto",
			dcr:          true,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.code, func(t *testing.T) {
			t.Parallel()

			server, ok := cat.GetByCode(tc.code)
			require.True(t, ok)
			require.Equal(t, tc.url, server.URL)
			require.Equal(t, authHintOAuth, server.AuthHint)
			require.Equal(t, tc.requiresConfig, server.RequiresConfig)
			require.NotNil(t, server.OAuth)
			require.Equal(t, tc.registration, server.OAuth.Registration)
			require.NotNil(t, server.OAuth.DCR)
			require.Equal(t, tc.dcr, *server.OAuth.DCR)
			require.NotNil(t, server.OAuth.PKCE)
			require.True(t, *server.OAuth.PKCE)
			require.Equal(t, tc.authorizeURL, server.OAuth.AuthorizeURL)
			require.Equal(t, tc.tokenURL, server.OAuth.TokenURL)
			require.Equal(t, tc.resource, server.OAuth.Resource)
			require.Equal(t, tc.scopes, server.OAuth.Scopes)

			toolNames := make([]string, 0, len(server.Tools))
			for _, tool := range server.Tools {
				toolNames = append(toolNames, tool.Name)
			}
			if tc.assertTools {
				require.Equal(t, tc.tools, toolNames)
			}
			if tc.code == "com.storyblok/mcp" {
				require.False(t, server.SelfService)
				require.NotNil(t, server.ConfigGuide)
				require.Equal(t, "Register the redirect URI below as the callback.", server.ConfigGuide.Steps[1])
			}
		})
	}
}

// Enginy self-registers through DCR as a public PKCE client. The entry sets no
// scopes, so the connect asks for the server's scopes_supported, as other MCP
// clients do; the workspace admin's policy decides what is granted.
func TestNewMCPServerCatalog_IncludesEnginy(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	server, ok := cat.GetByCode("ai.enginy/mcp")
	require.True(t, ok)
	require.Equal(t, "Enginy", server.DisplayName)
	require.Equal(t, "https://openapi.enginy.ai/mcp", server.URL)
	require.Equal(t, "streamable-http", server.Transport)
	require.Equal(t, authHintOAuth, server.AuthHint)
	require.True(t, server.SelfService)
	require.False(t, server.RequiresConfig)
	require.NotNil(t, server.OAuth)
	require.Equal(t, registrationAuto, server.OAuth.Registration)
	require.NotNil(t, server.OAuth.DCR)
	require.True(t, *server.OAuth.DCR)
	require.NotNil(t, server.OAuth.PKCE)
	require.True(t, *server.OAuth.PKCE)
	require.Equal(t, "https://api.enginy.ai/authorize", server.OAuth.AuthorizeURL)
	require.Equal(t, "https://api.enginy.ai/api/v1/mcp/oauth/token", server.OAuth.TokenURL)
	require.Equal(t, "https://openapi.enginy.ai/mcp", server.OAuth.Resource)
	require.Empty(t, server.OAuth.Scopes)
}

// Aircall's authorization server has no registration endpoint; it takes a
// client ID metadata document URL as client_id, so the entry is self-service
// with no DCR. It advertises no scopes and the server is read-only.
func TestNewMCPServerCatalog_IncludesAircall(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	server, ok := cat.GetByCode("io.aircall/mcp")
	require.True(t, ok)
	require.Equal(t, "Aircall", server.DisplayName)
	require.Equal(t, "https://mcp.aircall.io/mcp", server.URL)
	require.Equal(t, "streamable-http", server.Transport)
	require.Equal(t, authHintOAuth, server.AuthHint)
	require.True(t, server.SelfService)
	require.False(t, server.RequiresConfig)
	require.NotNil(t, server.OAuth)
	require.Equal(t, registrationAuto, server.OAuth.Registration)
	require.NotNil(t, server.OAuth.DCR)
	require.False(t, *server.OAuth.DCR)
	require.NotNil(t, server.OAuth.PKCE)
	require.True(t, *server.OAuth.PKCE)
	require.Equal(t, "https://id.aircall.io/auth/v2/authorization-server/mcp/oauth/authorize", server.OAuth.AuthorizeURL)
	require.Equal(t, "https://id.aircall.io/auth/v2/authorization-server/mcp/oauth/token", server.OAuth.TokenURL)
	require.Equal(t, "https://mcp.aircall.io/mcp", server.OAuth.Resource)
	require.Empty(t, server.OAuth.Scopes)
}

// CAST Highlight takes no OAuth: a user access token and the company's domain
// ID travel in two headers. The token comes first, so it is the credential an
// install sends as static auth or leaves to each user; the domain ID is shared.
// The host is the customer's instance, held under casthighlight.com so a
// token is never sent anywhere else.
func TestNewMCPServerCatalog_IncludesCASTHighlight(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)

	server, ok := cat.GetByCode("com.casthighlight/mcp")
	require.True(t, ok)
	require.Equal(t, "CAST Highlight", server.Vendor)
	require.Equal(t, "https://{instance_host}/mcp", server.URL)
	require.Equal(t, "streamable-http", server.Transport)
	require.Equal(t, authHintStatic, server.AuthHint)
	require.Nil(t, server.OAuth)
	require.True(t, server.RequiresAuth)
	require.False(t, server.SelfService)
	require.True(t, server.RequiresConfig)

	require.Len(t, server.URLVariables, 1)
	host := server.URLVariables[0]
	require.Equal(t, "instance_host", host.Name)
	require.True(t, host.Required)
	require.False(t, host.Secret)
	require.Equal(t, []string{"*.casthighlight.com"}, host.HostSuffix)

	require.Len(t, server.AuthHeaders, 2)
	token, domainID := server.AuthHeaders[0], server.AuthHeaders[1]
	require.Equal(t, "highlight_api_key", token.Name)
	require.True(t, token.Required)
	require.True(t, token.Secret)
	require.Equal(t, "raw", token.Scheme)
	require.Equal(t, "highlight_domain", domainID.Name)
	require.True(t, domainID.Required)
	require.False(t, domainID.Secret)
	require.Equal(t, "raw", domainID.Scheme)

	require.NotNil(t, server.ConfigGuide)
	require.NotEmpty(t, server.ConfigGuide.Steps)
	require.Equal(t, "https://doc.casthighlight.com/mcp", server.ConfigGuide.DocsURL)
}

// Replicate publishes only an SSE endpoint. The catalog keeps the row and
// hides it the same way the probe marks transport the gateway cannot dial.
func TestNewMCPServerCatalog_HidesSSEUnsupportedReplicate(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)
	_, ok := cat.GetByCode("com.replicate/mcp")
	require.False(t, ok)

	var raw rawCatalog
	require.NoError(t, json.Unmarshal(mcpcatalog.EnterpriseServersJSON, &raw))
	var found bool
	for _, server := range raw.Servers {
		if server.Name != "com.replicate/mcp" {
			continue
		}
		found = true
		require.True(t, server.Hidden)
		require.Equal(t, "broken_unsupported: TrustGate MCP plane only supports streamable-http", server.HiddenReason)
		require.NotNil(t, server.SelfService)
		require.False(t, *server.SelfService)
	}
	require.True(t, found)
}

func TestNewMCPServerCatalog_GoogleWorkspacePlatformClient(t *testing.T) {
	t.Parallel()

	without, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)
	gmail, ok := without.GetByCode("com.google.workspace/gmail")
	require.True(t, ok)
	require.True(t, gmail.RequiresConfig)
	require.False(t, gmail.PlatformClient)
	calendar, ok := without.GetByCode("com.google.workspace/calendar")
	require.True(t, ok)
	require.True(t, calendar.RequiresConfig)
	require.False(t, calendar.PlatformClient)
	drive, ok := without.GetByCode("com.google.workspace/drive")
	require.True(t, ok)
	require.True(t, drive.RequiresConfig)
	require.False(t, drive.PlatformClient)
	require.Equal(t, "https://drivemcp.googleapis.com/mcp/v1", drive.URL)

	with, err := NewMCPServerCatalog(mcpoauth.NewGoogleWorkspace("nt-client", "nt-secret"))
	require.NoError(t, err)
	gmail, ok = with.GetByCode("com.google.workspace/gmail")
	require.True(t, ok)
	require.False(t, gmail.RequiresConfig)
	require.True(t, gmail.PlatformClient)
	calendar, ok = with.GetByCode("com.google.workspace/calendar")
	require.True(t, ok)
	require.False(t, calendar.RequiresConfig)
	require.True(t, calendar.PlatformClient)
	drive, ok = with.GetByCode("com.google.workspace/drive")
	require.True(t, ok)
	require.False(t, drive.RequiresConfig)
	require.True(t, drive.PlatformClient)

	linear, ok := with.GetByCode("app.linear/mcp")
	require.True(t, ok)
	require.False(t, linear.PlatformClient)
	id, secret, ok := with.SharedOAuthCredentials("com.google.workspace/gmail")
	require.True(t, ok)
	require.Equal(t, "nt-client", id)
	require.Equal(t, "nt-secret", secret)
	_, _, ok = with.SharedOAuthCredentials("app.linear/mcp")
	require.False(t, ok)
}

func TestNewMCPServerCatalog_GmailIncludesModifyScope(t *testing.T) {
	t.Parallel()

	cat, err := NewMCPServerCatalog(nil)
	require.NoError(t, err)
	gmail, ok := cat.GetByCode("com.google.workspace/gmail")
	require.True(t, ok)
	require.NotNil(t, gmail.OAuth)
	require.Contains(t, gmail.OAuth.Scopes, "https://www.googleapis.com/auth/gmail.readonly")
	require.Contains(t, gmail.OAuth.Scopes, "https://www.googleapis.com/auth/gmail.compose")
	require.Contains(t, gmail.OAuth.Scopes, "https://www.googleapis.com/auth/gmail.modify")

	tools := make([]string, 0, len(gmail.Tools))
	for _, tool := range gmail.Tools {
		tools = append(tools, tool.Name)
	}
	require.Contains(t, tools, "label_thread")
	require.Contains(t, tools, "create_label")
}
