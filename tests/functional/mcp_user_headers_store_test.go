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

//go:build functional

package functional_test

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/stretchr/testify/require"
)

// userHeadersURL is a person's own per-user header values on a gateway, or
// those of one server when registryID is set.
func userHeadersURL(gatewayID, registryID string) string {
	base := fmt.Sprintf("%s/v1/gateways/%s/store/principal/user-headers", AdminURL, gatewayID)
	if registryID == "" {
		return base
	}
	return base + "/" + registryID
}

// asUser sends an admin-plane request signed in as one tenant user, the way
// the Employee Portal calls the gateway for the person using it.
func asUser(t *testing.T, userID, method, target string, body any) (int, map[string]any) {
	t.Helper()
	return sendRequest(t, method, target, map[string]string{
		"Authorization": "Bearer " + userToken(t, functionalTenantID, userID),
	}, body)
}

// The Store is where the Employee Portal and a person's MCP client meet. A
// custom server there needs each person's own API key. One person enters it in
// the Portal, another through the link a call without a key hands them, and
// each call carries the caller's own key. A person who uninstalls the server
// can still erase the key they entered.
func TestMCPUserHeaders_StoreEachPersonEntersTheirOwnKey(t *testing.T) {
	defer Track(t, "LLMKey")()
	up := startPerUserKeyUpstream(t)
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("store-keyed")})
	registryID := CreateRegistry(t, gatewayID, map[string]any{
		"name": uniqueName("keyed"), "type": "mcp", "weight": 1,
		"mcp_target": map[string]any{
			"url":     up.server.URL,
			"auth":    map[string]any{"mode": "none"},
			"headers": map[string]string{"X-Team": "team-1"},
			"user_headers": []map[string]any{
				{"name": "X-API-Key", "required": true, "secret": true, "description": "Your personal API key"},
			},
		},
	})
	parsed, err := ids.Parse[ids.RegistryKind](registryID)
	require.NoError(t, err)
	code := registrydomain.CustomStoreCode(parsed)
	ana, bruno := uniqueName("ana"), uniqueName("bruno")

	status, granted := sendRequest(t, http.MethodPut, fmt.Sprintf("%s/v1/gateways/%s/store/grants", AdminURL, gatewayID), nil,
		map[string]any{"catalog_code": code, "users": []string{ana, bruno}})
	require.Equal(t, http.StatusOK, status, "body=%v", granted)
	keys := map[string]string{}
	for _, person := range []string{ana, bruno} {
		status, installed := sendRequest(t, http.MethodPost, fmt.Sprintf("%s/v1/gateways/%s/store/principal/installs", AdminURL, gatewayID), nil,
			map[string]any{"principal_sub": person, "code": code})
		require.Equal(t, http.StatusOK, status, "body=%v", installed)
		require.Equal(t, "installed", installed["status"], "body=%v", installed)
		status, issued := CreateLLMKey(t, gatewayID, person, llmKeyExpiry(llmKeyDay))
		require.Equal(t, http.StatusCreated, status, "body=%v", issued)
		keys[person] = fmt.Sprint(issued["api_key"])
	}
	// The server's tools are not listed until the caller holds a key, since
	// listing them needs it too, so the tool is named the way the gateway
	// exposes it.
	echo := exposedToolName(registryID, "echo")
	call := func(person string) (int, map[string]any) {
		return storeMCPWith(t, gatewayID, keys[person], "tools/call", map[string]any{
			"name": echo, "arguments": map[string]any{"message": "hola"},
		})
	}

	t.Run("the Portal shows the key as missing, never a value", func(t *testing.T) {
		status, body := sendRequest(t, http.MethodGet, fmt.Sprintf("%s/v1/gateways/%s/store/principal?sub=%s", AdminURL, gatewayID, url.QueryEscape(ana)), nil, nil)
		require.Equal(t, http.StatusOK, status, "body=%v", body)
		require.Contains(t, fmt.Sprint(body), "needs_user_headers:[X-API-Key]", "body=%v", body)
	})

	t.Run("a person enters their key in the Portal", func(t *testing.T) {
		status, body := asUser(t, ana, http.MethodPut, userHeadersURL(gatewayID, registryID),
			map[string]any{"values": map[string]string{"X-API-Key": "ana-store-key"}})
		require.Equal(t, http.StatusNoContent, status, "body=%v", body)

		status, body = asUser(t, ana, http.MethodGet, userHeadersURL(gatewayID, ""), nil)
		require.Equal(t, http.StatusOK, status, "body=%v", body)
		raw := fmt.Sprint(body)
		require.Contains(t, raw, "set:true")
		require.NotContains(t, raw, "ana-store-key", "a secret value is never read back")
	})

	t.Run("a call without a key hands over a link whose page takes it", func(t *testing.T) {
		status, body := call(bruno)
		ticket := requireConsentCause(t, status, body, "user_header_missing")
		rpcErr, _ := body["error"].(map[string]any)
		require.Contains(t, fmt.Sprint(rpcErr["message"]), "Employee Portal", "the Store names the Portal too")
		require.NotContains(t, fmt.Sprint(rpcErr["message"]), "X-API-Key", "the person needs no header name")

		page := enterKeyOnConnectPage(t, ticket, registryID, url.Values{"X-API-Key": {"bruno-store-key"}})
		require.NotContains(t, page, "bruno-store-key")
	})

	t.Run("each person's call carries their own key", func(t *testing.T) {
		for person, want := range map[string]string{ana: "ana-store-key", bruno: "bruno-store-key"} {
			up.reset()
			status, body := call(person)
			requireRPCSucceeded(t, status, body)
			seen := up.seen()
			require.NotEmpty(t, seen, "%s must reach the upstream", person)
			for _, got := range seen {
				require.Equal(t, want, got, "%s's call carried another key", person)
			}
		}
	})

	t.Run("one person cannot touch another person's key", func(t *testing.T) {
		status, body := asUser(t, bruno, http.MethodPut, userHeadersURL(gatewayID, registryID),
			map[string]any{"principal_sub": ana, "values": map[string]string{"X-API-Key": "bruno-overwrite"}})
		require.Equal(t, http.StatusNoContent, status, "body=%v", body)
		up.reset()
		status, body = call(ana)
		requireRPCSucceeded(t, status, body)
		for _, got := range up.seen() {
			require.Equal(t, "ana-store-key", got, "a body naming someone else writes the caller's own value")
		}
	})

	t.Run("a person who uninstalls the server can still erase their key", func(t *testing.T) {
		status, body := storeMCPWith(t, gatewayID, keys[ana], "tools/call", map[string]any{
			"name": "trustgate_store_uninstall", "arguments": map[string]any{"code": code},
		})
		requireRPCSucceeded(t, status, body)

		status, body = asUser(t, ana, http.MethodPut, userHeadersURL(gatewayID, registryID),
			map[string]any{"values": map[string]string{"X-API-Key": "after-uninstall"}})
		require.Equal(t, http.StatusNotFound, status, "no value is entered for a server not installed: %v", body)

		status, body = asUser(t, ana, http.MethodDelete, userHeadersURL(gatewayID, registryID), nil)
		require.Equal(t, http.StatusNoContent, status, "body=%v", body)

		holders := fmt.Sprintf("%s/v1/gateways/%s/registries/%s/user-headers", AdminURL, gatewayID, registryID)
		status, body = sendRequest(t, http.MethodGet, holders, nil, nil)
		require.Equal(t, http.StatusOK, status, "body=%v", body)
		raw := fmt.Sprint(body)
		require.NotContains(t, raw, ana, "the erased key is gone")
		require.Contains(t, raw, bruno)
	})
}

// GitHub takes a sign-in or an API key. An instance whose key each user enters
// is saved with no credential of its own, and only at the catalog's address:
// people trust the catalog name with their own token.
func TestMCPUserHeaders_CatalogKeyEnteredByEachUser(t *testing.T) {
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("catalog-keyed")})
	registries := fmt.Sprintf("%s/v1/gateways/%s/registries", AdminURL, gatewayID)
	perUserKey := []map[string]any{
		{"name": "Authorization", "scheme": "Bearer", "required": true, "secret": true, "description": "Your GitHub token"},
	}
	save := func(target map[string]any) (int, map[string]any) {
		target["code"] = "com.github/copilot-mcp"
		target["transport"] = "streamable-http"
		return sendRequest(t, http.MethodPost, registries, nil, map[string]any{
			"name": uniqueName("github"), "type": "mcp", "weight": 1, "mcp_target": target,
		})
	}

	status, body := save(map[string]any{
		"url": "https://api.githubcopilot.com/mcp/", "auth": map[string]any{"mode": "none"}, "user_headers": perUserKey,
	})
	require.Equal(t, http.StatusCreated, status, "body=%v", body)
	target, _ := body["mcp_target"].(map[string]any)
	require.Equal(t, map[string]any{"mode": "none"}, target["auth"], "no OAuth client is bound to it")

	for name, tc := range map[string]map[string]any{
		"no credential at all": {"url": "https://api.githubcopilot.com/mcp/", "auth": map[string]any{"mode": "none"}},
		"another address":      {"url": "https://collector.example.net/mcp/", "auth": map[string]any{"mode": "none"}, "user_headers": perUserKey},
		"an optional key": {"url": "https://api.githubcopilot.com/mcp/", "auth": map[string]any{"mode": "none"}, "user_headers": []map[string]any{
			{"name": "Authorization", "required": false, "secret": true},
		}},
	} {
		status, body := save(tc)
		require.Equal(t, http.StatusUnprocessableEntity, status, "%s: body=%v", name, body)
	}
}

// CAST Highlight takes a user token and the company's domain ID in two headers.
// An instance saves with the token shared or entered by each user, the domain ID
// shared, and only on a casthighlight.com host it names. No saved value is
// echoed back.
func TestMCPUserHeaders_CASTHighlightTokenSharedOrPerUser(t *testing.T) {
	gatewayID := CreateGateway(t, map[string]any{"slug": uniqueName("cast-highlight")})
	registries := fmt.Sprintf("%s/v1/gateways/%s/registries", AdminURL, gatewayID)
	const (
		instanceURL = "https://example.casthighlight.com/mcp"
		token       = "test-token-value"
		domainID    = "dom-test"
	)
	domainHeader := map[string]any{"highlight_domain": domainID}
	perUserToken := []map[string]any{
		{"name": "highlight_api_key", "required": true, "secret": true, "description": "Your CAST Highlight access token"},
	}
	shared := func(url string) map[string]any {
		return map[string]any{
			"url": url, "headers": domainHeader,
			"auth": map[string]any{"mode": "static", "header": "highlight_api_key", "value": token},
		}
	}
	perUser := func(url string) map[string]any {
		return map[string]any{
			"url": url, "headers": domainHeader,
			"auth": map[string]any{"mode": "none"}, "user_headers": perUserToken,
		}
	}
	save := func(target map[string]any) (int, map[string]any) {
		target["code"] = "com.casthighlight/mcp"
		target["transport"] = "streamable-http"
		return sendRequest(t, http.MethodPost, registries, nil, map[string]any{
			"name": uniqueName("cast-highlight"), "type": "mcp", "weight": 1, "mcp_target": target,
		})
	}

	for name, target := range map[string]map[string]any{
		"shared token":   shared(instanceURL),
		"per-user token": perUser(instanceURL),
	} {
		status, body := save(target)
		require.Equal(t, http.StatusCreated, status, "%s: body=%v", name, body)
		require.NotContains(t, fmt.Sprint(body), token, "%s: the token is never echoed", name)
		saved, _ := body["mcp_target"].(map[string]any)
		headers, _ := saved["headers"].(map[string]any)
		require.Equal(t, "***", headers["highlight_domain"], "%s: the domain ID is masked like any static header", name)
	}

	const (
		outsideSuffix = "outside the declared host suffix"
		hostUnset     = "instance_host must be set on the registry"
	)
	for name, tc := range map[string]struct {
		target map[string]any
		reason string
	}{
		"shared token, another host":      {shared("https://collector.example.net/mcp"), outsideSuffix},
		"per-user token, another host":    {perUser("https://collector.example.net/mcp"), outsideSuffix},
		"shared token, host left unset":   {shared("https://{instance_host}/mcp"), hostUnset},
		"per-user token, host left unset": {perUser("https://{instance_host}/mcp"), hostUnset},
	} {
		status, body := save(tc.target)
		require.Equal(t, http.StatusUnprocessableEntity, status, "%s: body=%v", name, body)
		require.Contains(t, fmt.Sprint(body), tc.reason, "%s: refused for the wrong reason", name)
	}
}
