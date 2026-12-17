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

package router_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	consumerhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appconsumermocks "github.com/NeuralTrust/TrustGate/pkg/app/consumer/mocks"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/app/gateway/mocks"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/NeuralTrust/TrustGate/pkg/server/router"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type stubUserVerifier struct{ scopes []string }

func (s stubUserVerifier) Verify(context.Context, string) (*usertoken.Claims, error) {
	return &usertoken.Claims{Subject: "u1", TenantID: "t1", Scopes: s.scopes, AllDeployments: true}, nil
}

type stubStoreServiceVerifier struct{ scopes []string }

func (s stubStoreServiceVerifier) Verify(context.Context, string) (*usertoken.ServiceClaims, error) {
	return &usertoken.ServiceClaims{Subject: "svc:store", TenantID: "t1", Scopes: s.scopes}, nil
}

var es256Token = stubES256Token(`{}`)

func stubES256Token(payload string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"ES256","kid":"k1"}`)) + "." + encode([]byte(payload)) + ".c2ln"
}

func userScopeApp(t *testing.T, scopes []string, owned bool, opts ...func(*router.AdminRouterDeps)) *fiber.App {
	t.Helper()
	deps := fullAdminDeps(t)
	for _, opt := range opts {
		opt(&deps)
	}
	deps.AdminAuth = middleware.NewAdminAuthMiddleware(nil, nil, nil, false).WithUserTokens(stubUserVerifier{scopes: scopes})
	// A route that gets past its scope guard reaches the ownership lookup,
	// which fails here with 404 instead of panicking.
	gateways := gatewaymocks.NewFinder(t)
	if owned {
		gateways.EXPECT().FindByID(mock.Anything, mock.Anything).Maybe().Return(
			&gatewaydomain.Gateway{ID: ids.New[ids.GatewayKind](), Metadata: gatewaydomain.WithTenantID(nil, "t1")}, nil)
	} else {
		gateways.EXPECT().FindByID(mock.Anything, mock.Anything).Maybe().Return(nil, gatewaydomain.ErrNotFound)
	}
	deps.AdminAuthz = middleware.NewAdminAuthzMiddleware(nil, gateways)
	app := fiber.New()
	require.NoError(t, router.NewAdminRouter(deps).BuildRoutes(app))
	return app
}

func concretePath(p string) string {
	id := ids.New[ids.GatewayKind]().String()
	return fiberParam.ReplaceAllString(p, id)
}

func status(t *testing.T, app *fiber.App, method, path, token string) int {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	if token != "" {
		req.Header.Set(fiber.HeaderAuthorization, "Bearer "+token)
	}
	res, err := app.Test(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	return res.StatusCode
}

// Every route behind the admin auth must refuse a user token with no scopes:
// a route that maps to no scope family would otherwise be open to it.
func TestAdminRouterUserTokenWithoutScopesIsDeniedEverywhere(t *testing.T) {
	app := userScopeApp(t, nil, false)
	guarded := 0
	for _, r := range app.GetRoutes(true) {
		switch r.Method {
		case fiber.MethodGet, fiber.MethodPost, fiber.MethodPut, fiber.MethodDelete, fiber.MethodPatch:
		default:
			continue
		}
		path := concretePath(r.Path)
		if status(t, app, r.Method, path, "") != http.StatusUnauthorized {
			continue // not behind the admin auth
		}
		guarded++
		t.Run(r.Method+" "+r.Path, func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, status(t, app, r.Method, path, es256Token))
		})
	}
	require.Greater(t, guarded, 40, "the walk must reach the admin routes")
}

// Every route on a gateway checks the gateway's tenant: a user token with every
// scope from another tenant must not get past it on any of them.
func TestAdminRouterUserTokenFromAnotherTenantIsDeniedOnEveryGatewayRoute(t *testing.T) {
	all := []string{"gateways:write", "llm-store:write", "mcp:write", "activity:read", "analytics:read"}
	app := userScopeApp(t, all, false)
	checked := 0
	for _, r := range app.GetRoutes(true) {
		if !strings.Contains(r.Path, ":gateway_id") {
			continue
		}
		switch r.Method {
		case fiber.MethodGet, fiber.MethodPost, fiber.MethodPut, fiber.MethodDelete, fiber.MethodPatch:
		default:
			continue
		}
		path := concretePath(r.Path)
		if status(t, app, r.Method, path, "") != http.StatusUnauthorized {
			continue // not behind the admin auth
		}
		checked++
		t.Run(r.Method+" "+r.Path, func(t *testing.T) {
			require.Contains(t, []int{http.StatusForbidden, http.StatusNotFound}, status(t, app, r.Method, path, es256Token))
		})
	}
	require.Greater(t, checked, 40, "the walk must reach the gateway routes")
}

// Routes that act on another person refuse a user token whatever its scopes.
func TestAdminRouterUserTokenCannotActOnAnotherPerson(t *testing.T) {
	app := userScopeApp(t, []string{"gateways:admin", "llm-store:admin", "mcp:admin"}, true)
	for _, route := range [][2]string{
		{http.MethodPut, "/v1/tenants/t1/entitlements"},
		{http.MethodPost, "/v1/gateways/G/store/users/bob/llm-key"},
		{http.MethodPut, "/v1/gateways/G/subjects/bob/groups"},
		{http.MethodDelete, "/v1/gateways/G/subjects/bob/sessions"},
		{http.MethodPut, "/v1/gateways/G/auths/A/groups"},
		{http.MethodPost, "/v1/gateways/G/oauth-clients"},
		{http.MethodPost, "/v1/gateways/G/oauth-clients/C/rotate-secret"},
		{http.MethodDelete, "/v1/gateways/G/oauth-clients/C"},
	} {
		t.Run(route[0]+" "+route[1], func(t *testing.T) {
			path := strings.ReplaceAll(route[1], "/G/", "/"+ids.New[ids.GatewayKind]().String()+"/")
			require.Equal(t, http.StatusForbidden, status(t, app, route[0], path, es256Token))
		})
	}
}

func TestAdminRouterStoreDeniesBeforeGatewayLookup(t *testing.T) {
	t.Parallel()
	scopes := []string{"mcp:write", "llm-store:write"}
	deps := fullAdminDeps(t)
	deps.AdminAuth = middleware.NewAdminAuthMiddleware(nil, nil, nil, true).
		WithUserTokens(stubUserVerifier{scopes: scopes}).
		WithServiceTokens(stubStoreServiceVerifier{scopes: scopes})
	gateways := gatewaymocks.NewFinder(t)
	gateways.EXPECT().FindByID(mock.Anything, mock.Anything).Maybe().Return(nil, errors.New("gateway store unavailable"))
	deps.AdminAuthz = middleware.NewAdminAuthzMiddleware(nil, gateways)
	app := fiber.New()
	require.NoError(t, router.NewAdminRouter(deps).BuildRoutes(app))

	base := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + "/store"
	service := stubES256Token(`{"token_use":"service"}`)
	for _, path := range []string{
		"/principal/installs", "/principal/connect-link", "/principal/configure-link", "/users/bob/llm-key",
	} {
		t.Run(path, func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, status(t, app, http.MethodPost, base+path, service))
		})
	}
	for _, path := range []string{"/principal/installs", "/users/bob/llm-key"} {
		t.Run("user "+path, func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, status(t, app, http.MethodPost, base+path, es256Token))
		})
	}
	for _, route := range [][2]string{
		{http.MethodDelete, "/connections/reg"},
		{http.MethodGet, "/user-headers"},
		{http.MethodPut, "/user-headers/reg"},
		{http.MethodDelete, "/user-headers/reg"},
		{http.MethodGet, "/llm-key"},
		{http.MethodPost, "/llm-key"},
		{http.MethodPost, "/llm-key/rotate"},
		{http.MethodDelete, "/llm-key"},
		{http.MethodGet, "/llm-keys"},
		{http.MethodPost, "/llm-keys/key/rotate"},
		{http.MethodDelete, "/llm-keys/key"},
	} {
		t.Run(route[0]+" "+route[1], func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, status(t, app, route[0], base+"/principal"+route[1], service))
		})
	}
	gateways.AssertNumberOfCalls(t, "FindByID", 0)
}

func statusWithBody(t *testing.T, app *fiber.App, method, path, body string) int {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	req.Header.Set(fiber.HeaderAuthorization, "Bearer "+es256Token)
	res, err := app.Test(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	return res.StatusCode
}

// An install takes the recipient and the groups from the body: it is the
// console's, and a user token, even for itself, cannot name groups it is not in.
func TestAdminRouterUserTokenCannotDelegateStoreOperations(t *testing.T) {
	app := userScopeApp(t, []string{"gateways:admin", "llm-store:admin", "mcp:admin"}, true)
	for name, tc := range map[string]struct{ path, body string }{
		"install for another user":         {"/store/principal/installs", `{"principal_sub":"bob","code":"github"}`},
		"install with groups it is not in": {"/store/principal/installs", `{"principal_sub":"u1","code":"github","groups":["admins"]}`},
	} {
		t.Run(name, func(t *testing.T) {
			path := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + tc.path
			require.Equal(t, http.StatusForbidden, statusWithBody(t, app, http.MethodPost, path, tc.body))
		})
	}
}

// Writes on other people's personal MCP values and LLM key budgets, the bulk
// reset included, are the console's.
func TestAdminRouterUserTokenCannotManageOthersCredentials(t *testing.T) {
	app := userScopeApp(t, []string{"gateways:admin", "llm-store:admin", "mcp:admin"}, true)
	registryID := ids.New[ids.RegistryKind]().String()
	for name, tc := range map[string]struct{ method, path, body string }{
		"import values":            {http.MethodPut, "/registries/" + registryID + "/user-headers/values", `{"rows":[{"principal_sub":"bob","values":{"X-Token":"t"}}]}`},
		"reset one owner":          {http.MethodDelete, "/registries/" + registryID + "/user-headers/values?principal_sub=bob", ``},
		"bulk reset":               {http.MethodDelete, "/registries/" + registryID + "/user-headers/values", ``},
		"issue a link":             {http.MethodPost, "/registries/" + registryID + "/user-headers/links", `{"principal_sub":"bob"}`},
		"personal key budget":      {http.MethodPut, "/auths/" + ids.New[ids.AuthKind]().String() + "/budget", `null`},
		"group key budget":         {http.MethodPut, "/key-groups/g1/budget", `{"max":1,"unit":"tokens","time_window":"calendar_day"}`},
		"group key budget removal": {http.MethodDelete, "/key-groups/g1/budget", ``},
	} {
		t.Run(name, func(t *testing.T) {
			path := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + tc.path
			require.Equal(t, http.StatusForbidden, statusWithBody(t, app, tc.method, path, tc.body))
		})
	}
}

// A user token links and unlinks keys with the consumers write scope. The
// personal-consumer refusal lives in the associator, so the handler must mark
// the context for it.
func TestAdminRouterUserTokenLinksKeysWithConsumersWriteScope(t *testing.T) {
	for name, tc := range map[string]struct {
		method     string
		scopes     []string
		wantStatus int
		wantCalled bool
	}{
		"attach with the write scope": {http.MethodPost, []string{"gateways:write"}, http.StatusNoContent, true},
		"detach with the write scope": {http.MethodDelete, []string{"gateways:write"}, http.StatusNoContent, true},
		"attach with the read scope":  {http.MethodPost, []string{"gateways:read"}, http.StatusForbidden, false},
		"detach with the read scope":  {http.MethodDelete, []string{"gateways:read"}, http.StatusForbidden, false},
		"attach without any scope":    {http.MethodPost, nil, http.StatusForbidden, false},
		"detach with another family":  {http.MethodDelete, []string{"mcp:write"}, http.StatusForbidden, false},
	} {
		t.Run(name, func(t *testing.T) {
			associator := appconsumermocks.NewAssociator(t)
			if tc.wantCalled {
				marked := mock.MatchedBy(func(ctx context.Context) bool { return appconsumer.UserScopedFromContext(ctx) })
				if tc.method == http.MethodPost {
					associator.EXPECT().AttachAuth(marked, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				} else {
					associator.EXPECT().DetachAuth(marked, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				}
			}
			app := userScopeApp(t, tc.scopes, true, func(d *router.AdminRouterDeps) {
				d.ConsumerAssociation = consumerhttp.NewAssociationHandler(associator, nil)
			})
			path := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + "/consumers/" +
				ids.New[ids.ConsumerKind]().String() + "/auths/" + ids.New[ids.AuthKind]().String()
			require.Equal(t, tc.wantStatus, status(t, app, tc.method, path, es256Token))
		})
	}
}

// The connect and configure links are minted only for the caller, so a user
// token holding the mcp write scope may ask for them; the guard refuses it
// without. A passing token reaches the ownership lookup, which answers 404.
func TestAdminRouterUserTokenMintsItsOwnStoreLinks(t *testing.T) {
	for _, path := range []string{"/store/principal/connect-link", "/store/principal/configure-link"} {
		for name, tc := range map[string]struct {
			scopes []string
			want   int
		}{
			"mcp write":     {[]string{"mcp:write"}, http.StatusNotFound},
			"mcp admin":     {[]string{"mcp:admin"}, http.StatusNotFound},
			"mcp read":      {[]string{"mcp:read"}, http.StatusForbidden},
			"llm-store":     {[]string{"llm-store:write"}, http.StatusForbidden},
			"gateways only": {[]string{"gateways:write"}, http.StatusForbidden},
			"no scope":      {nil, http.StatusForbidden},
		} {
			t.Run(path+" "+name, func(t *testing.T) {
				app := userScopeApp(t, tc.scopes, false)
				url := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + path
				require.Equal(t, tc.want, status(t, app, http.MethodPost, url, es256Token))
			})
		}
	}
}
