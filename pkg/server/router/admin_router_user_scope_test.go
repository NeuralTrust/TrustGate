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
	storehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appconsumermocks "github.com/NeuralTrust/TrustGate/pkg/app/consumer/mocks"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/app/gateway/mocks"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/NeuralTrust/TrustGate/pkg/server/router"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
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
	// Handlers here have no dependencies; a route past authz may panic into a 500.
	app.Use(recover.New())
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
	all := []string{"gateways:write", "llm-store:write", "mcp:write", "activity:read", "analytics:read", "store:self"}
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
	require.Equal(t, http.StatusForbidden, status(t, app, http.MethodPost, base+"/users/bob/llm-key", es256Token))
	for _, path := range []string{
		"/principal/installs", "/principal/connect-link", "/principal/configure-link",
	} {
		t.Run(path, func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, status(t, app, http.MethodPost, base+path, service))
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

	// A tenant service token with the scope is not refused for issuing a user key:
	// it reaches the tenant lookup, which the stub fails.
	require.Equal(t, http.StatusInternalServerError, status(t, app, http.MethodPost, base+"/users/bob/llm-key", service))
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

// A user token installs only for its own sub, whatever its scopes.
func TestAdminRouterUserTokenCannotDelegateStoreOperations(t *testing.T) {
	for _, scopes := range [][]string{{"gateways:admin", "llm-store:admin", "mcp:admin"}, {"store:self"}} {
		app := userScopeApp(t, scopes, true)
		path := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + "/store/principal/installs"
		require.Equal(t, http.StatusForbidden, statusWithBody(t, app, http.MethodPost, path, `{"principal_sub":"bob","code":"github"}`))
	}
}

type stubPrincipalActions struct{}

func (stubPrincipalActions) InstallFor(context.Context, appstore.OnBehalfInstallRequest) (*appstore.InstallResult, error) {
	return &appstore.InstallResult{}, nil
}

func (stubPrincipalActions) LinkFor(context.Context, appstore.PrincipalConnectRequest) (*appstore.PrincipalConnectLink, error) {
	return &appstore.PrincipalConnectLink{}, nil
}

type stubConfigureLinker struct{}

func (stubConfigureLinker) LinkFor(context.Context, appstore.PrincipalConfigureRequest) (*appstore.PrincipalConfigureLink, error) {
	return &appstore.PrincipalConfigureLink{}, nil
}

// A user token with mcp:write acts for its own sub on installs and links, and only its own.
func TestAdminRouterMCPWriteTokenActsOnlyForItself(t *testing.T) {
	actions := stubPrincipalActions{}
	app := userScopeApp(t, []string{"mcp:write"}, true, func(d *router.AdminRouterDeps) {
		d.StorePrincipal = storehttp.NewPrincipalHandler(nil, actions, actions, stubConfigureLinker{})
	})
	base := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + "/store/principal/"
	for _, route := range []string{"installs", "connect-link", "configure-link"} {
		t.Run(route, func(t *testing.T) {
			body := func(sub string) string { return `{"principal_sub":"` + sub + `","code":"github"}` }
			require.Equal(t, http.StatusOK, statusWithBody(t, app, http.MethodPost, base+route, body("u1")))
			require.Equal(t, http.StatusForbidden, statusWithBody(t, app, http.MethodPost, base+route, body("bob")))
		})
	}
}

// store:self opens the caller's own Store routes and nothing else.
func TestAdminRouterStoreSelfOpensOnlyThePortalRoutes(t *testing.T) {
	app := userScopeApp(t, []string{"store:self"}, true)
	portal, others := 0, 0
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
		mine := strings.HasPrefix(r.Path, "/v1/gateways/:gateway_id/store/principal")
		if mine {
			portal++
		} else {
			others++
		}
		t.Run(r.Method+" "+r.Path, func(t *testing.T) {
			got := status(t, app, r.Method, path, es256Token)
			if mine {
				require.NotContains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, got)
				return
			}
			require.Equal(t, http.StatusForbidden, got)
		})
	}
	require.GreaterOrEqual(t, portal, 15, "the walk must reach every portal route")
	require.Greater(t, others, 40, "the walk must reach the other admin routes")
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

type stubAppServiceVerifier struct{ scopes []string }

func (s stubAppServiceVerifier) Verify(context.Context, string) (*usertoken.ServiceClaims, error) {
	return &usertoken.ServiceClaims{Subject: "svc:app", TenantID: "t1", Scopes: s.scopes}, nil
}

func serviceTokenApp(t *testing.T, scopes []string, owned bool) *fiber.App {
	t.Helper()
	deps := fullAdminDeps(t)
	deps.AdminAuth = middleware.NewAdminAuthMiddleware(nil, nil, nil, false).
		WithUserTokens(stubUserVerifier{scopes: scopes}).
		WithServiceTokens(stubAppServiceVerifier{scopes: scopes})
	gateways := gatewaymocks.NewFinder(t)
	if owned {
		gateways.EXPECT().FindByID(mock.Anything, mock.Anything).Maybe().Return(
			&gatewaydomain.Gateway{ID: ids.New[ids.GatewayKind](), Metadata: gatewaydomain.WithTenantID(nil, "t1")}, nil)
	} else {
		gateways.EXPECT().FindByID(mock.Anything, mock.Anything).Maybe().Return(nil, gatewaydomain.ErrNotFound)
	}
	deps.AdminAuthz = middleware.NewAdminAuthzMiddleware(nil, gateways)
	app := fiber.New()
	app.Use(recover.New())
	require.NoError(t, router.NewAdminRouter(deps).BuildRoutes(app))
	return app
}

// The tenant service token reaches every console-write route its family scope
// covers, and nothing else; a person user token stays out of the routes the
// scope catalog does not cover.
func TestAdminRouterTenantServiceToken(t *testing.T) {
	gw := "/v1/gateways/" + ids.New[ids.GatewayKind]().String()
	authID := ids.New[ids.AuthKind]().String()
	consumerID := ids.New[ids.ConsumerKind]().String()
	service := stubES256Token(`{"token_use":"service"}`)

	type route struct {
		method, path, scope string
		gateway             bool // behind a gateway ownership check
		personDenied        bool // a person user token with every scope gets 403
	}
	routes := []route{
		{http.MethodPut, gw + "/auths/" + authID + "/budget", "gateways:write", true, true},
		{http.MethodPut, gw + "/auths/" + authID + "/groups", "gateways:write", true, true},
		{http.MethodDelete, gw + "/auths/" + authID, "gateways:write", true, false},
		{http.MethodPut, gw + "/subjects/bob/groups", "gateways:write", true, true},
		{http.MethodDelete, gw + "/subjects/bob/sessions", "gateways:write", true, true},
		{http.MethodPut, gw + "/key-groups/g1/budget", "gateways:write", true, true},
		{http.MethodDelete, gw + "/key-groups/g1/budget", "gateways:write", true, true},
		{http.MethodPost, gw + "/oauth-clients", "gateways:write", true, true},
		{http.MethodPost, gw + "/oauth-clients/c1/rotate-secret", "gateways:write", true, true},
		{http.MethodDelete, gw + "/oauth-clients/c1", "gateways:write", true, true},
		{http.MethodPost, gw + "/store/users/bob/llm-key", "llm-store:write", true, true},
		{http.MethodPost, gw + "/consumers/" + consumerID + "/auths/" + authID, "gateways:write", true, false},
		{http.MethodDelete, gw + "/consumers/" + consumerID + "/auths/" + authID, "gateways:write", true, false},
		{http.MethodGet, "/v1/providers-catalog", "llm-store:read", false, false},
		{http.MethodGet, "/v1/models-catalog", "llm-store:read", false, false},
		{http.MethodGet, "/v1/mcp-servers-catalog", "mcp:read", false, false},
	}
	all := []string{"gateways:admin", "llm-store:admin", "mcp:admin"}
	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			require.Contains(t, []int{http.StatusForbidden}, status(t, serviceTokenApp(t, []string{"analytics:read"}, true), rt.method, rt.path, service), "missing scope")
			got := status(t, serviceTokenApp(t, []string{rt.scope}, true), rt.method, rt.path, service)
			require.NotContains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, got, "family scope")
			if rt.gateway {
				require.Equal(t, http.StatusNotFound, status(t, serviceTokenApp(t, []string{rt.scope}, false), rt.method, rt.path, service), "another tenant")
			}
			if rt.personDenied {
				require.Equal(t, http.StatusForbidden, status(t, serviceTokenApp(t, all, true), rt.method, rt.path, es256Token), "person user token")
			}
		})
	}
}
