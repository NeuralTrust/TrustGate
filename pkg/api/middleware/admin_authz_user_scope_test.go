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

package middleware_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/app/gateway/mocks"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func scopedApp(t *testing.T, identity middleware.AdminIdentity) (*fiber.App, string) {
	t.Helper()
	gatewayID := ids.New[ids.GatewayKind]()
	gateways := gatewaymocks.NewFinder(t)
	gateways.EXPECT().FindByID(mock.Anything, gatewayID).Maybe().
		Return(&gatewaydomain.Gateway{ID: gatewayID, Metadata: gatewaydomain.WithTenantID(nil, "t1")}, nil)
	authz := middleware.NewAdminAuthzMiddleware(nil, gateways)
	app := fiber.New()
	ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }
	login := func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, identity)
		return c.Next()
	}
	app.All("/gw/:gateway_id/auths", login, authz.RequireGatewayAccess(middleware.ResourceAuths), ok)
	app.All("/gw/:gateway_id/registries", login, authz.RequireGatewayAccess(middleware.ResourceRegistries), ok)
	app.All("/gw/:gateway_id/unmapped", login, authz.RequireGatewayAccess(middleware.AdminResource("other")), ok)
	app.All("/gw/:gateway_id/store", login, authz.RequireStoreGatewayAccess(), authz.RequireStoreScope(middleware.ScopeFamilyMCP), ok)
	return app, "/gw/" + gatewayID.String()
}

func userIdentity(scopes ...string) middleware.AdminIdentity {
	return middleware.AdminIdentity{
		Kind: middleware.AdminIdentityHuman, TenantID: "t1", Subject: "u1", Scopes: scopes, UserScoped: true,
	}
}

func call(t *testing.T, app *fiber.App, method, path string) int {
	t.Helper()
	res, err := app.Test(httptest.NewRequest(method, path, nil))
	require.NoError(t, err)
	return res.StatusCode
}

func TestUserScope_Enforcement(t *testing.T) {
	cases := []struct {
		name   string
		scopes []string
		method string
		path   string
		want   int
	}{
		{"read-only token cannot write", []string{"gateways:read"}, http.MethodPost, "/auths", 403},
		{"read-only token reads", []string{"gateways:read"}, http.MethodGet, "/auths", 200},
		{"write scope writes", []string{"gateways:write"}, http.MethodPut, "/auths", 200},
		{"write implies read", []string{"gateways:write"}, http.MethodGet, "/auths", 200},
		{"admin implies write", []string{"gateways:admin"}, http.MethodDelete, "/auths", 200},
		{"no relevant scope", []string{"alerts:read"}, http.MethodGet, "/auths", 403},
		{"registries are llm-store", []string{"llm-store:read"}, http.MethodGet, "/registries", 200},
		{"gateways scope does not open llm-store", []string{"gateways:write"}, http.MethodGet, "/registries", 403},
		{"unmapped resource fails closed", []string{"gateways:admin", "llm-store:admin", "mcp:admin"}, http.MethodGet, "/unmapped", 403},
		{"store needs the route family", []string{"llm-store:read"}, http.MethodGet, "/store", 403},
		{"store with mcp scope", []string{"mcp:read"}, http.MethodGet, "/store", 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, base := scopedApp(t, userIdentity(tc.scopes...))
			require.Equal(t, tc.want, call(t, app, tc.method, base+tc.path))
		})
	}
}

func TestUserScope_ConsoleUserIsNotScoped(t *testing.T) {
	app, base := scopedApp(t, middleware.AdminIdentity{Kind: middleware.AdminIdentityHuman, TenantID: "t1"})
	require.Equal(t, 200, call(t, app, http.MethodPost, base+"/auths"))
	require.Equal(t, 200, call(t, app, http.MethodPost, base+"/registries"))
}

func TestUserScope_OptionsNeedsWrite(t *testing.T) {
	app, base := scopedApp(t, userIdentity("gateways:read"))
	require.Equal(t, 403, call(t, app, http.MethodOptions, base+"/auths"))
	require.Equal(t, 200, call(t, app, http.MethodHead, base+"/auths"))
}

func TestUserScope_SecretStoreTestIsARead(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	gateways := gatewaymocks.NewFinder(t)
	gateways.EXPECT().FindByID(mock.Anything, gatewayID).Maybe().
		Return(&gatewaydomain.Gateway{ID: gatewayID, Metadata: gatewaydomain.WithTenantID(nil, "t1")}, nil)
	authz := middleware.NewAdminAuthzMiddleware(nil, gateways)
	app := fiber.New()
	login := func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, userIdentity("gateways:read"))
		return c.Next()
	}
	stores := app.Group("/gw/:gateway_id/secret-stores", login)
	ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }
	stores.Post("/:name/test", authz.RequireReadAccess(middleware.ResourceSecretStores), ok)
	stores.Post("/:name/other", authz.RequireGatewayAccess(middleware.ResourceSecretStores), ok)

	base := "/gw/" + gatewayID.String() + "/secret-stores/vault"
	require.Equal(t, 200, call(t, app, http.MethodPost, base+"/test"))
	require.Equal(t, 200, call(t, app, http.MethodPost, base+"/test/"))
	require.Equal(t, 403, call(t, app, http.MethodPost, base+"/other"))
}

func TestStoreScope_RefusesBeforeTheOwnershipLookup(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	gateways := gatewaymocks.NewFinder(t)
	gateways.EXPECT().FindByID(mock.Anything, gatewayID).Maybe().Return(nil, errors.New("db down"))
	authz := middleware.NewAdminAuthzMiddleware(nil, gateways)
	app := fiber.New()
	login := func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, userIdentity("llm-store:read"))
		return c.Next()
	}
	ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }
	app.All("/gw/:gateway_id/store", login, authz.RequireStoreGatewayAccess(), authz.RequireStoreScope(middleware.ScopeFamilyMCP), ok)

	require.Equal(t, 403, call(t, app, http.MethodGet, "/gw/"+gatewayID.String()+"/store"))
	gateways.AssertNotCalled(t, "FindByID", mock.Anything, gatewayID)
}

func TestAdminIdentity_MayReferenceNeedsGatewaysRead(t *testing.T) {
	cases := map[string]struct {
		scopes []string
		want   bool
	}{
		"gateways read":  {[]string{"gateways:read"}, true},
		"gateways write": {[]string{"gateways:write"}, true},
		"llm-store only": {[]string{"llm-store:write"}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			app := fiber.New()
			var got bool
			app.Get("/", func(c *fiber.Ctx) error {
				middleware.StoreAdminIdentity(c, userIdentity(tc.scopes...))
				got = middleware.SecretRefCaller(c, middleware.AdminIdentityFromContext(c)).MayReference
				return c.SendStatus(fiber.StatusOK)
			})
			_, err := app.Test(httptest.NewRequest(http.MethodGet, "/", nil))
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// store:self opens the caller's own Store routes for a person, never for a
// tenant service token, and never the other Store routes.
func TestStoreSelfScope(t *testing.T) {
	service := userIdentity("store:self")
	service.ServiceToken = true
	for name, tc := range map[string]struct {
		identity middleware.AdminIdentity
		path     string
		want     int
	}{
		"user token on its own route":    {userIdentity("store:self"), "/self", 200},
		"user token on another route":    {userIdentity("store:self"), "/store", 403},
		"service token on its own route": {service, "/self", 403},
		"mcp scope still opens it":       {userIdentity("mcp:write"), "/self", 200},
		"no scope":                       {userIdentity(), "/self", 403},
	} {
		t.Run(name, func(t *testing.T) {
			gatewayID := ids.New[ids.GatewayKind]()
			gateways := gatewaymocks.NewFinder(t)
			gateways.EXPECT().FindByID(mock.Anything, gatewayID).Maybe().
				Return(&gatewaydomain.Gateway{ID: gatewayID, Metadata: gatewaydomain.WithTenantID(nil, "t1")}, nil)
			authz := middleware.NewAdminAuthzMiddleware(nil, gateways)
			app := fiber.New()
			login := func(c *fiber.Ctx) error {
				middleware.StoreAdminIdentity(c, tc.identity)
				return c.Next()
			}
			ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }
			app.Post("/gw/:gateway_id/self", login, authz.RequireStoreGatewayAccess(), authz.DenyScopedServiceToken(), authz.RequireStoreSelfScope(middleware.ScopeFamilyMCP), ok)
			app.Post("/gw/:gateway_id/store", login, authz.RequireStoreGatewayAccess(), authz.RequireStoreScope(middleware.ScopeFamilyMCP), ok)
			require.Equal(t, tc.want, call(t, app, http.MethodPost, "/gw/"+gatewayID.String()+tc.path))
		})
	}
}
