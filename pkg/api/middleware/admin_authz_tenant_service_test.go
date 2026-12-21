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
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/app/gateway/mocks"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/mock"
)

func tenantServiceIdentity(tenant string, scopes ...string) middleware.AdminIdentity {
	return middleware.AdminIdentity{
		Kind: middleware.AdminIdentityHuman, TenantID: tenant, Subject: "svc:app",
		Scopes: scopes, UserScoped: true, ServiceToken: true,
	}
}

// consoleWriteApp mirrors the console-write routes: a gateway guard on auths,
// then the person-or-tenant-service chain.
func consoleWriteApp(t *testing.T, identity middleware.AdminIdentity) (*fiber.App, string) {
	t.Helper()
	gatewayID := ids.New[ids.GatewayKind]()
	gateways := gatewaymocks.NewFinder(t)
	gateways.EXPECT().FindByID(mock.Anything, gatewayID).Maybe().
		Return(&gatewaydomain.Gateway{ID: gatewayID, Metadata: gatewaydomain.WithTenantID(nil, "t1")}, nil)
	authz := middleware.NewAdminAuthzMiddleware(nil, gateways)
	ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }
	app := fiber.New()
	login := func(c *fiber.Ctx) error {
		middleware.StoreAdminIdentity(c, identity)
		return c.Next()
	}
	app.Put("/gw/:gateway_id/auths/budget", login, authz.RequireGatewayAccess(middleware.ResourceAuths),
		authz.DenyUserToken(), authz.RequireInteractiveOrTenantService(), ok)
	app.Get("/models-catalog", login, authz.RequireInteractiveOrTenantService(),
		authz.RequireUserScope(middleware.ScopeFamilyLLMStore), authz.RequireCatalogRegistryAccess(), ok)
	app.Get("/mcp-catalog", login, authz.RequireInteractiveOrTenantService(),
		authz.RequireUserScope(middleware.ScopeFamilyMCP), ok)
	return app, "/gw/" + gatewayID.String()
}

func TestConsoleWrite_TenantServiceToken(t *testing.T) {
	hs256Service := middleware.AdminIdentity{
		Kind: middleware.AdminIdentityService, GatewayID: "", TenantID: "t1", Scopes: []string{"auths:write"},
	}
	cases := []struct {
		name     string
		identity middleware.AdminIdentity
		path     string
		want     int
	}{
		{"service token with gateways:write", tenantServiceIdentity("t1", "gateways:write"), "/auths/budget", 200},
		{"service token with gateways:read only", tenantServiceIdentity("t1", "gateways:read"), "/auths/budget", 403},
		{"service token without the scope", tenantServiceIdentity("t1", "llm-store:write"), "/auths/budget", 403},
		{"service token of another tenant", tenantServiceIdentity("t2", "gateways:write"), "/auths/budget", 404},
		{"user token is still refused", userIdentity("gateways:write"), "/auths/budget", 403},
		{"HS256 console user passes", middleware.AdminIdentity{Kind: middleware.AdminIdentityHuman, TenantID: "t1"}, "/auths/budget", 200},
		{"HS256 gateway credential is still refused", hs256Service, "/auths/budget", 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, base := consoleWriteApp(t, tc.identity)
			if got := call(t, app, http.MethodPut, base+tc.path); got != tc.want {
				t.Fatalf("status = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCatalogs_TenantServiceToken(t *testing.T) {
	cases := []struct {
		name     string
		identity middleware.AdminIdentity
		path     string
		want     int
	}{
		{"models with llm-store:read", tenantServiceIdentity("t1", "llm-store:read"), "/models-catalog", 200},
		{"models without the scope", tenantServiceIdentity("t1", "mcp:read"), "/models-catalog", 403},
		{"mcp with mcp:read", tenantServiceIdentity("t1", "mcp:read"), "/mcp-catalog", 200},
		{"mcp without the scope", tenantServiceIdentity("t1", "llm-store:read"), "/mcp-catalog", 403},
		{"user token with the scope still passes", userIdentity("mcp:read"), "/mcp-catalog", 200},
		{"HS256 gateway credential is refused", middleware.AdminIdentity{Kind: middleware.AdminIdentityService, Scopes: []string{"auths:read"}}, "/mcp-catalog", 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, _ := consoleWriteApp(t, tc.identity)
			if got := call(t, app, http.MethodGet, tc.path); got != tc.want {
				t.Fatalf("status = %d, want %d", got, tc.want)
			}
		})
	}
}
