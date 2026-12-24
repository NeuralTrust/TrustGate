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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	configsynchttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/configsync"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	revokermocks "github.com/NeuralTrust/TrustGate/pkg/app/configsyncrevocation/mocks"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/app/gateway/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	jwtmocks "github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/NeuralTrust/TrustGate/pkg/infra/repository/configsyncconn"
	"github.com/NeuralTrust/TrustGate/pkg/server/router"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const configSyncTestSecret = "secret"

type stubScopedServiceVerifier struct {
	tenant string
	scopes []string
}

func (s stubScopedServiceVerifier) Verify(context.Context, string) (*usertoken.ServiceClaims, error) {
	return &usertoken.ServiceClaims{Subject: "svc", TenantID: s.tenant, Scopes: s.scopes}, nil
}

// configSyncApp wires the real revocation and connections handlers behind the
// admin auth. The gateway finder owns `own` for tenant "t1" and `foreign` for "t2".
func configSyncApp(t *testing.T, tenant string, scopes []string, machine *jwt.ServiceClaims, own, foreign ids.GatewayID) *fiber.App {
	t.Helper()
	gateways := gatewaymocks.NewFinder(t)
	gateways.EXPECT().FindByID(mock.Anything, own).Maybe().
		Return(&gatewaydomain.Gateway{ID: own, Metadata: gatewaydomain.WithTenantID(nil, "t1")}, nil)
	gateways.EXPECT().FindByID(mock.Anything, foreign).Maybe().
		Return(&gatewaydomain.Gateway{ID: foreign, Metadata: gatewaydomain.WithTenantID(nil, "t2")}, nil)

	verifier := jwtmocks.NewServiceVerifier(t)
	verifier.EXPECT().Enabled().Maybe().Return(true)
	verifier.EXPECT().Verify(mock.Anything).Maybe().Return(machine, nil)

	revoker := revokermocks.NewRevoker(t)
	revoker.EXPECT().Revoke(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Maybe().Return(nil)

	app := fiber.New()
	require.NoError(t, router.NewAdminRouter(router.AdminRouterDeps{
		MiddlewareTransport: middleware.NewTransport(),
		AdminAuth: middleware.NewAdminAuthMiddleware(nil, jwt.NewJwtManager(&config.ServerConfig{SecretKey: configSyncTestSecret}), verifier, true).
			WithUserTokens(stubUserVerifier{scopes: scopes}).
			WithServiceTokens(stubScopedServiceVerifier{tenant: tenant, scopes: scopes}),
		AdminAuthz:             middleware.NewAdminAuthzMiddleware(nil, gateways),
		RevokeConfigSyncTokens: configsynchttp.NewRevokeTokensHandler(revoker),
		ListConfigSyncConnections: configsynchttp.NewListConnectionsHandler(fakeConnectionLister{
			byScope: map[string][]configsyncconn.Connection{own.String(): {{Scope: own.String(), InstanceID: "dp"}}},
		}),
	}).BuildRoutes(app))
	return app
}

func configSyncCall(t *testing.T, app *fiber.App, method, path, token string) int {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(`{"jtis":["a1"]}`))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	req.Header.Set(fiber.HeaderAuthorization, "Bearer "+token)
	res, err := app.Test(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	return res.StatusCode
}

func TestAdminRouterConfigSyncAcceptsTenantServiceToken(t *testing.T) {
	t.Parallel()
	own, foreign := ids.New[ids.GatewayKind](), ids.New[ids.GatewayKind]()
	service := stubES256Token(`{"token_use":"service"}`)
	revoke := func(g ids.GatewayID) string { return "/v1/gateways/" + g.String() + "/config-sync/revocations" }
	list := func(g ids.GatewayID) string { return "/v1/config-sync/connections?scope=" + g.String() }

	t.Run("revocation with the write scope on its own gateway", func(t *testing.T) {
		app := configSyncApp(t, "t1", []string{"gateways:write"}, nil, own, foreign)
		require.Equal(t, http.StatusNoContent, configSyncCall(t, app, http.MethodPost, revoke(own), service))
	})
	t.Run("revocation with the read scope only", func(t *testing.T) {
		app := configSyncApp(t, "t1", []string{"gateways:read"}, nil, own, foreign)
		require.Equal(t, http.StatusForbidden, configSyncCall(t, app, http.MethodPost, revoke(own), service))
	})
	t.Run("revocation on a foreign gateway", func(t *testing.T) {
		app := configSyncApp(t, "t1", []string{"gateways:write"}, nil, own, foreign)
		require.Equal(t, http.StatusNotFound, configSyncCall(t, app, http.MethodPost, revoke(foreign), service))
	})
	t.Run("connections with the read scope on its own gateway", func(t *testing.T) {
		app := configSyncApp(t, "t1", []string{"gateways:read"}, nil, own, foreign)
		require.Equal(t, http.StatusOK, configSyncCall(t, app, http.MethodGet, list(own), service))
	})
	t.Run("connections without the gateways scope", func(t *testing.T) {
		app := configSyncApp(t, "t1", []string{"mcp:read"}, nil, own, foreign)
		require.Equal(t, http.StatusForbidden, configSyncCall(t, app, http.MethodGet, list(own), service))
	})
	t.Run("connections on a foreign gateway", func(t *testing.T) {
		app := configSyncApp(t, "t1", []string{"gateways:read"}, nil, own, foreign)
		require.Equal(t, http.StatusNotFound, configSyncCall(t, app, http.MethodGet, list(foreign), service))
	})
	t.Run("connections without scope", func(t *testing.T) {
		app := configSyncApp(t, "t1", []string{"gateways:read"}, nil, own, foreign)
		require.Equal(t, http.StatusBadRequest, configSyncCall(t, app, http.MethodGet, "/v1/config-sync/connections", service))
	})
}

func TestAdminRouterConfigSyncKeepsRefusingGatewayBoundServiceCredential(t *testing.T) {
	t.Parallel()
	own, foreign := ids.New[ids.GatewayKind](), ids.New[ids.GatewayKind]()
	machine := &jwt.ServiceClaims{
		TenantID: "t1", GatewayID: own.String(),
		Scopes: []string{"gateways:write", "gateways:read"},
	}
	app := configSyncApp(t, "t1", nil, machine, own, foreign)
	// Not an ES256 shape, so it takes the gateway-bound service path.
	bearer := "eyJhbGciOiJSUzI1NiJ9.e30.machine"
	require.Equal(t, http.StatusForbidden, configSyncCall(t, app, http.MethodPost, "/v1/gateways/"+own.String()+"/config-sync/revocations", bearer))
	require.Equal(t, http.StatusForbidden, configSyncCall(t, app, http.MethodGet, "/v1/config-sync/connections?scope="+own.String(), bearer))
}

func TestAdminRouterConfigSyncKeepsConsoleAndPlatformTokens(t *testing.T) {
	t.Parallel()
	own, foreign := ids.New[ids.GatewayKind](), ids.New[ids.GatewayKind]()
	app := configSyncApp(t, "t1", nil, nil, own, foreign)
	tenant := signConsoleToken(t, configSyncTestSecret, "t1")
	platform := signPlatformToken(t, configSyncTestSecret)
	revoke := "/v1/gateways/" + own.String() + "/config-sync/revocations"
	list := "/v1/config-sync/connections?scope=" + own.String()

	require.Equal(t, http.StatusNoContent, configSyncCall(t, app, http.MethodPost, revoke, tenant))
	require.Equal(t, http.StatusOK, configSyncCall(t, app, http.MethodGet, list, tenant))
	require.Equal(t, http.StatusBadRequest, configSyncCall(t, app, http.MethodGet, "/v1/config-sync/connections", tenant))
	require.Equal(t, http.StatusNoContent, configSyncCall(t, app, http.MethodPost, revoke, platform))
	require.Equal(t, http.StatusOK, configSyncCall(t, app, http.MethodGet, "/v1/config-sync/connections", platform))
}
