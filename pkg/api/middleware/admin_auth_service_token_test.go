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
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	gatewaymocks "github.com/NeuralTrust/TrustGate/pkg/app/gateway/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/gofiber/fiber/v2"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func serviceTokenClaims(tenant, scope string) golangjwt.MapClaims {
	c := userClaims()
	c["sub"] = "svc:datacore"
	c["aud"] = "trustgate:service"
	c["token_use"] = "service"
	c["scope"] = scope
	delete(c, "deployments")
	delete(c, "email")
	c["groups"] = []string{"ignored"}
	if tenant == "" {
		delete(c, "tenant_id")
	} else {
		c["tenant_id"] = tenant
	}
	return c
}

// serviceTokenApp wires the real verifiers and middleware around stub routes.
func serviceTokenApp(t *testing.T, f *jwksFixture) (*fiber.App, *userTokenApp) {
	t.Helper()
	base := newUserTokenApp(t, f, true) // installs the metric reader
	cfg := usertoken.Config{Issuer: userIssuer, Audience: userAudience, JWKSURL: f.srv.URL}
	uv, err := usertoken.New(cfg)
	require.NoError(t, err)
	mgr := jwt.NewJwtManager(&config.ServerConfig{SecretKey: userSecret})
	auth := middleware.NewAdminAuthMiddleware(slog.New(slog.NewTextHandler(io.Discard, nil)), mgr, nil, true).
		WithUserTokens(uv).WithServiceTokens(uv.Service())

	gateways := gatewaymocks.NewFinder(t)
	gateways.EXPECT().FindByID(mock.Anything, mock.Anything).Maybe().Return(
		&gatewaydomain.Gateway{ID: ids.New[ids.GatewayKind](), Metadata: gatewaydomain.WithTenantID(nil, "tenant-1")}, nil)
	authz := middleware.NewAdminAuthzMiddleware(nil, gateways)

	ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }
	app := fiber.New()
	auths := app.Group("/v1/gateways/:gateway_id/auths", auth.Middleware(), authz.RequireGatewayAccess(middleware.ResourceAuths))
	auths.Get("", ok)
	auths.Post("", ok)
	app.Post("/v1/gateways/:gateway_id/store/principal/llm-key", auth.Middleware(), authz.RequireInteractiveIdentity(), ok)
	app.Get("/v1/gateways", auth.Middleware(), authz.RequireGatewayCollectionAccess(), ok)
	app.Put("/v1/tenants/:tenant_id/entitlements", auth.Middleware(), authz.DenyUserScoped(), func(c *fiber.Ctx) error {
		if middleware.AdminIdentityFromContext(c).Kind != middleware.AdminIdentityPlatform {
			return c.SendStatus(fiber.StatusUnprocessableEntity)
		}
		return c.SendStatus(fiber.StatusOK)
	})
	return app, base
}

func TestAdminAuth_ServiceToken_Routes(t *testing.T) {
	f := newJWKSFixture(t)
	app, _ := serviceTokenApp(t, f)
	gw := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + "/auths"
	key := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + "/store/principal/llm-key"
	const platform = "/v1/tenants/tenant-1/entitlements"

	hs, err := jwt.NewJwtManager(&config.ServerConfig{SecretKey: userSecret}).CreateToken()
	require.NoError(t, err)
	userTok := f.sign(t, userKID, userClaims())
	userScopedTok := func(scope string) string {
		c := userClaims()
		c["scope"] = scope
		return f.sign(t, userKID, c)
	}

	tests := []struct {
		name         string
		method, path string
		token        string
		want         int
	}{
		{"tenant service token reads with scope", http.MethodGet, gw, f.sign(t, userKID, serviceTokenClaims("tenant-1", "gateways:read")), 200},
		{"tenant service token writes with scope", http.MethodPost, gw, f.sign(t, userKID, serviceTokenClaims("tenant-1", "gateways:write")), 200},
		{"tenant service token writes without scope", http.MethodPost, gw, f.sign(t, userKID, serviceTokenClaims("tenant-1", "gateways:read")), 403},
		{"tenant service token reads collection", http.MethodGet, "/v1/gateways", f.sign(t, userKID, serviceTokenClaims("tenant-1", "gateways:read")), 200},
		{"tenant service token of another tenant", http.MethodGet, gw, f.sign(t, userKID, serviceTokenClaims("tenant-2", "gateways:read")), 404},
		{"tenant service token on platform route", http.MethodPut, platform, f.sign(t, userKID, serviceTokenClaims("tenant-1", "gateways:admin")), 403},
		{"platform service token on platform route", http.MethodPut, platform, f.sign(t, userKID, serviceTokenClaims("", "platform:admin")), 200},
		{"platform service token on tenant route", http.MethodGet, gw, f.sign(t, userKID, serviceTokenClaims("", "platform:admin")), 200},
		{"user token on platform route", http.MethodPut, platform, userScopedTok("gateways:admin"), 403},
		{"tenant service token on person-only route", http.MethodPost, key, f.sign(t, userKID, serviceTokenClaims("tenant-1", "llm-store:write")), 403},
		{"user token on person-only route", http.MethodPost, key, f.sign(t, userKID, userClaims()), 200},
		{"user token with read scope reads", http.MethodGet, gw, userTok, 200},
		{"hs256 platform token on platform route", http.MethodPut, platform, platformHS256(t), 200},
		{"hs256 admin token on tenant route", http.MethodGet, gw, hs, 200},
		{"hs256 token without tenant or platform claim", http.MethodPut, platform, plainHS256(t), 401},
		{"service token with wrong aud", http.MethodGet, gw, f.sign(t, userKID, withAud(serviceTokenClaims("tenant-1", "gateways:read"), "trustgate")), 401},
		{"service token with another service aud", http.MethodGet, gw, f.sign(t, userKID, withAud(serviceTokenClaims("tenant-1", "gateways:read"), "datacore:service")), 401},
		{"service token expired", http.MethodGet, gw, f.sign(t, userKID, withExp(serviceTokenClaims("tenant-1", "gateways:read"))), 401},
		{"user token with token_use service", http.MethodGet, gw, f.sign(t, userKID, withUse(userClaims(), "service")), 401},
		{"user token with token_use other", http.MethodGet, gw, f.sign(t, userKID, withUse(userClaims(), "machine")), 401},
		{"tenant-less service token without platform:admin", http.MethodPut, platform, f.sign(t, userKID, serviceTokenClaims("", "gateways:read")), 401},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+tt.token)
			res, err := app.Test(req)
			require.NoError(t, err)
			require.NoError(t, res.Body.Close())
			require.Equal(t, tt.want, res.StatusCode)
		})
	}
}

func platformHS256(t *testing.T) string { return signHS256(t, true) }
func plainHS256(t *testing.T) string    { return signHS256(t, false) }

func signHS256(t *testing.T, platform bool) string {
	t.Helper()
	claims := &jwt.Claims{
		PlatformAdmin: platform,
		RegisteredClaims: golangjwt.RegisteredClaims{
			ExpiresAt: golangjwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	}
	tok, err := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, claims).SignedString([]byte(userSecret))
	require.NoError(t, err)
	return tok
}

func withAud(c golangjwt.MapClaims, aud string) golangjwt.MapClaims { c["aud"] = aud; return c }
func withUse(c golangjwt.MapClaims, use string) golangjwt.MapClaims { c["token_use"] = use; return c }
func withExp(c golangjwt.MapClaims) golangjwt.MapClaims {
	c["exp"] = time.Now().Add(-time.Hour).Unix()
	return c
}

func TestAdminAuth_ServiceToken_IdentityAndMetric(t *testing.T) {
	f := newJWKSFixture(t)
	app, base := serviceTokenApp(t, f)
	// Check the auth metric through the gateway collection route.
	req := httptest.NewRequest(http.MethodGet, "/v1/gateways", nil)
	req.Header.Set("Authorization", "Bearer "+f.sign(t, userKID, serviceTokenClaims("tenant-1", "gateways:read")))
	res, err := app.Test(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.EqualValues(t, 1, base.count(t, "ES256", "ok"))

	req = httptest.NewRequest(http.MethodGet, "/v1/gateways", nil)
	req.Header.Set("Authorization", "Bearer "+f.sign(t, userKID, withAud(serviceTokenClaims("tenant-1", "gateways:read"), "trustgate")))
	res, err = app.Test(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.EqualValues(t, 1, base.count(t, "ES256", "rejected"))
}

func TestAdminAuth_ServiceToken_Identities(t *testing.T) {
	f := newJWKSFixture(t)
	cfg := usertoken.Config{Issuer: userIssuer, Audience: userAudience, JWKSURL: f.srv.URL}
	uv, err := usertoken.New(cfg)
	require.NoError(t, err)
	sv := uv.Service()

	for name, tc := range map[string]struct {
		tenant, scope string
		want          middleware.AdminIdentity
	}{
		"tenant": {"tenant-1", "gateways:read mcp:write", middleware.AdminIdentity{
			Kind: middleware.AdminIdentityHuman, TenantID: "tenant-1", Subject: "svc:datacore", Issuer: userIssuer,
			Scopes: []string{"gateways:read", "mcp:write"}, UserScoped: true, ServiceToken: true,
		}},
		"platform": {"", "platform:admin", middleware.AdminIdentity{
			Kind: middleware.AdminIdentityPlatform, Subject: "svc:datacore", Issuer: userIssuer, ServiceToken: true,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			auth := middleware.NewAdminAuthMiddleware(nil, nil, nil, false).WithUserTokens(uv).WithServiceTokens(sv)
			var got middleware.AdminIdentity
			app := fiber.New()
			app.Get("/", auth.Middleware(), func(c *fiber.Ctx) error {
				got = middleware.AdminIdentityFromContext(c)
				return c.SendStatus(fiber.StatusOK)
			})
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+f.sign(t, userKID, serviceTokenClaims(tc.tenant, tc.scope)))
			res, err := app.Test(req)
			require.NoError(t, err)
			require.NoError(t, res.Body.Close())
			require.Equal(t, http.StatusOK, res.StatusCode)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestAdminAuth_ES256Audit(t *testing.T) {
	t.Parallel()
	f := newJWKSFixture(t)
	uv, err := usertoken.New(usertoken.Config{Issuer: userIssuer, Audience: userAudience, JWKSURL: f.srv.URL})
	require.NoError(t, err)

	for _, tc := range []struct {
		name, path, kind string
		claims           golangjwt.MapClaims
		status           int
	}{
		{"tenant service", "/gateways", "tenant_service", serviceTokenClaims("tenant-1", "gateways:read"), 200},
		{"denied service", "/catalog", "tenant_service", serviceTokenClaims("tenant-1", "llm-store:read"), 403},
		{"platform service", "/catalog", "platform_service", serviceTokenClaims("", "platform:admin"), 200},
		{"user", "/catalog", "human", userClaims(), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&output, nil))
			auth := middleware.NewAdminAuthMiddleware(logger, nil, nil, true).WithUserTokens(uv).WithServiceTokens(uv.Service())
			authz := middleware.NewAdminAuthzMiddleware(logger, nil)
			app := fiber.New()
			app.Use(middleware.NewAccessLogMiddleware(logger).Middleware(), auth.Middleware())
			ok := func(c *fiber.Ctx) error { return c.SendStatus(http.StatusOK) }
			app.Get("/gateways", authz.RequireGatewayCollectionAccess(), ok)
			app.Get("/catalog", authz.RequireInteractiveIdentity(), authz.RequireCatalogRegistryAccess(), ok)
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Authorization", "Bearer "+f.sign(t, userKID, tc.claims))
			res, err := app.Test(req)
			require.NoError(t, err)
			require.NoError(t, res.Body.Close())
			require.Equal(t, tc.status, res.StatusCode)

			want := []string{"http access"}
			if tc.status == http.StatusForbidden {
				want = append(want, "admin authorization denied")
			}
			var messages []string
			for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
				var record struct {
					Message string `json:"msg"`
					Issuer  string `json:"token_issuer"`
					Kind    string `json:"identity_kind"`
				}
				require.NoError(t, json.Unmarshal(line, &record))
				require.Equal(t, userIssuer, record.Issuer)
				require.Equal(t, tc.kind, record.Kind)
				messages = append(messages, record.Message)
			}
			require.ElementsMatch(t, want, messages)
		})
	}
}
