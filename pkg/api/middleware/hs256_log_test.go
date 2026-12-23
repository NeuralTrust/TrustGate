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
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/gofiber/fiber/v2"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func hs256Token(t *testing.T, secret string, claims golangjwt.MapClaims) string {
	t.Helper()
	raw, err := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, claims).SignedString([]byte(secret))
	require.NoError(t, err)
	return raw
}

func hs256Claims(extra golangjwt.MapClaims) golangjwt.MapClaims {
	c := golangjwt.MapClaims{
		"iss":       "console",
		"sub":       "user-1",
		"user_id":   "user-1",
		"tenant_id": "tenant-1",
		"exp":       time.Now().Add(time.Hour).Unix(),
	}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

func hs256Request(t *testing.T, app *fiber.App, token, ua string) int {
	t.Helper()
	req := httptest.NewRequest(fiber.MethodGet, "/protected?secret=1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(fiber.HeaderUserAgent, ua)
	resp, err := app.Test(req)
	require.NoError(t, err)
	return resp.StatusCode
}

func TestAdminAuth_HS256CallerLog(t *testing.T) {
	const secret = "log-secret"
	tests := []struct {
		name       string
		token      func(t *testing.T) string
		wantStatus int
		wantLines  int
		contains   []string
		absent     []string
	}{
		{
			name:       "accepted logs the verified claims",
			token:      func(t *testing.T) string { return hs256Token(t, secret, hs256Claims(nil)) },
			wantStatus: fiber.StatusOK,
			wantLines:  1,
			contains: []string{
				`msg="hs256 token"`, "level=INFO", "result=accepted", "iss=console", "sub=user-1",
				"user_id=user-1", "tenant=tenant-1", "method=GET", "path=/protected", "user_agent=svc/1.0",
			},
			absent: []string{"unverified", "secret=1", "email"},
		},
		{
			name: "rejected logs unverified claims",
			token: func(t *testing.T) string {
				return hs256Token(t, "wrong-secret", hs256Claims(nil))
			},
			wantStatus: fiber.StatusUnauthorized,
			wantLines:  1,
			contains:   []string{"result=rejected", "reason=\"Invalid token\"", "unverified=true", "sub=user-1", "tenant=tenant-1"},
		},
		{
			name: "verified denial is not marked unverified",
			token: func(t *testing.T) string {
				return hs256Token(t, secret, hs256Claims(golangjwt.MapClaims{"purpose": "playground"}))
			},
			wantStatus: fiber.StatusUnauthorized,
			wantLines:  1,
			contains:   []string{"result=rejected", "purpose=playground"},
			absent:     []string{"unverified"},
		},
		{
			name: "long fields are truncated",
			token: func(t *testing.T) string {
				return hs256Token(t, secret, hs256Claims(golangjwt.MapClaims{"iss": strings.Repeat("a", 300)}))
			},
			wantStatus: fiber.StatusOK,
			wantLines:  1,
			contains:   []string{"iss=" + strings.Repeat("a", 128) + " "},
			absent:     []string{strings.Repeat("a", 129)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
			app, _ := newAdminAuthAppWithLogger(t, secret, logger)
			token := tt.token(t)

			require.Equal(t, tt.wantStatus, hs256Request(t, app, token, "svc/1.0"))

			out := logs.String()
			require.Equal(t, tt.wantLines, strings.Count(out, `msg="hs256 token"`), out)
			for _, s := range tt.contains {
				require.Contains(t, out, s)
			}
			for _, s := range tt.absent {
				require.NotContains(t, out, s)
			}
			require.NotContains(t, out, token)
			require.NotContains(t, out, strings.Split(token, ".")[2])
			require.NotContains(t, out, secret)
		})
	}
}

func TestAdminAuth_HS256CallerLogIsRateLimited(t *testing.T) {
	const secret = "log-secret"
	var logs bytes.Buffer
	app, _ := newAdminAuthAppWithLogger(t, secret, slog.New(slog.NewTextHandler(&logs, nil)))
	token := hs256Token(t, secret, hs256Claims(nil))

	require.Equal(t, fiber.StatusOK, hs256Request(t, app, token, "svc/1.0"))
	require.Equal(t, fiber.StatusOK, hs256Request(t, app, token, "svc/1.0"))
	require.Equal(t, 1, strings.Count(logs.String(), `msg="hs256 token"`))

	// A different caller key logs on its own.
	require.Equal(t, fiber.StatusOK, hs256Request(t, app, token, "other/2.0"))
	require.Equal(t, 2, strings.Count(logs.String(), `msg="hs256 token"`))
}

func TestAdminAuth_ES256LogsNoHS256Line(t *testing.T) {
	f := newJWKSFixture(t)
	var logs bytes.Buffer
	mgr := jwt.NewJwtManager(&config.ServerConfig{SecretKey: userSecret})
	mw := middleware.NewAdminAuthMiddleware(slog.New(slog.NewTextHandler(&logs, nil)), mgr, nil, false)
	v, err := usertoken.New(usertoken.Config{Issuer: userIssuer, Audience: userAudience, JWKSURL: f.srv.URL})
	require.NoError(t, err)
	mw.WithUserTokens(v)
	app := fiber.New()
	app.Get("/protected", mw.Middleware(), func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	require.Equal(t, fiber.StatusOK, hs256Request(t, app, f.sign(t, userKID, userClaims()), "svc/1.0"))
	require.Empty(t, logs.String())
}
