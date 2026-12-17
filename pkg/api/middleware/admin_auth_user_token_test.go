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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/gofiber/fiber/v2"
	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const (
	userIssuer   = "https://auth.test"
	userAudience = "trustgate"
	userKID      = "k1"
	userSecret   = "console-secret"
)

type jwksFixture struct {
	srv    *httptest.Server
	key    *ecdsa.PrivateKey
	status atomic.Int32
}

func newJWKSFixture(t *testing.T) *jwksFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f := &jwksFixture{key: key}
	f.status.Store(http.StatusOK)
	pub, err := key.PublicKey.Bytes()
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": userKID,
		"x": base64.RawURLEncoding.EncodeToString(pub[1:33]),
		"y": base64.RawURLEncoding.EncodeToString(pub[33:]),
	}}})
	require.NoError(t, err)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if code := int(f.status.Load()); code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func userClaims() golangjwt.MapClaims {
	now := time.Now()
	return golangjwt.MapClaims{
		"iss":         userIssuer,
		"sub":         "user-1",
		"aud":         []string{"trustgate", "trustguard"},
		"tenant_id":   "tenant-1",
		"email":       "u@example.com",
		"scope":       "gateways:read llm-store:read",
		"deployments": "all",
		"jti":         "jti-1",
		"iat":         now.Unix(),
		"exp":         now.Add(5 * time.Minute).Unix(),
	}
}

func (f *jwksFixture) sign(t *testing.T, kid string, claims golangjwt.MapClaims) string {
	t.Helper()
	tok := golangjwt.NewWithClaims(golangjwt.SigningMethodES256, claims)
	tok.Header["kid"] = kid
	raw, err := tok.SignedString(f.key)
	require.NoError(t, err)
	return raw
}

type userTokenApp struct {
	app    *fiber.App
	reader *sdkmetric.ManualReader
	gotID  *middleware.AdminIdentity
}

func newUserTokenApp(t *testing.T, f *jwksFixture, enabled bool) *userTokenApp {
	t.Helper()
	return newUserTokenAppWith(t, f, enabled, 0)
}

func newUserTokenAppWith(t *testing.T, f *jwksFixture, enabled bool, minRefresh time.Duration) *userTokenApp {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(prev) })

	mgr := jwt.NewJwtManager(&config.ServerConfig{SecretKey: userSecret})
	mw := middleware.NewAdminAuthMiddleware(slog.New(slog.NewTextHandler(io.Discard, nil)), mgr, nil, false)
	if enabled {
		v, err := usertoken.New(usertoken.Config{Issuer: userIssuer, Audience: userAudience, JWKSURL: f.srv.URL, MinRefreshInterval: minRefresh})
		require.NoError(t, err)
		mw.WithUserTokens(v)
	}
	out := &userTokenApp{app: fiber.New(), reader: reader, gotID: &middleware.AdminIdentity{}}
	out.app.Get("/protected", mw.Middleware(), func(c *fiber.Ctx) error {
		*out.gotID = middleware.AdminIdentityFromContext(c)
		return c.SendStatus(fiber.StatusOK)
	})
	return out
}

func (a *userTokenApp) status(t *testing.T, token string) int {
	t.Helper()
	req := httptest.NewRequest(fiber.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := a.app.Test(req)
	require.NoError(t, err)
	return resp.StatusCode
}

func (a *userTokenApp) count(t *testing.T, alg, result string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, a.reader.Collect(context.Background(), &rm))
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "auth_tokens_total" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				gotAlg, _ := dp.Attributes.Value("alg")
				gotResult, _ := dp.Attributes.Value("result")
				if gotAlg.AsString() == alg && gotResult.AsString() == result {
					return dp.Value
				}
			}
		}
	}
	return 0
}

func TestAdminAuth_UserToken_ValidBuildsHumanIdentity(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, true)

	require.Equal(t, fiber.StatusOK, a.status(t, f.sign(t, userKID, userClaims())))
	require.Equal(t, middleware.AdminIdentityHuman, a.gotID.Kind)
	require.Equal(t, "tenant-1", a.gotID.TenantID)
	require.Equal(t, "user-1", a.gotID.Subject)
	require.Equal(t, userIssuer, a.gotID.Issuer)
	require.Equal(t, "u@example.com", a.gotID.Email)
	require.Equal(t, []string{"gateways:read", "llm-store:read"}, a.gotID.Scopes)
	require.True(t, a.gotID.UserScoped)
	require.EqualValues(t, 1, a.count(t, "ES256", "ok"))
}

func TestAdminAuth_UserToken_CarriesGroupsClaim(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, true)
	claims := userClaims()
	claims["groups"] = []string{"admins", "dev"}

	require.Equal(t, fiber.StatusOK, a.status(t, f.sign(t, userKID, claims)))
	require.Equal(t, []string{"admins", "dev"}, a.gotID.Groups)
}

func TestAdminAuth_UserToken_MalformedGroupsIs401(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, true)
	claims := userClaims()
	claims["groups"] = "admins"

	require.Equal(t, fiber.StatusUnauthorized, a.status(t, f.sign(t, userKID, claims)))
}

func TestAdminAuth_UserToken_HS256StillWorks(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, true)
	mgr := jwt.NewJwtManager(&config.ServerConfig{SecretKey: userSecret})
	token, err := mgr.CreateToken()
	require.NoError(t, err)

	require.Equal(t, fiber.StatusOK, a.status(t, token))
	require.EqualValues(t, 1, a.count(t, "HS256", "ok"))
}

func TestAdminAuth_UserToken_HS256RejectedIsCounted(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, true)
	other := jwt.NewJwtManager(&config.ServerConfig{SecretKey: "another-secret"})
	token, err := other.CreateToken()
	require.NoError(t, err)

	require.Equal(t, fiber.StatusUnauthorized, a.status(t, token))
	require.EqualValues(t, 1, a.count(t, "HS256", "rejected"))
}

func TestAdminAuth_UserToken_Rejections(t *testing.T) {
	f := newJWKSFixture(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	mutate := func(fn func(golangjwt.MapClaims)) string {
		c := userClaims()
		fn(c)
		return f.sign(t, userKID, c)
	}
	pub, err := f.key.PublicKey.Bytes()
	require.NoError(t, err)

	cases := map[string]string{
		"wrong aud":   mutate(func(c golangjwt.MapClaims) { c["aud"] = []string{"datacore"} }),
		"wrong iss":   mutate(func(c golangjwt.MapClaims) { c["iss"] = "https://evil.test" }),
		"expired":     mutate(func(c golangjwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }),
		"no deploys":  mutate(func(c golangjwt.MapClaims) { delete(c, "deployments") }),
		"unknown kid": f.sign(t, "nope", userClaims()),
		"signed by another key": func() string {
			tok := golangjwt.NewWithClaims(golangjwt.SigningMethodES256, userClaims())
			tok.Header["kid"] = userKID
			raw, err := tok.SignedString(other)
			require.NoError(t, err)
			return raw
		}(),
		"HS256 signed with the public key": hmacToken(t, pub, "ES256"),
		"HS256 header with kid":            hmacToken(t, pub, "HS256"),
	}
	for name, token := range cases {
		t.Run(name, func(t *testing.T) {
			a := newUserTokenApp(t, f, true)
			require.Equal(t, fiber.StatusUnauthorized, a.status(t, token))
			require.Empty(t, a.gotID.Kind)
		})
	}
}

// hmacToken builds a token whose signature is an HMAC keyed with the public
// key bytes, the classic algorithm-confusion attempt.
func hmacToken(t *testing.T, key []byte, alg string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	header, err := json.Marshal(map[string]string{"alg": alg, "kid": userKID, "typ": "JWT"})
	require.NoError(t, err)
	payload, err := json.Marshal(userClaims())
	require.NoError(t, err)
	signing := enc(header) + "." + enc(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(signing))
	return signing + "." + enc(mac.Sum(nil))
}

func TestAdminAuth_UserToken_RejectedIsCounted(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, true)
	c := userClaims()
	c["iss"] = "https://evil.test"

	require.Equal(t, fiber.StatusUnauthorized, a.status(t, f.sign(t, userKID, c)))
	require.EqualValues(t, 1, a.count(t, "ES256", "rejected"))
}

func TestAdminAuth_UserToken_JWKSUnavailableIs503(t *testing.T) {
	f := newJWKSFixture(t)
	f.status.Store(http.StatusInternalServerError)
	a := newUserTokenApp(t, f, true)

	require.Equal(t, fiber.StatusServiceUnavailable, a.status(t, f.sign(t, userKID, userClaims())))
	require.EqualValues(t, 1, a.count(t, "ES256", "unavailable"))
}

// A kid the cached set lacks while the JWKS is down may be a rotation not yet
// seen: 503, not 401. Once a refresh succeeds without it, it is rejected.
func TestAdminAuth_UserToken_UnknownKidWhileJWKSDownIs503(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenAppWith(t, f, true, time.Nanosecond)
	require.Equal(t, fiber.StatusOK, a.status(t, f.sign(t, userKID, userClaims())))

	f.status.Store(http.StatusInternalServerError)
	require.Equal(t, fiber.StatusServiceUnavailable, a.status(t, f.sign(t, "k2", userClaims())))
	require.EqualValues(t, 1, a.count(t, "ES256", "unavailable"))

	f.status.Store(http.StatusOK)
	require.Equal(t, fiber.StatusUnauthorized, a.status(t, f.sign(t, "k2", userClaims())))
	require.EqualValues(t, 1, a.count(t, "ES256", "rejected"))
}

func TestAdminAuth_UserToken_OffWhenNotConfigured(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, false)

	// Without the verifier an ES256 token takes today's route and is refused
	// by the service path, which is not configured.
	require.Equal(t, fiber.StatusUnauthorized, a.status(t, f.sign(t, userKID, userClaims())))
	require.EqualValues(t, 1, a.count(t, "ES256", "rejected"))
	require.Zero(t, a.count(t, "ES256", "ok"))
}

func TestAdminAuth_UserToken_DeniedAfterVerificationCountsOK(t *testing.T) {
	f := newJWKSFixture(t)
	a := newUserTokenApp(t, f, true)
	claims := &jwt.Claims{
		UserID:  "user-1",
		Purpose: jwt.PurposePlayground,
		RegisteredClaims: golangjwt.RegisteredClaims{
			ExpiresAt: golangjwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	}
	token, err := golangjwt.NewWithClaims(golangjwt.SigningMethodHS256, claims).SignedString([]byte(userSecret))
	require.NoError(t, err)

	require.Equal(t, fiber.StatusUnauthorized, a.status(t, token))
	require.EqualValues(t, 1, a.count(t, "HS256", "ok"))
	require.Zero(t, a.count(t, "HS256", "rejected"))
}
