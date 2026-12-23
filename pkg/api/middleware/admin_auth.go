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

package middleware

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/gofiber/fiber/v2"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	authorizationHeader = "Authorization"
	bearerPrefix        = "Bearer "
)

// UserTokenVerifier verifies the ES256 user token against the issuer's JWKS.
type UserTokenVerifier interface {
	Verify(ctx context.Context, raw string) (*usertoken.Claims, error)
}

// ServiceTokenVerifier verifies the ES256 service token (token_use service).
type ServiceTokenVerifier interface {
	Verify(ctx context.Context, raw string) (*usertoken.ServiceClaims, error)
}

type AdminAuthMiddleware struct {
	logger                *slog.Logger
	jwtManager            jwt.Manager
	serviceVerifier       jwt.ServiceVerifier
	userVerifier          UserTokenVerifier
	serviceTokenVerifier  ServiceTokenVerifier
	tokens                metric.Int64Counter
	tokenAttrs            [algLabelCount][resultLabelCount]metric.AddOption
	hs256                 *hs256Logger
	platformClaimRequired bool
}

func NewAdminAuthMiddleware(
	logger *slog.Logger,
	jwtManager jwt.Manager,
	serviceVerifier jwt.ServiceVerifier,
	platformClaimRequired bool,
) *AdminAuthMiddleware {
	tokens, err := otel.Meter("trustgate/adminauth").Int64Counter(
		"auth_tokens_total",
		metric.WithUnit("{token}"),
		metric.WithDescription("Admin API bearer tokens by signing algorithm and verification result"),
	)
	if err != nil {
		slog.Warn("auth_tokens_total counter unavailable", "error", err)
		tokens = nil
	}
	m := &AdminAuthMiddleware{
		logger:                logger,
		jwtManager:            jwtManager,
		serviceVerifier:       serviceVerifier,
		tokens:                tokens,
		platformClaimRequired: platformClaimRequired,
		hs256:                 newHS256Logger(),
	}
	for a, alg := range algLabels {
		for r, result := range resultLabels {
			m.tokenAttrs[a][r] = metric.WithAttributeSet(attribute.NewSet(
				attribute.String("alg", alg), attribute.String("result", result)))
		}
	}
	return m
}

// WithUserTokens enables the ES256 user-token path; without it ES256 tokens go
// to the service verifier like any other asymmetric token.
func (m *AdminAuthMiddleware) WithUserTokens(v UserTokenVerifier) *AdminAuthMiddleware {
	m.userVerifier = v
	return m
}

// WithServiceTokens enables ES256 service tokens next to user tokens.
func (m *AdminAuthMiddleware) WithServiceTokens(v ServiceTokenVerifier) *AdminAuthMiddleware {
	m.serviceTokenVerifier = v
	return m
}

func (m *AdminAuthMiddleware) Middleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		authHeader := c.Get(authorizationHeader)
		if authHeader == "" {
			return m.unauthorized(c, "Authorization required", nil)
		}
		if !strings.HasPrefix(authHeader, bearerPrefix) {
			return m.unauthorized(c, "Invalid authorization format", nil)
		}

		tokenString := strings.TrimPrefix(authHeader, bearerPrefix)
		if tokenString == "" {
			return m.unauthorized(c, "Empty token provided", nil)
		}

		identity, err := m.resolveIdentity(c.UserContext(), tokenString)
		if alg, _, _ := classifyToken(tokenString); alg == algHS256 {
			m.logHS256(c, tokenString, err)
		}
		if err != nil {
			if err.unavailable {
				return m.unavailable(c, err.message, err.cause)
			}
			return m.unauthorized(c, err.message, err.cause)
		}

		StoreAdminIdentity(c, identity)
		return c.Next()
	}
}

// authFailure carries the generic wire message plus the underlying cause, which
// is only ever logged.
type authFailure struct {
	message string
	cause   error
	// unavailable marks a failure that is not the token's fault (answered 503).
	unavailable bool
	// verified marks a denial issued after the token's signature and claims
	// verified, so it counts as an authorization failure, not a rejection.
	verified bool
}

// resolveIdentity routes the token to the verifier that matches its signing
// algorithm: asymmetric tokens are machine-to-machine credentials issued by the
// control plane, HMAC tokens are the console-issued admin tokens. Splitting on
// the algorithm keeps a service token from ever being validated against the
// shared secret, and vice versa.
//
// When user tokens are enabled, ES256 tokens with a kid go to the JWKS verifier
// and never reach the RS256-only service verifier.
func (m *AdminAuthMiddleware) resolveIdentity(ctx context.Context, tokenString string) (AdminIdentity, *authFailure) {
	alg, kid, asymmetric := classifyToken(tokenString)
	label := algLabel(alg)
	if m.userVerifier != nil && alg == algES256 && kid != "" {
		var (
			identity AdminIdentity
			fail     *authFailure
		)
		// The unverified token_use only picks the verifier; each one checks
		// everything, and a rejection is never retried on the other.
		if usertoken.PeekTokenUse(tokenString) == "service" {
			identity, fail = m.resolveServiceTokenIdentity(ctx, tokenString)
		} else {
			identity, fail = m.resolveUserIdentity(ctx, tokenString)
		}
		m.countToken(ctx, label, userTokenResult(fail))
		return identity, fail
	}
	var (
		identity AdminIdentity
		fail     *authFailure
	)
	if asymmetric {
		identity, fail = m.resolveServiceIdentity(tokenString)
	} else {
		identity, fail = m.resolveConsoleIdentity(tokenString)
	}
	result := resultOK
	if fail != nil && !fail.verified {
		result = resultRejected
	}
	m.countToken(ctx, label, result)
	return identity, fail
}

func (m *AdminAuthMiddleware) resolveUserIdentity(ctx context.Context, tokenString string) (AdminIdentity, *authFailure) {
	claims, err := m.userVerifier.Verify(ctx, tokenString)
	if err != nil {
		if errors.Is(err, usertoken.ErrJWKSUnavailable) {
			return AdminIdentity{}, &authFailure{message: "Authentication unavailable", cause: err, unavailable: true}
		}
		return AdminIdentity{}, &authFailure{message: "Invalid token", cause: err}
	}
	// A tenant user like a console user, but its scopes are enforced by the
	// authz guards. Deployments are not.
	return AdminIdentity{
		Kind:       AdminIdentityHuman,
		TenantID:   claims.TenantID,
		Subject:    claims.Subject,
		Email:      claims.Email,
		Scopes:     claims.Scopes,
		Groups:     claims.Groups,
		Issuer:     claims.Issuer,
		UserScoped: true,
	}, nil
}

// resolveServiceTokenIdentity maps an ES256 service token: with a tenant it is a
// scoped tenant caller like a user token, without one it is the platform.
func (m *AdminAuthMiddleware) resolveServiceTokenIdentity(ctx context.Context, tokenString string) (AdminIdentity, *authFailure) {
	if m.serviceTokenVerifier == nil {
		return AdminIdentity{}, &authFailure{message: "Token not valid for admin API"}
	}
	claims, err := m.serviceTokenVerifier.Verify(ctx, tokenString)
	if err != nil {
		if errors.Is(err, usertoken.ErrJWKSUnavailable) {
			return AdminIdentity{}, &authFailure{message: "Authentication unavailable", cause: err, unavailable: true}
		}
		return AdminIdentity{}, &authFailure{message: "Invalid token", cause: err}
	}
	if claims.TenantID == "" {
		return AdminIdentity{
			Kind:         AdminIdentityPlatform,
			Subject:      claims.Subject,
			Issuer:       claims.Issuer,
			ServiceToken: true,
		}, nil
	}
	return AdminIdentity{
		Kind:         AdminIdentityHuman,
		TenantID:     claims.TenantID,
		Subject:      claims.Subject,
		Issuer:       claims.Issuer,
		Scopes:       claims.Scopes,
		UserScoped:   true,
		ServiceToken: true,
	}, nil
}

func (m *AdminAuthMiddleware) resolveServiceIdentity(tokenString string) (AdminIdentity, *authFailure) {
	if m.serviceVerifier == nil || !m.serviceVerifier.Enabled() {
		return AdminIdentity{}, &authFailure{message: "Token not valid for admin API", cause: jwt.ErrServiceTokensDisabled}
	}
	claims, err := m.serviceVerifier.Verify(tokenString)
	if err != nil {
		return AdminIdentity{}, &authFailure{message: "Invalid token", cause: err}
	}
	return AdminIdentity{
		Kind:      AdminIdentityService,
		TenantID:  claims.TenantID,
		GatewayID: claims.GatewayID,
		Subject:   claims.Subject,
		Scopes:    claims.Scopes,
		Issuer:    claims.Issuer,
	}, nil
}

func (m *AdminAuthMiddleware) resolveConsoleIdentity(tokenString string) (AdminIdentity, *authFailure) {
	if err := m.jwtManager.ValidateToken(tokenString); err != nil {
		return AdminIdentity{}, &authFailure{message: "Invalid token", cause: err}
	}

	claims, err := m.jwtManager.DecodeToken(tokenString)
	if err != nil {
		return AdminIdentity{}, &authFailure{message: "Invalid token", cause: err}
	}

	// Purpose-tagged tokens (e.g. playground) are scoped to other planes
	// and must never grant admin access.
	if claims.Purpose != "" {
		return AdminIdentity{}, &authFailure{message: "Token not valid for admin API", verified: true}
	}

	// A service credential must be asymmetric and key-pinned; one minted with
	// the shared secret would bypass that guarantee.
	if claims.TokenUse != "" {
		return AdminIdentity{}, &authFailure{message: "Token not valid for admin API", verified: true}
	}

	identity := AdminIdentity{
		Kind:     AdminIdentityHuman,
		TenantID: claims.TenantID,
		Subject:  claims.UserID,
		Email:    claims.UserEmail,
		Issuer:   claims.Issuer,
	}
	if claims.TenantID != "" {
		return identity, nil
	}

	if m.platformClaimRequired && !claims.PlatformAdmin {
		return AdminIdentity{}, &authFailure{message: "Token not valid for admin API", verified: true}
	}
	identity.Kind = AdminIdentityPlatform
	return identity, nil
}

// classifyToken reads the JOSE header once: alg and kid route the token and
// label the metric. The header is untrusted routing information only: the
// selected verifier still pins the accepted algorithms before trusting any claim.
func classifyToken(tokenString string) (alg, kid string, asymmetric bool) {
	alg, kid, _ = usertoken.PeekHeader(tokenString)
	switch {
	case strings.HasPrefix(alg, "RS"),
		strings.HasPrefix(alg, "PS"),
		strings.HasPrefix(alg, "ES"),
		alg == "EdDSA":
		return alg, kid, true
	default:
		return alg, kid, false
	}
}

const (
	algES256 = "ES256"
	algHS256 = "HS256"
	algOther = "other"

	resultOK          = "ok"
	resultRejected    = "rejected"
	resultUnavailable = "unavailable"
)

var (
	algLabels    = [...]string{algES256, algHS256, algOther}
	resultLabels = [...]string{resultOK, resultRejected, resultUnavailable}
)

const (
	algLabelCount    = len(algLabels)
	resultLabelCount = len(resultLabels)
)

// algLabel bounds the metric label to three values whatever the header says.
func algLabel(alg string) string {
	switch alg {
	case algES256, algHS256:
		return alg
	default:
		return algOther
	}
}

// userTokenResult describes verification only; a verified token that is later
// denied a route is still ok.
func userTokenResult(fail *authFailure) string {
	switch {
	case fail == nil:
		return resultOK
	case fail.unavailable:
		return resultUnavailable
	default:
		return resultRejected
	}
}

func (m *AdminAuthMiddleware) countToken(ctx context.Context, alg, result string) {
	if m.tokens == nil {
		return
	}
	a := slices.Index(algLabels[:], alg)
	r := slices.Index(resultLabels[:], result)
	if a < 0 {
		a = slices.Index(algLabels[:], algOther)
	}
	if r < 0 {
		r = slices.Index(resultLabels[:], resultRejected)
	}
	m.tokens.Add(ctx, 1, m.tokenAttrs[a][r])
}

func (m *AdminAuthMiddleware) unavailable(c *fiber.Ctx, message string, err error) error {
	m.logAuthFailure(c, message, err)
	return c.Status(fiber.StatusServiceUnavailable).JSON(httpio.ErrorBody{
		Error:   "unavailable",
		Message: message,
	})
}

func (m *AdminAuthMiddleware) unauthorized(c *fiber.Ctx, message string, err error) error {
	m.logAuthFailure(c, message, err)
	return c.Status(fiber.StatusUnauthorized).JSON(httpio.ErrorBody{
		Error:   "unauthorized",
		Message: message,
	})
}

func (m *AdminAuthMiddleware) logAuthFailure(c *fiber.Ctx, reason string, err error) {
	if m.logger == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("reason", reason),
		slog.String("method", c.Method()),
		slog.String("path", c.Path()),
		slog.String("request_id", c.Get(fiber.HeaderXRequestID)),
	}
	if err != nil {
		attrs = append(attrs, slog.String("error", err.Error()))
	}
	m.logger.LogAttrs(c.UserContext(), slog.LevelDebug, "admin auth failed", attrs...)
}
