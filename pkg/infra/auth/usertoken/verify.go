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

// Package usertoken validates the user JWT (ES256, kid, JWKS) issued by the auth service.
package usertoken

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const algES256 = "ES256"

type Config struct {
	Issuer             string        // required, exact match
	Audience           string        // required; token aud must contain it
	JWKSURL            string        // required
	HTTPClient         *http.Client  // default: 5s timeout
	CacheTTL           time.Duration // default 10m: refetch lazily after this
	MinRefreshInterval time.Duration // default 30s: unknown-kid refetch rate limit
	Leeway             time.Duration // default 30s
}

type Verifier struct {
	parser *jwt.Parser
	cache  *jwksCache
}

func New(cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.JWKSURL == "" {
		return nil, errors.New("verify: Issuer, Audience and JWKSURL are required")
	}
	u, err := url.Parse(cfg.JWKSURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("verify: JWKSURL must be an absolute http(s) URL")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 10 * time.Minute
	}
	if cfg.MinRefreshInterval <= 0 {
		cfg.MinRefreshInterval = 30 * time.Second
	}
	if cfg.Leeway <= 0 {
		cfg.Leeway = 30 * time.Second
	}
	cache := &jwksCache{
		url:        cfg.JWKSURL,
		client:     cfg.HTTPClient,
		ttl:        cfg.CacheTTL,
		minRefresh: cfg.MinRefreshInterval,
		now:        time.Now,
	}
	return &Verifier{
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{algES256}),
			jwt.WithIssuer(cfg.Issuer),
			jwt.WithAudience(cfg.Audience),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithLeeway(cfg.Leeway),
			jwt.WithTimeFunc(func() time.Time { return cache.now() }),
		),
		cache: cache,
	}, nil
}

type tokenClaims struct {
	jwt.RegisteredClaims
	TenantID    string            `json:"tenant_id"`
	Scope       string            `json:"scope"`
	Email       string            `json:"email"`
	Deployments *deploymentsClaim `json:"deployments"`
}

func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	tc := &tokenClaims{}
	_, err := v.parser.ParseWithClaims(raw, tc, func(t *jwt.Token) (any, error) {
		return v.keyFor(ctx, t)
	})
	if err != nil {
		if errors.Is(err, ErrJWKSUnavailable) {
			return nil, fmt.Errorf("verify: %w", err) // not the token's fault: callers answer 503
		}
		if errors.Is(err, ErrUnknownKey) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	switch {
	case tc.Subject == "":
		return nil, fmt.Errorf("%w: %w: sub", ErrInvalidToken, ErrMissingClaim)
	case tc.TenantID == "":
		return nil, fmt.Errorf("%w: %w: tenant_id", ErrInvalidToken, ErrMissingClaim)
	case tc.Deployments == nil:
		return nil, fmt.Errorf("%w: %w: deployments", ErrInvalidToken, ErrMissingClaim)
	}

	c := &Claims{
		Issuer:         tc.Issuer,
		Subject:        tc.Subject,
		Email:          tc.Email,
		TenantID:       tc.TenantID,
		TokenID:        tc.ID,
		Scopes:         splitScopes(tc.Scope),
		AllDeployments: tc.Deployments.all,
		Deployments:    tc.Deployments.list,
	}
	if tc.IssuedAt != nil {
		c.IssuedAt = tc.IssuedAt.Time
	}
	c.ExpiresAt = tc.ExpiresAt.Time
	return c, nil
}

func (v *Verifier) keyFor(ctx context.Context, t *jwt.Token) (*ecdsa.PublicKey, error) {
	if t.Method.Alg() != algES256 {
		return nil, fmt.Errorf("unexpected alg %q", t.Method.Alg())
	}
	kid, _ := t.Header["kid"].(string)
	if kid == "" {
		return nil, fmt.Errorf("%w: kid header missing", ErrUnknownKey)
	}
	return v.cache.key(ctx, kid)
}

// PeekHeader decodes the JOSE header WITHOUT verifying; used for routing.
func PeekHeader(raw string) (alg, kid string, err error) {
	if strings.Count(raw, ".") != 2 {
		return "", "", fmt.Errorf("%w: malformed token", ErrInvalidToken)
	}
	head, _, _ := strings.Cut(raw, ".")
	b, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return "", "", fmt.Errorf("%w: header encoding", ErrInvalidToken)
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return "", "", fmt.Errorf("%w: header json", ErrInvalidToken)
	}
	return h.Alg, h.Kid, nil
}

// IsNewToken reports whether the token is routed to the new verifier.
func IsNewToken(raw string) bool {
	alg, kid, err := PeekHeader(raw)
	return err == nil && alg == algES256 && kid != ""
}
