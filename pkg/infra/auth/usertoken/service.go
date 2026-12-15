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

package usertoken

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const serviceAudSuffix = ":service"

// ServiceClaims are the claims of a service-to-service token.
type ServiceClaims struct {
	Issuer    string
	Subject   string // "svc:<name>"
	TenantID  string // empty only with platform:admin
	TokenID   string // jti
	Scopes    []string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func (c *ServiceClaims) HasScope(s string) bool {
	for _, have := range c.Scopes {
		if have == s {
			return true
		}
	}
	return false
}

// ServiceVerifier validates service tokens with the JWKS handling of Verifier.
type ServiceVerifier struct {
	v *Verifier
}

// Service returns the service-token verifier that shares v's JWKS cache. The token must
// carry the single audience "<Audience>:service".
func (v *Verifier) Service() *ServiceVerifier {
	return &ServiceVerifier{v: &Verifier{parser: v.svc, cache: v.cache}}
}

// NewService builds a service-token verifier with its own JWKS cache; prefer Verifier.Service.
func NewService(cfg Config) (*ServiceVerifier, error) {
	v, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return v.Service(), nil
}

type serviceTokenClaims struct {
	jwt.RegisteredClaims
	TenantID string `json:"tenant_id"`
	Scope    string `json:"scope"`
	TokenUse string `json:"token_use"`
}

func (sv *ServiceVerifier) Verify(ctx context.Context, raw string) (*ServiceClaims, error) {
	tc := &serviceTokenClaims{}
	_, err := sv.v.parser.ParseWithClaims(raw, tc, func(t *jwt.Token) (any, error) {
		return sv.v.keyFor(ctx, t)
	})
	if err != nil {
		if errors.Is(err, ErrJWKSUnavailable) {
			return nil, fmt.Errorf("verify: %w", err)
		}
		if errors.Is(err, ErrUnknownKey) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	switch {
	case tc.TokenUse != "service":
		return nil, fmt.Errorf("%w: token_use", ErrInvalidToken)
	case len(tc.Audience) != 1:
		return nil, fmt.Errorf("%w: aud must be a single value", ErrInvalidToken)
	case !strings.HasPrefix(tc.Subject, "svc:"):
		return nil, fmt.Errorf("%w: %w: sub", ErrInvalidToken, ErrMissingClaim)
	case tc.TenantID == "" && !slices.Contains(splitScopes(tc.Scope), "platform:admin"):
		return nil, fmt.Errorf("%w: %w: tenant_id", ErrInvalidToken, ErrMissingClaim)
	}
	c := &ServiceClaims{
		Issuer:    tc.Issuer,
		Subject:   tc.Subject,
		TenantID:  tc.TenantID,
		TokenID:   tc.ID,
		Scopes:    splitScopes(tc.Scope),
		ExpiresAt: tc.ExpiresAt.Time,
	}
	if tc.IssuedAt != nil {
		c.IssuedAt = tc.IssuedAt.Time
	}
	return c, nil
}
