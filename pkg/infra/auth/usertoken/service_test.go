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
	"crypto/ecdsa"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func serviceClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss": testIssuer, "sub": "svc:datacore", "token_use": "service", "aud": "trustgate:service",
		"tenant_id": "t1", "scope": "gateways:read", "iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(time.Hour).Unix(), "jti": "j1",
	}
}

func TestServiceVerify(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	sv, err := NewService(Config{Issuer: testIssuer, Audience: "trustgate", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	mod := func(f func(jwt.MapClaims)) jwt.MapClaims { c := serviceClaims(); f(c); return c }
	tests := []struct {
		name   string
		claims jwt.MapClaims
		ok     bool
	}{
		{"tenant token", serviceClaims(), true},
		{"platform admin without tenant", mod(func(c jwt.MapClaims) { delete(c, "tenant_id"); c["scope"] = "platform:admin" }), true},
		{"no tenant without platform admin", mod(func(c jwt.MapClaims) { delete(c, "tenant_id") }), false},
		{"user token", baseClaims(), false},
		{"user audience", mod(func(c jwt.MapClaims) { c["aud"] = "trustgate" }), false},
		{"other service", mod(func(c jwt.MapClaims) { c["aud"] = "datacore:service" }), false},
		{"two audiences", mod(func(c jwt.MapClaims) { c["aud"] = []string{"trustgate:service", "datacore:service"} }), false},
		{"no token_use", mod(func(c jwt.MapClaims) { delete(c, "token_use") }), false},
		{"user token_use", mod(func(c jwt.MapClaims) { c["token_use"] = "user" }), false},
		{"sub without prefix", mod(func(c jwt.MapClaims) { c["sub"] = "datacore" }), false},
		{"expired", mod(func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }), false},
		{"wrong issuer", mod(func(c jwt.MapClaims) { c["iss"] = "https://evil.test" }), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := sv.Verify(context.Background(), sign(t, key, "k1", tt.claims))
			if tt.ok != (err == nil) {
				t.Fatalf("err=%v", err)
			}
			if err != nil && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("not ErrInvalidToken: %v", err)
			}
			if tt.ok && (c.Subject != "svc:datacore" || c.TenantID != tt.claims["tenant_id"] && tt.claims["tenant_id"] != nil) {
				t.Fatalf("claims %+v", c)
			}
		})
	}
}

func TestUserVerifierRejectsServiceTokenUse(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	v, _ := newTestVerifier(t, srv.URL)
	for use, ok := range map[string]bool{"": true, "user": true, "service": false, "other": false} {
		c := baseClaims()
		if use != "" {
			c["token_use"] = use
		}
		_, err := v.Verify(context.Background(), sign(t, key, "k1", c))
		if ok != (err == nil) {
			t.Fatalf("token_use %q: err=%v", use, err)
		}
	}
}

func TestPeekTokenUse(t *testing.T) {
	key := genKey(t)
	for _, tt := range []struct{ raw, want string }{
		{sign(t, key, "k1", serviceClaims()), "service"},
		{sign(t, key, "k1", baseClaims()), ""},
		{"garbage", ""},
		{"a.!!.c", ""},
	} {
		if got := PeekTokenUse(tt.raw); got != tt.want {
			t.Fatalf("got %q want %q", got, tt.want)
		}
	}
}

func TestServiceSharesCache(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	uv, err := New(Config{Issuer: testIssuer, Audience: "trustgate", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uv.Verify(context.Background(), sign(t, key, "k1", baseClaims())); err != nil {
		t.Fatal(err)
	}
	if _, err := uv.Service().Verify(context.Background(), sign(t, key, "k1", serviceClaims())); err != nil {
		t.Fatal(err)
	}
	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
}
