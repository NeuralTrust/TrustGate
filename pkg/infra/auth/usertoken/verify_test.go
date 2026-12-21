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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer   = "https://auth.example"
	testAudience = "trustguard"
)

func genKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type jwksServer struct {
	*httptest.Server
	mu     sync.Mutex
	keys   map[string]*ecdsa.PublicKey
	status int
	body   string
	hits   atomic.Int32
}

func newJWKSServer(t testing.TB, keys map[string]*ecdsa.PublicKey) *jwksServer {
	t.Helper()
	s := &jwksServer{keys: keys, status: http.StatusOK}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.status != http.StatusOK {
			w.WriteHeader(s.status)
			return
		}
		if s.body != "" {
			if _, err := io.WriteString(w, s.body); err != nil {
				t.Errorf("write JWKS response: %v", err)
			}
			return
		}
		// Unusable entries are always present: they must be skipped silently.
		list := []map[string]string{
			{"kty": "RSA", "kid": "rsa", "n": "AQAB", "e": "AQAB"},
			{"kty": "EC", "crv": "P-384", "kid": "p384", "x": "AA", "y": "AA"},
			{"kty": "EC", "crv": "P-256", "kid": "off-curve", "x": b64(make([]byte, 32)), "y": b64(make([]byte, 32))},
			{"kty": "EC", "crv": "P-256", "kid": "enc", "use": "enc", "x": b64(make([]byte, 32)), "y": b64(make([]byte, 32))},
		}
		for kid, pub := range s.keys {
			list = append(list, map[string]string{
				"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
				"x": jwkX(pub),
				"y": jwkY(pub),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": list})
	}))
	t.Cleanup(s.Close)
	return s
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwkX and jwkY return the base64url coordinates of a P-256 public key, as a JWK carries them.
func jwkX(pub *ecdsa.PublicKey) string { return b64(rawPoint(pub)[1:33]) }
func jwkY(pub *ecdsa.PublicKey) string { return b64(rawPoint(pub)[33:]) }

func rawPoint(pub *ecdsa.PublicKey) []byte {
	b, err := pub.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

func (s *jwksServer) setKeys(keys map[string]*ecdsa.PublicKey) {
	s.mu.Lock()
	s.keys = keys
	s.mu.Unlock()
}

func (s *jwksServer) setStatus(code int) {
	s.mu.Lock()
	s.status = code
	s.mu.Unlock()
}

func (s *jwksServer) setBody(body string) {
	s.mu.Lock()
	s.body = body
	s.mu.Unlock()
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestVerifier(t testing.TB, url string) (*Verifier, *clock) {
	t.Helper()
	v, err := New(Config{Issuer: testIssuer, Audience: testAudience, JWKSURL: url})
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Now()}
	v.cache.now = clk.Now
	return v, clk
}

func baseClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":         testIssuer,
		"sub":         "usr_1",
		"tenant_id":   "team_1",
		"aud":         []string{"trustgate", testAudience},
		"scope":       "guards:read  guards:write",
		"deployments": []map[string]string{{"id": "guard_eu_01", "level": "editor"}},
		"email":       "a@b.com",
		"iat":         now.Add(-time.Minute).Unix(),
		"exp":         now.Add(time.Hour).Unix(),
		"jti":         "j1",
	}
}

func sign(t testing.TB, key *ecdsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifyClaims(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})

	tests := []struct {
		name    string
		mutate  func(jwt.MapClaims)
		wantErr error
		check   func(*testing.T, *Claims)
	}{
		{name: "valid", check: func(t *testing.T, c *Claims) {
			if c.Subject != "usr_1" || c.TenantID != "team_1" || c.Email != "a@b.com" || c.TokenID != "j1" {
				t.Fatalf("unexpected claims: %+v", c)
			}
			if len(c.Scopes) != 2 || !c.HasScope("guards:write") || c.HasScope("x") {
				t.Fatalf("scopes: %v", c.Scopes)
			}
			if c.ExpiresAt.IsZero() || c.IssuedAt.IsZero() {
				t.Fatal("times not set")
			}
			if lvl, ok := c.DeploymentLevel("guard_eu_01"); !ok || lvl != LevelEditor {
				t.Fatalf("level = %q %v", lvl, ok)
			}
			if c.CanAccessDeployment("other") {
				t.Fatal("other must not be visible")
			}
			if lvl, ok := c.DeploymentLevel("other"); ok || lvl != "" {
				t.Fatal("other must not be visible")
			}
		}},
		{name: "aud as string", mutate: func(m jwt.MapClaims) { m["aud"] = testAudience }},
		{name: "aud without service", mutate: func(m jwt.MapClaims) { m["aud"] = []string{"trustgate"} }, wantErr: ErrInvalidToken},
		{name: "wrong iss", mutate: func(m jwt.MapClaims) { m["iss"] = "https://evil" }, wantErr: ErrInvalidToken},
		{name: "missing iss", mutate: func(m jwt.MapClaims) { delete(m, "iss") }, wantErr: ErrInvalidToken},
		{name: "missing exp", mutate: func(m jwt.MapClaims) { delete(m, "exp") }, wantErr: ErrInvalidToken},
		{name: "expired", mutate: func(m jwt.MapClaims) { m["exp"] = time.Now().Add(-time.Hour).Unix() }, wantErr: ErrInvalidToken},
		{name: "iat in the future", mutate: func(m jwt.MapClaims) { m["iat"] = time.Now().Add(time.Hour).Unix() }, wantErr: ErrInvalidToken},
		{name: "missing deployments", mutate: func(m jwt.MapClaims) { delete(m, "deployments") }, wantErr: ErrMissingClaim},
		{name: "null deployments", mutate: func(m jwt.MapClaims) { m["deployments"] = nil }, wantErr: ErrMissingClaim},
		{name: "deployments all", mutate: func(m jwt.MapClaims) { m["deployments"] = "all" }, check: func(t *testing.T, c *Claims) {
			if !c.AllDeployments || c.Deployments != nil {
				t.Fatalf("unexpected: %+v", c)
			}
			if lvl, ok := c.DeploymentLevel("anything"); !ok || lvl != LevelAll {
				t.Fatalf("level = %q %v", lvl, ok)
			}
			if !c.CanAccessDeployment("anything") {
				t.Fatal("all must grant access")
			}
		}},
		{name: "deployments other string", mutate: func(m jwt.MapClaims) { m["deployments"] = "none" }, wantErr: ErrInvalidToken},
		{name: "deployments wrong type", mutate: func(m jwt.MapClaims) { m["deployments"] = 7 }, wantErr: ErrInvalidToken},
		{name: "deployments levels", mutate: func(m jwt.MapClaims) {
			m["deployments"] = []map[string]string{{"id": "a", "level": "read_only"}, {"id": "b", "level": "admin"}}
		}, check: func(t *testing.T, c *Claims) {
			if l, _ := c.DeploymentLevel("a"); l != LevelReadOnly {
				t.Fatalf("a = %q", l)
			}
			if l, _ := c.DeploymentLevel("b"); l != LevelAdmin {
				t.Fatalf("b = %q", l)
			}
		}},
		{name: "invalid level", mutate: func(m jwt.MapClaims) {
			m["deployments"] = []map[string]string{{"id": "a", "level": "owner"}}
		}, wantErr: ErrInvalidToken},
		{name: "empty deployment id", mutate: func(m jwt.MapClaims) {
			m["deployments"] = []map[string]string{{"id": "", "level": "admin"}}
		}, wantErr: ErrInvalidToken},
		{name: "empty deployments list", mutate: func(m jwt.MapClaims) { m["deployments"] = []map[string]string{} }, check: func(t *testing.T, c *Claims) {
			if c.AllDeployments || len(c.Deployments) != 0 || c.CanAccessDeployment("a") {
				t.Fatalf("unexpected: %+v", c)
			}
		}},
		{name: "missing tenant_id", mutate: func(m jwt.MapClaims) { delete(m, "tenant_id") }, wantErr: ErrMissingClaim},
		{name: "empty tenant_id", mutate: func(m jwt.MapClaims) { m["tenant_id"] = "" }, wantErr: ErrMissingClaim},
		{name: "missing sub", mutate: func(m jwt.MapClaims) { delete(m, "sub") }, wantErr: ErrMissingClaim},
		{name: "groups present", mutate: func(m jwt.MapClaims) { m["groups"] = []string{"admins", "dev"} }, check: func(t *testing.T, c *Claims) {
			if len(c.Groups) != 2 || c.Groups[0] != "admins" || c.Groups[1] != "dev" {
				t.Fatalf("groups: %v", c.Groups)
			}
		}},
		{name: "groups absent", check: func(t *testing.T, c *Claims) {
			if c.Groups != nil {
				t.Fatalf("groups: %v", c.Groups)
			}
		}},
		{name: "groups not an array", mutate: func(m jwt.MapClaims) { m["groups"] = "admins" }, wantErr: ErrInvalidToken},
		{name: "groups non-string entry", mutate: func(m jwt.MapClaims) { m["groups"] = []any{"a", 7} }, wantErr: ErrInvalidToken},
		{name: "missing scope", mutate: func(m jwt.MapClaims) { delete(m, "scope") }, check: func(t *testing.T, c *Claims) {
			if len(c.Scopes) != 0 {
				t.Fatalf("scopes: %v", c.Scopes)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := newTestVerifier(t, srv.URL)
			m := baseClaims()
			if tc.mutate != nil {
				tc.mutate(m)
			}
			c, err := v.Verify(context.Background(), sign(t, key, "k1", m))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if c != nil {
					t.Fatal("claims must be nil on error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.check != nil {
				tc.check(t, c)
			}
		})
	}
}

func TestVerifyRejectsBadTokens(t *testing.T) {
	key := genKey(t)
	other := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	v, _ := newTestVerifier(t, srv.URL)

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signWith := func(method jwt.SigningMethod, k any) string {
		tok := jwt.NewWithClaims(method, baseClaims())
		tok.Header["kid"] = "k1"
		s, err := tok.SignedString(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	tests := []struct {
		name string
		raw  string
		want error
	}{
		{"bad signature", sign(t, other, "k1", baseClaims()), ErrInvalidToken},
		{"hs256 with public key bytes", signWith(jwt.SigningMethodHS256, pubDER), ErrInvalidToken},
		{"rs256", signWith(jwt.SigningMethodRS256, rsaKey), ErrInvalidToken},
		{"none", signWith(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType), ErrInvalidToken},
		{"missing kid", func() string {
			tok := jwt.NewWithClaims(jwt.SigningMethodES256, baseClaims())
			s, _ := tok.SignedString(key)
			return s
		}(), ErrUnknownKey},
		{"garbage", "not-a-token", ErrInvalidToken},
		{"empty", "", ErrInvalidToken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), tc.raw); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRotationAndRateLimit(t *testing.T) {
	k1, k2 := genKey(t), genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &k1.PublicKey})
	v, clk := newTestVerifier(t, srv.URL)
	ctx := context.Background()

	if srv.hits.Load() != 0 {
		t.Fatal("New must not fetch")
	}
	if _, err := v.Verify(ctx, sign(t, k1, "k1", baseClaims())); err != nil {
		t.Fatal(err)
	}
	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}

	// Unknown kid inside the rate-limit window: no refetch.
	srv.setKeys(map[string]*ecdsa.PublicKey{"k1": &k1.PublicKey, "k2": &k2.PublicKey})
	tok2 := sign(t, k2, "k2", baseClaims())
	if _, err := v.Verify(ctx, tok2); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}
	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1 (rate limited)", got)
	}

	// After the interval the rotation is picked up and the old key still works.
	clk.Advance(31 * time.Second)
	if _, err := v.Verify(ctx, tok2); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	if got := srv.hits.Load(); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
	if _, err := v.Verify(ctx, sign(t, k1, "k1", baseClaims())); err != nil {
		t.Fatalf("old key: %v", err)
	}
	if got := srv.hits.Load(); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}

	// A truly unknown kid triggers at most one refetch per interval.
	unknown := sign(t, k1, "nope", baseClaims())
	for i := 0; i < 5; i++ {
		if _, err := v.Verify(ctx, unknown); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("err = %v", err)
		}
	}
	if got := srv.hits.Load(); got != 2 {
		t.Fatalf("hits = %d, want 2", got)
	}
	clk.Advance(31 * time.Second)
	_, _ = v.Verify(ctx, unknown)
	_, _ = v.Verify(ctx, unknown)
	if got := srv.hits.Load(); got != 3 {
		t.Fatalf("hits = %d, want 3", got)
	}
}

func TestRotationRemovesKey(t *testing.T) {
	k1, k2 := genKey(t), genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &k1.PublicKey})
	v, clk := newTestVerifier(t, srv.URL)
	ctx := context.Background()
	if _, err := v.Verify(ctx, sign(t, k1, "k1", baseClaims())); err != nil {
		t.Fatal(err)
	}
	srv.setKeys(map[string]*ecdsa.PublicKey{"k2": &k2.PublicKey})
	clk.Advance(11 * time.Minute) // past CacheTTL
	if _, err := v.Verify(ctx, sign(t, k1, "k1", baseClaims())); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}
	if _, err := v.Verify(ctx, sign(t, k2, "k2", baseClaims())); err != nil {
		t.Fatal(err)
	}
}

func TestJWKSFailures(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	ctx := context.Background()

	t.Run("500 with warm cache keeps serving", func(t *testing.T) {
		v, clk := newTestVerifier(t, srv.URL)
		if _, err := v.Verify(ctx, sign(t, key, "k1", baseClaims())); err != nil {
			t.Fatal(err)
		}
		srv.setStatus(http.StatusInternalServerError)
		defer srv.setStatus(http.StatusOK)
		before := srv.hits.Load()
		clk.Advance(11 * time.Minute)
		if _, err := v.Verify(ctx, sign(t, key, "k1", baseClaims())); err != nil {
			t.Fatalf("warm cache must keep working: %v", err)
		}
		if srv.hits.Load() != before+1 {
			t.Fatal("expected one refresh attempt")
		}
	})

	t.Run("500 with cold cache", func(t *testing.T) {
		srv.setStatus(http.StatusInternalServerError)
		defer srv.setStatus(http.StatusOK)
		v, _ := newTestVerifier(t, srv.URL)
		if _, err := v.Verify(ctx, sign(t, key, "k1", baseClaims())); !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatalf("err = %v, want ErrJWKSUnavailable", err)
		}
	})

	t.Run("body over 1 MiB", func(t *testing.T) {
		big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"keys":[],"pad":"`))
			_, _ = w.Write(make([]byte, 2<<20))
		}))
		defer big.Close()
		v, _ := newTestVerifier(t, big.URL)
		if _, err := v.Verify(ctx, sign(t, key, "k1", baseClaims())); !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatalf("err = %v, want ErrJWKSUnavailable", err)
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("nope"))
		}))
		defer bad.Close()
		v, _ := newTestVerifier(t, bad.URL)
		if _, err := v.Verify(ctx, sign(t, key, "k1", baseClaims())); !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatalf("err = %v, want ErrJWKSUnavailable", err)
		}
	})
}

func TestJWKSKeySetResponse(t *testing.T) {
	t.Parallel()
	key := genKey(t)
	token := sign(t, key, "k1", baseClaims())
	for _, tc := range []struct {
		name, body string
		cold, warm error
	}{
		{"missing keys", `{}`, ErrJWKSUnavailable, nil},
		{"null keys", `{"keys":null}`, ErrJWKSUnavailable, nil},
		{"no usable key", `{"keys":[{"kty":"RSA","kid":"r1","n":"AQAB","e":"AQAB"}]}`, ErrJWKSUnavailable, nil},
		{"null entry", `{"keys":[null]}`, ErrJWKSUnavailable, nil},
		{"all keys removed", `{"keys":[]}`, ErrUnknownKey, ErrUnknownKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
			warm, clk := newTestVerifier(t, srv.URL)
			if _, err := warm.Verify(t.Context(), token); err != nil {
				t.Fatal(err)
			}

			srv.setBody(tc.body)
			clk.Advance(11 * time.Minute)
			if _, err := warm.Verify(t.Context(), token); !errors.Is(err, tc.warm) {
				t.Errorf("warm cache: got %v, want %v", err, tc.warm)
			}
			cold, _ := newTestVerifier(t, srv.URL)
			if _, err := cold.Verify(t.Context(), token); !errors.Is(err, tc.cold) {
				t.Errorf("cold cache: got %v, want %v", err, tc.cold)
			}
		})
	}
}

func TestUnknownKeyWhileJWKSIsDownIsUnavailable(t *testing.T) {
	k1, k2 := genKey(t), genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &k1.PublicKey})
	v, clk := newTestVerifier(t, srv.URL)
	ctx := context.Background()
	if _, err := v.Verify(ctx, sign(t, k1, "k1", baseClaims())); err != nil {
		t.Fatal(err)
	}

	// Rotation to k2 while the JWKS is down: the refresh fails, and so does the
	// retry inside the rate-limit window. Both are unavailable, not unknown.
	srv.setKeys(map[string]*ecdsa.PublicKey{"k1": &k1.PublicKey, "k2": &k2.PublicKey})
	srv.setStatus(http.StatusInternalServerError)
	clk.Advance(31 * time.Second)
	tok2 := sign(t, k2, "k2", baseClaims())
	for i, when := range []string{"failed refresh", "retry inside the window"} {
		if _, err := v.Verify(ctx, tok2); !errors.Is(err, ErrJWKSUnavailable) {
			t.Fatalf("%s (%d): err = %v, want ErrJWKSUnavailable", when, i, err)
		}
	}

	// Once the JWKS answers again the same token verifies.
	srv.setStatus(http.StatusOK)
	clk.Advance(31 * time.Second)
	if _, err := v.Verify(ctx, tok2); err != nil {
		t.Fatalf("after recovery: %v", err)
	}

	// A successful refresh without the kid is still an unknown key.
	clk.Advance(31 * time.Second)
	if _, err := v.Verify(ctx, sign(t, k1, "nope", baseClaims())); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey", err)
	}
}

func TestConcurrentMissesDoOneFetch(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	v, _ := newTestVerifier(t, srv.URL)
	tok := sign(t, key, "k1", baseClaims())
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(context.Background(), tok); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"ok", Config{Issuer: "i", Audience: "a", JWKSURL: "https://x/jwks"}, true},
		{"no issuer", Config{Audience: "a", JWKSURL: "https://x/jwks"}, false},
		{"no audience", Config{Issuer: "i", JWKSURL: "https://x/jwks"}, false},
		{"no url", Config{Issuer: "i", Audience: "a"}, false},
		{"bad scheme", Config{Issuer: "i", Audience: "a", JWKSURL: "ftp://x"}, false},
		{"relative url", Config{Issuer: "i", Audience: "a", JWKSURL: "/jwks"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.cfg)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, ok = %v", err, tc.ok)
			}
		})
	}
}

func TestPeekHeader(t *testing.T) {
	key := genKey(t)
	es := sign(t, key, "k1", baseClaims())
	hs, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, baseClaims()).SignedString([]byte("secret"))

	tests := []struct {
		name    string
		raw     string
		alg     string
		kid     string
		wantErr bool
		isNew   bool
	}{
		{name: "es256 with kid", raw: es, alg: "ES256", kid: "k1", isNew: true},
		{name: "hs256", raw: hs, alg: "HS256"},
		{name: "garbage", raw: "garbage", wantErr: true},
		{name: "empty", raw: "", wantErr: true},
		{name: "bad base64", raw: "!!!.b.c", wantErr: true},
		{name: "not json", raw: b64([]byte("nope")) + ".b.c", wantErr: true},
		{name: "es256 without kid", raw: b64([]byte(`{"alg":"ES256"}`)) + ".b.c", alg: "ES256"},
		{name: "too many parts", raw: "a.b.c.d", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			alg, kid, err := PeekHeader(tc.raw)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("err = %v", err)
				}
			} else if err != nil || alg != tc.alg || kid != tc.kid {
				t.Fatalf("got %q %q %v", alg, kid, err)
			}
			if IsNewToken(tc.raw) != tc.isNew {
				t.Fatalf("IsNewToken = %v", !tc.isNew)
			}
		})
	}
}

func TestCancelledCallerDoesNotBreakColdStart(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	v, _ := newTestVerifier(t, srv.URL)
	tok := sign(t, key, "k1", baseClaims())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := v.Verify(ctx, tok); err != nil {
		t.Fatalf("cancelled caller: %v", err)
	}
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("next caller: %v", err)
	}
}

func TestTokenErrorsWrapErrInvalidToken(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	v, _ := newTestVerifier(t, srv.URL)
	noSub := baseClaims()
	delete(noSub, "sub")
	for name, tok := range map[string]string{
		"missing claim": sign(t, key, "k1", noSub),
		"unknown kid":   sign(t, key, "nope", baseClaims()),
	} {
		if _, err := v.Verify(context.Background(), tok); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: err = %v, want ErrInvalidToken", name, err)
		}
	}
}

func TestStaleKnownKeyDoesNotWaitForRefresh(t *testing.T) {
	key := genKey(t)
	release := make(chan struct{})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) > 1 {
			<-release // the refresh hangs until the test lets it go
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "EC", "crv": "P-256", "kid": "k1",
			"x": jwkX(&key.PublicKey),
			"y": jwkY(&key.PublicKey),
		}}})
	}))
	defer srv.Close()
	defer close(release)
	v, clk := newTestVerifier(t, srv.URL)
	ctx := context.Background()
	tok := sign(t, key, "k1", baseClaims())
	if _, err := v.Verify(ctx, tok); err != nil {
		t.Fatal(err)
	}
	clk.Advance(11 * time.Minute) // past CacheTTL

	go func() { _, _ = v.Verify(ctx, tok) }() // takes the refresh and hangs in it
	for hits.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	done := make(chan error, 1)
	go func() { _, err := v.Verify(ctx, tok); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request with a cached key waited for the in-flight refresh")
	}
}

func TestStaleKeysExpireAfterMaxStale(t *testing.T) {
	key := genKey(t)
	srv := newJWKSServer(t, map[string]*ecdsa.PublicKey{"k1": &key.PublicKey})
	ctx := context.Background()
	v, clk := newTestVerifier(t, srv.URL)
	tok := func() string { // signed at the fake clock's time, which the parser also uses
		c := baseClaims()
		c["iat"] = clk.Now().Add(-time.Minute).Unix()
		c["exp"] = clk.Now().Add(time.Hour).Unix()
		return sign(t, key, "k1", c)
	}
	if _, err := v.Verify(ctx, tok()); err != nil {
		t.Fatal(err)
	}
	srv.setStatus(http.StatusInternalServerError)
	clk.Advance(23 * time.Hour)
	if _, err := v.Verify(ctx, tok()); err != nil {
		t.Fatalf("within MaxStale the cached key must keep working: %v", err)
	}
	clk.Advance(2 * time.Hour)
	if _, err := v.Verify(ctx, tok()); !errors.Is(err, ErrJWKSUnavailable) {
		t.Fatalf("err = %v, want ErrJWKSUnavailable past MaxStale", err)
	}
	srv.setStatus(http.StatusOK)
	clk.Advance(time.Minute)
	if _, err := v.Verify(ctx, tok()); err != nil {
		t.Fatalf("a good fetch must restore the keys: %v", err)
	}
}

func TestColdMissWaitHonoursContext(t *testing.T) {
	key := genKey(t)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer slow.Close()
	defer close(release)
	v, _ := newTestVerifier(t, slow.URL)
	first := sign(t, key, "k1", baseClaims())
	go func() { _, _ = v.Verify(context.Background(), first) }()
	deadline := time.Now().Add(2 * time.Second)
	for v.cache.tryAcquire() { // wait until the first caller holds the fetch slot
		<-v.cache.fetchSem
		if time.Now().After(deadline) {
			t.Fatal("first caller never started a fetch")
		}
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := v.Verify(ctx, sign(t, key, "k2", baseClaims()))
	if !errors.Is(err, ErrJWKSUnavailable) {
		t.Fatalf("err = %v, want ErrJWKSUnavailable", err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("waited %v for a fetch the caller gave up on", waited)
	}
}
