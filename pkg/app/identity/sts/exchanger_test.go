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

package sts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/golang-jwt/jwt/v5"
)

type stubCredentials struct {
	auths []*authdomain.Auth
}

func (s *stubCredentials) OAuth2Auths(context.Context) ([]*authdomain.Auth, error) {
	return s.auths, nil
}

func (s *stubCredentials) OAuth2AuthsForGateway(_ context.Context, gatewayID ids.GatewayID) ([]*authdomain.Auth, error) {
	out := make([]*authdomain.Auth, 0, len(s.auths))
	for _, a := range s.auths {
		if a.GatewayID == gatewayID {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *stubCredentials) MTLSAuths(context.Context) ([]*authdomain.Auth, error) { return nil, nil }

func (s *stubCredentials) DefaultOAuth2ForGateway(ids.GatewayID) *authdomain.Auth { return nil }

type fakeSigner struct {
	mints int
}

func (f *fakeSigner) Issuer() string { return "https://gw.example.com" }

func (f *fakeSigner) MintClaims(claims jwt.MapClaims, _ time.Duration) (string, error) {
	f.mints++
	b, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d|%s", f.mints, b), nil
}

func (f *fakeSigner) JWKS() map[string]any { return map[string]any{"keys": []map[string]any{}} }

func decodeFakeClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	_, payload, ok := cutToken(token)
	if !ok {
		t.Fatalf("not a fake token: %q", token)
	}
	var claims map[string]any
	if err := json.Unmarshal([]byte(payload), &claims); err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	return claims
}

func cutToken(token string) (string, string, bool) {
	for i := range token {
		if token[i] == '|' {
			return token[:i], token[i+1:], true
		}
	}
	return "", "", false
}

type fakeIdP struct {
	gotIssuer string
	gotForm   url.Values
	token     *Token
	err       error
}

func (f *fakeIdP) Call(_ context.Context, issuer string, form url.Values) (*Token, error) {
	f.gotIssuer = issuer
	f.gotForm = form
	if f.err != nil {
		return nil, f.err
	}
	return f.token, nil
}

func userPrincipal() *identity.Principal {
	return &identity.Principal{
		Subject:  "alice",
		Method:   identity.MethodExternalJWT,
		Issuer:   "https://idp.example.com",
		RawToken: "inbound-token",
		Scopes:   []string{"mcp.access"},
		Claims:   map[string]any{"aud": "gateway"},
	}
}

func idpAuths(issuer string) []*authdomain.Auth {
	return []*authdomain.Auth{{
		Config: authdomain.Config{OAuth2: &authdomain.OAuth2Config{
			Issuer: issuer, ClientID: "gw-app", ClientSecret: "gw-secret",
		}},
	}}
}

func idpAuth(gatewayID ids.GatewayID, issuer, clientID, clientSecret string) *authdomain.Auth {
	return &authdomain.Auth{
		GatewayID: gatewayID,
		Config: authdomain.Config{OAuth2: &authdomain.OAuth2Config{
			Issuer: issuer, ClientID: clientID, ClientSecret: clientSecret,
		}},
	}
}

func TestExchanger_Impersonation_MintsAndCaches(t *testing.T) {
	t.Parallel()
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{}, nil)
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeImpersonation,
		Audience: "https://up.example.com",
	}
	tok, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k1")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	claims := decodeFakeClaims(t, tok.AccessToken)
	if claims["sub"] != "alice" || claims["aud"] != "https://up.example.com" {
		t.Fatalf("claims = %v", claims)
	}
	if _, hasAct := claims["act"]; hasAct {
		t.Fatal("impersonation must not carry act claim")
	}
	again, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k1")
	if err != nil || again.AccessToken != tok.AccessToken {
		t.Fatal("expected cached token for same key")
	}
	other, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k2")
	if err != nil || other.AccessToken == tok.AccessToken {
		t.Fatal("cache must isolate per key")
	}
}

func TestExchanger_Delegation_AddsActClaim(t *testing.T) {
	t.Parallel()
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{}, nil)
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeDelegation,
		Audience: "https://up.example.com", Actor: "agent-bot",
	}
	tok, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	claims := decodeFakeClaims(t, tok.AccessToken)
	act, ok := claims["act"].(map[string]any)
	if !ok || act["sub"] != "agent-bot" {
		t.Fatalf("act = %v, want sub=agent-bot", claims["act"])
	}
}

// iss is the same for every gateway of a deployment, so the token names the
// gateway that asked for it; without one there is nothing to name.
func TestExchanger_Mint_NamesTheGateway(t *testing.T) {
	t.Parallel()
	gatewayID := ids.New[ids.GatewayKind]()
	for _, pattern := range []registrydomain.MCPExchangePattern{registrydomain.ExchangeImpersonation, registrydomain.ExchangeDelegation} {
		ex := NewExchanger(&fakeSigner{}, &stubCredentials{}, nil)
		cfg := &registrydomain.MCPAuth{
			Mode: registrydomain.MCPAuthModeExchange, Pattern: pattern,
			Audience: "https://up.example.com", Actor: "agent-bot",
		}
		tok, err := ex.Exchange(context.Background(), userPrincipal(), gatewayID, cfg, "k")
		if err != nil {
			t.Fatalf("%s: Exchange: %v", pattern, err)
		}
		if got := decodeFakeClaims(t, tok.AccessToken)["gateway_id"]; got != gatewayID.String() {
			t.Fatalf("%s: gateway_id = %v, want %s", pattern, got, gatewayID)
		}
		tok, err = ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "no-gateway")
		if err != nil {
			t.Fatalf("%s: Exchange: %v", pattern, err)
		}
		if got, has := decodeFakeClaims(t, tok.AccessToken)["gateway_id"]; has {
			t.Fatalf("%s: gateway_id = %v without a gateway", pattern, got)
		}
	}
}

func TestExchanger_OBO_BuildsOnBehalfOfGrant(t *testing.T) {
	t.Parallel()
	idp := &fakeIdP{token: &Token{AccessToken: "obo-token", TokenType: "Bearer", ExpiresAt: time.Now().Add(10 * time.Minute)}}
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: idpAuths("https://idp.example.com")}, idp)
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeOBO,
		Scope: "api://target/.default",
	}
	tok, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if tok.AccessToken != "obo-token" {
		t.Fatalf("AccessToken = %q", tok.AccessToken)
	}
	if idp.gotIssuer != "https://idp.example.com" {
		t.Fatalf("issuer = %q", idp.gotIssuer)
	}
	if idp.gotForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" ||
		idp.gotForm.Get("requested_token_use") != "on_behalf_of" ||
		idp.gotForm.Get("assertion") != "inbound-token" ||
		idp.gotForm.Get("scope") != "api://target/.default" ||
		idp.gotForm.Get("client_id") != "gw-app" ||
		idp.gotForm.Get("client_secret") != "gw-secret" {
		t.Fatalf("OBO form = %v", idp.gotForm)
	}
}

func TestExchanger_OBO_UsesGatewayScopedIdPConfig(t *testing.T) {
	t.Parallel()
	gatewayA := ids.New[ids.GatewayKind]()
	gatewayB := ids.New[ids.GatewayKind]()
	idp := &fakeIdP{token: &Token{AccessToken: "obo-token", TokenType: "Bearer", ExpiresAt: time.Now().Add(10 * time.Minute)}}
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: []*authdomain.Auth{
		idpAuth(gatewayA, "https://idp.example.com", "wrong-client", "wrong-secret"),
		idpAuth(gatewayB, "https://idp.example.com", "right-client", "right-secret"),
	}}, idp)
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeOBO,
		Scope: "api://target/.default",
	}
	if _, err := ex.Exchange(context.Background(), userPrincipal(), gatewayB, cfg, "k"); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if idp.gotForm.Get("client_id") != "right-client" || idp.gotForm.Get("client_secret") != "right-secret" {
		t.Fatalf("OBO form used wrong tenant credentials: %v", idp.gotForm)
	}
}

func TestExchanger_OBO_InteractionRequiredPropagates(t *testing.T) {
	t.Parallel()
	idp := &fakeIdP{err: fmt.Errorf("%w: MFA needed", ErrInteractionRequired)}
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: idpAuths("https://idp.example.com")}, idp)
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeOBO, Scope: "x/.default",
	}
	_, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k")
	if err == nil || !errors.Is(err, ErrInteractionRequired) {
		t.Fatalf("error = %v, want ErrInteractionRequired", err)
	}
}

func TestExchanger_TokenExchange_RFC8693Form(t *testing.T) {
	t.Parallel()
	idp := &fakeIdP{token: &Token{AccessToken: "xt", ExpiresAt: time.Now().Add(time.Minute)}}
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: idpAuths("https://idp.example.com")}, idp)
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeTokenExchange,
		Audience: "https://up.example.com",
	}
	if _, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k"); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if idp.gotForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
		idp.gotForm.Get("subject_token") != "inbound-token" ||
		idp.gotForm.Get("audience") != "https://up.example.com" {
		t.Fatalf("token-exchange form = %v", idp.gotForm)
	}
}

func TestExchanger_OBO_RequiresUserJWT(t *testing.T) {
	t.Parallel()
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{}, &fakeIdP{})
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeOBO, Scope: "x/.default",
	}
	apiKeyPrincipal := &identity.Principal{Subject: "m2m", Method: identity.MethodAPIKey}
	if _, err := ex.Exchange(context.Background(), apiKeyPrincipal, ids.GatewayID{}, cfg, "k"); !errors.Is(err, ErrNoUserIdentity) {
		t.Fatalf("error = %v, want ErrNoUserIdentity", err)
	}
}

func TestExchanger_TokenExchange_RejectsNonIdPTokens(t *testing.T) {
	t.Parallel()
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: idpAuths("https://idp.example.com")}, &fakeIdP{})
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeTokenExchange,
		Audience: "https://up.example.com",
	}
	apiKeyPrincipal := &identity.Principal{
		Subject: "m2m", Method: identity.MethodAPIKey, RawToken: "gateway-api-key",
		Issuer: "https://idp.example.com",
	}
	if _, err := ex.Exchange(context.Background(), apiKeyPrincipal, ids.GatewayID{}, cfg, "k-apikey"); !errors.Is(err, ErrNoUserIdentity) {
		t.Fatalf("error = %v, want ErrNoUserIdentity (api keys must never reach the IdP)", err)
	}
}

func TestExchanger_MissingIdPConfigFails(t *testing.T) {
	t.Parallel()
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{}, &fakeIdP{})
	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeTokenExchange,
		Audience: "https://up.example.com",
	}
	if _, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "k"); err == nil {
		t.Fatal("exchange without a configured IdP must fail")
	}
}

func TestExchanger_CacheSweepsExpiredTokens(t *testing.T) {
	t.Parallel()
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{}, nil).(*exchanger)
	now := time.Now()
	ex.cache["stale"] = &Token{AccessToken: "old", ExpiresAt: now.Add(-time.Minute)}
	ex.lastSweep = now.Add(-2 * cacheSweepInterval)

	cfg := &registrydomain.MCPAuth{
		Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeImpersonation,
		Audience: "https://up.example.com",
	}
	if _, err := ex.Exchange(context.Background(), userPrincipal(), ids.GatewayID{}, cfg, "fresh"); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	ex.mu.Lock()
	_, staleAlive := ex.cache["stale"]
	_, freshAlive := ex.cache["fresh"]
	ex.mu.Unlock()
	if staleAlive {
		t.Fatal("expired cache entry not purged on insert")
	}
	if !freshAlive {
		t.Fatal("fresh entry must be cached")
	}
}

// TestExchanger_ExchangeRequiresAnExternalIdPAssertion covers the RUN-1501 split
// of identity.MethodJWT. Both exchange patterns present the principal's raw
// token back to the customer's identity provider, so only a token that provider
// minted is a usable assertion. A token the gateway issued at its own login is
// not: mintSession builds fresh claims and never carries the upstream token, so
// the raw token is the gateway's own. The legacy "jwt" value stays accepted, so
// a principal that predates the split keeps exchanging as it did.
func TestExchanger_ExchangeRequiresAnExternalIdPAssertion(t *testing.T) {
	t.Parallel()
	patterns := map[string]registrydomain.MCPExchangePattern{
		"on-behalf-of":   registrydomain.ExchangeOBO,
		"token-exchange": registrydomain.ExchangeTokenExchange,
	}
	methods := map[string]struct {
		method    identity.Method
		exchanges bool
	}{
		"an external identity provider":  {identity.MethodExternalJWT, true},
		"the pre-split legacy value":     {identity.MethodJWT, true},
		"a gateway-issued session token": {identity.MethodOAuth, false},
		"an api key":                     {identity.MethodAPIKey, false},
		"a client certificate":           {identity.MethodMTLS, false},
	}

	for patternName, pattern := range patterns {
		for name, tc := range methods {
			t.Run(patternName+"/"+name, func(t *testing.T) {
				idp := &fakeIdP{token: &Token{AccessToken: "upstream", ExpiresAt: time.Now().Add(time.Hour)}}
				ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: idpAuths("https://idp.example.com")}, idp)
				cfg := &registrydomain.MCPAuth{
					Mode: registrydomain.MCPAuthModeExchange, Pattern: pattern,
					Scope: "x/.default", Audience: "https://up.example.com",
				}
				p := userPrincipal()
				p.Method = tc.method

				_, err := ex.Exchange(context.Background(), p, ids.GatewayID{}, cfg, patternName+name)
				if tc.exchanges {
					if err != nil {
						t.Fatalf("%s must reach the identity provider, got %v", name, err)
					}
					return
				}
				if !errors.Is(err, ErrNoUserIdentity) {
					t.Fatalf("%s: error = %v, want ErrNoUserIdentity", name, err)
				}
				if idp.gotForm != nil {
					t.Fatalf("%s must never reach the identity provider, got form %v", name, idp.gotForm)
				}
			})
		}
	}
}

func TestExchanger_PinnedIdentity(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com"
	gatewayID := ids.New[ids.GatewayKind]()
	pinned := idpAuth(gatewayID, issuer, "pinned-client", "pinned-secret")
	pinned.ID = ids.New[ids.AuthKind]()
	shadow := idpAuth(gatewayID, issuer, "", "")
	shadow.ID = ids.New[ids.AuthKind]()
	other := idpAuth(gatewayID, issuer, "other-client", "other-secret")
	other.ID = ids.New[ids.AuthKind]()
	noCreds := idpAuth(gatewayID, issuer, "", "")
	noCreds.ID = ids.New[ids.AuthKind]()
	foreign := idpAuth(gatewayID, "https://other-idp.example.com", "foreign-client", "foreign-secret")
	foreign.ID = ids.New[ids.AuthKind]()
	notOAuth2 := &authdomain.Auth{ID: ids.New[ids.AuthKind](), GatewayID: gatewayID}

	tests := []struct {
		name       string
		auths      []*authdomain.Auth
		identityID string
		wantClient string
		wantErr    error
	}{
		{
			name:       "uses the pinned identity over an earlier issuer match",
			auths:      []*authdomain.Auth{shadow, other, pinned},
			identityID: pinned.ID.String(),
			wantClient: "pinned-client",
		},
		{
			name:       "matches a pinned id stored in another uuid spelling",
			auths:      []*authdomain.Auth{pinned},
			identityID: strings.ToUpper(pinned.ID.String()),
			wantClient: "pinned-client",
		},
		{
			name:       "refuses a caller token from another issuer",
			auths:      []*authdomain.Auth{foreign},
			identityID: foreign.ID.String(),
			wantErr:    ErrIdentityIssuerMismatch,
		},
		{
			name:       "does not fall back when the pinned identity is gone or disabled",
			auths:      []*authdomain.Auth{other},
			identityID: pinned.ID.String(),
			wantErr:    ErrExchangeIdentityUnavailable,
		},
		{
			name:       "refuses a pinned identity without client credentials",
			auths:      []*authdomain.Auth{noCreds},
			identityID: noCreds.ID.String(),
			wantErr:    ErrExchangeIdentityUnavailable,
		},
		{
			name:       "refuses a pinned auth that is not oauth2",
			auths:      []*authdomain.Auth{notOAuth2},
			identityID: notOAuth2.ID.String(),
			wantErr:    ErrExchangeIdentityUnavailable,
		},
	}
	patterns := []*registrydomain.MCPAuth{
		{Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeOBO, Scope: "api://target/.default"},
		{Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeTokenExchange, Audience: "api://target"},
	}
	for _, base := range patterns {
		for _, tc := range tests {
			t.Run(string(base.Pattern)+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				idp := &fakeIdP{token: &Token{AccessToken: "exchanged", TokenType: "Bearer", ExpiresAt: time.Now().Add(10 * time.Minute)}}
				ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: tc.auths}, idp)
				cfg := *base
				cfg.IdentityID = tc.identityID
				_, err := ex.Exchange(context.Background(), userPrincipal(), gatewayID, &cfg, "k")
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("Exchange: %v", err)
					}
					if idp.gotForm.Get("client_id") != tc.wantClient {
						t.Fatalf("client_id = %q, want %q", idp.gotForm.Get("client_id"), tc.wantClient)
					}
					return
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				if idp.gotForm != nil {
					t.Fatalf("IdP was called with %v despite the error", idp.gotForm)
				}
			})
		}
	}
}

func TestExchanger_SignsWithTheExchangeClient(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com"
	gatewayID := ids.New[ids.GatewayKind]()
	exchangeOnly := &authdomain.Auth{
		ID: ids.New[ids.AuthKind](), GatewayID: gatewayID,
		Config: authdomain.Config{OAuth2: &authdomain.OAuth2Config{
			Issuer: issuer, ExchangeClientID: "obo-client", ExchangeClientSecret: "obo-secret",
		}},
	}
	both := idpAuth(gatewayID, issuer, "login-client", "login-secret")
	both.ID = ids.New[ids.AuthKind]()
	both.Config.OAuth2.ExchangeClientID = "obo-client"
	both.Config.OAuth2.ExchangeClientSecret = "obo-secret"

	for name, auth := range map[string]*authdomain.Auth{"exchange client only": exchangeOnly, "both clients": both} {
		for _, pinned := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pinned=%v", name, pinned), func(t *testing.T) {
				t.Parallel()
				idp := &fakeIdP{token: &Token{AccessToken: "obo", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour)}}
				ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: []*authdomain.Auth{auth}}, idp)
				cfg := &registrydomain.MCPAuth{Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeOBO, Scope: "api://t/.default"}
				if pinned {
					cfg.IdentityID = auth.ID.String()
				}
				if _, err := ex.Exchange(context.Background(), userPrincipal(), gatewayID, cfg, "k"); err != nil {
					t.Fatalf("Exchange: %v", err)
				}
				if idp.gotForm.Get("client_id") != "obo-client" || idp.gotForm.Get("client_secret") != "obo-secret" {
					t.Fatalf("form = %v, want the exchange client", idp.gotForm)
				}
			})
		}
	}
}

func TestExchanger_SkipsAnIssuerMatchWithoutAnExchangeClient(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com"
	gatewayID := ids.New[ids.GatewayKind]()
	validateOnly := idpAuth(gatewayID, issuer, "", "")
	signer := &authdomain.Auth{GatewayID: gatewayID, Config: authdomain.Config{OAuth2: &authdomain.OAuth2Config{
		Issuer: issuer, ExchangeClientID: "obo-client", ExchangeClientSecret: "obo-secret",
	}}}
	idp := &fakeIdP{token: &Token{AccessToken: "obo", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour)}}
	ex := NewExchanger(&fakeSigner{}, &stubCredentials{auths: []*authdomain.Auth{validateOnly, signer}}, idp)
	cfg := &registrydomain.MCPAuth{Mode: registrydomain.MCPAuthModeExchange, Pattern: registrydomain.ExchangeOBO, Scope: "api://t/.default"}

	if _, err := ex.Exchange(context.Background(), userPrincipal(), gatewayID, cfg, "k"); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if idp.gotForm.Get("client_id") != "obo-client" {
		t.Fatalf("client_id = %q, want the identity that has an exchange client", idp.gotForm.Get("client_id"))
	}
}
