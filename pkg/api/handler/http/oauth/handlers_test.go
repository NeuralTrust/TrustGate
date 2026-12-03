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

package oauth

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/gofiber/fiber/v2"
)

type fakeCredentialFinder struct {
	oauth2 []*authdomain.Auth
}

func (f *fakeCredentialFinder) OAuth2Auths(context.Context) ([]*authdomain.Auth, error) {
	return f.oauth2, nil
}

func (f *fakeCredentialFinder) OAuth2AuthsForGateway(_ context.Context, gatewayID ids.GatewayID) ([]*authdomain.Auth, error) {
	out := make([]*authdomain.Auth, 0, len(f.oauth2))
	for _, a := range f.oauth2 {
		if a.GatewayID == gatewayID {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeCredentialFinder) MTLSAuths(context.Context) ([]*authdomain.Auth, error) {
	return nil, nil
}

func (f *fakeCredentialFinder) DefaultOAuth2ForGateway(ids.GatewayID) *authdomain.Auth {
	return nil
}

type memFlowStore struct {
	clients map[string]appoauth.RegisteredGatewayClient
}

func newMemFlowStore() *memFlowStore {
	return &memFlowStore{clients: map[string]appoauth.RegisteredGatewayClient{}}
}

func (s *memFlowStore) SavePending(context.Context, string, appoauth.PendingAuthorization) error {
	return nil
}

func (s *memFlowStore) TakePending(context.Context, string) (*appoauth.PendingAuthorization, error) {
	return nil, nil
}

func (s *memFlowStore) SaveCode(context.Context, string, appoauth.CodeGrant) error { return nil }

func (s *memFlowStore) GetCode(context.Context, string) (*appoauth.CodeGrant, error) {
	return nil, nil
}

func (s *memFlowStore) TakeCode(context.Context, string) (*appoauth.CodeGrant, error) {
	return nil, nil
}

func (s *memFlowStore) SaveGatewayClient(_ context.Context, c appoauth.RegisteredGatewayClient) error {
	s.clients[c.ClientID] = c
	return nil
}

func (s *memFlowStore) GetGatewayClient(_ context.Context, id string) (*appoauth.RegisteredGatewayClient, error) {
	c, ok := s.clients[id]
	if !ok {
		return nil, nil
	}
	return &c, nil
}

func (s *memFlowStore) PeekGatewayClient(ctx context.Context, id string) (*appoauth.RegisteredGatewayClient, error) {
	return s.GetGatewayClient(ctx, id)
}

func (s *memFlowStore) UpdateGatewayClient(_ context.Context, c appoauth.RegisteredGatewayClient) error {
	if _, ok := s.clients[c.ClientID]; !ok {
		return appoauth.ErrClientNotFound
	}
	s.clients[c.ClientID] = c
	return nil
}

func (s *memFlowStore) DeleteGatewayClient(_ context.Context, id string) error {
	delete(s.clients, id)
	return nil
}

func (s *memFlowStore) SaveSession(context.Context, string, appoauth.SessionRecord) error {
	return nil
}

func (s *memFlowStore) GetSession(context.Context, string) (*appoauth.SessionRecord, error) {
	return nil, nil
}

func (s *memFlowStore) RetireSession(context.Context, string, time.Duration) error { return nil }

func (s *memFlowStore) SubjectRevokedAt(context.Context, string, string, string) (time.Time, error) {
	return time.Time{}, nil
}

func (s *memFlowStore) DeleteSession(context.Context, string) error { return nil }

func newTestApp(auths ...*authdomain.Auth) *fiber.App {
	svc := appoauth.NewMetadataService(&fakeCredentialFinder{oauth2: auths}, nil, nil, newMemFlowStore())
	app := fiber.New()
	pr := NewProtectedResourceHandler(svc)
	app.Get(WellKnownProtectedResourcePath, pr.Handle)
	app.Get(WellKnownProtectedResourcePath+"/*", pr.Handle)
	app.Get(WellKnownAuthorizationServerPath, NewAuthorizationServerHandler(svc).Handle)
	reg := NewRegisterHandler(svc)
	app.Post(RegisterPath, reg.Handle)
	// Registered in the same order as mcpRouter, ahead of the catch-alls that
	// would otherwise swallow the management URI.
	app.Get(RegisterClientPath, reg.Read)
	app.Put(RegisterClientPath, reg.Update)
	app.Delete(RegisterClientPath, reg.Delete)
	app.Get("/*", func(c *fiber.Ctx) error { return c.SendString("mcp stream") })
	app.Delete("/*", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusMethodNotAllowed) })
	return app
}

func oauth2Auth(issuer, clientID string) *authdomain.Auth {
	return &authdomain.Auth{Config: authdomain.Config{OAuth2: &authdomain.OAuth2Config{
		Issuer:   issuer,
		JWKSURL:  issuer + "/jwks",
		ClientID: clientID,
	}}}
}

func TestProtectedResourceHandlerRootAndPathScoped(t *testing.T) {
	t.Parallel()
	// This case is about resource path scoping, so the provider is one the
	// gateway can broker against; advertisement is gated on that.
	app := newTestApp(oauth2Auth("https://idp.example.com", "mcp-public-client"))

	for path, wantResource := range map[string]string{
		"/.well-known/oauth-protected-resource":            "http://gw.example.com",
		"/.well-known/oauth-protected-resource/v1/mcp/dev": "http://gw.example.com/v1/mcp/dev",
	} {
		req := httptest.NewRequest(fiber.MethodGet, path, nil)
		req.Host = "gw.example.com"
		res, err := app.Test(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.StatusCode != fiber.StatusOK {
			t.Fatalf("%s: expected 200, got %d", path, res.StatusCode)
		}
		var meta appoauth.ProtectedResourceMetadata
		if err := json.NewDecoder(res.Body).Decode(&meta); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if meta.Resource != wantResource {
			t.Fatalf("%s: expected resource %q, got %q", path, wantResource, meta.Resource)
		}
		if len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != "http://gw.example.com" {
			t.Fatalf("%s: unexpected authorization_servers %v", path, meta.AuthorizationServers)
		}
		if meta.ScopesSupported == nil {
			t.Fatalf("%s: scopes_supported must be present even when empty", path)
		}
	}
}

func TestAuthorizationServerHandlerNotFoundWithoutIssuer(t *testing.T) {
	t.Parallel()
	app := newTestApp()
	req := httptest.NewRequest(fiber.MethodGet, WellKnownAuthorizationServerPath, nil)
	req.Host = "gw.example.com"
	res, err := app.Test(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.StatusCode != fiber.StatusNotFound {
		t.Fatalf("expected 404, got %d", res.StatusCode)
	}
}

func TestRegisterHandler(t *testing.T) {
	t.Parallel()
	app := newTestApp(oauth2Auth("https://idp.example.com", "mcp-public-client"))

	body := strings.NewReader(`{"redirect_uris":["http://127.0.0.1:33418/callback"],"client_name":"Cursor"}`)
	req := httptest.NewRequest(fiber.MethodPost, RegisterPath, body)
	req.Host = "gw.example.com"
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)

	res, err := app.Test(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.StatusCode != fiber.StatusCreated {
		t.Fatalf("expected 201, got %d", res.StatusCode)
	}
	var out appoauth.RegisterResponse
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.HasPrefix(out.ClientID, "agw-") {
		t.Fatalf("expected gateway-issued client_id, got %q", out.ClientID)
	}
}

func TestRegisterHandlerUnavailable(t *testing.T) {
	t.Parallel()
	app := newTestApp(oauth2Auth("https://idp.example.com", ""))

	req := httptest.NewRequest(fiber.MethodPost, RegisterPath, strings.NewReader(`{}`))
	req.Host = "gw.example.com"
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)

	res, err := app.Test(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.StatusCode != fiber.StatusBadRequest {
		t.Fatalf("expected 400, got %d", res.StatusCode)
	}
}

type registrationStoreAtCapacity struct {
	*memFlowStore
	saveErr error
}

func (s registrationStoreAtCapacity) SaveGatewayClient(context.Context, appoauth.RegisteredGatewayClient) error {
	return s.saveErr
}

func TestRegisterHandlerAdmissionErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"quota", appoauth.ErrRegistrationCapacity, fiber.StatusTooManyRequests},
		{"store unavailable", appoauth.ErrRegistrationStoreUnavailable, fiber.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := registrationStoreAtCapacity{newMemFlowStore(), tc.err}
			finder := &fakeCredentialFinder{oauth2: []*authdomain.Auth{oauth2Auth("https://idp.example.com", "mcp-public-client")}}
			handler := NewRegisterHandler(appoauth.NewMetadataService(finder, nil, nil, store))
			app := fiber.New()
			app.Post(RegisterPath, handler.Handle)
			req := httptest.NewRequest(fiber.MethodPost, RegisterPath, strings.NewReader(`{"redirect_uris":["https://client.example/callback"]}`))
			req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
			res, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode != tc.status {
				t.Fatalf("got status %d, want %d", res.StatusCode, tc.status)
			}
		})
	}
}
