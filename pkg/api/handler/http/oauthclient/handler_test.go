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

package oauthclient_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	oauthclienthttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/app/configsyncport/configsynctest"
	appoauthclient "github.com/NeuralTrust/TrustGate/pkg/app/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type memRepo struct {
	mu      sync.Mutex
	clients map[string]domain.Client
}

func (r *memRepo) FindByClientID(_ context.Context, id string) (*domain.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.clients[id]; ok {
		return &c, nil
	}
	return nil, nil
}

func (r *memRepo) Create(_ context.Context, c *domain.Client) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clients[c.ClientID] = *c
	return nil
}

func (r *memRepo) UpdateSecret(_ context.Context, c *domain.Client) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clients[c.ClientID] = *c
	return nil
}

func (r *memRepo) Delete(_ context.Context, gw ids.GatewayID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.clients[id]; !ok || c.GatewayID != gw {
		return domain.ErrNotFound
	}
	delete(r.clients, id)
	return nil
}

func (r *memRepo) ListByGateway(_ context.Context, gw ids.GatewayID) ([]*domain.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []*domain.Client{}
	for _, c := range r.clients {
		if c.GatewayID == gw {
			c := c
			out = append(out, &c)
		}
	}
	return out, nil
}

func (r *memRepo) List(context.Context, int, int) ([]*domain.Client, int, error) { return nil, 0, nil }

func clientsApp(t *testing.T) (*fiber.App, *memRepo) {
	t.Helper()
	repo := &memRepo{clients: map[string]domain.Client{}}
	svc, err := appoauthclient.NewService(repo, &configsynctest.FakeSignaler{})
	require.NoError(t, err)
	h := oauthclienthttp.NewHandler(svc)
	app := fiber.New()
	app.Get("/v1/gateways/:gateway_id/oauth-clients", h.List)
	app.Post("/v1/gateways/:gateway_id/oauth-clients", h.Create)
	app.Post("/v1/gateways/:gateway_id/oauth-clients/:client_id/rotate-secret", h.RotateSecret)
	app.Delete("/v1/gateways/:gateway_id/oauth-clients/:client_id", h.Delete)
	return app, repo
}

func call(t *testing.T, app *fiber.App, method, url, body string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(method, url, strings.NewReader(body))
	if body != "" {
		req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	}
	res, err := app.Test(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res, string(raw)
}

type issued struct {
	Client struct {
		ClientID     string   `json:"client_id"`
		Name         string   `json:"name"`
		Kind         string   `json:"kind"`
		RedirectURIs []string `json:"redirect_uris"`
	} `json:"client"`
	ClientSecret string `json:"client_secret"`
}

func TestHandler_CreateReturnsSecretOnceAndListNever(t *testing.T) {
	app, repo := clientsApp(t)
	gw := ids.New[ids.GatewayKind]()
	base := "/v1/gateways/" + gw.String() + "/oauth-clients"

	res, raw := call(t, app, http.MethodPost, base, `{"name":"Copilot – Contoso","kind":"m365_copilot"}`)
	require.Equal(t, http.StatusCreated, res.StatusCode, raw)
	assert.Equal(t, "no-store", res.Header.Get(fiber.HeaderCacheControl))
	var got issued
	require.NoError(t, json.Unmarshal([]byte(raw), &got))
	assert.True(t, domain.IsClientID(got.Client.ClientID))
	assert.True(t, strings.HasPrefix(got.ClientSecret, domain.SecretPrefix))
	assert.Equal(t, "m365_copilot", got.Client.Kind)
	assert.Len(t, got.Client.RedirectURIs, 2)
	assert.NotContains(t, raw, "secret_hash")

	stored := repo.clients[got.Client.ClientID]
	assert.True(t, stored.VerifySecret(got.ClientSecret))

	res, raw = call(t, app, http.MethodGet, base, "")
	require.Equal(t, http.StatusOK, res.StatusCode, raw)
	assert.Contains(t, raw, got.Client.ClientID)
	assert.NotContains(t, raw, got.ClientSecret)
	assert.NotContains(t, raw, "client_secret")
	assert.NotContains(t, raw, "secret_hash")
	assert.NotContains(t, raw, stored.SecretHash)
}

func TestHandler_CreateRejectsUnknownKindAndBadBody(t *testing.T) {
	app, _ := clientsApp(t)
	base := "/v1/gateways/" + ids.New[ids.GatewayKind]().String() + "/oauth-clients"

	res, raw := call(t, app, http.MethodPost, base, `{"name":"x","kind":"custom"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, res.StatusCode, raw)
	res, raw = call(t, app, http.MethodPost, base, `{"name":"","kind":"m365_copilot"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, res.StatusCode, raw)
	res, raw = call(t, app, http.MethodPost, base, `not json`)
	assert.Equal(t, http.StatusUnprocessableEntity, res.StatusCode, raw)
	res, raw = call(t, app, http.MethodPost, "/v1/gateways/not-a-uuid/oauth-clients", `{"name":"x","kind":"m365_copilot"}`)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode, raw)
}

func TestHandler_RotateAndDelete(t *testing.T) {
	app, repo := clientsApp(t)
	gw := ids.New[ids.GatewayKind]()
	base := "/v1/gateways/" + gw.String() + "/oauth-clients"
	_, raw := call(t, app, http.MethodPost, base, `{"name":"Copilot","kind":"m365_copilot"}`)
	var created issued
	require.NoError(t, json.Unmarshal([]byte(raw), &created))

	res, raw := call(t, app, http.MethodPost, base+"/"+created.Client.ClientID+"/rotate-secret", "")
	require.Equal(t, http.StatusOK, res.StatusCode, raw)
	assert.Equal(t, "no-store", res.Header.Get(fiber.HeaderCacheControl))
	var rotated issued
	require.NoError(t, json.Unmarshal([]byte(raw), &rotated))
	assert.NotEqual(t, created.ClientSecret, rotated.ClientSecret)
	stored := repo.clients[created.Client.ClientID]
	assert.False(t, stored.VerifySecret(created.ClientSecret))
	assert.True(t, stored.VerifySecret(rotated.ClientSecret))

	res, raw = call(t, app, http.MethodDelete, base+"/"+created.Client.ClientID, "")
	require.Equal(t, http.StatusNoContent, res.StatusCode, raw)
	res, _ = call(t, app, http.MethodDelete, base+"/"+created.Client.ClientID, "")
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
}

func TestHandler_AnotherGatewayGetsNotFound(t *testing.T) {
	app, _ := clientsApp(t)
	owner, intruder := ids.New[ids.GatewayKind](), ids.New[ids.GatewayKind]()
	_, raw := call(t, app, http.MethodPost, "/v1/gateways/"+owner.String()+"/oauth-clients", `{"name":"Copilot","kind":"m365_copilot"}`)
	var created issued
	require.NoError(t, json.Unmarshal([]byte(raw), &created))

	other := "/v1/gateways/" + intruder.String() + "/oauth-clients/" + created.Client.ClientID
	res, _ := call(t, app, http.MethodPost, other+"/rotate-secret", "")
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	res, _ = call(t, app, http.MethodDelete, other, "")
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	res, raw = call(t, app, http.MethodGet, "/v1/gateways/"+intruder.String()+"/oauth-clients", "")
	require.Equal(t, http.StatusOK, res.StatusCode)
	assert.JSONEq(t, `{"clients":[]}`, raw)
}
