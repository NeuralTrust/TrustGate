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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const teamsRedirect = "https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect"

// memClients is a confidential client lookup an admin can rotate and revoke
// under, as the snapshot does.
type memClients struct {
	mu      sync.Mutex
	clients map[string]oauthclientdomain.Client
}

func (m *memClients) FindByClientID(_ context.Context, id string) (*oauthclientdomain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, nil
	}
	return &c, nil
}

func (m *memClients) put(c *oauthclientdomain.Client) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clients[c.ClientID] = *c
}

func (m *memClients) remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, id)
}

type confidentialFixture struct {
	proxy   AuthProxy
	store   *memFlowStore
	clients *memClients
	client  *oauthclientdomain.Client
	secret  string
	ctx     context.Context
	gateway ids.GatewayID
}

func newConfidentialFixture(t *testing.T) *confidentialFixture {
	t.Helper()
	gw := ids.New[ids.GatewayKind]()
	client, secret, err := oauthclientdomain.NewClient(gw, "Copilot – Contoso", oauthclientdomain.KindM365Copilot, "admin@example.com", time.Now())
	require.NoError(t, err)
	clients := &memClients{clients: map[string]oauthclientdomain.Client{}}
	clients.put(client)
	store := newMemFlowStore()
	noIdP := &http.Client{Transport: failingTransport{t}}
	proxy := NewAuthProxy(&fakeCredentialFinder{}, nil, noIdP, store, nil, newTestSigner(t), nil, WithConfidentialClients(clients))
	return &confidentialFixture{
		proxy: proxy, store: store, clients: clients, client: client, secret: secret, gateway: gw,
		ctx: appgateway.WithGateway(context.Background(), &gatewaydomain.Gateway{ID: gw}),
	}
}

func (f *confidentialFixture) seedCode(t *testing.T, code, clientID, gatewayID string) {
	t.Helper()
	require.NoError(t, f.store.SaveCode(context.Background(), code, CodeGrant{
		ClientID: clientID, RedirectURI: teamsRedirect, CodeChallenge: s256("verifier"),
		Subject: "ada", AuthID: appauth.DefaultIdPAuthID().String(), GatewayID: gatewayID,
		Scopes: []string{"openid"}, SessionMode: true, IssuedAt: time.Now(),
	}))
}

func (f *confidentialFixture) codeRequest(code, clientID, secret string) TokenRequest {
	return TokenRequest{
		GrantType: "authorization_code", Code: code, RedirectURI: teamsRedirect,
		ClientID: clientID, ClientSecret: secret, CodeVerifier: "verifier",
	}
}

func oauthCode(err error) string {
	var oe *OAuthError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

func TestConfidentialExchange_RequiresTheClientSecret(t *testing.T) {
	t.Parallel()
	f := newConfidentialFixture(t)
	f.seedCode(t, "code-1", f.client.ClientID, f.gateway.String())

	_, err := f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("code-1", f.client.ClientID, ""))
	assert.Equal(t, "invalid_client", oauthCode(err), "no secret")
	_, err = f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("code-1", f.client.ClientID, "tgcs_wrong"))
	assert.Equal(t, "invalid_client", oauthCode(err), "a wrong secret")
	assert.NotNil(t, f.store.codes["code-1"], "a failed client authentication must not consume the code")

	resp, err := f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("code-1", f.client.ClientID, f.secret))
	require.NoError(t, err)
	refresh, _ := resp["refresh_token"].(string)
	require.True(t, strings.HasPrefix(refresh, gatewayRefreshPrefix))
	assert.Equal(t, f.client.ClientID, f.store.peekSession(refresh).ClientID)
}

func TestConfidentialExchange_BindsTheGateway(t *testing.T) {
	t.Parallel()
	f := newConfidentialFixture(t)
	f.seedCode(t, "code-1", f.client.ClientID, f.gateway.String())
	other := appgateway.WithGateway(context.Background(), &gatewaydomain.Gateway{ID: ids.New[ids.GatewayKind]()})

	_, err := f.proxy.Exchange(other, "https://gw.example.com", f.codeRequest("code-1", f.client.ClientID, f.secret))
	assert.Equal(t, "invalid_client", oauthCode(err), "another gateway's token endpoint refuses the client")

	f.seedCode(t, "code-2", f.client.ClientID, ids.New[ids.GatewayKind]().String())
	_, err = f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("code-2", f.client.ClientID, f.secret))
	assert.Equal(t, "invalid_grant", oauthCode(err), "a grant for another gateway is refused")
}

func TestConfidentialExchange_GrantsStayWithTheirClient(t *testing.T) {
	t.Parallel()
	f := newConfidentialFixture(t)

	f.seedCode(t, "issued-to-copilot", f.client.ClientID, f.gateway.String())
	_, err := f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("issued-to-copilot", "", ""))
	assert.Equal(t, "invalid_client", oauthCode(err), "a code issued to a confidential client needs that client's authentication")

	f.seedCode(t, "issued-to-public", "agw-public", f.gateway.String())
	_, err = f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("issued-to-public", f.client.ClientID, f.secret))
	assert.Equal(t, "invalid_client", oauthCode(err), "a confidential client cannot redeem another client's code (client_id mismatch)")

	_, err = f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("issued-to-public", "agwc-other", f.secret))
	assert.Equal(t, "invalid_client", oauthCode(err), "an unknown confidential client fails authentication")
}

func TestConfidentialExchange_UnwiredRefusesConfidentialIDs(t *testing.T) {
	t.Parallel()
	store := newMemFlowStore()
	proxy := NewAuthProxy(&fakeCredentialFinder{}, nil, http.DefaultClient, store, nil, newTestSigner(t), nil)
	_, err := proxy.Exchange(context.Background(), "https://gw.example.com", TokenRequest{
		GrantType: "authorization_code", Code: "c", ClientID: "agwc-0123", ClientSecret: "tgcs_x",
	})
	assert.Equal(t, "invalid_client", oauthCode(err))
}

func TestConfidentialRefresh_EndsWithRevokeAndRotation(t *testing.T) {
	t.Parallel()
	f := newConfidentialFixture(t)
	f.seedCode(t, "code-1", f.client.ClientID, f.gateway.String())
	resp, err := f.proxy.Exchange(f.ctx, "https://gw.example.com", f.codeRequest("code-1", f.client.ClientID, f.secret))
	require.NoError(t, err)
	refresh, _ := resp["refresh_token"].(string)
	refreshWith := func(clientID, secret, token string) (map[string]any, error) {
		return f.proxy.Exchange(f.ctx, "https://gw.example.com", TokenRequest{
			GrantType: "refresh_token", RefreshToken: token, ClientID: clientID, ClientSecret: secret,
		})
	}

	_, err = refreshWith("", "", refresh)
	assert.Equal(t, "invalid_client", oauthCode(err), "the session needs its client's authentication")
	_, err = refreshWith(f.client.ClientID, "tgcs_wrong", refresh)
	assert.Equal(t, "invalid_client", oauthCode(err))

	resp, err = refreshWith(f.client.ClientID, f.secret, refresh)
	require.NoError(t, err)
	refresh, _ = resp["refresh_token"].(string)

	rotated := *f.client
	newSecret, err := rotated.RotateSecret(time.Now())
	require.NoError(t, err)
	f.clients.put(&rotated)
	_, err = refreshWith(f.client.ClientID, f.secret, refresh)
	assert.Equal(t, "invalid_client", oauthCode(err), "the old secret stops working once rotated")
	resp, err = refreshWith(f.client.ClientID, newSecret, refresh)
	require.NoError(t, err, "the session goes on with the new secret")
	refresh, _ = resp["refresh_token"].(string)

	f.clients.remove(f.client.ClientID)
	_, err = refreshWith(f.client.ClientID, newSecret, refresh)
	assert.Equal(t, "invalid_client", oauthCode(err), "a revoked client refreshes nothing")
}

func TestConfidentialRefresh_PublicSessionIsNotForAConfidentialClient(t *testing.T) {
	t.Parallel()
	f := newConfidentialFixture(t)
	const token = gatewayRefreshPrefix + "public"
	require.NoError(t, f.store.SaveSession(context.Background(), token, SessionRecord{
		ClientID: "agw-public", Subject: "ada", GatewayID: f.gateway.String(), AuthID: "auth-1",
		LoginAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}))
	_, err := f.proxy.Exchange(f.ctx, "https://gw.example.com", TokenRequest{
		GrantType: "refresh_token", RefreshToken: token, ClientID: f.client.ClientID, ClientSecret: f.secret,
	})
	assert.Equal(t, "invalid_grant", oauthCode(err))

	resp, err := f.proxy.Exchange(f.ctx, "https://gw.example.com", TokenRequest{GrantType: "refresh_token", RefreshToken: token})
	require.NoError(t, err, "a public client's session refreshes as before")
	assert.NotEmpty(t, resp["access_token"])
}

func TestConfidentialAuthorize_ChecksClientGatewayAndRedirect(t *testing.T) {
	t.Parallel()
	idp := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(idp.Close)
	clients := &memClients{clients: map[string]oauthclientdomain.Client{}}
	f := newDefaultIdPFixture(t, idp, "https://app.example.com/api/mcp/oauth", "neuraltrust-mcp", WithConfidentialClients(clients))
	gw, ok := appgateway.FromContext(f.ctx)
	require.True(t, ok)
	client, _, err := oauthclientdomain.NewClient(gw.ID, "Copilot", oauthclientdomain.KindM365Copilot, "", time.Now())
	require.NoError(t, err)
	clients.put(client)
	other, _, err := oauthclientdomain.NewClient(ids.New[ids.GatewayKind](), "Copilot", oauthclientdomain.KindM365Copilot, "", time.Now())
	require.NoError(t, err)
	clients.put(other)

	request := func(clientID, redirect string) AuthorizeRequest {
		return AuthorizeRequest{
			ResponseType: "code", ClientID: clientID, RedirectURI: redirect, State: "s",
			CodeChallenge: s256("verifier"), CodeChallengeMethod: "S256",
		}
	}
	for name, tc := range map[string]struct {
		ctx      context.Context
		req      AuthorizeRequest
		wantCode string
	}{
		"unknown client":          {f.ctx, request("agwc-unknown", teamsRedirect), "invalid_client"},
		"another gateway's":       {f.ctx, request(other.ClientID, teamsRedirect), "invalid_client"},
		"no gateway addressed":    {context.Background(), request(client.ClientID, teamsRedirect), "invalid_client"},
		"unregistered redirect":   {f.ctx, request(client.ClientID, "https://evil.example/cb"), "invalid_request"},
		"redirect prefix only":    {f.ctx, request(client.ClientID, teamsRedirect+"/evil"), "invalid_request"},
		"redirect with any query": {f.ctx, request(client.ClientID, teamsRedirect+"?x=1"), "invalid_request"},
	} {
		res, err := f.proxy.Authorize(tc.ctx, "https://gw.example.com", tc.req)
		assert.Equal(t, tc.wantCode, oauthCode(err), name)
		assert.Empty(t, res.Location, "%s: an unverified client is never redirected to", name)
	}

	res, err := f.proxy.Authorize(f.ctx, "https://gw.example.com", request(client.ClientID, teamsRedirect))
	require.NoError(t, err)
	require.NotEmpty(t, res.ConsentState, "the person still approves on the consent page")
	pending := f.store.pending[res.ConsentState]
	assert.Equal(t, "https://gw.example.com/store/mcp", pending.Resource, "Copilot signs people in to the MCP Store")
	assert.Equal(t, appauth.DefaultIdPAuthID().String(), pending.AuthID, "through the platform login")
	assert.Equal(t, gw.ID.String(), pending.GatewayID)
	assert.Equal(t, client.ClientID, pending.ClientID)
}

func TestClientNameLookup_NamesConfidentialClientsByTheirName(t *testing.T) {
	t.Parallel()
	clients := &memClients{clients: map[string]oauthclientdomain.Client{}}
	client, _, err := oauthclientdomain.NewClient(ids.New[ids.GatewayKind](), "Copilot – Contoso", oauthclientdomain.KindM365Copilot, "", time.Now())
	require.NoError(t, err)
	clients.put(client)
	dynamic := newMemFlowStore()
	dynamic.clients["agw-1"] = RegisteredGatewayClient{ClientID: "agw-1", ClientName: "Claude"}

	lookup := NewClientNameLookup(dynamic, clients)
	got, err := lookup.GetGatewayClient(context.Background(), client.ClientID)
	require.NoError(t, err)
	assert.Equal(t, "Copilot – Contoso", got.ClientName)
	got, _ = lookup.GetGatewayClient(context.Background(), "agw-1")
	assert.Equal(t, "Claude", got.ClientName)
	got, _ = lookup.GetGatewayClient(context.Background(), "agwc-unknown")
	assert.Nil(t, got)
	got, _ = NewClientNameLookup(dynamic, nil).GetGatewayClient(context.Background(), client.ClientID)
	assert.Nil(t, got)
}
