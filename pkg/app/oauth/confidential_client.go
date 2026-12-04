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
	"fmt"
	"slices"

	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
)

// Client authentication methods a confidential client may use at the token
// endpoint (RFC 6749 §2.3.1).
const (
	ClientAuthBasic = "client_secret_basic"
	ClientAuthPost  = "client_secret_post"
)

// storeResourcePath is the MCP Store on every gateway's MCP host. A client
// registered for Microsoft 365 Copilot signs people in to it.
const storeResourcePath = "/" + consumerdomain.StoreSlug + "/mcp"

// WithConfidentialClients enables the confidential clients admins register per
// gateway (client ids agwc-...). Without it every such id is refused, at
// authorize and at the token endpoint.
func WithConfidentialClients(f oauthclientdomain.Finder) ProxyOption {
	return func(p *authProxy) {
		if f != nil {
			p.clients = f
		}
	}
}

// errUnknownConfidentialClient is the one answer for a client that does not
// exist, was revoked, or belongs to another gateway, so an authorize request
// cannot tell them apart.
func errUnknownConfidentialClient() error {
	return oauthErr("invalid_client", "unknown client_id")
}

// errClientAuthFailed is the one answer for every failed client
// authentication, whatever failed.
func errClientAuthFailed() error {
	return oauthErr("invalid_client", "client authentication failed")
}

// confidentialClient loads the client registered under clientID. It returns
// nil, and no error, when none is.
func (p *authProxy) confidentialClient(ctx context.Context, clientID string) (*oauthclientdomain.Client, error) {
	if p.clients == nil {
		return nil, nil
	}
	client, err := p.clients.FindByClientID(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("oauth: load client: %w", err)
	}
	return client, nil
}

// authorizeConfidential checks an authorization request from a confidential
// client: the client exists, belongs to the gateway the request addressed, and
// the redirect_uri is one of its own, compared exactly. It returns the
// request with the resource the client's kind signs people in to when the
// client sent none.
func (p *authProxy) authorizeConfidential(ctx context.Context, baseURL string, req AuthorizeRequest) (AuthorizeRequest, error) {
	client, err := p.confidentialClient(ctx, req.ClientID)
	if err != nil {
		return req, err
	}
	gw, ok := appgateway.FromContext(ctx)
	if client == nil || !ok || gw.ID != client.GatewayID {
		return req, errUnknownConfidentialClient()
	}
	if !client.AllowsRedirect(req.RedirectURI) {
		return req, oauthErr("invalid_request", "redirect_uri is not registered for this client")
	}
	if req.Resource == "" && client.Kind == oauthclientdomain.KindM365Copilot {
		req.Resource = baseURL + storeResourcePath
	}
	return req, nil
}

// authenticateClient authenticates a token request. A confidential client
// (agwc-...) must present its secret, by client_secret_basic or
// client_secret_post, and call the token endpoint of its own gateway; it is
// returned once it has. Any other client id is a public client, which has no
// secret to check: it gets nil and no error, as before.
func (p *authProxy) authenticateClient(ctx context.Context, req TokenRequest) (*oauthclientdomain.Client, error) {
	if !oauthclientdomain.IsClientID(req.ClientID) {
		return nil, nil
	}
	if req.ClientSecret == "" {
		return nil, oauthErr("invalid_client", "client authentication required: use client_secret_basic or client_secret_post")
	}
	client, err := p.confidentialClient(ctx, req.ClientID)
	if err != nil {
		return nil, err
	}
	if !client.VerifySecret(req.ClientSecret) {
		return nil, errClientAuthFailed()
	}
	if gw, ok := appgateway.FromContext(ctx); ok && gw.ID != client.GatewayID {
		return nil, errClientAuthFailed()
	}
	return client, nil
}

// checkGrantClient binds a code or a session to the client that presents it.
// One issued to a confidential client is only honoured for that client, once
// it has authenticated, and only on that client's gateway; a confidential
// client cannot redeem one issued to anyone else (RFC 6749 §4.1.3, §6).
func checkGrantClient(grantClientID, grantGatewayID string, client *oauthclientdomain.Client) error {
	if client == nil {
		if oauthclientdomain.IsClientID(grantClientID) {
			return oauthErr("invalid_client", "client authentication required: use client_secret_basic or client_secret_post")
		}
		return nil
	}
	if grantClientID != client.ClientID {
		return oauthErr("invalid_grant", "the grant was not issued to this client")
	}
	if gatewayNamed(grantGatewayID) && grantGatewayID != client.GatewayID.String() {
		return oauthErr("invalid_grant", "the grant was not issued for this client's gateway")
	}
	return nil
}

// confidentialClientNames names a confidential client on the consent page by
// the name its admin gave it, and leaves every other client to the dynamic
// registrations.
type confidentialClientNames struct {
	dynamic interface {
		GetGatewayClient(ctx context.Context, clientID string) (*RegisteredGatewayClient, error)
	}
	confidential oauthclientdomain.Finder
}

// NewClientNameLookup returns the lookup the consent page names a client with:
// an admin-registered confidential client by its name, any other by its
// dynamic registration. confidential may be nil.
func NewClientNameLookup(dynamic interface {
	GetGatewayClient(ctx context.Context, clientID string) (*RegisteredGatewayClient, error)
}, confidential oauthclientdomain.Finder) interface {
	GetGatewayClient(ctx context.Context, clientID string) (*RegisteredGatewayClient, error)
} {
	return &confidentialClientNames{dynamic: dynamic, confidential: confidential}
}

func (l *confidentialClientNames) GetGatewayClient(ctx context.Context, clientID string) (*RegisteredGatewayClient, error) {
	if oauthclientdomain.IsClientID(clientID) {
		if l.confidential == nil {
			return nil, nil
		}
		client, err := l.confidential.FindByClientID(ctx, clientID)
		if err != nil || client == nil {
			return nil, err
		}
		return &RegisteredGatewayClient{ClientID: client.ClientID, ClientName: client.Name, RedirectURIs: slices.Clone(client.RedirectURIs)}, nil
	}
	if l.dynamic == nil {
		return nil, nil
	}
	return l.dynamic.GetGatewayClient(ctx, clientID)
}
