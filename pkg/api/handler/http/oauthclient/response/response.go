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

package response

import (
	"time"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
)

// OAuthClient is a registered client. It never carries the secret or its
// digest.
type OAuthClient struct {
	ClientID        string    `json:"client_id" example:"agwc-6f1c2d9e0b7a4c3d8e5f1a2b3c4d5e6f"`
	Name            string    `json:"name" example:"Microsoft 365 Copilot"`
	Kind            string    `json:"kind" example:"m365_copilot"`
	RedirectURIs    []string  `json:"redirect_uris"`
	CreatedBy       string    `json:"created_by,omitempty" example:"admin@example.com"`
	CreatedAt       time.Time `json:"created_at"`
	SecretRotatedAt time.Time `json:"secret_rotated_at"`
}

// OAuthClientList is a gateway's clients.
type OAuthClientList struct {
	Clients []OAuthClient `json:"clients"`
}

// IssuedOAuthClient is a client with the secret just issued for it. The secret
// is shown here once and can never be read again.
type IssuedOAuthClient struct {
	Client       OAuthClient `json:"client"`
	ClientSecret string      `json:"client_secret" example:"tgcs_..."`
}

// FromClient renders a client without its secret digest.
func FromClient(c *domain.Client) OAuthClient {
	redirects := c.RedirectURIs
	if redirects == nil {
		redirects = []string{}
	}
	return OAuthClient{
		ClientID:        c.ClientID,
		Name:            c.Name,
		Kind:            string(c.Kind),
		RedirectURIs:    redirects,
		CreatedBy:       c.CreatedBy,
		CreatedAt:       c.CreatedAt,
		SecretRotatedAt: c.SecretRotatedAt,
	}
}

// FromClients renders a list.
func FromClients(clients []*domain.Client) OAuthClientList {
	out := OAuthClientList{Clients: make([]OAuthClient, 0, len(clients))}
	for _, c := range clients {
		if c != nil {
			out.Clients = append(out.Clients, FromClient(c))
		}
	}
	return out
}

// FromIssued renders a client with its one-time secret.
func FromIssued(client *domain.Client, secret string) IssuedOAuthClient {
	return IssuedOAuthClient{Client: FromClient(client), ClientSecret: secret}
}
