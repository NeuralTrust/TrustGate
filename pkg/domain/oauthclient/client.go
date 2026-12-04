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

// Package oauthclient holds the OAuth clients an admin registers for a
// gateway: confidential clients, with a secret, for MCP clients that cannot be
// public. Microsoft 365 Copilot is one: its token service always authenticates
// to the token endpoint with a client secret, which the gateway's dynamic
// client registration (public clients only) cannot give it.
package oauthclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
)

// ErrInvalidClient wraps every validation failure of a client.
var ErrInvalidClient = fmt.Errorf("oauth client: invalid: %w", commonerrors.ErrValidation)

// ErrNotFound is a client that is not registered for the gateway.
var ErrNotFound = fmt.Errorf("oauth client: %w", commonerrors.ErrNotFound)

// ErrTooManyClients is a gateway that already holds MaxClientsPerGateway.
var ErrTooManyClients = fmt.Errorf("oauth client: a gateway holds at most %d: %w", MaxClientsPerGateway, commonerrors.ErrValidation)

const (
	// ClientIDPrefix starts every client id an admin registers. Dynamically
	// registered clients start with "agw-" and client id metadata documents
	// are URLs, so the prefix alone says which store holds a client.
	ClientIDPrefix = "agwc-"
	// SecretPrefix starts every client secret, so a leaked one is recognisable
	// in a scan.
	SecretPrefix = "tgcs_" // #nosec G101 -- a prefix, not a credential

	// MaxClientsPerGateway bounds the clients one gateway may hold.
	MaxClientsPerGateway = 20
	// MaxNameRunes bounds a client's name, which the consent page shows.
	MaxNameRunes = 100
)

// Kind is what a client is for. It fixes the redirect URIs, so an admin never
// types one: a typo or a foreign host there would send people's codes away.
type Kind string

// KindM365Copilot is Microsoft 365 Copilot (and Teams) connecting to the MCP
// Store through an OAuth client registration in the Teams Developer Portal.
const KindM365Copilot Kind = "m365_copilot"

// m365CopilotRedirectURIs are where Microsoft's token service receives the
// code: the Teams OAuth redirect and its consent variant.
var m365CopilotRedirectURIs = []string{
	"https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect",
	"https://teams.microsoft.com/api/platform/v1.0/oAuthConsentRedirect",
}

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool {
	return k == KindM365Copilot
}

// RedirectURIs returns the redirect URIs a client of this kind may use.
func (k Kind) RedirectURIs() []string {
	switch k {
	case KindM365Copilot:
		return slices.Clone(m365CopilotRedirectURIs)
	default:
		return nil
	}
}

// Client is one confidential OAuth client of a gateway. Only the SHA-256 of
// its secret is kept: the secret is shown once, when it is issued.
type Client struct {
	ClientID        string        `json:"client_id"`
	GatewayID       ids.GatewayID `json:"gateway_id"`
	Name            string        `json:"name"`
	Kind            Kind          `json:"kind"`
	RedirectURIs    []string      `json:"redirect_uris"`
	SecretHash      string        `json:"secret_hash"`
	CreatedBy       string        `json:"created_by,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`
	SecretRotatedAt time.Time     `json:"secret_rotated_at"`
}

// IsClientID reports whether id names a client an admin registered, as
// opposed to a dynamically registered one or a client id metadata document.
func IsClientID(id string) bool {
	return strings.HasPrefix(id, ClientIDPrefix)
}

// NewClient builds a validated client with a fresh id and secret. The secret
// is returned once and never stored.
func NewClient(gatewayID ids.GatewayID, name string, kind Kind, createdBy string, now time.Time) (*Client, string, error) {
	if gatewayID.IsNil() {
		return nil, "", fmt.Errorf("%w: gateway id is required", ErrInvalidClient)
	}
	cleanName, err := normalizeName(name)
	if err != nil {
		return nil, "", err
	}
	if !kind.Valid() {
		return nil, "", fmt.Errorf("%w: kind must be %q", ErrInvalidClient, KindM365Copilot)
	}
	clientID, err := newClientID()
	if err != nil {
		return nil, "", err
	}
	secret, err := newSecret()
	if err != nil {
		return nil, "", err
	}
	now = now.UTC()
	return &Client{
		ClientID:        clientID,
		GatewayID:       gatewayID,
		Name:            cleanName,
		Kind:            kind,
		RedirectURIs:    kind.RedirectURIs(),
		SecretHash:      HashSecret(secret),
		CreatedBy:       strings.TrimSpace(createdBy),
		CreatedAt:       now,
		SecretRotatedAt: now,
	}, secret, nil
}

// RotateSecret replaces the client's secret and returns the new one once. The
// old secret stops working as soon as the change reaches the data planes.
func (c *Client) RotateSecret(now time.Time) (string, error) {
	secret, err := newSecret()
	if err != nil {
		return "", err
	}
	c.SecretHash = HashSecret(secret)
	c.SecretRotatedAt = now.UTC()
	return secret, nil
}

// VerifySecret reports whether secret is the client's, in constant time.
func (c *Client) VerifySecret(secret string) bool {
	if c == nil || c.SecretHash == "" || secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(HashSecret(secret)), []byte(c.SecretHash)) == 1
}

// AllowsRedirect reports whether uri is one of the client's redirect URIs,
// compared exactly.
func (c *Client) AllowsRedirect(uri string) bool {
	return c != nil && slices.Contains(c.RedirectURIs, uri)
}

// HashSecret is the stored form of a secret: hex SHA-256. A secret carries 256
// random bits, so a plain digest is as strong as a slow one here.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func normalizeName(name string) (string, error) {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return "", fmt.Errorf("%w: name is required", ErrInvalidClient)
	}
	if utf8.RuneCountInString(clean) > MaxNameRunes {
		return "", fmt.Errorf("%w: name is longer than %d characters", ErrInvalidClient, MaxNameRunes)
	}
	if strings.IndexFunc(clean, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: name holds a control character", ErrInvalidClient)
	}
	return clean, nil
}

func newClientID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("oauth client: generate id: %w", err)
	}
	return ClientIDPrefix + hex.EncodeToString(buf), nil
}

func newSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("oauth client: generate secret: %w", err)
	}
	return SecretPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// Finder looks a client up by id wherever the token endpoint runs: the
// database on a full plane, the config snapshot on a DB-less one.
type Finder interface {
	// FindByClientID returns the client, or nil and no error when none is
	// registered under that id.
	FindByClientID(ctx context.Context, clientID string) (*Client, error)
}

// Repository stores the clients of every gateway. Writes mark the gateway so
// the config snapshot carries the change to the data planes.
//
//go:generate mockery --name=Repository --dir=. --output=./mocks --filename=oauthclient_repository_mock.go --case=underscore --with-expecter
type Repository interface {
	Finder
	Create(ctx context.Context, c *Client) error
	// UpdateSecret stores a rotated secret. ErrNotFound when the gateway holds
	// no such client.
	UpdateSecret(ctx context.Context, c *Client) error
	// Delete removes the client. ErrNotFound when the gateway holds no such
	// client.
	Delete(ctx context.Context, gatewayID ids.GatewayID, clientID string) error
	ListByGateway(ctx context.Context, gatewayID ids.GatewayID) ([]*Client, error)
	// List pages through every gateway's clients, for the snapshot compiler.
	List(ctx context.Context, page, size int) ([]*Client, int, error)
}
