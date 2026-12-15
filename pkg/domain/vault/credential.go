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

package vault

import (
	"context"
	"fmt"
	"strings"
	"time"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
)

var (
	ErrInvalidCredential = fmt.Errorf("vault: invalid credential: %w", commonerrors.ErrValidation)
	ErrNotFound          = fmt.Errorf("vault: credential not found: %w", commonerrors.ErrNotFound)
	// ErrUndecryptable is a stored credential that cannot be decrypted with the
	// current key — almost always because SERVER_SECRET_KEY changed since it was
	// written. It is distinct from ErrNotFound so callers can tell "the user
	// never connected this" apart from "the vault key rotated and every stored
	// credential is now unreadable", which need very different responses.
	ErrUndecryptable = fmt.Errorf("vault: credential could not be decrypted: %w", commonerrors.ErrValidation)
	// ErrCredentialChanged is a conditional write that found the credential
	// rewritten (or removed) after it was read: a reconnect or a rotation got
	// there first, and that newer state must win.
	ErrCredentialChanged = fmt.Errorf("vault: credential changed since it was read: %w", commonerrors.ErrConflict)
)

type Credential struct {
	ID           ids.VaultID
	GatewayID    ids.GatewayID
	PrincipalSub string
	Provider     string
	AccountRef   string
	// OAuthClientID is the client this grant was issued to, dynamic or entered
	// by an administrator. Empty on a credential stored before that client was
	// recorded; refresh then keeps using the legacy registration while it is
	// still held for that grant. For an administrator's client it tells a grant
	// issued to a previous client from a client the provider refuses.
	OAuthClientID string
	AccessToken   string
	RefreshToken  string
	Scopes        []string
	ExpiresAt     time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func NewCredential(
	gatewayID ids.GatewayID,
	principalSub, provider, accountRef, accessToken, refreshToken string,
	scopes []string,
	expiresAt time.Time,
) (*Credential, error) {
	if gatewayID.IsNil() {
		return nil, fmt.Errorf("%w: gateway id is required", ErrInvalidCredential)
	}
	if strings.TrimSpace(principalSub) == "" {
		return nil, fmt.Errorf("%w: principal subject is required", ErrInvalidCredential)
	}
	if strings.TrimSpace(provider) == "" {
		return nil, fmt.Errorf("%w: provider is required", ErrInvalidCredential)
	}
	if accessToken == "" {
		return nil, fmt.Errorf("%w: access token is required", ErrInvalidCredential)
	}
	id, err := ids.NewV7[ids.VaultKind]()
	if err != nil {
		return nil, fmt.Errorf("vault: generate uuid: %w", err)
	}
	now := time.Now().UTC()
	return &Credential{
		ID:           id,
		GatewayID:    gatewayID,
		PrincipalSub: principalSub,
		Provider:     provider,
		AccountRef:   accountRef,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		Scopes:       scopes,
		ExpiresAt:    expiresAt,
		CreatedAt:    now,
		UpdatedAt:    now,
	}, nil
}

func (c *Credential) Expired(skew time.Duration) bool {
	if c.ExpiresAt.IsZero() {
		return false
	}
	return time.Now().Add(skew).After(c.ExpiresAt)
}

//go:generate mockery --name=Repository --dir=. --output=./mocks --filename=vault_repository_mock.go --case=underscore --with-expecter
type Repository interface {
	Upsert(ctx context.Context, c *Credential) error
	Find(ctx context.Context, gatewayID ids.GatewayID, principalSub, provider string) (*Credential, error)
	ListByPrincipal(ctx context.Context, gatewayID ids.GatewayID, principalSub string) ([]*Credential, error)
	Delete(ctx context.Context, gatewayID ids.GatewayID, principalSub, provider string) error
}

// ReconnectRequirer is a store that can mark a credential the provider refused
// for good, so every reader reports it as needing a reconnect.
type ReconnectRequirer interface {
	RequireReconnect(ctx context.Context, c *Credential) error
}
