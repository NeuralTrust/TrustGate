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
	"errors"
	"sync"
	"testing"

	appoauthclient "github.com/NeuralTrust/TrustGate/pkg/app/oauthclient"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type memRepo struct {
	mu      sync.Mutex
	clients map[string]domain.Client
}

func newMemRepo() *memRepo { return &memRepo{clients: map[string]domain.Client{}} }

func (r *memRepo) FindByClientID(_ context.Context, id string) (*domain.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.clients[id]
	if !ok {
		return nil, nil
	}
	return &c, nil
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
	stored, ok := r.clients[c.ClientID]
	if !ok || stored.GatewayID != c.GatewayID {
		return domain.ErrNotFound
	}
	stored.SecretHash, stored.SecretRotatedAt = c.SecretHash, c.SecretRotatedAt
	r.clients[c.ClientID] = stored
	return nil
}

func (r *memRepo) Delete(_ context.Context, gw ids.GatewayID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	stored, ok := r.clients[id]
	if !ok || stored.GatewayID != gw {
		return domain.ErrNotFound
	}
	delete(r.clients, id)
	return nil
}

func (r *memRepo) ListByGateway(_ context.Context, gw ids.GatewayID) ([]*domain.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*domain.Client
	for _, c := range r.clients {
		if c.GatewayID == gw {
			c := c
			out = append(out, &c)
		}
	}
	return out, nil
}

func (r *memRepo) List(context.Context, int, int) ([]*domain.Client, int, error) {
	return nil, 0, nil
}

type countingSignaler struct{ n int }

func (s *countingSignaler) Signal(context.Context) { s.n++ }

func TestService_CreateIssuesSecretOnceAndSignals(t *testing.T) {
	repo, sig := newMemRepo(), &countingSignaler{}
	svc, err := appoauthclient.NewService(repo, sig)
	require.NoError(t, err)
	gw := ids.New[ids.GatewayKind]()

	issued, err := svc.Create(context.Background(), appoauthclient.CreateRequest{
		GatewayID: gw, Name: "Copilot", Kind: " M365_Copilot ", CreatedBy: "admin@example.com",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, sig.n)
	assert.Equal(t, domain.KindM365Copilot, issued.Client.Kind)
	stored, _ := repo.FindByClientID(context.Background(), issued.Client.ClientID)
	require.NotNil(t, stored)
	assert.True(t, stored.VerifySecret(issued.Secret))
	assert.NotContains(t, stored.SecretHash, issued.Secret)

	listed, err := svc.List(context.Background(), gw)
	require.NoError(t, err)
	assert.Len(t, listed, 1)
}

func TestService_CreateRejectsInvalidWithoutSignal(t *testing.T) {
	repo, sig := newMemRepo(), &countingSignaler{}
	svc, _ := appoauthclient.NewService(repo, sig)
	_, err := svc.Create(context.Background(), appoauthclient.CreateRequest{GatewayID: ids.New[ids.GatewayKind](), Name: "x", Kind: "custom"})
	assert.True(t, errors.Is(err, commonerrors.ErrValidation))
	assert.Zero(t, sig.n)
}

func TestService_RotateReplacesSecret(t *testing.T) {
	repo, sig := newMemRepo(), &countingSignaler{}
	svc, _ := appoauthclient.NewService(repo, sig)
	gw := ids.New[ids.GatewayKind]()
	issued, err := svc.Create(context.Background(), appoauthclient.CreateRequest{GatewayID: gw, Name: "Copilot", Kind: domain.KindM365Copilot})
	require.NoError(t, err)

	rotated, err := svc.RotateSecret(context.Background(), gw, issued.Client.ClientID)
	require.NoError(t, err)
	assert.NotEqual(t, issued.Secret, rotated.Secret)
	stored, _ := repo.FindByClientID(context.Background(), issued.Client.ClientID)
	assert.False(t, stored.VerifySecret(issued.Secret))
	assert.True(t, stored.VerifySecret(rotated.Secret))
	assert.Equal(t, 2, sig.n)
}

func TestService_AnotherGatewayCannotSeeRotateOrDelete(t *testing.T) {
	repo, sig := newMemRepo(), &countingSignaler{}
	svc, _ := appoauthclient.NewService(repo, sig)
	owner, intruder := ids.New[ids.GatewayKind](), ids.New[ids.GatewayKind]()
	issued, err := svc.Create(context.Background(), appoauthclient.CreateRequest{GatewayID: owner, Name: "Copilot", Kind: domain.KindM365Copilot})
	require.NoError(t, err)

	_, err = svc.RotateSecret(context.Background(), intruder, issued.Client.ClientID)
	assert.True(t, errors.Is(err, commonerrors.ErrNotFound))
	assert.True(t, errors.Is(svc.Delete(context.Background(), intruder, issued.Client.ClientID), commonerrors.ErrNotFound))
	listed, _ := svc.List(context.Background(), intruder)
	assert.Empty(t, listed)
	stored, _ := repo.FindByClientID(context.Background(), issued.Client.ClientID)
	assert.True(t, stored.VerifySecret(issued.Secret), "the owner's client is untouched")
	assert.Equal(t, 1, sig.n)
}

func TestService_DeleteRevokes(t *testing.T) {
	repo, sig := newMemRepo(), &countingSignaler{}
	svc, _ := appoauthclient.NewService(repo, sig)
	gw := ids.New[ids.GatewayKind]()
	issued, _ := svc.Create(context.Background(), appoauthclient.CreateRequest{GatewayID: gw, Name: "Copilot", Kind: domain.KindM365Copilot})

	require.NoError(t, svc.Delete(context.Background(), gw, issued.Client.ClientID))
	gone, _ := repo.FindByClientID(context.Background(), issued.Client.ClientID)
	assert.Nil(t, gone)
	assert.Equal(t, 2, sig.n)
	assert.True(t, errors.Is(svc.Delete(context.Background(), gw, "agw-dynamic"), commonerrors.ErrNotFound))
}

func TestNewService_RequiresRepository(t *testing.T) {
	_, err := appoauthclient.NewService(nil, nil)
	assert.ErrorIs(t, err, appoauthclient.ErrUnavailable)
}
