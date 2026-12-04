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

// Package oauthclient is the admin surface over the confidential OAuth clients
// of a gateway: register one, list them, rotate a secret, revoke one.
package oauthclient

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/app/configsyncport"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
)

// ErrUnavailable is a service wired without its repository.
var ErrUnavailable = errors.New("oauth client service: unavailable")

// Issued is a client together with the secret just issued for it. The secret
// is shown once: it is never stored nor returned again.
type Issued struct {
	Client *domain.Client
	Secret string
}

// CreateRequest is one client to register.
type CreateRequest struct {
	GatewayID ids.GatewayID
	Name      string
	Kind      domain.Kind
	// CreatedBy names the admin who registered it, for the console's list.
	CreatedBy string
}

// Service manages a gateway's confidential OAuth clients. Every write signals
// a snapshot rebuild, so a new, rotated or revoked client reaches the data
// planes that serve the token endpoint.
//
//go:generate mockery --name=Service --dir=. --output=./mocks --filename=oauthclient_service_mock.go --case=underscore --with-expecter
type Service interface {
	List(ctx context.Context, gatewayID ids.GatewayID) ([]*domain.Client, error)
	Create(ctx context.Context, in CreateRequest) (*Issued, error)
	// RotateSecret issues a new secret. The previous one stops working once
	// the change reaches the data planes.
	RotateSecret(ctx context.Context, gatewayID ids.GatewayID, clientID string) (*Issued, error)
	// Delete revokes the client: its codes, refreshes and new sign-ins are
	// refused once the change reaches the data planes.
	Delete(ctx context.Context, gatewayID ids.GatewayID, clientID string) error
}

type service struct {
	repo     domain.Repository
	signaler configsyncport.SnapshotSignaler
	now      func() time.Time
}

// NewService wires the service; signaler may be nil.
func NewService(repo domain.Repository, signaler configsyncport.SnapshotSignaler) (Service, error) {
	if repo == nil {
		return nil, ErrUnavailable
	}
	return &service{repo: repo, signaler: signaler, now: time.Now}, nil
}

func (s *service) List(ctx context.Context, gatewayID ids.GatewayID) ([]*domain.Client, error) {
	return s.repo.ListByGateway(ctx, gatewayID)
}

func (s *service) Create(ctx context.Context, in CreateRequest) (*Issued, error) {
	kind := domain.Kind(strings.ToLower(strings.TrimSpace(string(in.Kind))))
	client, secret, err := domain.NewClient(in.GatewayID, in.Name, kind, in.CreatedBy, s.now())
	if err != nil {
		return nil, err
	}
	if err := s.repo.Create(ctx, client); err != nil {
		return nil, err
	}
	s.signal(ctx)
	return &Issued{Client: client, Secret: secret}, nil
}

func (s *service) RotateSecret(ctx context.Context, gatewayID ids.GatewayID, clientID string) (*Issued, error) {
	client, err := s.owned(ctx, gatewayID, clientID)
	if err != nil {
		return nil, err
	}
	secret, err := client.RotateSecret(s.now())
	if err != nil {
		return nil, err
	}
	if err := s.repo.UpdateSecret(ctx, client); err != nil {
		return nil, err
	}
	s.signal(ctx)
	return &Issued{Client: client, Secret: secret}, nil
}

func (s *service) Delete(ctx context.Context, gatewayID ids.GatewayID, clientID string) error {
	clientID = strings.TrimSpace(clientID)
	if !domain.IsClientID(clientID) {
		return domain.ErrNotFound
	}
	if err := s.repo.Delete(ctx, gatewayID, clientID); err != nil {
		return err
	}
	s.signal(ctx)
	return nil
}

// owned loads the client and answers not found unless the gateway holds it,
// so one gateway's admin cannot learn about, or act on, another's client.
func (s *service) owned(ctx context.Context, gatewayID ids.GatewayID, clientID string) (*domain.Client, error) {
	client, err := s.repo.FindByClientID(ctx, strings.TrimSpace(clientID))
	if err != nil {
		return nil, err
	}
	if client == nil || client.GatewayID != gatewayID {
		return nil, domain.ErrNotFound
	}
	return client, nil
}

func (s *service) signal(ctx context.Context) {
	if s.signaler != nil {
		s.signaler.Signal(ctx)
	}
}
