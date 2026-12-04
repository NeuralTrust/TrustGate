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
	"fmt"
	"strings"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

var (
	// ErrUserHeaderServerNotFound: the ticket cannot act on a server with
	// per-user headers by that instance id.
	ErrUserHeaderServerNotFound = errors.New("oauth connect: no server with per-user headers by that id on this link")
	// ErrUserHeaderInvalid wraps a value or field the form cannot accept. The
	// text names the header, never the value. The same sentinel the Portal's
	// routes answer, since both forms share one save path.
	ErrUserHeaderInvalid = appregistry.ErrUserHeaderValueInvalid
)

// UserHeaderField is one per-user header as the connect page shows it to the
// person whose value it is.
type UserHeaderField = appregistry.UserHeaderField

// UserHeaderServer is one registry instance whose upstream needs the
// person's own header values.
type UserHeaderServer struct {
	Registry string
	Instance string
	Code     string
	Fields   []UserHeaderField
}

// Missing reports whether a required header has no usable value, so a call
// to this server is refused until the person enters it.
func (s UserHeaderServer) Missing() bool {
	return len(appregistry.MissingUserHeaders(s.Fields)) > 0
}

// UserHeaderEnrollment writes and removes a person's per-user header values
// through the connect link they were handed. The link is the authority, as it
// is for connecting an OAuth account: it names the principal the values are
// stored for.
type UserHeaderEnrollment interface {
	// SaveUserHeaders stores the values entered for one instance. A secret
	// field sent empty keeps the stored value; unknown fields are refused.
	SaveUserHeaders(ctx context.Context, ticketID, instanceID string, values map[string]string) error
	// RemoveUserHeaders deletes every value the person holds for one instance.
	RemoveUserHeaders(ctx context.Context, ticketID, instanceID string) error
}

var _ UserHeaderEnrollment = (*connectService)(nil)

// userHeaderServers lists the instances this ticket can enter header values
// for. An application's ticket has none: an application has no individual
// identity to hold a person's key, and the runtime refuses it before reading
// one.
func (s *connectService) userHeaderServers(
	ctx context.Context,
	gatewayID ids.GatewayID,
	ticket *ConnectTicket,
	data *appconsumer.Data,
	rc *appconsumer.RoutableConsumer,
) ([]UserHeaderServer, error) {
	if ticket.Providers != nil || strings.TrimSpace(ticket.PrincipalSub) == "" {
		return nil, nil
	}
	var out []UserHeaderServer
	for _, reg := range data.EffectiveRegistries(rc) {
		if !userHeaderRegistryAllowed(ticket, reg) {
			continue
		}
		fields, err := appregistry.ReadUserHeaderFields(ctx, s.vault, gatewayID, ticket.PrincipalSub, reg)
		if err != nil {
			return nil, fmt.Errorf("oauth connect: %w", err)
		}
		server := UserHeaderServer{Registry: reg.Name, Instance: reg.ID.String(), Code: reg.MCPTarget.Code, Fields: fields}
		out = append(out, server)
	}
	return out, nil
}

// userHeaderRegistryAllowed reports whether a person's ticket may show and
// write header values for reg. A ticket pinned to an instance reaches that
// instance only; one pinned to an OAuth provider reaches no header server.
func userHeaderRegistryAllowed(ticket *ConnectTicket, reg *registrydomain.Registry) bool {
	if reg == nil || !reg.Enabled || !reg.IsMCP() || !reg.MCPTarget.HasUserHeaders() {
		return false
	}
	if pinned := strings.TrimSpace(ticket.InstanceID); pinned != "" {
		return pinned == reg.ID.String()
	}
	if code := strings.TrimSpace(ticket.Code); code != "" {
		return code == registrydomain.StoreCode(reg)
	}
	return strings.TrimSpace(ticket.Provider) == ""
}

func (s *connectService) userHeaderRegistry(
	ctx context.Context,
	ticketID, instanceID string,
) (*ConnectTicket, ids.GatewayID, *registrydomain.Registry, error) {
	ticket, gatewayID, data, rc, err := s.resolve(ctx, ticketID)
	if err != nil {
		return nil, ids.GatewayID{}, nil, err
	}
	if ticket.Providers != nil || strings.TrimSpace(ticket.PrincipalSub) == "" {
		return nil, ids.GatewayID{}, nil, ErrUserHeaderServerNotFound
	}
	for _, reg := range data.EffectiveRegistries(rc) {
		if reg != nil && reg.ID.String() == instanceID && userHeaderRegistryAllowed(ticket, reg) {
			return ticket, gatewayID, reg, nil
		}
	}
	return nil, ids.GatewayID{}, nil, ErrUserHeaderServerNotFound
}

func (s *connectService) SaveUserHeaders(ctx context.Context, ticketID, instanceID string, values map[string]string) error {
	ticket, gatewayID, reg, err := s.userHeaderRegistry(ctx, ticketID, instanceID)
	if err != nil {
		return err
	}
	return appregistry.SaveUserHeaderValues(ctx, s.vault, nil, gatewayID, ticket.PrincipalSub, reg, values, "self")
}

func (s *connectService) RemoveUserHeaders(ctx context.Context, ticketID, instanceID string) error {
	ticket, gatewayID, reg, err := s.userHeaderRegistry(ctx, ticketID, instanceID)
	if err != nil {
		return err
	}
	return appregistry.RemoveUserHeaderValues(ctx, s.vault, nil, gatewayID, ticket.PrincipalSub, reg, "", "self")
}
