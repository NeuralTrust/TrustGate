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

package registry_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	repomocks "github.com/NeuralTrust/TrustGate/pkg/domain/registry/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/event"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	"github.com/stretchr/testify/mock"
)

// legacyHeaderRegistry is a registry stored before the shared-header rules,
// with a header they now refuse.
func legacyHeaderRegistry(t *testing.T) *domain.Registry {
	t.Helper()
	reg, err := domain.NewMCPRegistry(ids.New[ids.GatewayKind](), "legacy", "", &domain.MCPTarget{
		URL:     "https://mcp.example.com/mcp",
		Headers: map[string]string{"Accept": "application/json", "authorization": "Bearer shared"},
		Auth:    &domain.MCPAuth{Mode: domain.MCPAuthModeNone},
	})
	if err != nil {
		t.Fatalf("NewMCPRegistry error: %v", err)
	}
	return reg
}

// An update that does not touch the headers is not held to the new rules, so
// a stored server can still be renamed or turned off.
func TestUpdater_Update_LegacySharedHeadersDoNotBlockOtherChanges(t *testing.T) {
	t.Parallel()
	repo := repomocks.NewRepository(t)
	existing := legacyHeaderRegistry(t)
	repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
	repo.EXPECT().Update(mock.Anything, mock.Anything).Return(nil).Once()
	publisher := cachemocks.NewEventPublisher(t)
	publisher.EXPECT().
		Publish(mock.Anything, event.InvalidateRegistryCacheEvent{GatewayID: existing.GatewayID.String(), RegistryID: existing.ID.String()}).
		Return(nil).
		Once()

	updater := appregistry.NewUpdater(repo, newCacheManager(), publisher, newTestLogger(), nil, nil)
	got, err := updater.Update(context.Background(), appregistry.UpdateInput{
		ID:        existing.ID,
		Name:      ptr("renamed"),
		Enabled:   ptr(false),
		MCPTarget: &domain.MCPTarget{URL: "https://mcp.example.com/mcp"},
	})
	if err != nil {
		t.Fatalf("Update error: %v", err)
	}
	if got.Name != "renamed" || got.Enabled {
		t.Fatalf("got name %q enabled %v", got.Name, got.Enabled)
	}
}

// Setting the headers applies the rules, and so does an auth mode that would
// start writing a header the stored ones already send. Nothing is saved.
func TestUpdater_Update_SharedHeaderRulesApplyToWhatIsSet(t *testing.T) {
	t.Parallel()
	for name, target := range map[string]*domain.MCPTarget{
		"headers that keep a reserved name": {Headers: map[string]string{"Accept": "application/json"}},
		"a forwarded login next to a shared Authorization": {
			Auth: &domain.MCPAuth{Mode: domain.MCPAuthModeForwarded, Provider: "p", Registration: domain.RegistrationAuto},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := repomocks.NewRepository(t)
			existing := legacyHeaderRegistry(t)
			repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
			updater := appregistry.NewUpdater(repo, newCacheManager(), cachemocks.NewEventPublisher(t), newTestLogger(), nil, nil)

			_, err := updater.Update(context.Background(), appregistry.UpdateInput{ID: existing.ID, MCPTarget: target})
			if !errors.Is(err, domain.ErrInvalidMCPTarget) {
				t.Fatalf("Update error = %v, want ErrInvalidMCPTarget", err)
			}
		})
	}
}

// keyCatalog has one OAuth server that also takes a key in Authorization, so
// a static auth left without a header gets that one from the catalog.
type keyCatalog struct{}

func (keyCatalog) GetByCode(code string) (catalogdomain.MCPServer, bool) {
	return catalogdomain.MCPServer{
		Code:        code,
		OAuth:       &catalogdomain.MCPOAuth{Required: true},
		AuthHeaders: []catalogdomain.MCPAuthHeader{{Name: "Authorization", Secret: true, Scheme: "Bearer"}},
	}, true
}

func (keyCatalog) SharedOAuthCredentials(string) (string, string, bool) { return "", "", false }

// The catalog may fill the header a static auth writes. The shared headers are
// checked after it, so one under that name is still refused.
func TestCreator_Create_SharedHeaderClashesWithTheHeaderTheCatalogFills(t *testing.T) {
	t.Parallel()
	creator := appregistry.NewCreator(repomocks.NewRepository(t), newCacheManager(), newTestLogger(), nil, keyCatalog{})
	_, err := creator.Create(context.Background(), appregistry.CreateInput{
		GatewayID: ids.New[ids.GatewayKind](),
		Name:      "keyed",
		Type:      domain.TypeMCP,
		MCPTarget: &domain.MCPTarget{
			Code:    "example/keyed",
			URL:     "https://mcp.example.com/mcp",
			Headers: map[string]string{"Authorization": "Bearer shared"},
			Auth:    &domain.MCPAuth{Mode: domain.MCPAuthModeStatic, Value: "k"},
		},
	})
	if !errors.Is(err, domain.ErrInvalidMCPTarget) || !strings.Contains(err.Error(), "already set by auth mode") {
		t.Fatalf("Create error = %v, want the clash with the auth header", err)
	}
}

func TestUpdater_Update_SharedHeaderClashesWithTheHeaderTheCatalogFills(t *testing.T) {
	t.Parallel()
	repo := repomocks.NewRepository(t)
	existing := legacyHeaderRegistry(t)
	existing.MCPTarget.Code = "example/keyed"
	repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
	updater := appregistry.NewUpdater(repo, newCacheManager(), cachemocks.NewEventPublisher(t), newTestLogger(), nil, keyCatalog{})

	_, err := updater.Update(context.Background(), appregistry.UpdateInput{ID: existing.ID, MCPTarget: &domain.MCPTarget{
		Headers: map[string]string{"Authorization": "Bearer shared"},
		Auth:    &domain.MCPAuth{Mode: domain.MCPAuthModeStatic, Value: "k"},
	}})
	if !errors.Is(err, domain.ErrInvalidMCPTarget) || !strings.Contains(err.Error(), "already set by auth mode") {
		t.Fatalf("Update error = %v, want the clash with the auth header", err)
	}
}

// An update that sends no headers is still checked when the auth it leaves
// writes another header: here the catalog names Authorization for a static key.
func TestUpdater_Update_AuthThatStartsWritingASharedHeaderIsRefused(t *testing.T) {
	t.Parallel()
	repo := repomocks.NewRepository(t)
	existing := legacyHeaderRegistry(t)
	existing.MCPTarget.Code = "example/keyed"
	repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
	updater := appregistry.NewUpdater(repo, newCacheManager(), cachemocks.NewEventPublisher(t), newTestLogger(), nil, keyCatalog{})

	_, err := updater.Update(context.Background(), appregistry.UpdateInput{ID: existing.ID, MCPTarget: &domain.MCPTarget{
		Auth: &domain.MCPAuth{Mode: domain.MCPAuthModeStatic, Value: "k"},
	}})
	if !errors.Is(err, domain.ErrInvalidMCPTarget) || !strings.Contains(err.Error(), "already set by auth mode") {
		t.Fatalf("Update error = %v, want the clash with the auth header", err)
	}
}

// A stored registry whose shared headers already repeat its auth header can
// still have its key rotated: the auth writes the same header as before.
func TestUpdater_Update_UnchangedAuthHeaderSkipsTheClashCheck(t *testing.T) {
	t.Parallel()
	repo := repomocks.NewRepository(t)
	existing, err := domain.NewMCPRegistry(ids.New[ids.GatewayKind](), "legacy", "", &domain.MCPTarget{
		URL:     "https://mcp.example.com/mcp",
		Headers: map[string]string{"X-Key": "shared"},
		Auth:    &domain.MCPAuth{Mode: domain.MCPAuthModeStatic, Header: "X-Key", Value: "old"},
	})
	if err != nil {
		t.Fatalf("NewMCPRegistry error: %v", err)
	}
	repo.EXPECT().FindByID(mock.Anything, existing.ID).Return(existing, nil).Once()
	repo.EXPECT().Update(mock.Anything, mock.Anything).Return(nil).Once()
	publisher := cachemocks.NewEventPublisher(t)
	publisher.EXPECT().
		Publish(mock.Anything, event.InvalidateRegistryCacheEvent{GatewayID: existing.GatewayID.String(), RegistryID: existing.ID.String()}).
		Return(nil).
		Once()
	updater := appregistry.NewUpdater(repo, newCacheManager(), publisher, newTestLogger(), nil, nil)

	_, err = updater.Update(context.Background(), appregistry.UpdateInput{ID: existing.ID, MCPTarget: &domain.MCPTarget{
		URL:  "https://mcp.example.com/mcp",
		Auth: &domain.MCPAuth{Mode: domain.MCPAuthModeStatic, Header: "x-key", Value: "new"},
	}})
	if err != nil {
		t.Fatalf("Update error = %v, want the rotation saved", err)
	}
}
