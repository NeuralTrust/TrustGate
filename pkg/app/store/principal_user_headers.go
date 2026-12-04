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

package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
)

// ErrUserHeaderServerNotInstalled answers a value write for a registry the
// person holds no live Store install of, and a removal for a registry of the
// gateway that declares no per-user header.
var ErrUserHeaderServerNotInstalled = fmt.Errorf("store: no installed server with per-user headers by that id: %w", commonerrors.ErrNotFound)

// PrincipalUserHeaders lets a person read, enter and remove their own values
// of the per-user headers of the Store servers they installed. Every method
// acts on principalSub alone: the caller is that person and nobody else, so a
// handler must take principalSub from the signed-in identity.
//
//go:generate mockery --name=PrincipalUserHeaders --dir=. --output=./mocks --filename=store_principal_user_headers_mock.go --case=underscore --with-expecter
type PrincipalUserHeaders interface {
	// List returns the installed servers that declare per-user headers, with
	// the person's own non-secret values filled in.
	List(ctx context.Context, gatewayID ids.GatewayID, principalSub string) ([]PrincipalUserHeaderServer, error)
	// Save stores the values entered for one server. A field sent empty keeps
	// the stored value; an unknown header is refused.
	Save(ctx context.Context, gatewayID ids.GatewayID, principalSub string, registryID ids.RegistryID, values map[string]string) error
	// Remove deletes the person's value for header, or all of theirs for the
	// server when header is empty. It needs no live install, so a person who
	// uninstalled the server can still erase their own value.
	Remove(ctx context.Context, gatewayID ids.GatewayID, principalSub string, registryID ids.RegistryID, header string) error
	// InstallWithValues installs for in, a person installing for themselves,
	// with their own values for the per-user headers of the instance
	// in.RegistryID. Bad values are refused before the install is recorded, so
	// nothing is installed. Once it is, the values are stored; saved reports
	// whether they were. A failed write leaves the install as it stands and the
	// server asking the person for the values again. An instance that no
	// longer declares per-user headers is installed without them.
	InstallWithValues(ctx context.Context, in OnBehalfInstallRequest, values map[string]string) (res *InstallResult, saved bool, err error)
}

// PrincipalUserHeaderServer is one server the person installed whose upstream
// needs their own header values.
type PrincipalUserHeaderServer struct {
	RegistryID ids.RegistryID
	Registry   string
	Code       string
	Fields     []appregistry.UserHeaderField
	// Missing names the required headers without a usable value.
	Missing []string
}

type principalUserHeaders struct {
	installer  PrincipalInstaller
	installs   installationdomain.Repository
	registries RegistryLister
	vault      vaultdomain.Repository
	logger     *slog.Logger
}

// NewPrincipalUserHeaders returns the self-service for per-user header values,
// or ErrUnavailable on a plane without installs, registries or a vault.
// installer runs InstallWithValues; without one that method is unavailable.
func NewPrincipalUserHeaders(
	installer PrincipalInstaller,
	installs installationdomain.Repository,
	registries RegistryLister,
	vault vaultdomain.Repository,
	logger *slog.Logger,
) (PrincipalUserHeaders, error) {
	if installs == nil || registries == nil || vault == nil {
		return nil, ErrUnavailable
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &principalUserHeaders{installer: installer, installs: installs, registries: registries, vault: vault, logger: logger}, nil
}

func (s *principalUserHeaders) List(ctx context.Context, gatewayID ids.GatewayID, principalSub string) ([]PrincipalUserHeaderServer, error) {
	regs, err := s.installedUserHeaderRegistries(ctx, gatewayID, principalSub)
	if err != nil {
		return nil, err
	}
	out := make([]PrincipalUserHeaderServer, 0, len(regs))
	for _, reg := range regs {
		fields, err := appregistry.ReadUserHeaderFields(ctx, s.vault, gatewayID, principalSub, reg)
		if err != nil {
			return nil, err
		}
		out = append(out, PrincipalUserHeaderServer{
			RegistryID: reg.ID,
			Registry:   reg.Name,
			Code:       registrydomain.StoreCode(reg),
			Fields:     fields,
			Missing:    appregistry.MissingUserHeaders(fields),
		})
	}
	return out, nil
}

func (s *principalUserHeaders) Save(
	ctx context.Context,
	gatewayID ids.GatewayID,
	principalSub string,
	registryID ids.RegistryID,
	values map[string]string,
) error {
	reg, err := s.installedRegistry(ctx, gatewayID, principalSub, registryID)
	if err != nil {
		return err
	}
	return appregistry.SaveUserHeaderValues(ctx, s.vault, s.logger, gatewayID, strings.TrimSpace(principalSub), reg, values, "self")
}

func (s *principalUserHeaders) Remove(
	ctx context.Context,
	gatewayID ids.GatewayID,
	principalSub string,
	registryID ids.RegistryID,
	header string,
) error {
	principalSub = strings.TrimSpace(principalSub)
	if gatewayID.IsNil() || principalSub == "" {
		return fmt.Errorf("gateway and principal are required: %w", commonerrors.ErrValidation)
	}
	// Removing is not scoped to a live install: a person who uninstalled the
	// server, or whose server an admin disabled, still erases their own key.
	// Only the caller's values are ever deleted, so no install is needed to
	// authorise it.
	reg, err := s.declaringRegistry(ctx, gatewayID, registryID)
	if err != nil {
		return err
	}
	return appregistry.RemoveUserHeaderValues(ctx, s.vault, s.logger, gatewayID, principalSub, reg, header, "self")
}

func (s *principalUserHeaders) InstallWithValues(
	ctx context.Context,
	in OnBehalfInstallRequest,
	values map[string]string,
) (*InstallResult, bool, error) {
	if s.installer == nil {
		return nil, false, ErrUnavailable
	}
	sub := strings.TrimSpace(in.PrincipalSub)
	if in.GatewayID.IsNil() || sub == "" || in.RegistryID.IsNil() {
		return nil, false, fmt.Errorf("gateway, principal and instance are required: %w", commonerrors.ErrValidation)
	}
	reg, err := s.declaringRegistry(ctx, in.GatewayID, in.RegistryID)
	if errors.Is(err, ErrUserHeaderServerNotInstalled) ||
		(err == nil && (!reg.Enabled || registrydomain.StoreCode(reg) != strings.TrimSpace(in.Code))) {
		// No instance of this server that takes the values: the install
		// answers as it would without them, refusing a disabled instance or
		// one of another server, and nothing is saved.
		res, err := s.installer.InstallFor(ctx, in)
		return res, false, err
	}
	if err != nil {
		return nil, false, err
	}
	checked, err := appregistry.CheckUserHeaderValues(ctx, s.vault, in.GatewayID, sub, reg, values)
	if err != nil {
		return nil, false, err
	}
	res, err := s.installer.InstallFor(ctx, in)
	if err != nil || !res.Recorded() || (!res.RegistryID.IsNil() && res.RegistryID != reg.ID) {
		return res, false, err
	}
	// The install took time: write only what the instance still declares,
	// read again, so an admin edit in between leaves no value behind.
	now, err := s.declaringRegistry(ctx, in.GatewayID, reg.ID)
	if err != nil || !now.Enabled {
		return res, false, nil
	}
	if checked = checked.StillDeclaredBy(now); checked.Empty() {
		return res, false, nil
	}
	if err := appregistry.WriteUserHeaderValues(ctx, s.vault, s.logger, checked, "self"); err != nil {
		s.logger.WarnContext(ctx, "store: install recorded without the per-user header values",
			slog.String("gateway_id", in.GatewayID.String()), slog.String("registry_id", reg.ID.String()), slog.Any("error", err))
		return res, false, nil
	}
	return res, true, nil
}

// declaringRegistry returns the registry registryID of the gateway when it is
// an MCP server that declares per-user headers, enabled or not and whether or
// not anyone installed it. Callers that take new values check Enabled
// themselves; removing a value does not need it.
func (s *principalUserHeaders) declaringRegistry(
	ctx context.Context,
	gatewayID ids.GatewayID,
	registryID ids.RegistryID,
) (*registrydomain.Registry, error) {
	regs, err := registriesByIDs(ctx, s.registries, gatewayID, []ids.RegistryID{registryID})
	if err != nil {
		return nil, err
	}
	for _, reg := range regs {
		if reg == nil || reg.ID != registryID || !reg.IsMCP() || !reg.MCPTarget.HasUserHeaders() {
			continue
		}
		if !reg.GatewayID.IsNil() && reg.GatewayID != gatewayID {
			continue
		}
		return reg, nil
	}
	return nil, ErrUserHeaderServerNotInstalled
}

func (s *principalUserHeaders) installedRegistry(
	ctx context.Context,
	gatewayID ids.GatewayID,
	principalSub string,
	registryID ids.RegistryID,
) (*registrydomain.Registry, error) {
	regs, err := s.installedUserHeaderRegistries(ctx, gatewayID, principalSub)
	if err != nil {
		return nil, err
	}
	for _, reg := range regs {
		if reg.ID == registryID {
			return reg, nil
		}
	}
	return nil, ErrUserHeaderServerNotInstalled
}

// installedUserHeaderRegistries returns, once each and in registry order, the
// registries serving one of the person's live installs whose per-user headers
// they can enter (userHeaderRegistry). The registries are read the way the
// Store scoper reads them (listRegistriesForInstalls).
func (s *principalUserHeaders) installedUserHeaderRegistries(
	ctx context.Context,
	gatewayID ids.GatewayID,
	principalSub string,
) ([]*registrydomain.Registry, error) {
	principalSub = strings.TrimSpace(principalSub)
	if gatewayID.IsNil() {
		return nil, fmt.Errorf("gateway id is required: %w", commonerrors.ErrValidation)
	}
	if principalSub == "" {
		return nil, fmt.Errorf("principal subject is required: %w", commonerrors.ErrValidation)
	}
	installs, err := s.installs.ListByPrincipal(ctx, gatewayID, principalSub)
	if err != nil {
		return nil, fmt.Errorf("store: list installs: %w", err)
	}
	live := make([]*installationdomain.Installation, 0, len(installs))
	for _, in := range installs {
		if in != nil && in.Status != installationdomain.StatusRevoked {
			live = append(live, in)
		}
	}
	if len(live) == 0 {
		return nil, nil
	}
	regs, err := listRegistriesForInstalls(ctx, s.registries, gatewayID, live)
	if err != nil {
		return nil, err
	}
	shelves := newShelfIndex(regs)
	seen := map[ids.RegistryID]struct{}{}
	var out []*registrydomain.Registry
	for _, in := range live {
		reg := shelves.userHeaderRegistry(in)
		if reg == nil {
			continue
		}
		if _, dup := seen[reg.ID]; dup {
			continue
		}
		seen[reg.ID] = struct{}{}
		out = append(out, reg)
	}
	sortRegistries(out)
	return out, nil
}
