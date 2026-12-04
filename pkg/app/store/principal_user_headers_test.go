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
	"testing"
	"time"

	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/stretchr/testify/require"
)

// memVault is an in-memory vault keyed by principal and provider.
type memVault struct {
	creds map[string]*vaultdomain.Credential
}

func newMemVault() *memVault { return &memVault{creds: map[string]*vaultdomain.Credential{}} }

func (v *memVault) Upsert(_ context.Context, c *vaultdomain.Credential) error {
	cp := *c
	cp.UpdatedAt = time.Now()
	v.creds[c.PrincipalSub+"\x00"+c.Provider] = &cp
	return nil
}
func (v *memVault) Find(_ context.Context, _ ids.GatewayID, sub, provider string) (*vaultdomain.Credential, error) {
	if c, ok := v.creds[sub+"\x00"+provider]; ok {
		return c, nil
	}
	return nil, vaultdomain.ErrNotFound
}
func (v *memVault) ListByPrincipal(context.Context, ids.GatewayID, string) ([]*vaultdomain.Credential, error) {
	return nil, nil
}
func (v *memVault) Delete(_ context.Context, _ ids.GatewayID, sub, provider string) error {
	k := sub + "\x00" + provider
	if _, ok := v.creds[k]; !ok {
		return vaultdomain.ErrNotFound
	}
	delete(v.creds, k)
	return nil
}

func (v *memVault) value(sub string, reg *registrydomain.Registry, header string) string {
	if c, ok := v.creds[sub+"\x00"+registrydomain.UserHeaderVaultProvider(reg.ID, header)]; ok {
		return c.AccessToken
	}
	return ""
}

// headerRegistry is a Store instance whose upstream takes a shared header set
// by the admin and a key each person enters.
func headerRegistry(gw ids.GatewayID, code, name string) *registrydomain.Registry {
	reg := namedRegistry(code, name)
	reg.GatewayID = gw
	reg.Type = registrydomain.TypeMCP
	reg.MCPTarget.Auth = &registrydomain.MCPAuth{Mode: registrydomain.MCPAuthModeNone}
	reg.MCPTarget.Headers = map[string]string{"X-Team": "team-1"}
	reg.MCPTarget.UserHeaders = []registrydomain.MCPUserHeader{
		{Name: "X-Api-Key", Description: "Your own API key", Required: true, Secret: true},
		{Name: "X-Region"},
	}
	return reg
}

func newUserHeadersT(t *testing.T, installs *fakeInstalls, regs *fakeRegistries, vault vaultdomain.Repository) PrincipalUserHeaders {
	t.Helper()
	s, err := NewPrincipalUserHeaders(installs, regs, vault, nil)
	require.NoError(t, err)
	return s
}

func TestPrincipalUserHeaders_ListsOnlyInstalledServersWithUserHeaders(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	keyed := headerRegistry(gw, "keyed", "Keyed")
	plain := namedRegistry("plain", "Plain")
	notInstalled := headerRegistry(gw, "other", "Other")
	custom := headerRegistry(gw, "", "Custom")
	revoked := headerRegistry(gw, "gone", "Gone")
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{
		mustInstall(t, gw, "alice", "keyed"),
		mustInstall(t, gw, "alice", "plain"),
		mustInstall(t, gw, "alice", registrydomain.CustomStoreCode(custom.ID)),
		func() *installationdomain.Installation {
			in := mustInstall(t, gw, "alice", "gone")
			in.Status = installationdomain.StatusRevoked
			return in
		}(),
	}}
	vault := newMemVault()
	s := newUserHeadersT(t, installs, &fakeRegistries{items: []*registrydomain.Registry{keyed, plain, notInstalled, custom, revoked}}, vault)

	require.NoError(t, s.Save(ctx, gw, "alice", keyed.ID, map[string]string{"X-Api-Key": "key-a", "X-Region": "eu"}))
	servers, err := s.List(ctx, gw, "alice")
	require.NoError(t, err)
	got := map[ids.RegistryID]PrincipalUserHeaderServer{}
	for _, srv := range servers {
		got[srv.RegistryID] = srv
	}
	require.Len(t, got, 2, "the installed catalog server and the installed custom server")
	require.Contains(t, got, keyed.ID)
	require.Contains(t, got, custom.ID)
	require.Equal(t, registrydomain.CustomStoreCode(custom.ID), got[custom.ID].Code)

	fields := got[keyed.ID].Fields
	require.True(t, fields[0].Set)
	require.Empty(t, fields[0].Value, "a secret value is never returned")
	require.Equal(t, "eu", fields[1].Value, "a non-secret value is returned to its owner")
	require.Equal(t, []string{"X-Api-Key"}, appregistry.MissingUserHeaders(got[custom.ID].Fields))
}

// Two people enter different values for the same instance; each keeps their own.
func TestPrincipalUserHeaders_ValuesBelongToEachPerson(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := headerRegistry(gw, "keyed", "Keyed")
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{mustInstall(t, gw, "alice", "keyed")}}
	vault := newMemVault()
	s := newUserHeadersT(t, installs, &fakeRegistries{items: []*registrydomain.Registry{reg}}, vault)

	require.NoError(t, s.Save(ctx, gw, "alice", reg.ID, map[string]string{"X-Api-Key": "key-a"}))
	require.NoError(t, s.Save(ctx, gw, "bob", reg.ID, map[string]string{"X-Api-Key": "key-b"}))
	require.Equal(t, "key-a", vault.value("alice", reg, "X-Api-Key"))
	require.Equal(t, "key-b", vault.value("bob", reg, "X-Api-Key"))

	require.NoError(t, s.Remove(ctx, gw, "bob", reg.ID, ""))
	require.Empty(t, vault.value("bob", reg, "X-Api-Key"))
	require.Equal(t, "key-a", vault.value("alice", reg, "X-Api-Key"))
}

func TestPrincipalUserHeaders_RefusesServersThePersonDidNotInstall(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	installed := headerRegistry(gw, "keyed", "Keyed")
	other := headerRegistry(gw, "other", "Other")
	plain := namedRegistry("plain", "Plain")
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{
		mustInstall(t, gw, "alice", "keyed"),
		mustInstall(t, gw, "alice", "plain"),
	}}
	vault := newMemVault()
	s := newUserHeadersT(t, installs, &fakeRegistries{items: []*registrydomain.Registry{installed, other, plain}}, vault)

	for name, id := range map[string]ids.RegistryID{
		"another server":                other.ID,
		"a server with no user headers": plain.ID,
		"an unknown id":                 ids.New[ids.RegistryKind](),
	} {
		require.ErrorIs(t, s.Save(ctx, gw, "alice", id, map[string]string{"X-Api-Key": "k"}), commonerrors.ErrNotFound, name)
	}
	require.Empty(t, vault.creds)

	// Removing needs no install, only a server that declares user headers: it
	// only ever deletes the caller's own values.
	require.NoError(t, s.Remove(ctx, gw, "alice", other.ID, ""))
	require.ErrorIs(t, s.Remove(ctx, gw, "alice", plain.ID, ""), commonerrors.ErrNotFound)
	require.ErrorIs(t, s.Remove(ctx, gw, "alice", ids.New[ids.RegistryKind](), ""), commonerrors.ErrNotFound)
	foreign := headerRegistry(ids.New[ids.GatewayKind](), "foreign", "Foreign")
	s = newUserHeadersT(t, installs, &fakeRegistries{items: []*registrydomain.Registry{foreign}}, vault)
	require.ErrorIs(t, s.Remove(ctx, gw, "alice", foreign.ID, ""), commonerrors.ErrNotFound, "another gateway's server")

	_, err := s.List(ctx, gw, " ")
	require.ErrorIs(t, err, commonerrors.ErrValidation)
}

func TestPrincipalUserHeaders_DisabledServerIsNotOffered(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := headerRegistry(gw, "keyed", "Keyed")
	reg.Enabled = false
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{mustInstall(t, gw, "alice", "keyed")}}
	s := newUserHeadersT(t, installs, &fakeRegistries{items: []*registrydomain.Registry{reg}}, newMemVault())

	servers, err := s.List(ctx, gw, "alice")
	require.NoError(t, err)
	require.Empty(t, servers)
	require.ErrorIs(t, s.Save(ctx, gw, "alice", reg.ID, map[string]string{"X-Api-Key": "k"}), commonerrors.ErrNotFound)
}

func TestNewPrincipalUserHeaders_NeedsAVault(t *testing.T) {
	_, err := NewPrincipalUserHeaders(&fakeInstalls{}, &fakeRegistries{}, nil, nil)
	require.ErrorIs(t, err, ErrUnavailable)
}

// The preview also answers an admin looking at someone's Portal: it says which
// headers are set or missing and never carries a value.
func TestPrincipalPreview_ReportsUserHeaderStatusWithoutValues(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := headerRegistry(gw, "github", "GitHub")
	in := mustInstall(t, gw, "alice", "github")
	in.RegistryID = reg.ID
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{in}}
	regs := &fakeRegistries{items: []*registrydomain.Registry{reg}}
	vault := newMemVault()

	state, err := newPreviewT(t, installs, regs, vault).Preview(ctx, gw, "alice")
	require.NoError(t, err)
	require.Len(t, state.Installs, 1)
	require.Equal(t, []string{"X-Api-Key"}, state.Installs[0].NeedsUserHeaders)
	require.Len(t, state.Installs[0].UserHeaders, 2)

	s := newUserHeadersT(t, installs, regs, vault)
	require.NoError(t, s.Save(ctx, gw, "alice", reg.ID, map[string]string{"X-Api-Key": "key-a", "X-Region": "eu"}))
	state, err = newPreviewT(t, installs, regs, vault).Preview(ctx, gw, "alice")
	require.NoError(t, err)
	require.Empty(t, state.Installs[0].NeedsUserHeaders)
	for _, f := range state.Installs[0].UserHeaders {
		require.True(t, f.Set, f.Name)
		require.Empty(t, f.Value, "%s: the preview never carries a value", f.Name)
	}
}

// A person who uninstalled a server, or whose server an admin disabled, can
// still erase the key they entered for it.
func TestPrincipalUserHeaders_RemoveAfterUninstallOrDisable(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := headerRegistry(gw, "keyed", "Keyed")
	in := mustInstall(t, gw, "alice", "keyed")
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{in}}
	vault := newMemVault()
	s := newUserHeadersT(t, installs, &fakeRegistries{items: []*registrydomain.Registry{reg}}, vault)
	require.NoError(t, s.Save(ctx, gw, "alice", reg.ID, map[string]string{"X-Api-Key": "key-a", "X-Region": "eu"}))

	in.Status = installationdomain.StatusRevoked
	require.ErrorIs(t, s.Save(ctx, gw, "alice", reg.ID, map[string]string{"X-Api-Key": "k"}), commonerrors.ErrNotFound)
	require.NoError(t, s.Remove(ctx, gw, "alice", reg.ID, "X-Api-Key"))
	require.Empty(t, vault.value("alice", reg, "X-Api-Key"))

	in.Status = installationdomain.StatusInstalled
	reg.Enabled = false
	require.NoError(t, s.Remove(ctx, gw, "alice", reg.ID, ""))
	require.Empty(t, vault.creds)
}

// The preview and the self-service agree on which servers take a value: a
// disabled server is in neither.
func TestPrincipalPreview_DisabledServerNeedsNoUserHeaders(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := headerRegistry(gw, "github", "GitHub")
	reg.Enabled = false
	in := mustInstall(t, gw, "alice", "github")
	in.RegistryID = reg.ID
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{in}}
	regs := &fakeRegistries{items: []*registrydomain.Registry{reg}}

	state, err := newPreviewT(t, installs, regs, newMemVault()).Preview(ctx, gw, "alice")
	require.NoError(t, err)
	require.Len(t, state.Installs, 1)
	require.Empty(t, state.Installs[0].UserHeaders)
	require.Empty(t, state.Installs[0].NeedsUserHeaders)
	servers, err := newUserHeadersT(t, installs, regs, newMemVault()).List(ctx, gw, "alice")
	require.NoError(t, err)
	require.Empty(t, servers)
}

// An install bound to a registry that now serves another code is dormant for
// the runtime, so it takes no value either.
func TestPrincipalUserHeaders_BoundInstallOfAnotherCodeIsDormant(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := headerRegistry(gw, "keyed", "Keyed")
	in := mustInstall(t, gw, "alice", "other-code")
	in.RegistryID = reg.ID
	installs := &fakeInstalls{byPrincipal: []*installationdomain.Installation{in}}
	s := newUserHeadersT(t, installs, &fakeRegistries{items: []*registrydomain.Registry{reg}}, newMemVault())

	require.ErrorIs(t, s.Save(ctx, gw, "alice", reg.ID, map[string]string{"X-Api-Key": "k"}), commonerrors.ErrNotFound)
}
