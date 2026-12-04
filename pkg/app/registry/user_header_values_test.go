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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/stretchr/testify/require"
)

func storedValue(t *testing.T, v *prefixVault, gw ids.GatewayID, sub string, reg *domain.Registry, header string) string {
	t.Helper()
	cred, err := v.Find(context.Background(), gw, sub, domain.UserHeaderVaultProvider(reg.ID, header))
	if err != nil {
		return ""
	}
	return cred.AccessToken
}

func TestSaveUserHeaderValues_StoresEachPersonsOwnValue(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	v := newPrefixVault()

	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg,
		map[string]string{"x-api-key": " key-a ", "X-Account": "acct-a"}, "self"))
	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "bob", reg,
		map[string]string{"X-API-Key": "key-b"}, "self"))

	require.Equal(t, "key-a", storedValue(t, v, gw, "alice", reg, "X-API-Key"), "trimmed, matched case-insensitively")
	require.Equal(t, "acct-a", storedValue(t, v, gw, "alice", reg, "X-Account"))
	require.Equal(t, "key-b", storedValue(t, v, gw, "bob", reg, "X-API-Key"))
	require.Empty(t, storedValue(t, v, gw, "bob", reg, "X-Account"), "an optional header left out is not written")
	require.Equal(t, 3, v.shared, "values go through the store every plane reads")
}

// A secret is never echoed back, so the form resends it empty: that keeps the
// stored value instead of refusing a required header.
func TestSaveUserHeaderValues_EmptyKeepsTheStoredValue(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	v := newPrefixVault()
	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, map[string]string{"X-API-Key": "key-a"}, "self"))

	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg,
		map[string]string{"X-API-Key": "", "X-Account": "acct-a"}, "self"))

	require.Equal(t, "key-a", storedValue(t, v, gw, "alice", reg, "X-API-Key"))
	require.Equal(t, "acct-a", storedValue(t, v, gw, "alice", reg, "X-Account"))
}

func TestSaveUserHeaderValues_RefusesBeforeWritingAnything(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)

	for name, values := range map[string]map[string]string{
		"a required header with no value": {"X-Account": "acct"},
		"an undeclared header":            {"X-API-Key": "key", "X-Other": "x"},
		"a value a header cannot carry":   {"X-API-Key": "key", "X-Account": "bad\r\nInjected: 1"},
	} {
		v := newPrefixVault()
		err := appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, values, "self")
		require.ErrorIs(t, err, appregistry.ErrUserHeaderValueInvalid, name)
		require.Empty(t, v.creds, "%s: nothing is written when one field is refused", name)
		for _, value := range values {
			if value != "" {
				require.NotContains(t, err.Error(), value, "%s: the error never echoes a value", name)
			}
		}
	}
}

func TestReadUserHeaderFields_ShowsStateAndOnlyNonSecretValues(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	reg.MCPTarget.UserHeaders[0].Description = "Your personal API key"
	v := newPrefixVault()

	fields, err := appregistry.ReadUserHeaderFields(ctx, v, gw, "alice", reg)
	require.NoError(t, err)
	require.Len(t, fields, 2)
	require.False(t, fields[0].Set)
	require.Equal(t, "Your personal API key", fields[0].Description)
	require.Equal(t, []string{"X-API-Key"}, appregistry.MissingUserHeaders(fields))

	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg,
		map[string]string{"X-API-Key": "key-a", "X-Account": "acct-a"}, "self"))
	fields, err = appregistry.ReadUserHeaderFields(ctx, v, gw, "alice", reg)
	require.NoError(t, err)
	require.True(t, fields[0].Set)
	require.Empty(t, fields[0].Value, "a secret value is never read back")
	require.Equal(t, "acct-a", fields[1].Value, "a non-secret value is shown to its owner")
	require.False(t, fields[0].UpdatedAt.IsZero())
	require.Empty(t, appregistry.MissingUserHeaders(fields))

	for _, f := range appregistry.WithoutValues(fields) {
		require.Empty(t, f.Value, "the status shape carries no value")
		require.True(t, f.Set)
	}
}

// A value the upstream refused (the vault's reconnect mark) or the vault can
// no longer read is set but unusable, so a required one is missing again.
func TestReadUserHeaderFields_RejectedValueIsMissing(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	v := newPrefixVault()
	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, map[string]string{"X-API-Key": "key-a"}, "self"))
	cred, err := v.Find(ctx, gw, "alice", domain.UserHeaderVaultProvider(reg.ID, "X-API-Key"))
	require.NoError(t, err)
	cred.ExpiresAt = time.Now().Add(-time.Second)

	fields, err := appregistry.ReadUserHeaderFields(ctx, v, gw, "alice", reg)
	require.NoError(t, err)
	require.True(t, fields[0].Set)
	require.True(t, fields[0].Rejected)
	require.Equal(t, []string{"X-API-Key"}, appregistry.MissingUserHeaders(fields))
}

// An empty field keeps only a value the gateway still sends: one the upstream
// refused has to be entered again, so the save is refused instead of answering
// as if the person were enrolled.
func TestSaveUserHeaderValues_EmptyDoesNotKeepARejectedValue(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	v := newPrefixVault()
	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, map[string]string{"X-API-Key": "key-a"}, "self"))
	cred, err := v.Find(ctx, gw, "alice", domain.UserHeaderVaultProvider(reg.ID, "X-API-Key"))
	require.NoError(t, err)
	cred.ExpiresAt = time.Now().Add(-time.Second)
	require.True(t, appregistry.UserHeaderValueRejected(cred))

	err = appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, map[string]string{"X-API-Key": ""}, "self")
	require.ErrorIs(t, err, appregistry.ErrUserHeaderValueInvalid)

	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, map[string]string{"X-API-Key": "key-b"}, "self"))
	fields, err := appregistry.ReadUserHeaderFields(ctx, v, gw, "alice", reg)
	require.NoError(t, err)
	require.True(t, fields[0].Usable(), "a new value clears the refusal")
}

// A name the server does not declare is never repeated: a client that swapped
// name and value would otherwise put the value in the response and the log.
func TestSaveUserHeaderValues_UnknownNameIsNotEchoed(t *testing.T) {
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	for _, values := range []map[string]string{
		{"pasted-value-not-a-header": "X-API-Key"},
		{strings.Repeat("A", 5000): "x"},
	} {
		err := appregistry.SaveUserHeaderValues(context.Background(), newPrefixVault(), nil, gw, "alice", reg, values, "self")
		require.ErrorIs(t, err, appregistry.ErrUserHeaderValueInvalid)
		for name := range values {
			require.NotContains(t, err.Error(), name[:8])
		}
	}
	err := appregistry.RemoveUserHeaderValues(context.Background(), newPrefixVault(), nil, gw, "alice", reg, "pasted-value-not-a-header", "self")
	require.ErrorIs(t, err, appregistry.ErrUserHeaderValueInvalid)
	require.NotContains(t, err.Error(), "pasted-value")
}

// A name with surrounding space still lands on the declared header, and two
// names for the same header are refused rather than one picked at random.
func TestSaveUserHeaderValues_NamesAreNormalised(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	v := newPrefixVault()

	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg,
		map[string]string{" x-api-key ": "key-a", "X-ACCOUNT": "acct-a"}, "self"))
	require.Equal(t, "key-a", storedValue(t, v, gw, "alice", reg, "X-API-Key"))
	require.Equal(t, "acct-a", storedValue(t, v, gw, "alice", reg, "X-Account"))

	err := appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg,
		map[string]string{"x-api-key": "a", "X-API-KEY": "b"}, "self")
	require.ErrorIs(t, err, appregistry.ErrUserHeaderValueInvalid)
	require.Equal(t, "key-a", storedValue(t, v, gw, "alice", reg, "X-API-Key"), "nothing is written")
}

// A vault failure while checking for a stored value is a failure, not "this
// header needs a value".
func TestSaveUserHeaderValues_VaultFailureIsNotAMissingValue(t *testing.T) {
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	err := appregistry.SaveUserHeaderValues(context.Background(), failingFindVault{newPrefixVault()}, nil, gw, "alice", reg,
		map[string]string{"X-Account": "acct"}, "self")
	require.Error(t, err)
	require.NotErrorIs(t, err, appregistry.ErrUserHeaderValueInvalid)
}

type failingFindVault struct{ *prefixVault }

func (failingFindVault) Find(context.Context, ids.GatewayID, string, string) (*vaultdomain.Credential, error) {
	return nil, errors.New("vault unavailable")
}

func TestRemoveUserHeaderValues_OneOrAll(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	v := newPrefixVault()
	values := map[string]string{"X-API-Key": "key-a", "X-Account": "acct-a"}
	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, values, "self"))
	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "bob", reg, map[string]string{"X-API-Key": "key-b"}, "self"))

	require.NoError(t, appregistry.RemoveUserHeaderValues(ctx, v, nil, gw, "alice", reg, "x-account", "self"))
	require.Empty(t, storedValue(t, v, gw, "alice", reg, "X-Account"))
	require.Equal(t, "key-a", storedValue(t, v, gw, "alice", reg, "X-API-Key"))

	require.NoError(t, appregistry.RemoveUserHeaderValues(ctx, v, nil, gw, "alice", reg, "", "self"))
	require.Empty(t, storedValue(t, v, gw, "alice", reg, "X-API-Key"))
	require.NoError(t, appregistry.RemoveUserHeaderValues(ctx, v, nil, gw, "alice", reg, "", "self"), "nothing left is not an error")
	require.Equal(t, "key-b", storedValue(t, v, gw, "bob", reg, "X-API-Key"), "another person's value is untouched")

	err := appregistry.RemoveUserHeaderValues(ctx, v, nil, gw, "alice", reg, "X-Other", "self")
	require.ErrorIs(t, err, appregistry.ErrUserHeaderValueInvalid)
}

func TestUserHeaderValues_RegistryWithoutUserHeaders(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	reg.MCPTarget.UserHeaders = nil
	v := newPrefixVault()

	require.ErrorIs(t, appregistry.SaveUserHeaderValues(ctx, v, nil, gw, "alice", reg, nil, "self"), appregistry.ErrNoUserHeaders)
	require.ErrorIs(t, appregistry.RemoveUserHeaderValues(ctx, v, nil, gw, "alice", reg, "", "self"), appregistry.ErrNoUserHeaders)
	fields, err := appregistry.ReadUserHeaderFields(ctx, v, gw, "alice", reg)
	require.NoError(t, err)
	require.Empty(t, fields)
}

// The audit trail names the header and an opaque principal, never the value.
func TestSaveUserHeaderValues_AuditCarriesNoValue(t *testing.T) {
	ctx := context.Background()
	gw := ids.New[ids.GatewayKind]()
	reg := keyedRegistry(t, gw)
	logger, buf := captureLogger()

	require.NoError(t, appregistry.SaveUserHeaderValues(ctx, newPrefixVault(), logger, gw, "alice@example.com", reg,
		map[string]string{"X-API-Key": "very-secret-key"}, "self"))
	out := buf.String()
	require.Contains(t, out, "mcp_user_header_set")
	require.Contains(t, out, "X-API-Key")
	require.NotContains(t, out, "very-secret-key")
	require.NotContains(t, out, "alice@example.com")
	require.True(t, strings.Contains(out, "actor=self"))
}

func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

var _ vaultdomain.Repository = (*prefixVault)(nil)
