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

package grpc

import (
	"errors"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGetSealingKeys_WithoutSealingServesNoKeys(t *testing.T) {
	t.Parallel()
	svc := NewService(NewHub(discardLogger(), nil), nil, discardLogger(), nil)
	resp, err := svc.GetSealingKeys(WithScope(t.Context(), ""), &snapshotpb.GetSealingKeysRequest{})
	require.NoError(t, err)
	require.Empty(t, resp.GetKeys())
}

type failingKeys struct{}

func (failingKeys) RootKeys() []crypto.SealingKey { return nil }

func (failingKeys) GatewayKeys(string) ([]crypto.SealingKey, error) {
	return nil, errors.New("derive failed")
}

func TestGetSealingKeys_DerivationFailureIsInternal(t *testing.T) {
	t.Parallel()
	svc := NewService(NewHub(discardLogger(), nil), nil, discardLogger(), nil, WithSealing(failingKeys{}, &fakeUnsealer{}))
	ctx := WithIdentity(WithScope(t.Context(), "gw"), configsyncrevocation.Identity{Scope: "gw", InstanceScoped: true})
	_, err := svc.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{})
	require.Equal(t, codes.Internal, status.Code(err))
}

func TestSealingScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		identity *configsyncrevocation.Identity
		scope    string
		public   bool
		ok       bool
	}{
		{name: "unscoped", scope: "", ok: true},
		{name: "unscoped on the public listener", scope: "", public: true, ok: false},
		{name: "instance token", identity: &configsyncrevocation.Identity{Scope: "gw", InstanceScoped: true}, scope: "gw", ok: true},
		{name: "legacy scope claim", identity: &configsyncrevocation.Identity{Scope: "tenant"}, scope: "tenant", ok: false},
		{name: "scope without identity", scope: "gw", ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithScope(t.Context(), tc.scope)
			if tc.identity != nil {
				ctx = WithIdentity(ctx, *tc.identity)
			}
			if tc.public {
				ctx = withPublicListener(ctx)
			}
			scope, ok := sealingScope(ctx)
			require.Equal(t, tc.scope, scope)
			require.Equal(t, tc.ok, ok)
		})
	}
}

type revokeAll struct{}

func (revokeAll) Revoked(configsyncrevocation.Identity) bool { return true }

func TestGetSealingKeys_RevokedTokenIsRefused(t *testing.T) {
	t.Parallel()
	keyring, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: "k1", Material: make([]byte, 32)})
	require.NoError(t, err)
	svc := NewService(NewHub(discardLogger(), nil), nil, discardLogger(), revokeAll{}, WithSealing(keyring, &fakeUnsealer{}))
	ctx := WithIdentity(WithScope(t.Context(), "gw"), configsyncrevocation.Identity{Scope: "gw", InstanceScoped: true})
	_, err = svc.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{})
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestGetSealingKeys_RootsNeverLeaveThroughThePublicListener(t *testing.T) {
	t.Parallel()
	keyring, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: "k1", Material: make([]byte, 32)})
	require.NoError(t, err)
	svc := NewService(NewHub(discardLogger(), nil), nil, discardLogger(), nil, WithSealing(keyring, &fakeUnsealer{}))
	_, err = svc.GetSealingKeys(withPublicListener(WithScope(t.Context(), "")), &snapshotpb.GetSealingKeysRequest{})
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	resp, err := svc.GetSealingKeys(WithScope(t.Context(), ""), &snapshotpb.GetSealingKeysRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, resp.GetKeys())
}

func TestGetSealingKeys_HandsEachScopeOnlyItsKeys(t *testing.T) {
	t.Parallel()
	keyring, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: "k1", Material: make([]byte, 32)})
	require.NoError(t, err)
	svc := NewService(NewHub(discardLogger(), nil), nil, discardLogger(), nil, WithSealing(keyring, &fakeUnsealer{}))

	roots, err := svc.GetSealingKeys(WithScope(t.Context(), ""), &snapshotpb.GetSealingKeysRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, roots.GetKeys())
	for _, k := range roots.GetKeys() {
		require.True(t, k.GetRoot())
		require.False(t, k.GetOwnPlane(), "the shared data planes never get the own-plane root")
	}

	ctx := WithIdentity(WithScope(t.Context(), "gw"), configsyncrevocation.Identity{Scope: "gw", InstanceScoped: true})
	scoped, err := svc.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{})
	require.NoError(t, err)
	require.Len(t, scoped.GetKeys(), 2)
	for _, k := range scoped.GetKeys() {
		require.False(t, k.GetRoot())
		require.Equal(t, "gw", k.GetGatewayId())
	}

	legacy := WithIdentity(WithScope(t.Context(), "tenant"), configsyncrevocation.Identity{Scope: "tenant"})
	none, err := svc.GetSealingKeys(legacy, &snapshotpb.GetSealingKeysRequest{})
	require.NoError(t, err)
	require.Empty(t, none.GetKeys())
}
