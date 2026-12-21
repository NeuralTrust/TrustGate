//go:build integration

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
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	revocation "github.com/NeuralTrust/TrustGate/pkg/app/configsyncrevocation"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func testSealingKeyring(t *testing.T) *crypto.SealingKeyring {
	t.Helper()
	keyring, err := crypto.NewSealingKeyring(
		crypto.SealingKEK{ID: "k2", Material: bytes.Repeat([]byte{2}, 32)},
		crypto.WithPreviousKEK(crypto.SealingKEK{ID: "k1", Material: bytes.Repeat([]byte{1}, 32)}),
	)
	require.NoError(t, err)
	return keyring
}

func (f *listenerFixture) startSealing(t *testing.T, mode string, keys SealingKeySource) *Server {
	t.Helper()
	cfg := f.cfg
	cfg.GRPCPublicMode = mode
	logger := discardLogger()
	gate := revokingGate(revocation.ModeEnforce, revokedJTI(f.own.ID.String(), "revoked"))
	auth, err := NewAuthInterceptor(&config.Config{ConfigSync: cfg}, logger, gate)
	require.NoError(t, err)
	gateways := &fakeGateways{byID: map[ids.GatewayID]*gateway.Gateway{f.own.ID: f.own, f.sibling.ID: f.sibling}}
	store := NewInstallationsService(newMemInstallations(), nil, gateways, logger)
	srv, err := NewServer(cfg, NewService(NewHub(logger, nil), f.holder, logger, gate, WithSealing(keys, &fakeUnsealer{})), store, auth, logger)
	require.NoError(t, err)
	srv.gracefulStopTimeout = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- srv.Run() }()
	t.Cleanup(sync.OnceFunc(func() {
		require.NoError(t, srv.Shutdown())
		require.NoError(t, <-done)
	}))
	return srv
}

func TestGetSealingKeys_ServesOnlyTheCallersScope(t *testing.T) {
	t.Parallel()
	f := newListenerFixture(t)
	f.publish(t, "first")
	keyring := testSealingKeyring(t)
	own, sibling := f.own.ID.String(), f.sibling.ID.String()
	ownValue, err := keyring.Seal(own, f.own.ServedByOwnDataPlane(), "own-secret")
	require.NoError(t, err)
	siblingValue, err := keyring.Seal(sibling, f.sibling.ServedByOwnDataPlane(), "sibling-secret")
	require.NoError(t, err)

	claims := validClaims()
	claims["scope"] = own
	legacy := mint(t, testSecret, jwt.SigningMethodHS256, claims)
	srv := f.startSealing(t, config.ConfigSyncPublicEnforce, keyring)

	for _, tc := range []struct {
		name, addr, token string
		code              codes.Code
		check             func(t *testing.T, keys []*snapshotpb.SealingKey)
	}{
		{name: "shared token gets the roots", addr: srv.lis.Addr().String(), token: f.cfg.Token, check: func(t *testing.T, keys []*snapshotpb.SealingKey) {
			require.Len(t, keys, 2)
			for _, k := range keys {
				require.True(t, k.GetRoot())
				require.False(t, k.GetOwnPlane())
				require.Empty(t, k.GetGatewayId())
			}
			set := keySet(t, keys)
			requireOpens(t, set, own, ownValue, "own-secret")
			requireOpens(t, set, sibling, siblingValue, "sibling-secret")
		}},
		{name: "scoped token gets only its gateway key", addr: srv.public.lis.Addr().String(), token: instanceTestToken(t, own, "active", "trustgate"), check: func(t *testing.T, keys []*snapshotpb.SealingKey) {
			require.Len(t, keys, 4)
			for _, k := range keys {
				require.False(t, k.GetRoot())
				require.Equal(t, own, k.GetGatewayId())
			}
			set := keySet(t, keys)
			requireOpens(t, set, own, ownValue, "own-secret")
			_, err := set.Open(sibling, siblingValue)
			require.ErrorIs(t, err, crypto.ErrUnknownSealingKey)
		}},
		{name: "legacy scope gets no keys", addr: srv.lis.Addr().String(), token: legacy, check: func(t *testing.T, keys []*snapshotpb.SealingKey) {
			require.Empty(t, keys)
		}},
		{name: "shared token is refused on the public listener", addr: srv.public.lis.Addr().String(), token: f.cfg.Token, code: codes.PermissionDenied},
		{name: "revoked token is refused", addr: srv.public.lis.Addr().String(), token: instanceTestToken(t, own, "revoked", "trustgate"), code: codes.Unauthenticated},
		{name: "absent token is refused", addr: srv.lis.Addr().String(), code: codes.Unauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := f.client(t, tc.addr, tc.token)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			resp, err := snapshotpb.NewConfigSyncClient(c.ClientConn()).GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{InstanceId: t.Name()})
			if tc.code != codes.OK {
				require.Equal(t, tc.code, status.Code(err))
				return
			}
			require.NoError(t, err)
			tc.check(t, resp.GetKeys())
		})
	}
}

func TestGetSealingKeys_ObservingPublicListenerKeepsTheRoots(t *testing.T) {
	t.Parallel()
	f := newListenerFixture(t)
	f.publish(t, "first")
	srv := f.startSealing(t, config.ConfigSyncPublicObserve, testSealingKeyring(t))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	shared := snapshotpb.NewConfigSyncClient(f.client(t, srv.public.lis.Addr().String(), f.cfg.Token).ClientConn())
	_, err := shared.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{InstanceId: t.Name()})
	require.Equal(t, codes.PermissionDenied, status.Code(err))

	scoped := snapshotpb.NewConfigSyncClient(f.client(t, srv.public.lis.Addr().String(), instanceTestToken(t, f.own.ID.String(), "active", "trustgate")).ClientConn())
	resp, err := scoped.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{InstanceId: t.Name()})
	require.NoError(t, err)
	require.NotEmpty(t, resp.GetKeys())

	private := snapshotpb.NewConfigSyncClient(f.client(t, srv.lis.Addr().String(), f.cfg.Token).ClientConn())
	resp, err = private.GetSealingKeys(ctx, &snapshotpb.GetSealingKeysRequest{InstanceId: t.Name()})
	require.NoError(t, err)
	require.NotEmpty(t, resp.GetKeys())

	_, err = shared.GetManifest(ctx, &snapshotpb.GetManifestRequest{AcceptsSealedCredentials: true})
	require.Equal(t, codes.Unimplemented, status.Code(err), "a shared token on the public listener gets no keys, so it is not served sealed snapshots")
	_, err = private.GetManifest(ctx, &snapshotpb.GetManifestRequest{AcceptsSealedCredentials: true})
	require.NoError(t, err)
}

func keySet(t *testing.T, keys []*snapshotpb.SealingKey) *crypto.SealingKeySet {
	t.Helper()
	var out []crypto.SealingKey
	for _, k := range keys {
		out = append(out, crypto.SealingKey{KID: k.GetKid(), Key: k.GetKey(), Root: k.GetRoot(), OwnPlane: k.GetOwnPlane(), GatewayID: k.GetGatewayId()})
	}
	set, err := crypto.NewSealingKeySet(out...)
	require.NoError(t, err)
	return set
}

func requireOpens(t *testing.T, set *crypto.SealingKeySet, gatewayID, value, want string) {
	t.Helper()
	got, err := set.Open(gatewayID, value)
	require.NoError(t, err)
	require.Equal(t, want, got)
}
