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
	"context"
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"
	"sync"
	"testing"
	"time"

	appsnapshot "github.com/NeuralTrust/TrustGate/pkg/app/configsnapshot"
	"github.com/NeuralTrust/TrustGate/pkg/app/configsyncport"
	revocation "github.com/NeuralTrust/TrustGate/pkg/app/configsyncrevocation"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	infrasnapshot "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type listenerFixture struct {
	cfg          config.ConfigSyncConfig
	own, sibling *gateway.Gateway
	holder       *appsnapshot.Holder
}

func newListenerFixture(t *testing.T) *listenerFixture {
	t.Helper()
	cfg := newSignedTestConfig(t)
	dir := t.TempDir()
	cfg.GRPCTLSCertPath, cfg.GRPCTLSKeyPath = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeSelfSigned(t, cfg.GRPCTLSCertPath, cfg.GRPCTLSKeyPath, "configsync", 1)
	cfg.AuthMode, cfg.Token = config.ConfigSyncAuthModeComposite, "private-test-token"
	cfg.GRPCListenAddr, cfg.GRPCPublicListenAddr = "127.0.0.1:0", "127.0.0.1:0"
	return &listenerFixture{cfg: cfg, own: tenantGateway(t, "tenant"), sibling: tenantGateway(t, "tenant"), holder: appsnapshot.NewHolder()}
}

func (f *listenerFixture) publish(t *testing.T, revision string) map[string]configsyncport.Manifest {
	t.Helper()
	scoped := make(map[string]appsnapshot.ScopedSnapshot)
	manifests := make(map[string]configsyncport.Manifest)
	fragments := make(map[[32]byte][]byte)
	codec := infrasnapshot.NewCodec()
	for scope, gateways := range map[string][]gateway.Gateway{
		"": {*f.own, *f.sibling}, f.own.ID.String(): {*f.own}, f.sibling.ID.String(): {*f.sibling},
	} {
		raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: revision, Gateways: gateways}))
		require.NoError(t, err)
		digest := sha256.Sum256(raw)
		fragments[digest] = raw
		manifests[scope] = configsyncport.Manifest{Version: codec.Version(raw), Fragments: []configsyncport.FragmentRef{{Digest: digest, Size: len(raw)}}}
		scoped[scope] = appsnapshot.ScopedSnapshot{Raw: raw, Version: codec.Version(raw)}
	}
	global := scoped[""]
	delete(scoped, "")
	f.holder.SetPartitioned(global.Raw, global.Version, scoped)
	f.holder.SetLayered(appsnapshot.Layered{Global: manifests[""], Scoped: manifests, Fragments: fragments})
	return manifests
}

func (f *listenerFixture) start(t *testing.T, mode string) (*Server, *Hub, func()) {
	t.Helper()
	cfg := f.cfg
	cfg.GRPCPublicMode = mode
	logger := discardLogger()
	gate := revokingGate(revocation.ModeEnforce, revokedJTI(f.own.ID.String(), "revoked"))
	auth, err := NewAuthInterceptor(&config.Config{ConfigSync: cfg}, logger, gate)
	require.NoError(t, err)
	hub := NewHub(logger, nil)
	gateways := &fakeGateways{byID: map[ids.GatewayID]*gateway.Gateway{f.own.ID: f.own, f.sibling.ID: f.sibling}}
	store := NewInstallationsService(newMemInstallations(), nil, gateways, logger)
	keys := NewPersonalKeysService(newMemIssuer(), gateways, logger)
	srv, err := NewServer(cfg, NewService(hub, f.holder, logger, gate), store, auth, logger, RegisterPersonalKeys(keys))
	require.NoError(t, err)
	srv.gracefulStopTimeout = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- srv.Run() }()
	stop := sync.OnceFunc(func() {
		require.NoError(t, srv.Shutdown())
		require.NoError(t, <-done)
	})
	t.Cleanup(stop)
	return srv, hub, stop
}

func (f *listenerFixture) client(t *testing.T, addr, token string) *Client {
	t.Helper()
	c, err := NewClient(config.ConfigSyncConfig{GRPCEndpoint: addr, Token: token, InstanceID: t.Name(),
		TLSCAPath: f.cfg.GRPCTLSCertPath, TLSServerName: "configsync"}, discardLogger())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	return c
}

func instanceTestToken(t *testing.T, gatewayID, jti, product string) string {
	t.Helper()
	claims := instanceClaims(gatewayID, jti, 100)
	if product == "" {
		delete(claims, "product")
	} else {
		claims["product"] = product
	}
	return mint(t, testSecret, jwt.SigningMethodHS256, claims)
}

func TestPublicListenerTLSAdmission(t *testing.T) {
	t.Parallel()
	f := newListenerFixture(t)
	manifests := f.publish(t, "first")
	scope := f.own.ID.String()
	active := instanceTestToken(t, scope, "active", "trustgate")
	otherProduct := instanceTestToken(t, scope, "active", "trustguard")
	withoutProduct := instanceTestToken(t, scope, "active", "")
	revoked := instanceTestToken(t, scope, "revoked", "trustgate")
	claims := validClaims()
	claims["scope"] = scope
	legacy := mint(t, testSecret, jwt.SigningMethodHS256, claims)
	for _, mode := range []string{config.ConfigSyncPublicObserve, config.ConfigSyncPublicEnforce} {
		t.Run(mode, func(t *testing.T) {
			srv, _, _ := f.start(t, mode)
			for listener, addr := range map[string]string{"private": srv.lis.Addr().String(), "public": srv.public.lis.Addr().String()} {
				legacyCode := codes.OK
				if listener == "public" && mode == config.ConfigSyncPublicEnforce {
					legacyCode = codes.PermissionDenied
				}
				for _, tc := range []struct {
					name, token, scope string
					code               codes.Code
				}{
					{"shared", f.cfg.Token, "", legacyCode},
					{"legacy", legacy, scope, legacyCode},
					{"scoped", active, scope, codes.OK},
					{"other-product", otherProduct, scope, legacyCode},
					{"without-product", withoutProduct, scope, legacyCode},
					{"revoked", revoked, scope, codes.Unauthenticated},
					{"absent", "", "", codes.Unauthenticated},
				} {
					t.Run(listener+"/"+tc.name, func(t *testing.T) {
						c := f.client(t, addr, tc.token)
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
						defer cancel()
						api := snapshotpb.NewConfigSyncClient(c.ClientConn())
						checkSnapshotReads(t, ctx, api, tc.code, manifests[tc.scope].Version)
						if listener == "public" && mode == config.ConfigSyncPublicEnforce {
							checkScopedStoreAndKeys(t, ctx, c, f, tc.code)
							if tc.name == "scoped" {
								checkGatewayFragments(t, ctx, api, f, manifests)
							}
						}
					})
				}
			}
		})
	}
}

func checkSnapshotReads(t *testing.T, ctx context.Context, api snapshotpb.ConfigSyncClient, want codes.Code, version string) {
	t.Helper()
	m, err := api.GetManifest(ctx, &snapshotpb.GetManifestRequest{AcceptsSecretRefs: true})
	require.Equal(t, want, status.Code(err))
	s, err := api.GetSnapshot(ctx, &snapshotpb.GetSnapshotRequest{AcceptsSecretRefs: true})
	require.NoError(t, err)
	first, err := s.Recv()
	require.Equal(t, want, status.Code(err))
	if want == codes.OK {
		require.Equal(t, version, m.GetVersion())
		require.Equal(t, m.GetVersion(), first.GetHeader().GetVersion())
	}
}

func checkGatewayFragments(t *testing.T, ctx context.Context, api snapshotpb.ConfigSyncClient, f *listenerFixture, manifests map[string]configsyncport.Manifest) {
	t.Helper()
	for _, target := range []*gateway.Gateway{f.own, f.sibling} {
		digest := manifests[target.ID.String()].Fragments[0].Digest
		stream, err := api.GetFragments(ctx, &snapshotpb.GetFragmentsRequest{Digests: [][]byte{digest[:]}})
		require.NoError(t, err)
		bodies, _, err := readFragments(t, stream)
		if target == f.own {
			require.NoError(t, err)
			require.Equal(t, digest, sha256.Sum256(bodies[digest]))
		} else {
			require.Equal(t, codes.NotFound, status.Code(err))
			require.Empty(t, bodies)
		}
	}
}

func checkScopedStoreAndKeys(t *testing.T, ctx context.Context, c *Client, f *listenerFixture, admission codes.Code) {
	t.Helper()
	store := snapshotpb.NewStoreInstallationsClient(c.ClientConn())
	keys := snapshotpb.NewPersonalKeysClient(c.ClientConn())
	for _, target := range []*gateway.Gateway{f.own, f.sibling} {
		expected := admission
		if expected == codes.OK && target != f.own {
			expected = codes.PermissionDenied
		}
		id := target.ID.String()
		_, err := store.Upsert(ctx, &snapshotpb.UpsertInstallationRequest{Installation: protoInstall(t, target.ID, "alice", "catalog")})
		require.Equal(t, expected, status.Code(err))
		row, err := store.Find(ctx, &snapshotpb.FindInstallationRequest{GatewayId: id, PrincipalSub: "alice", CatalogCode: "catalog"})
		require.Equal(t, expected, status.Code(err))
		require.Equal(t, expected == codes.OK, row.GetFound())
		_, err = keys.Create(ctx, &snapshotpb.CreatePersonalKeyRequest{GatewayId: id, OwnerId: "alice"})
		require.Equal(t, expected, status.Code(err))
		_, err = keys.Get(ctx, &snapshotpb.PersonalKeyRequest{GatewayId: id, OwnerId: "alice"})
		require.Equal(t, expected, status.Code(err))
	}
}

func startColdWorker(t *testing.T, client *Client) *configsync.MemoryStore[*readmodel.Snapshot] {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	crypto, err := configsync.NewAESGCMCrypto(key)
	require.NoError(t, err)
	codec := infrasnapshot.NewCodec()
	lkg := configsync.NewLKGStore(crypto, codec, filepath.Join(t.TempDir(), "snapshot.lkg"))
	cached, err := lkg.Load()
	require.NoError(t, err)
	require.Nil(t, cached)
	store := configsync.NewMemoryStore[*readmodel.Snapshot]()
	worker := configsync.NewWorker(client, store, client, lkg, codec, discardLogger(), configsync.WorkerConfig{
		PollInterval: time.Hour, MinBackoff: 10 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	t.Cleanup(func() { cancel(); require.ErrorIs(t, <-done, context.Canceled) })
	return store
}

func TestPublicAndPrivateWorkersReconnectAndApplyTheNextChange(t *testing.T) {
	t.Parallel()
	f := newListenerFixture(t)
	manifests := f.publish(t, "first")
	srv, hub, stop := f.start(t, config.ConfigSyncPublicObserve)
	f.cfg.GRPCListenAddr = srv.lis.Addr().String()
	f.cfg.GRPCPublicListenAddr = srv.public.lis.Addr().String()
	token := instanceTestToken(t, f.own.ID.String(), "active", "trustgate")
	private := startColdWorker(t, f.client(t, f.cfg.GRPCListenAddr, f.cfg.Token))
	public := startColdWorker(t, f.client(t, f.cfg.GRPCPublicListenAddr, token))
	waitForApplied := func(manifests map[string]configsyncport.Manifest) {
		t.Helper()
		require.Eventually(t, func() bool {
			return private.Version() == manifests[""].Version && public.Version() == manifests[f.own.ID.String()].Version
		}, 10*time.Second, 10*time.Millisecond)
		internal, ok := private.Load()
		require.True(t, ok)
		require.Len(t, internal.Snapshot.Data().Gateways, 2)
		hybrid, ok := public.Load()
		require.True(t, ok)
		gateways := hybrid.Snapshot.Data().Gateways
		require.Len(t, gateways, 1)
		require.Equal(t, f.own.ID, gateways[0].ID)
	}
	waitForApplied(manifests)
	require.Eventually(t, func() bool { return hub.ConnectionCount() == 2 }, 5*time.Second, 10*time.Millisecond)
	stop()
	_, newHub, _ := f.start(t, config.ConfigSyncPublicEnforce)
	require.Eventually(t, func() bool { return newHub.ConnectionCount() == 2 }, 10*time.Second, 10*time.Millisecond)
	next := f.publish(t, "second")
	newHub.BroadcastScope("", next[""].Version)
	newHub.BroadcastScope(f.own.ID.String(), next[f.own.ID.String()].Version)
	waitForApplied(next)
}
