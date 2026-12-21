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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsync/sealingkeys"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type sealingServer struct {
	snapshotpb.UnimplementedConfigSyncServer
	scope string

	mu             sync.Mutex
	raw            []byte
	version        string
	acceptedSealed []bool
	keyCalls       atomic.Int32
	keyFailures    atomic.Int32
	keyring        *crypto.SealingKeyring
}

func (s *sealingServer) setKeyring(k *crypto.SealingKeyring) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyring = k
}

func (s *sealingServer) serve(raw []byte, version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raw, s.version = raw, version
}

func (s *sealingServer) GetSnapshot(req *snapshotpb.GetSnapshotRequest, stream snapshotpb.ConfigSync_GetSnapshotServer) error {
	s.mu.Lock()
	raw, version := s.raw, s.version
	s.acceptedSealed = append(s.acceptedSealed, req.GetAcceptsSealedCredentials())
	s.mu.Unlock()
	if err := stream.Send(&snapshotpb.SnapshotChunk{Payload: &snapshotpb.SnapshotChunk_Header{Header: &snapshotpb.SnapshotHeader{Version: version, TotalBytes: int64(len(raw))}}}); err != nil {
		return err
	}
	return stream.Send(&snapshotpb.SnapshotChunk{Payload: &snapshotpb.SnapshotChunk_Data{Data: raw}})
}

func (s *sealingServer) GetSealingKeys(context.Context, *snapshotpb.GetSealingKeysRequest) (*snapshotpb.SealingKeys, error) {
	s.keyCalls.Add(1)
	if s.keyFailures.Add(-1) >= 0 {
		return nil, status.Error(codes.Unavailable, "control plane restarting")
	}
	resp := &snapshotpb.SealingKeys{}
	s.mu.Lock()
	keyring := s.keyring
	s.mu.Unlock()
	if keyring == nil {
		return resp, nil
	}
	keys := keyring.RootKeys()
	if s.scope != "" {
		var err error
		if keys, err = keyring.GatewayKeys(s.scope); err != nil {
			return nil, err
		}
	}
	for _, k := range keys {
		resp.Keys = append(resp.Keys, &snapshotpb.SealingKey{Kid: k.KID, Key: k.Key, Root: k.Root, GatewayId: k.GatewayID, OwnPlane: k.OwnPlane})
	}
	return resp, nil
}

func (s *sealingServer) accepted() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.acceptedSealed...)
}

func sealingTestKeyring(t *testing.T, id string) *crypto.SealingKeyring {
	t.Helper()
	k, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: id, Material: bytes.Repeat([]byte{id[0]}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealedBlob(t *testing.T, k *crypto.SealingKeyring, gatewayID string) []byte {
	t.Helper()
	sealed, err := k.Seal(gatewayID, true, "upstream-secret")
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"api_key":"` + sealed + `"}`)
}

func TestClientFetchesSealingKeysForUnknownKIDs(t *testing.T) {
	t.Parallel()
	cp := sealingTestKeyring(t, "k1")
	srv := &sealingServer{keyring: cp, scope: "gw-a"}
	srv.serve(sealedBlob(t, cp, "gw-a"), "v1")
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	keys := newTestSealingKeys(t, nil, "")
	client.SetSealingKeys(keys)

	for range 2 {
		if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := srv.keyCalls.Load(); got != 1 {
		t.Fatalf("GetSealingKeys called %d times, want 1", got)
	}
	if missing := keys.Missing([]string{"k1"}); len(missing) != 0 {
		t.Fatalf("keys still missing after the fetch: %v", missing)
	}
	for i, accepted := range srv.accepted() {
		if !accepted {
			t.Fatalf("pull %d did not announce accepts_sealed_credentials", i)
		}
	}
}

func TestClientAsksAgainWhileAKeyIsStillMissing(t *testing.T) {
	t.Parallel()
	cp := sealingTestKeyring(t, "k1")
	srv := &sealingServer{scope: "gw-a"}
	srv.serve(sealedBlob(t, cp, "gw-a"), "v1")
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	client.SetSealingKeys(newTestSealingKeys(t, nil, ""))

	for range 2 {
		if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := srv.keyCalls.Load(); got != 2 {
		t.Fatalf("GetSealingKeys called %d times while the replica lacks the key, want 2", got)
	}
	srv.setKeyring(cp)
	for range 2 {
		if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := srv.keyCalls.Load(); got != 3 {
		t.Fatalf("GetSealingKeys called %d times, want 3: once more, then none once the key is held", got)
	}
}

func TestClientRecoverDecodeReplacesKeysThatDoNotOpen(t *testing.T) {
	t.Parallel()
	stale := sealingTestKeyring(t, "k1")
	staleKeys, err := stale.GatewayKeys("gw-a")
	if err != nil {
		t.Fatal(err)
	}
	cp, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: "k1", Material: bytes.Repeat([]byte{9}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &sealingServer{scope: "gw-a", keyring: cp}
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	keys := newTestSealingKeys(t, nil, "")
	if err := keys.Replace(staleKeys...); err != nil {
		t.Fatal(err)
	}
	client.SetSealingKeys(keys)

	sealed, err := cp.Seal("gw-a", true, "upstream-secret")
	if err != nil {
		t.Fatal(err)
	}
	_, openErr := keys.Open("gw-a", sealed)
	if !errors.Is(openErr, crypto.ErrSealedOpen) {
		t.Fatalf("stale keys: err = %v, want ErrSealedOpen", openErr)
	}
	if client.RecoverDecode(context.Background(), errors.New("unrelated")) {
		t.Fatal("RecoverDecode acted on an error that is not about sealing keys")
	}
	if srv.keyCalls.Load() != 0 {
		t.Fatal("RecoverDecode fetched keys for an unrelated error")
	}
	if !client.RecoverDecode(context.Background(), fmt.Errorf("decode: %w", openErr)) {
		t.Fatal("RecoverDecode did not refresh the keys")
	}
	if plain, err := keys.Open("gw-a", sealed); err != nil || plain != "upstream-secret" {
		t.Fatalf("Open after RecoverDecode = %q, %v", plain, err)
	}
}

func TestClientCountsAPersistFailureApartFromAFetchError(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		_ = provider.Shutdown(context.Background())
	})
	dir := filepath.Join(t.TempDir(), "readonly")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	lkgCrypto, err := configsync.NewAESGCMCrypto(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cp := sealingTestKeyring(t, "k1")
	srv := &sealingServer{keyring: cp, scope: "gw-a"}
	srv.serve(sealedBlob(t, cp, "gw-a"), "v1")
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	keys := newTestSealingKeys(t, lkgCrypto, filepath.Join(dir, "snapshot.lkg"))
	client.SetSealingKeys(keys)

	if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if missing := keys.Missing([]string{"k1"}); len(missing) != 0 {
		t.Fatalf("keys not in use after a persist failure: %v", missing)
	}
	if got := counterSums(t, reader, sealingKeysFetchedMetric, "outcome"); got["persist_error"] != 1 || got["error"] != 0 {
		t.Fatalf("fetch outcomes = %v, want persist_error and no error", got)
	}
}

func TestClientIgnoresANilKeyStore(t *testing.T) {
	t.Parallel()
	srv := &sealingServer{}
	srv.serve([]byte(`{}`), "v1")
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	var keys *sealingkeys.Keys
	client.SetSealingKeys(keys)
	if client.acceptsSealed() {
		t.Fatal("a nil key store announced accepts_sealed_credentials")
	}
}

func TestClientRetriesSealingKeysAfterAFailedFetch(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		_ = provider.Shutdown(context.Background())
	})
	cp := sealingTestKeyring(t, "k1")
	srv := &sealingServer{keyring: cp, scope: "gw-a"}
	srv.keyFailures.Store(1)
	srv.serve(sealedBlob(t, cp, "gw-a"), "v1")
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	keys := newTestSealingKeys(t, nil, "")
	client.SetSealingKeys(keys)

	for range 3 {
		if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := srv.keyCalls.Load(); got != 2 {
		t.Fatalf("GetSealingKeys called %d times, want 2 (one failed, one retry)", got)
	}
	if missing := keys.Missing([]string{"k1"}); len(missing) != 0 {
		t.Fatalf("keys still missing after the retry: %v", missing)
	}
	if got := counterSums(t, reader, sealingKeysFetchedMetric, "outcome"); got["error"] != 1 || got["ok"] != 1 || len(got) != 2 {
		t.Fatalf("fetch outcomes = %v, want one error and one ok", got)
	}
}

func TestClientDoesNotAskForKeysWithoutSealedValues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		withKeys   bool
		wantAccept bool
	}{
		{name: "plane that opens sealed credentials", withKeys: true, wantAccept: true},
		{name: "plane that predates sealing", withKeys: false, wantAccept: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := &sealingServer{}
			srv.serve([]byte(`{"api_key":"plain"}`), "v1")
			lis, _ := newBufServer(t, srv)
			client := dialClient(t, lis, "dp-1")
			if tt.withKeys {
				client.SetSealingKeys(newTestSealingKeys(t, nil, ""))
			}
			if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
				t.Fatal(err)
			}
			if got := srv.keyCalls.Load(); got != 0 {
				t.Fatalf("GetSealingKeys called %d times, want 0", got)
			}
			if got := srv.accepted(); len(got) != 1 || got[0] != tt.wantAccept {
				t.Fatalf("accepts_sealed_credentials = %v, want %v", got, tt.wantAccept)
			}
		})
	}
}

func TestOldAndNewDataPlanesAgainstASealingControlPlane(t *testing.T) {
	t.Parallel()
	cp := sealingTestKeyring(t, "k1")
	sealed := sealedBlob(t, cp, "gw-a")
	src := &fakeSource{}
	src.set(sealed, "v-sealed")
	unsealer := &fakeUnsealer{}
	lis, _ := newBufServer(t, NewService(NewHub(discardLogger(), nil), src, discardLogger(), nil,
		WithSealing(cp, unsealer)))

	old := dialClient(t, lis, "dp-old")
	raw, _, _, err := old.Fetch(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("clear:")) {
		t.Fatalf("a data plane without the capability got %q, want the unsealed copy", raw)
	}

	keys := newTestSealingKeys(t, nil, "")
	current := dialClient(t, lis, "dp-new")
	current.SetSealingKeys(keys)
	raw, version, _, err := current.Fetch(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, sealed) || version != "v-sealed" {
		t.Fatalf("a data plane that opens sealed credentials got %q (%s), want the sealed snapshot", raw, version)
	}
	if missing := keys.Missing(crypto.SnapshotSealedKIDs(raw)); len(missing) != 0 {
		t.Fatalf("keys missing after the pull: %v", missing)
	}
}

func newTestSealingKeys(t *testing.T, c configsync.Crypto, lkgPath string) *sealingkeys.Keys {
	t.Helper()
	k, err := sealingkeys.LoadKeys(c, lkgPath, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	return k
}
