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
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsync/sealingkeys"
	"sync"
	"sync/atomic"
	"testing"

	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type sealingServer struct {
	snapshotpb.UnimplementedConfigSyncServer
	keyring *crypto.SealingKeyring
	scope   string

	mu             sync.Mutex
	raw            []byte
	version        string
	acceptedSealed []bool
	keyCalls       atomic.Int32
	keyFailures    atomic.Int32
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
	if s.keyring == nil {
		return resp, nil
	}
	keys, err := s.keyring.KeysFor(s.scope)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		resp.Keys = append(resp.Keys, &snapshotpb.SealingKey{Kid: k.KID, Key: k.Key, Root: k.Root, GatewayId: k.GatewayID})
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
	k, err := crypto.NewSealingKeyring(&crypto.SealingKEK{ID: id, Material: bytes.Repeat([]byte{id[0]}, 32)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealedBlob(t *testing.T, k *crypto.SealingKeyring, gatewayID string) []byte {
	t.Helper()
	sealed, err := k.Seal(gatewayID, "upstream-secret")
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

func TestClientFetchesSealingKeysAtMostOncePerVersion(t *testing.T) {
	t.Parallel()
	cp := sealingTestKeyring(t, "k1")
	srv := &sealingServer{}
	srv.serve(sealedBlob(t, cp, "gw-a"), "v1")
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	client.SetSealingKeys(newTestSealingKeys(t, nil, ""))

	for range 3 {
		if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := srv.keyCalls.Load(); got != 1 {
		t.Fatalf("GetSealingKeys called %d times for one version, want 1", got)
	}
	srv.serve(sealedBlob(t, cp, "gw-a"), "v2")
	if _, _, _, err := client.Fetch(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if got := srv.keyCalls.Load(); got != 2 {
		t.Fatalf("GetSealingKeys called %d times after a new version, want 2", got)
	}
}

func TestClientRetriesSealingKeysAfterAFailedFetch(t *testing.T) {
	t.Parallel()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	counter, err := provider.Meter("configsync").Int64Counter(sealingKeysFetchedMetric)
	if err != nil {
		t.Fatal(err)
	}
	cp := sealingTestKeyring(t, "k1")
	srv := &sealingServer{keyring: cp, scope: "gw-a"}
	srv.keyFailures.Store(1)
	srv.serve(sealedBlob(t, cp, "gw-a"), "v1")
	lis, _ := newBufServer(t, srv)
	client := dialClient(t, lis, "dp-1")
	client.sealingFetches = counter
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
		WithClearVariants(unsealer), WithSealing(cp)))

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
	k, err := sealingkeys.New(c, lkgPath)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
