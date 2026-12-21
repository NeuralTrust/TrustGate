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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeUnsealer struct {
	calls atomic.Int32
	err   error
}

func (f *fakeUnsealer) Unseal(raw []byte) ([]byte, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return append([]byte("clear:"), raw...), nil
}

type pulled struct {
	version     string
	notModified bool
	raw         []byte
}

func pullSnapshot(t *testing.T, client snapshotpb.ConfigSyncClient, req *snapshotpb.GetSnapshotRequest) (pulled, error) {
	t.Helper()
	stream, err := client.GetSnapshot(context.Background(), req)
	if err != nil {
		return pulled{}, err
	}
	first, err := stream.Recv()
	if err != nil {
		return pulled{}, err
	}
	out := pulled{version: first.GetHeader().GetVersion(), notModified: first.GetHeader().GetNotModified()}
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return pulled{}, err
		}
		out.raw = append(out.raw, chunk.GetData()...)
	}
}

func TestService_SealedSnapshotIsServedOnlyToDataPlanesThatOpenIt(t *testing.T) {
	src := &fakeSource{}
	src.raw, src.splitAt, src.version, src.ok = []byte("sealed-tenant|catalog"), []int{13}, "v1-sealed", true
	unsealer := &fakeUnsealer{}
	lis, _ := newBufServer(t, NewService(NewHub(discardLogger(), nil), src, discardLogger(), nil, WithClearVariants(unsealer)))
	client := dialRaw(t, lis)

	capable, err := pullSnapshot(t, client, &snapshotpb.GetSnapshotRequest{AcceptsSealedCredentials: true})
	require.NoError(t, err)
	require.Equal(t, "v1-sealed", capable.version)
	require.Equal(t, "sealed-tenant|catalog", string(capable.raw))

	legacy, err := pullSnapshot(t, client, &snapshotpb.GetSnapshotRequest{})
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("clear:sealed-tenant|catalog"))
	require.Equal(t, hex.EncodeToString(sum[:]), legacy.version)
	require.Equal(t, "clear:sealed-tenant|catalog", string(legacy.raw))

	again, err := pullSnapshot(t, client, &snapshotpb.GetSnapshotRequest{AppliedVersion: legacy.version})
	require.NoError(t, err)
	require.True(t, again.notModified, "the version a legacy plane applied must answer not_modified")
	require.Equal(t, legacy.version, again.version)
	require.Equal(t, int32(1), unsealer.calls.Load(), "the unsealed copy is built once per published version")

	stale, err := pullSnapshot(t, client, &snapshotpb.GetSnapshotRequest{AppliedVersion: "v1-sealed"})
	require.NoError(t, err)
	require.False(t, stale.notModified, "a legacy plane is compared against the unsealed version")

	src.mu.Lock()
	src.raw, src.splitAt, src.version = []byte("sealed-v2"), nil, "v2-sealed"
	src.mu.Unlock()
	next, err := pullSnapshot(t, client, &snapshotpb.GetSnapshotRequest{AppliedVersion: legacy.version})
	require.NoError(t, err)
	require.Equal(t, "clear:sealed-v2", string(next.raw))
	require.Equal(t, int32(2), unsealer.calls.Load())
}

func TestService_WithoutSealingEveryDataPlaneGetsTheSnapshotAsCompiled(t *testing.T) {
	src := &fakeSource{}
	src.set([]byte("blob"), "v1")
	lis, _ := newBufServer(t, NewService(NewHub(discardLogger(), nil), src, discardLogger(), nil))
	got, err := pullSnapshot(t, dialRaw(t, lis), &snapshotpb.GetSnapshotRequest{})
	require.NoError(t, err)
	require.Equal(t, "v1", got.version)
	require.Equal(t, "blob", string(got.raw))
}

func TestService_UnsealFailureIsUnavailable(t *testing.T) {
	src := &fakeSource{}
	src.set([]byte("blob"), "v1")
	lis, _ := newBufServer(t, NewService(NewHub(discardLogger(), nil), src, discardLogger(), nil, WithClearVariants(&fakeUnsealer{err: errors.New("no key")})))
	_, err := pullSnapshot(t, dialRaw(t, lis), &snapshotpb.GetSnapshotRequest{})
	require.Equal(t, codes.Unavailable, status.Code(err))
}

func TestService_LayeredPullNeedsTheSealedCapabilityWhileSealing(t *testing.T) {
	src := newFakeLayeredSource("m1:sealed", []byte("a"))
	hub := NewHub(discardLogger(), nil)
	lis, _ := newBufServer(t, NewService(hub, src, discardLogger(), nil, WithClearVariants(&fakeUnsealer{})))
	client := dialRaw(t, lis)

	_, err := client.GetManifest(context.Background(), &snapshotpb.GetManifestRequest{})
	require.Equal(t, codes.Unimplemented, status.Code(err), "a plane that cannot open sealed credentials falls back to GetSnapshot")
	m, err := client.GetManifest(context.Background(), &snapshotpb.GetManifestRequest{AcceptsSealedCredentials: true})
	require.NoError(t, err)
	require.Equal(t, "m1:sealed", m.GetVersion())

	legacy := openHelloSync(t, client, &snapshotpb.Hello{InstanceId: "old-dp", AcceptsLayered: true})
	capable := openHelloSync(t, client, &snapshotpb.Hello{InstanceId: "new-dp", AcceptsLayered: true, AcceptsSealedCredentials: true})
	if n := nextNotice(t, legacy); n.GetLayered() || n.GetVersion() != "v1-blob" {
		t.Fatalf("a layered plane without the sealed capability got %v, want the single-blob version", n)
	}
	if n := nextNotice(t, capable); !n.GetLayered() || n.GetVersion() != "m1:sealed" {
		t.Fatalf("a capable layered plane got %v, want the manifest version", n)
	}
}

func TestService_ServesSealed(t *testing.T) {
	t.Parallel()
	sealing := NewService(NewHub(discardLogger(), nil), nil, discardLogger(), nil, WithClearVariants(&fakeUnsealer{}))
	plain := NewService(NewHub(discardLogger(), nil), nil, discardLogger(), nil)
	gateway := WithIdentity(WithScope(t.Context(), "gw"), configsyncrevocation.Identity{Scope: "gw", InstanceScoped: true})
	legacyScope := WithIdentity(WithScope(t.Context(), "tenant"), configsyncrevocation.Identity{Scope: "tenant"})
	shared := WithScope(t.Context(), "")

	for _, tc := range []struct {
		name    string
		svc     *Service
		ctx     context.Context
		accepts bool
		want    bool
	}{
		{"sealing off", plain, legacyScope, false, true},
		{"shared token with the capability", sealing, shared, true, true},
		{"gateway token with the capability", sealing, gateway, true, true},
		{"no capability", sealing, gateway, false, false},
		{"legacy scope with the capability", sealing, legacyScope, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.svc.servesSealed(tc.ctx, tc.accepts))
		})
	}
}

func TestClearVariantsBuildEachScopeOnItsOwn(t *testing.T) {
	t.Parallel()
	unsealer := &fakeUnsealer{}
	c := &clearVariants{unsealer: unsealer, entries: map[string]*clearEntry{}}
	a, _, err := c.get("a", "v1", [][]byte{[]byte("A")})
	require.NoError(t, err)
	b, _, err := c.get("b", "v1", [][]byte{[]byte("B")})
	require.NoError(t, err)
	require.False(t, bytes.Equal(a, b))
	again, _, err := c.get("a", "v1", [][]byte{[]byte("A")})
	require.NoError(t, err)
	require.Equal(t, a, again)
	require.Equal(t, int32(2), unsealer.calls.Load())
}
