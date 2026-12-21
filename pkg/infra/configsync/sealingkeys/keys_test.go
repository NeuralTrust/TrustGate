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

package sealingkeys

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func testSealingKeyring(t *testing.T, id string) *crypto.SealingKeyring {
	t.Helper()
	k, err := crypto.NewSealingKeyring(&crypto.SealingKEK{ID: id, Material: bytes.Repeat([]byte{id[0]}, 32)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testLKGCrypto(t *testing.T) configsync.Crypto {
	t.Helper()
	c, err := configsync.NewAESGCMCrypto(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSealingKeysPersistAndReload(t *testing.T) {
	t.Parallel()
	cp := testSealingKeyring(t, "k1")
	sealed, err := cp.Seal("gw-a", "secret-a")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := cp.KeysFor("gw-a")
	if err != nil {
		t.Fatal(err)
	}
	lkgPath := filepath.Join(t.TempDir(), "snapshot.lkg")
	c := testLKGCrypto(t)

	held := mustNew(t, c, lkgPath)
	if got := held.Missing([]string{"k1"}); len(got) != 1 {
		t.Fatalf("Missing = %v, want [k1]", got)
	}
	if err := held.Add(keys...); err != nil {
		t.Fatal(err)
	}
	if got := held.Missing([]string{"k1"}); len(got) != 0 {
		t.Fatalf("Missing after Add = %v, want none", got)
	}

	info, err := os.Stat(lkgPath + ".keys")
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("key file mode %o, want 600", mode)
	}
	onDisk, err := os.ReadFile(lkgPath + ".keys")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if bytes.Contains(onDisk, k.Key) {
			t.Fatal("key material is stored in clear")
		}
	}

	reloaded := mustNew(t, c, lkgPath)
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	plain, err := reloaded.Open("gw-a", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if plain != "secret-a" {
		t.Fatalf("Open = %q, want secret-a", plain)
	}
	sealedB, err := cp.Seal("gw-b", "secret-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.Open("gw-b", sealedB); !errors.Is(err, crypto.ErrUnknownSealingKey) {
		t.Fatalf("Open of another gateway's value: err = %v, want ErrUnknownSealingKey", err)
	}
}

func TestSealingKeysLoad(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		file    []byte
		wantErr error
	}{
		{name: "missing file is empty"},
		{name: "undecryptable file", file: []byte("not a ciphertext at all"), wantErr: ErrCorrupt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lkgPath := filepath.Join(t.TempDir(), "snapshot.lkg")
			if tt.file != nil {
				if err := os.WriteFile(lkgPath+".keys", tt.file, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			keys := mustNew(t, testLKGCrypto(t), lkgPath)
			err := keys.Load()
			if tt.wantErr == nil && err != nil {
				t.Fatalf("Load: %v", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("Load: err = %v, want %v", err, tt.wantErr)
			}
			if got := keys.Missing([]string{"k1"}); len(got) != 1 {
				t.Fatalf("Missing = %v, want the set empty", got)
			}
		})
	}
}

func TestSealingKeysWithoutPathStayInMemory(t *testing.T) {
	t.Parallel()
	cp := testSealingKeyring(t, "k1")
	keys, err := cp.KeysFor("")
	if err != nil {
		t.Fatal(err)
	}
	held := mustNew(t, testLKGCrypto(t), "")
	if err := held.Add(keys...); err != nil {
		t.Fatal(err)
	}
	if err := held.Load(); err != nil {
		t.Fatal(err)
	}
	sealed, err := cp.Seal("any-gateway", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := held.Open("any-gateway", sealed); err != nil || plain != "secret" {
		t.Fatalf("Open = %q, %v; want secret", plain, err)
	}
}

func TestSealingKeysCountOpenFailuresByReason(t *testing.T) {
	t.Parallel()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	counter, err := provider.Meter("configsync").Int64Counter(sealedOpenFailuresMetric)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := crypto.NewSealingKeyring(&crypto.SealingKEK{ID: "k1", Material: bytes.Repeat([]byte{1}, 32)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := crypto.NewSealingKeyring(&crypto.SealingKEK{ID: "k2", Material: bytes.Repeat([]byte{2}, 32)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := cp.KeysFor("")
	if err != nil {
		t.Fatal(err)
	}
	keys := mustNew(t, nil, "")
	keys.failures = counter
	if err := keys.Add(roots...); err != nil {
		t.Fatal(err)
	}
	ofB, err := cp.Seal("gw-b", "secret")
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := other.Seal("gw-a", "secret")
	if err != nil {
		t.Fatal(err)
	}
	tampered := ofB[:len(ofB)-2] + "AA"
	for _, value := range []string{unknown, tampered, "tgsealed1:k1:!!"} {
		if _, err := keys.Open("gw-b", value); err == nil {
			t.Fatalf("opening %q succeeded", value)
		}
	}
	if plain, err := keys.Open("gw-b", ofB); err != nil || plain != "secret" {
		t.Fatalf("Open = %q, %v", plain, err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || m.Name != sealedOpenFailuresMetric {
				continue
			}
			for _, dp := range sum.DataPoints {
				v, _ := dp.Attributes.Value(attribute.Key("reason"))
				got[v.AsString()] += dp.Value
			}
		}
	}
	want := map[string]int64{"unknown_kid": 1, "wrong_gateway": 1, "corrupt": 1}
	if len(got) != len(want) || got["unknown_kid"] != 1 || got["wrong_gateway"] != 1 || got["corrupt"] != 1 {
		t.Fatalf("open failures = %v, want %v", got, want)
	}
}

func mustNew(t *testing.T, c configsync.Crypto, lkgPath string) *Keys {
	t.Helper()
	k, err := New(c, lkgPath)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
