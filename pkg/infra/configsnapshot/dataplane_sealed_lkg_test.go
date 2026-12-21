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

package configsnapshot

import (
	"bytes"
	"errors"
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsync/sealingkeys"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
)

func TestDataPlaneRestoresSealedLKGWithPersistedKeys(t *testing.T) {
	t.Parallel()
	cp := testKeyring(t, "k1")
	gw, data := credentialedGateway(t, "a")
	sealed, err := sealingCodec(cp).Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	gatewayKeys, err := cp.KeysFor(gw.ID.String())
	if err != nil {
		t.Fatal(err)
	}

	lkgPath := filepath.Join(t.TempDir(), "snapshot.lkg")
	lkgCrypto, err := configsync.NewAESGCMCrypto(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dataPlane := func(keys *sealingkeys.Keys) *configsync.LKGStore[*readmodel.Snapshot] {
		codec := NewCodec(WithCredentialOpener(keys), WithPolicyCredentialPaths(policyPaths))
		return configsync.NewLKGStore(lkgCrypto, codec, lkgPath)
	}

	running := newDataPlaneKeys(t, lkgCrypto, lkgPath)
	if err := running.Add(gatewayKeys...); err != nil {
		t.Fatal(err)
	}
	snap, err := NewCodec(WithCredentialOpener(running), WithPolicyCredentialPaths(policyPaths)).Decode(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := dataPlane(running).Persist(&configsync.Versioned[*readmodel.Snapshot]{Version: "v1", Snapshot: snap, Raw: sealed}); err != nil {
		t.Fatal(err)
	}

	ciphertext, err := os.ReadFile(lkgPath)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := lkgCrypto.Decrypt(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(persisted, []byte(sealedSentinel)) {
		t.Fatal("the decrypted last-known-good snapshot holds a credential in clear")
	}

	restarted := newDataPlaneKeys(t, lkgCrypto, lkgPath)
	if err := restarted.Load(); err != nil {
		t.Fatal(err)
	}
	restored, err := dataPlane(restarted).Load()
	if err != nil {
		t.Fatal(err)
	}
	inMemory, err := NewCodec().Encode(restored.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(inMemory), sealedSentinel); got != 6 {
		t.Fatalf("restored snapshot holds %d credentials in clear, want 6", got)
	}

	if err := os.Remove(lkgPath + ".keys"); err != nil {
		t.Fatal(err)
	}
	keyless := newDataPlaneKeys(t, lkgCrypto, lkgPath)
	if err := keyless.Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := dataPlane(keyless).Load(); !errors.Is(err, ErrSealedCredentialUnavailable) {
		t.Fatalf("restore without keys: err = %v, want ErrSealedCredentialUnavailable", err)
	}
}

func newDataPlaneKeys(t *testing.T, c configsync.Crypto, lkgPath string) *sealingkeys.Keys {
	t.Helper()
	k, err := sealingkeys.New(c, lkgPath)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
