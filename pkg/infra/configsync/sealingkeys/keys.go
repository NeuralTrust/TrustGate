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

// Package sealingkeys keeps the keys a data plane uses to open the credentials
// the control plane seals in config-sync snapshots.
package sealingkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	sealedOpenFailuresMetric = "trustgate.configsync.sealed_open_failures"
	sealingKeysSuffix        = ".keys"
	sealingKeysTempPattern   = ".keys-*.tmp"
)

// ErrCorrupt reports a persisted sealing key file that cannot be
// decrypted or decoded. The plane starts without those keys and fetches them
// again from the control plane.
var ErrCorrupt = errors.New("configsync: corrupt sealing key file")

// Keys holds the keys that open the credentials the control plane
// seals in snapshots, and persists them next to the last-known-good snapshot,
// encrypted like it, so a restart without the control plane can still open
// the snapshot it restores. It is safe for concurrent use.
type Keys struct {
	set    *crypto.SealingKeySet
	crypto configsync.Crypto
	path   string
	mu     sync.Mutex

	failuresOnce sync.Once
	failures     metric.Int64Counter
}

// New returns an empty key set persisted at lkgPath + ".keys". An empty
// lkgPath keeps the keys in memory only.
func New(c configsync.Crypto, lkgPath string) (*Keys, error) {
	set, err := crypto.NewSealingKeySet()
	if err != nil {
		return nil, fmt.Errorf("configsync: new sealing key set: %w", err)
	}
	k := &Keys{set: set, crypto: c}
	if lkgPath != "" {
		k.path = filepath.Clean(lkgPath) + sealingKeysSuffix
	}
	return k, nil
}

type persistedSealingKey struct {
	KID       string `json:"kid"`
	Key       []byte `json:"key"`
	Root      bool   `json:"root,omitempty"`
	GatewayID string `json:"gateway_id,omitempty"`
}

// Load reads the persisted keys. A missing file is not an error; a file that
// cannot be read back returns ErrCorrupt and leaves the set empty.
func (k *Keys) Load() error {
	if k.path == "" || k.crypto == nil {
		return nil
	}
	ciphertext, err := os.ReadFile(k.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("configsync: read sealing keys: %w", err)
	}
	raw, err := k.crypto.Decrypt(ciphertext)
	if err != nil {
		return errors.Join(ErrCorrupt, fmt.Errorf("configsync: decrypt sealing keys: %w", err))
	}
	var stored []persistedSealingKey
	if err := json.Unmarshal(raw, &stored); err != nil {
		return errors.Join(ErrCorrupt, fmt.Errorf("configsync: decode sealing keys: %w", err))
	}
	keys := make([]crypto.SealingKey, 0, len(stored))
	for _, s := range stored {
		keys = append(keys, crypto.SealingKey{KID: s.KID, Key: s.Key, Root: s.Root, GatewayID: s.GatewayID})
	}
	if err := k.set.Add(keys...); err != nil {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// Open returns the plaintext of a sealed value of gatewayID and any other
// value unchanged.
func (k *Keys) Open(gatewayID, value string) (string, error) {
	plain, err := k.set.Open(gatewayID, value)
	if err != nil {
		k.countOpenFailure(err)
	}
	return plain, err
}

func (k *Keys) countOpenFailure(err error) {
	k.failuresOnce.Do(func() {
		if k.failures != nil {
			return
		}
		if counter, cerr := otel.Meter("trustgate/configsync").Int64Counter(sealedOpenFailuresMetric,
			metric.WithDescription("Sealed snapshot credentials a data plane could not open, by reason")); cerr == nil {
			k.failures = counter
		}
	})
	if k.failures != nil {
		k.failures.Add(context.Background(), 1, metric.WithAttributes(attribute.String("reason", openFailureReason(err))))
	}
}

func openFailureReason(err error) string {
	switch {
	case errors.Is(err, crypto.ErrUnknownSealingKey):
		return "unknown_kid"
	case errors.Is(err, crypto.ErrSealedOpen):
		return "wrong_gateway"
	default:
		return "corrupt"
	}
}

// Missing returns the key ids in kids that no held key covers.
func (k *Keys) Missing(kids []string) []string {
	var out []string
	for _, kid := range kids {
		if !k.set.HasKID(kid) {
			out = append(out, kid)
		}
	}
	return out
}

// Add merges keys and persists the whole set. The keys are usable even when
// persisting fails; the error only means a restart would have to fetch them
// again.
func (k *Keys) Add(keys ...crypto.SealingKey) error {
	if len(keys) == 0 {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.set.Add(keys...); err != nil {
		return err
	}
	return k.persist()
}

func (k *Keys) persist() error {
	if k.path == "" || k.crypto == nil {
		return nil
	}
	held := k.set.Keys()
	stored := make([]persistedSealingKey, 0, len(held))
	for _, s := range held {
		stored = append(stored, persistedSealingKey{KID: s.KID, Key: s.Key, Root: s.Root, GatewayID: s.GatewayID})
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("configsync: encode sealing keys: %w", err)
	}
	ciphertext, err := k.crypto.Encrypt(raw)
	if err != nil {
		return fmt.Errorf("configsync: encrypt sealing keys: %w", err)
	}
	return writeFileAtomic(k.path, sealingKeysTempPattern, ciphertext)
}

func writeFileAtomic(path, tempPattern string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("configsync: create key dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return fmt.Errorf("configsync: create temp key file: %w", err)
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("configsync: write temp key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("configsync: sync temp key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("configsync: close temp key file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("configsync: rename key file: %w", err)
	}
	renamed = true
	return nil
}
