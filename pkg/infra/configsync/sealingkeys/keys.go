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
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"go.opentelemetry.io/otel/attribute"

	"github.com/NeuralTrust/TrustGate/pkg/common/otelcount"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
)

const (
	sealedOpenFailuresMetric = "trustgate.configsync.sealed_open_failures"
	sealingKeysSuffix        = ".keys"
	sealingKeysTempPattern   = ".keys-*.tmp"
	maxKeysFileBytes         = 64 << 10
)

var (
	// ErrCorrupt reports a persisted sealing key file that cannot be
	// decrypted or decoded. The plane starts without those keys and fetches
	// them again from the control plane.
	ErrCorrupt = errors.New("configsync: corrupt sealing key file")
	// ErrNotPersisted reports keys that were taken but could not be written
	// to disk: they open snapshots now, and a restart without the control
	// plane cannot open the last-known-good snapshot.
	ErrNotPersisted = errors.New("configsync: sealing keys not persisted")
)

// Keys holds the keys that open the credentials the control plane
// seals in snapshots, and persists them next to the last-known-good snapshot,
// encrypted like it, so a restart without the control plane can still open
// the snapshot it restores. It is safe for concurrent use.
type Keys struct {
	set    *crypto.SealingKeySet
	crypto configsync.Crypto
	path   string
	mu     sync.Mutex
}

// LoadKeys returns the key set persisted at lkgPath + ".keys", or an empty
// one when there is none. A file that cannot be read back is logged and
// dropped: the keys are fetched again from the control plane. An empty
// lkgPath keeps the keys in memory only.
func LoadKeys(c configsync.Crypto, lkgPath string, logger *slog.Logger) (*Keys, error) {
	set, err := crypto.NewSealingKeySet()
	if err != nil {
		return nil, fmt.Errorf("configsync: new sealing key set: %w", err)
	}
	k := &Keys{set: set, crypto: c}
	if lkgPath != "" {
		k.path = filepath.Clean(lkgPath) + sealingKeysSuffix
	}
	if err := k.load(); err != nil {
		logger.Warn("config-sync: discarding persisted sealing keys",
			slog.String("component", "configsync"),
			slog.String("path", k.path),
			slog.String("error", err.Error()))
	}
	return k, nil
}

type persistedSealingKey struct {
	KID       string `json:"kid"`
	Key       []byte `json:"key"`
	Root      bool   `json:"root,omitempty"`
	OwnPlane  bool   `json:"own_plane,omitempty"`
	GatewayID string `json:"gateway_id,omitempty"`
}

func (k *Keys) load() error {
	if k.path == "" || k.crypto == nil {
		return nil
	}
	info, err := os.Stat(k.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("configsync: stat sealing keys: %w", err)
	}
	if info.Size() > maxKeysFileBytes {
		return fmt.Errorf("%w: %d bytes exceeds %d", ErrCorrupt, info.Size(), maxKeysFileBytes)
	}
	ciphertext, err := os.ReadFile(k.path)
	if err != nil {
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
		keys = append(keys, crypto.SealingKey{KID: s.KID, Key: s.Key, Root: s.Root, OwnPlane: s.OwnPlane, GatewayID: s.GatewayID})
	}
	if err := k.set.Replace(keys...); err != nil {
		return errors.Join(ErrCorrupt, err)
	}
	return nil
}

// Open returns the plaintext of a sealed value of gatewayID and any other
// value unchanged.
func (k *Keys) Open(gatewayID, value string) (string, error) {
	plain, err := k.set.Open(gatewayID, value)
	if err != nil {
		otelcount.Add(context.Background(), "trustgate/configsync", sealedOpenFailuresMetric,
			"Sealed snapshot credentials a data plane could not open, by reason", 1,
			attribute.String("reason", openFailureReason(err)))
	}
	return plain, err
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

// Replace makes keys the whole set, dropping the keys the control plane no
// longer hands out, and persists it. An invalid key leaves the set as it
// was. A write failure returns ErrNotPersisted with the keys already in use.
func (k *Keys) Replace(keys ...crypto.SealingKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.set.Replace(keys...); err != nil {
		return err
	}
	if err := k.persist(); err != nil {
		return errors.Join(ErrNotPersisted, err)
	}
	return nil
}

func (k *Keys) persist() error {
	if k.path == "" || k.crypto == nil {
		return nil
	}
	held := k.set.Keys()
	stored := make([]persistedSealingKey, 0, len(held))
	for _, s := range held {
		stored = append(stored, persistedSealingKey{KID: s.KID, Key: s.Key, Root: s.Root, OwnPlane: s.OwnPlane, GatewayID: s.GatewayID})
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("configsync: encode sealing keys: %w", err)
	}
	ciphertext, err := k.crypto.Encrypt(raw)
	if err != nil {
		return fmt.Errorf("configsync: encrypt sealing keys: %w", err)
	}
	return configsync.WriteFileAtomic(k.path, sealingKeysTempPattern, ciphertext)
}
