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

package config

import (
	"bytes"
	"encoding/base64"
	stderrors "errors"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/common/errors"
)

func sealingKey(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func TestConfigSyncSealingKeys_FromEnv(t *testing.T) {
	t.Setenv("CONFIG_SYNC_SEALING_KEY", " "+sealingKey(1)+" ")
	t.Setenv("CONFIG_SYNC_SEALING_KEY_ID", "2026-12")
	t.Setenv("CONFIG_SYNC_SEALING_KEY_PREVIOUS", sealingKey(2))
	t.Setenv("CONFIG_SYNC_SEALING_KEY_PREVIOUS_ID", "2026-11")
	current, previous, err := getConfigSyncConfig().SealingKeys()
	if err != nil {
		t.Fatalf("SealingKeys() error = %v", err)
	}
	if current == nil || current.ID != "2026-12" || !bytes.Equal(current.Material, bytes.Repeat([]byte{1}, 32)) {
		t.Fatalf("current = %+v", current)
	}
	if previous == nil || previous.ID != "2026-11" || !bytes.Equal(previous.Material, bytes.Repeat([]byte{2}, 32)) {
		t.Fatalf("previous = %+v", previous)
	}
}

func TestConfigSyncSealingKeys_Validate(t *testing.T) {
	cases := []struct {
		name         string
		cfg          ConfigSyncConfig
		wantErr      bool
		wantCurrent  bool
		wantPrevious bool
	}{
		{name: "unset means no sealing", cfg: ConfigSyncConfig{}},
		{name: "current only", cfg: ConfigSyncConfig{SealingKey: sealingKey(1), SealingKeyID: "k1"}, wantCurrent: true},
		{name: "current and previous", cfg: ConfigSyncConfig{SealingKey: sealingKey(1), SealingKeyID: "k2", SealingKeyPrevious: sealingKey(2), SealingKeyPreviousID: "k1"}, wantCurrent: true, wantPrevious: true},
		{name: "id without key", cfg: ConfigSyncConfig{SealingKeyID: "k1"}, wantErr: true},
		{name: "previous without current", cfg: ConfigSyncConfig{SealingKeyPrevious: sealingKey(2), SealingKeyPreviousID: "k1"}, wantErr: true},
		{name: "key without id", cfg: ConfigSyncConfig{SealingKey: sealingKey(1)}, wantErr: true},
		{name: "bad id", cfg: ConfigSyncConfig{SealingKey: sealingKey(1), SealingKeyID: "k:1"}, wantErr: true},
		{name: "not base64", cfg: ConfigSyncConfig{SealingKey: "!!!", SealingKeyID: "k1"}, wantErr: true},
		{name: "short key", cfg: ConfigSyncConfig{SealingKey: base64.StdEncoding.EncodeToString([]byte("short")), SealingKeyID: "k1"}, wantErr: true},
		{name: "previous without id", cfg: ConfigSyncConfig{SealingKey: sealingKey(1), SealingKeyID: "k2", SealingKeyPrevious: sealingKey(2)}, wantErr: true},
		{name: "previous id without key", cfg: ConfigSyncConfig{SealingKey: sealingKey(1), SealingKeyID: "k2", SealingKeyPreviousID: "k1"}, wantErr: true},
		{name: "short previous", cfg: ConfigSyncConfig{SealingKey: sealingKey(1), SealingKeyID: "k2", SealingKeyPrevious: "AAAA", SealingKeyPreviousID: "k1"}, wantErr: true},
		{name: "same ids", cfg: ConfigSyncConfig{SealingKey: sealingKey(1), SealingKeyID: "k1", SealingKeyPrevious: sealingKey(2), SealingKeyPreviousID: "k1"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			current, previous, err := tc.cfg.SealingKeys()
			if (err != nil) != tc.wantErr {
				t.Fatalf("SealingKeys() error = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil {
				if !stderrors.Is(err, errors.ErrInvalidConfig) {
					t.Fatalf("error %v is not ErrInvalidConfig", err)
				}
				return
			}
			if (current != nil) != tc.wantCurrent || (previous != nil) != tc.wantPrevious {
				t.Fatalf("current = %v, previous = %v", current, previous)
			}
		})
	}
}
