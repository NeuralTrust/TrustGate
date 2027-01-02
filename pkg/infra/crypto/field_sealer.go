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

package crypto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// SealedPrefix starts every value FieldSealer produces. The full form is
// "enc:v1:<key id>:<base64 nonce||ciphertext>".
const SealedPrefix = "enc:v1:"

// RegistrySecretsPurpose is the key purpose for credentials stored inside
// registry and auth configuration columns.
const RegistrySecretsPurpose = "registry-secrets/v1"

var (
	// ErrSealedValue reports a stored value that carries the sealed prefix but
	// cannot be opened: malformed, sealed under another key, or tampered with.
	ErrSealedValue = errors.New("crypto: sealed value cannot be opened")
	// ErrNoFieldSealer reports a sealed value read where no sealer is
	// configured.
	ErrNoFieldSealer = errors.New("crypto: stored value is encrypted but no field sealer is configured")
	// ErrEncryptedWritesOff reports an operation that needs encrypted writes
	// while they are turned off.
	ErrEncryptedWritesOff = errors.New("crypto: encrypted writes are not enabled")
)

// FieldAAD is the additional authenticated data that binds a sealed value to
// its field path and to the row it is stored in.
func FieldAAD(field, rowID string) string { return field + "|" + rowID }

// FieldSealer encrypts single string fields of a JSON document so they can be
// stored in place. The caller's additional authenticated data names where the
// value lives (field and row), so a value copied anywhere else fails to open.
type FieldSealer struct {
	aead    *PurposeAEAD
	byKeyID map[string]*PurposeAEAD
}

// NewFieldSealer derives the sealer's writing key from secret under purpose.
// Values sealed under any of readSecrets still open, so a secret can be
// replaced without losing them.
func NewFieldSealer(secret, purpose string, readSecrets ...string) (*FieldSealer, error) {
	aead, err := NewPurposeAEAD(secret, purpose)
	if err != nil {
		return nil, err
	}
	byKeyID := map[string]*PurposeAEAD{aead.KeyID(): aead}
	for _, s := range readSecrets {
		read, err := NewPurposeAEAD(s, purpose)
		if err != nil {
			return nil, err
		}
		byKeyID[read.KeyID()] = read
	}
	return &FieldSealer{aead: aead, byKeyID: byKeyID}, nil
}

// KeyID identifies the key the sealer writes with.
func (s *FieldSealer) KeyID() string { return s.aead.KeyID() }

// IsSealed reports whether v has the sealed form.
func IsSealed(v string) bool { return strings.HasPrefix(v, SealedPrefix) }

// SealedKeyID returns the key id a sealed value names, or "" when v is not in
// the sealed form. It reads only the header, never the ciphertext.
func SealedKeyID(v string) string {
	if !IsSealed(v) {
		return ""
	}
	kid, _, _ := strings.Cut(strings.TrimPrefix(v, SealedPrefix), ":")
	return kid
}

// Seal encrypts plain bound to aad. An empty value stays empty so "unset"
// keeps its meaning.
func (s *FieldSealer) Seal(aad, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	sealed, err := s.aead.Seal([]byte(plain), []byte(aad))
	if err != nil {
		return "", err
	}
	return SealedPrefix + s.aead.KeyID() + ":" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open returns the plaintext of a value Seal produced for aad. A value without
// the sealed prefix is returned unchanged, so rows written before sealing was
// introduced still read.
func (s *FieldSealer) Open(aad, stored string) (string, error) {
	if !IsSealed(stored) {
		return stored, nil
	}
	kid, encoded, ok := strings.Cut(strings.TrimPrefix(stored, SealedPrefix), ":")
	if !ok {
		return "", fmt.Errorf("%w: malformed", ErrSealedValue)
	}
	aead, ok := s.byKeyID[kid]
	if !ok {
		return "", fmt.Errorf("%w: sealed under key %q, current key is %q", ErrSealedValue, kid, s.aead.KeyID())
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("%w: decode: %w", ErrSealedValue, err)
	}
	plain, err := aead.Open(raw, []byte(aad))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSealedValue, err)
	}
	return string(plain), nil
}

// OpenField is Open on a sealer that may be nil. A value without the sealed
// prefix is returned unchanged; a sealed value needs a sealer and fails with
// ErrNoFieldSealer without one.
func (s *FieldSealer) OpenField(aad, stored string) (string, error) {
	if !IsSealed(stored) {
		return stored, nil
	}
	if s == nil {
		return "", ErrNoFieldSealer
	}
	return s.Open(aad, stored)
}

// CanOpen reports whether stored reads back for aad. A value without the
// sealed prefix always does; a sealed one only under a key this sealer
// holds, for this aad.
func (s *FieldSealer) CanOpen(aad, stored string) bool {
	_, err := s.OpenField(aad, stored)
	return err == nil
}

// Reseal returns stored under the writing key, and whether that changed it. A
// value already under that key, or not sealed at all, is returned as it is;
// one no key opens is an error.
func (s *FieldSealer) Reseal(aad, stored string) (string, bool, error) {
	if !IsSealed(stored) || SealedKeyID(stored) == s.KeyID() {
		return stored, false, nil
	}
	plain, err := s.Open(aad, stored)
	if err != nil {
		return "", false, err
	}
	moved, err := s.Seal(aad, plain)
	if err != nil {
		return "", false, err
	}
	return moved, true, nil
}
