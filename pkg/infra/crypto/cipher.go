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
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// Cipher encrypts vault and registry credentials with AES-256-GCM. It writes
// under one key and reads under every key it was built with.
type Cipher struct {
	aeads []cipher.AEAD
}

const minSecretLen = 32

// NewCipher derives the writing key from secret. Values encrypted under any of
// readSecrets still decrypt, so a secret can be replaced without losing them.
func NewCipher(secret string, readSecrets ...string) (*Cipher, error) {
	c := &Cipher{}
	for _, s := range append([]string{secret}, readSecrets...) {
		aead, err := newCipherAEAD(s)
		if err != nil {
			return nil, err
		}
		c.aeads = append(c.aeads, aead)
	}
	return c, nil
}

func newCipherAEAD(secret string) (cipher.AEAD, error) {
	if secret == "" {
		return nil, errors.New("crypto: encryption secret is required (set SERVER_SECRET_KEY)")
	}
	if len(secret) < minSecretLen {
		return nil, fmt.Errorf("crypto: encryption secret must be at least %d bytes of random data (got %d)", minSecretLen, len(secret))
	}
	key := sha256.Sum256([]byte("trustgate-vault:" + secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	return aead, nil
}

func (c *Cipher) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	aead := c.aeads[0]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("crypto: nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (c *Cipher) Decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("crypto: decode: %w", err)
	}
	ns := c.aeads[0].NonceSize()
	if len(raw) < ns {
		return "", errors.New("crypto: ciphertext too short")
	}
	var openErr error
	for _, aead := range c.aeads {
		plain, err := aead.Open(nil, raw[:ns], raw[ns:], nil)
		if err == nil {
			return string(plain), nil
		}
		openErr = err
	}
	return "", fmt.Errorf("crypto: open: %w", openErr)
}

// Reencrypt returns encoded under the writing key, and whether that changed
// it. A value already under that key, or empty, is returned as it is; one no
// key opens is an error.
func (c *Cipher) Reencrypt(encoded string) (string, bool, error) {
	writer := &Cipher{aeads: c.aeads[:1]}
	if _, err := writer.Decrypt(encoded); err == nil {
		return encoded, false, nil
	}
	plain, err := c.Decrypt(encoded)
	if err != nil {
		return "", false, err
	}
	moved, err := c.Encrypt(plain)
	if err != nil {
		return "", false, err
	}
	return moved, true, nil
}
