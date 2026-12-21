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
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// SnapshotSealPrefix starts every credential sealed for the config-sync
// snapshot. The full form is "tgsealed1:<kid>:<base64url nonce||ciphertext>".
const SnapshotSealPrefix = "tgsealed1:"

const (
	sealingKeyLen     = 32
	sealingNonceLen   = 12
	sealingRootInfo   = "trustgate/configsync/sealing-root/v1|"
	sealingGWInfo     = "trustgate/configsync/sealing-gateway/v1|"
	sealingEncInfo    = "trustgate/configsync/sealing-enc/v1"
	sealingSIVInfo    = "trustgate/configsync/sealing-siv/v1"
	sealingAADPrefix  = "tgsealed1|"
	sealingMinPayload = sealingNonceLen + 16
	sealingMinEncoded = (sealingMinPayload*8 + 5) / 6
)

var sealingKIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

var (
	// ErrUnknownSealingKey reports a sealed value whose key id, or whose
	// gateway under that key id, is not held.
	ErrUnknownSealingKey = errors.New("crypto: sealed snapshot value names an unknown key")
	// ErrMalformedSealedValue reports a value with the sealed prefix that does
	// not parse.
	ErrMalformedSealedValue = errors.New("crypto: malformed sealed snapshot value")
	// ErrSealedOpen reports a well-formed sealed value that fails
	// authentication: another gateway's key, or tampered bytes.
	ErrSealedOpen = errors.New("crypto: sealed snapshot value cannot be opened")
	// ErrInvalidSealingKey reports a key or key id that cannot be used.
	ErrInvalidSealingKey = errors.New("crypto: invalid sealing key")
)

// SealingKEK is a control-plane key-encryption key and its id.
type SealingKEK struct {
	ID       string
	Material []byte
}

// SealingKey is a key handed to a data plane. A root key opens the values of
// every gateway under its id; a gateway key opens only GatewayID's values.
type SealingKey struct {
	KID       string
	Key       []byte
	Root      bool
	GatewayID string
}

// SealingKeyring seals snapshot credentials on the control plane. Each value
// is sealed with the key of the gateway that owns it, derived from the current
// root; the previous root only opens values sealed before a rotation.
type SealingKeyring struct {
	current  string
	previous string
	roots    map[string][]byte
	cache    *gatewayCiphers
}

// NewSealingKeyring derives one root per KEK. previous may be nil.
func NewSealingKeyring(current, previous *SealingKEK) (*SealingKeyring, error) {
	if current == nil {
		return nil, fmt.Errorf("%w: a current key is required", ErrInvalidSealingKey)
	}
	k := &SealingKeyring{current: current.ID, roots: map[string][]byte{}, cache: newGatewayCiphers()}
	for _, kek := range []*SealingKEK{current, previous} {
		if kek == nil {
			continue
		}
		if err := validateSealingKey(kek.ID, kek.Material); err != nil {
			return nil, err
		}
		if _, dup := k.roots[kek.ID]; dup {
			return nil, fmt.Errorf("%w: current and previous key ids must differ", ErrInvalidSealingKey)
		}
		root, err := hkdf.Key(sha256.New, kek.Material, nil, sealingRootInfo+kek.ID, sealingKeyLen)
		if err != nil {
			return nil, fmt.Errorf("crypto: derive sealing root: %w", err)
		}
		k.roots[kek.ID] = root
	}
	if previous != nil {
		k.previous = previous.ID
	}
	return k, nil
}

// CurrentKID is the key id new values are sealed under.
func (k *SealingKeyring) CurrentKID() string { return k.current }

// Seal seals plaintext for gatewayID under the current key. Sealing is
// deterministic, so an unchanged value seals to the same bytes. An empty value
// stays empty.
func (k *SealingKeyring) Seal(gatewayID, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	c, err := k.cache.get(k.current, gatewayID, func() ([]byte, error) {
		return deriveGatewayKey(k.roots[k.current], gatewayID)
	})
	if err != nil {
		return "", err
	}
	return c.seal(k.current, plaintext), nil
}

// Open returns the plaintext of a value Seal produced for gatewayID under the
// current or previous key. A value without the sealed prefix is returned
// unchanged.
func (k *SealingKeyring) Open(gatewayID, value string) (string, error) {
	if !IsSnapshotSealed(value) {
		return value, nil
	}
	kid, payload, err := parseSnapshotSealed(value)
	if err != nil {
		return "", err
	}
	root, ok := k.roots[kid]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownSealingKey, kid)
	}
	c, err := k.cache.get(kid, gatewayID, func() ([]byte, error) { return deriveGatewayKey(root, gatewayID) })
	if err != nil {
		return "", err
	}
	return c.open(kid, payload)
}

// KeysFor returns the keys a data plane of scope may hold: the roots for the
// unscoped in-cluster plane, and only the gateway's own keys for a plane
// scoped to a gateway. The key-encryption keys never leave the keyring.
func (k *SealingKeyring) KeysFor(scope string) ([]SealingKey, error) {
	var out []SealingKey
	for _, kid := range []string{k.current, k.previous} {
		if kid == "" {
			continue
		}
		root := k.roots[kid]
		if scope == "" {
			out = append(out, SealingKey{KID: kid, Key: bytes.Clone(root), Root: true})
			continue
		}
		gw, err := deriveGatewayKey(root, scope)
		if err != nil {
			return nil, err
		}
		out = append(out, SealingKey{KID: kid, Key: gw, GatewayID: scope})
	}
	return out, nil
}

// SealingKeySet holds the keys a data plane received and opens the values
// they cover. It is safe for concurrent use.
type SealingKeySet struct {
	mu       sync.RWMutex
	roots    map[string][]byte
	gateways map[string]map[string][]byte
	cache    *gatewayCiphers
}

// NewSealingKeySet builds a set from received keys.
func NewSealingKeySet(keys ...SealingKey) (*SealingKeySet, error) {
	s := &SealingKeySet{roots: map[string][]byte{}, gateways: map[string]map[string][]byte{}, cache: newGatewayCiphers()}
	if err := s.Add(keys...); err != nil {
		return nil, err
	}
	return s, nil
}

// Add merges keys into the set. A key already held is replaced.
func (s *SealingKeySet) Add(keys ...SealingKey) error {
	for _, key := range keys {
		if err := validateSealingKey(key.KID, key.Key); err != nil {
			return err
		}
		if !key.Root && key.GatewayID == "" {
			return fmt.Errorf("%w: a gateway key needs its gateway id", ErrInvalidSealingKey)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		material := bytes.Clone(key.Key)
		if key.Root {
			s.roots[key.KID] = material
			continue
		}
		if s.gateways[key.KID] == nil {
			s.gateways[key.KID] = map[string][]byte{}
		}
		s.gateways[key.KID][key.GatewayID] = material
	}
	s.cache.reset()
	return nil
}

// HasKID reports whether the set holds any key under kid.
func (s *SealingKeySet) HasKID(kid string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, root := s.roots[kid]
	return root || len(s.gateways[kid]) > 0
}

// Keys returns a copy of every key held, sorted by key id and gateway.
func (s *SealingKeySet) Keys() []SealingKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []SealingKey
	for kid, root := range s.roots {
		out = append(out, SealingKey{KID: kid, Key: bytes.Clone(root), Root: true})
	}
	for kid, gws := range s.gateways {
		for gw, key := range gws {
			out = append(out, SealingKey{KID: kid, Key: bytes.Clone(key), GatewayID: gw})
		}
	}
	slices.SortFunc(out, func(a, b SealingKey) int {
		if c := strings.Compare(a.KID, b.KID); c != 0 {
			return c
		}
		return strings.Compare(a.GatewayID, b.GatewayID)
	})
	return out
}

// Open returns the plaintext of a sealed value of gatewayID. A value without
// the sealed prefix is returned unchanged.
func (s *SealingKeySet) Open(gatewayID, value string) (string, error) {
	if !IsSnapshotSealed(value) {
		return value, nil
	}
	kid, payload, err := parseSnapshotSealed(value)
	if err != nil {
		return "", err
	}
	c, err := s.cipher(kid, gatewayID)
	if err != nil {
		return "", err
	}
	return c.open(kid, payload)
}

// cipher reads the key and fills the cache under one read lock, so an Add that
// replaces the key and resets the cache cannot be followed by a cipher built
// from the replaced material.
func (s *SealingKeySet) cipher(kid, gatewayID string) (*gatewayCipher, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	root, hasRoot := s.roots[kid]
	gwKey, hasGW := s.gateways[kid][gatewayID]
	if !hasRoot && !hasGW {
		return nil, fmt.Errorf("%w: %q", ErrUnknownSealingKey, kid)
	}
	return s.cache.get(kid, gatewayID, func() ([]byte, error) {
		if hasGW {
			return bytes.Clone(gwKey), nil
		}
		return deriveGatewayKey(root, gatewayID)
	})
}

// IsSnapshotSealed reports whether value has the sealed snapshot form.
func IsSnapshotSealed(value string) bool { return strings.HasPrefix(value, SnapshotSealPrefix) }

// SnapshotSealedKIDs returns the distinct key ids named by sealed values in
// raw, sorted. It reads only the value headers, never the ciphertexts.
func SnapshotSealedKIDs(raw []byte) []string {
	prefix := []byte(SnapshotSealPrefix)
	seen := map[string]struct{}{}
	for rest := raw; ; {
		i := bytes.Index(rest, prefix)
		if i < 0 {
			break
		}
		rest = rest[i+len(prefix):]
		end := bytes.IndexByte(rest, ':')
		if end <= 0 {
			continue
		}
		kid := string(rest[:end])
		if sealingKIDPattern.MatchString(kid) && base64URLRun(rest[end+1:]) >= sealingMinEncoded {
			seen[kid] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for kid := range seen {
		out = append(out, kid)
	}
	slices.Sort(out)
	return out
}

func base64URLRun(b []byte) int {
	n := 0
	for _, c := range b {
		if !isBase64URLByte(c) {
			break
		}
		n++
	}
	return n
}

func isBase64URLByte(c byte) bool {
	switch {
	case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_':
		return true
	default:
		return false
	}
}

// ValidSealingKID reports whether kid is a usable key id.
func ValidSealingKID(kid string) bool { return sealingKIDPattern.MatchString(kid) }

func validateSealingKey(kid string, material []byte) error {
	if !sealingKIDPattern.MatchString(kid) {
		return fmt.Errorf("%w: key id must match [A-Za-z0-9._-]{1,64}", ErrInvalidSealingKey)
	}
	if len(material) != sealingKeyLen {
		return fmt.Errorf("%w: key material must be exactly %d bytes", ErrInvalidSealingKey, sealingKeyLen)
	}
	return nil
}

func deriveGatewayKey(root []byte, gatewayID string) ([]byte, error) {
	if gatewayID == "" {
		return nil, fmt.Errorf("%w: gateway id is required", ErrInvalidSealingKey)
	}
	key, err := hkdf.Key(sha256.New, root, nil, sealingGWInfo+gatewayID, sealingKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive gateway sealing key: %w", err)
	}
	return key, nil
}

func parseSnapshotSealed(value string) (kid string, payload []byte, err error) {
	kid, encoded, ok := strings.Cut(strings.TrimPrefix(value, SnapshotSealPrefix), ":")
	if !ok || !sealingKIDPattern.MatchString(kid) {
		return "", nil, ErrMalformedSealedValue
	}
	payload, err = base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(payload) < sealingMinPayload {
		return "", nil, ErrMalformedSealedValue
	}
	return kid, payload, nil
}

type gatewayCipher struct {
	aead cipher.AEAD
	mac  []byte
}

func newGatewayCipher(dek []byte) (*gatewayCipher, error) {
	enc, err := hkdf.Key(sha256.New, dek, nil, sealingEncInfo, sealingKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive sealing enc key: %w", err)
	}
	mac, err := hkdf.Key(sha256.New, dek, nil, sealingSIVInfo, sealingKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive sealing siv key: %w", err)
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	return &gatewayCipher{aead: aead, mac: mac}, nil
}

// seal derives the nonce from the plaintext (a synthetic IV) so recompiles stay
// byte-identical. Equal plaintexts of one gateway seal to equal values, the
// length is visible, and two different plaintexts share a nonce only on a
// 96-bit HMAC collision.
func (c *gatewayCipher) seal(kid, plaintext string) string {
	h := hmac.New(sha256.New, c.mac)
	h.Write([]byte(plaintext))
	nonce := h.Sum(nil)[:sealingNonceLen]
	sealed := c.aead.Seal(bytes.Clone(nonce), nonce, []byte(plaintext), []byte(sealingAADPrefix+kid))
	return SnapshotSealPrefix + kid + ":" + base64.RawURLEncoding.EncodeToString(sealed)
}

func (c *gatewayCipher) open(kid string, payload []byte) (string, error) {
	plain, err := c.aead.Open(nil, payload[:sealingNonceLen], payload[sealingNonceLen:], []byte(sealingAADPrefix+kid))
	if err != nil {
		return "", ErrSealedOpen
	}
	return string(plain), nil
}

type gatewayCiphers struct {
	mu sync.Mutex
	m  map[string]*gatewayCipher
}

func newGatewayCiphers() *gatewayCiphers { return &gatewayCiphers{m: map[string]*gatewayCipher{}} }

func (g *gatewayCiphers) get(kid, gatewayID string, dek func() ([]byte, error)) (*gatewayCipher, error) {
	key := kid + "|" + gatewayID
	g.mu.Lock()
	defer g.mu.Unlock()
	if c, ok := g.m[key]; ok {
		return c, nil
	}
	material, err := dek()
	if err != nil {
		return nil, err
	}
	c, err := newGatewayCipher(material)
	if err != nil {
		return nil, err
	}
	g.m[key] = c
	return c, nil
}

func (g *gatewayCiphers) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	clear(g.m)
}
