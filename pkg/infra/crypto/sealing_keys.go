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
	"hash"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// SnapshotSealPrefix starts every credential sealed for the config-sync
// snapshot. The full form is "tgsealed1:<kid>:<base64url nonce||ciphertext>".
const SnapshotSealPrefix = "tgsealed1:"

const (
	sealingKeyLen       = 32
	sealingNonceLen     = 12
	sealingHostedRoot   = "trustgate/configsync/sealing-root/v1|"
	sealingOwnPlaneRoot = "trustgate/configsync/sealing-root-own-plane/v1|"
	sealingGWInfo       = "trustgate/configsync/sealing-gateway/v1|"
	sealingEncInfo      = "trustgate/configsync/sealing-enc/v1"
	sealingSIVInfo      = "trustgate/configsync/sealing-siv/v1"
	sealingAADPrefix    = "tgsealed1|"
	sealingMinPayload   = sealingNonceLen + 16
	sealingMinEncoded   = (sealingMinPayload*8 + 5) / 6
	maxGatewayCiphers   = 4096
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
// every gateway of its class under its id; a gateway key opens only
// GatewayID's. OwnPlane names the class: gateways served by their own data
// plane (hybrid or dedicated) are sealed under a root the shared in-cluster
// data planes never receive.
type SealingKey struct {
	KID       string
	Key       []byte
	Root      bool
	OwnPlane  bool
	GatewayID string
}

// SealingKeyringOption configures a SealingKeyring.
type SealingKeyringOption func(*keyringOptions)

type keyringOptions struct {
	previous *SealingKEK
}

// WithPreviousKEK keeps the key a rotation replaced, so values sealed under it
// still open and data planes still on it still get its keys.
func WithPreviousKEK(kek SealingKEK) SealingKeyringOption {
	return func(o *keyringOptions) { o.previous = &kek }
}

// SealingKeyring seals snapshot credentials on the control plane. Each value
// is sealed with the key of the gateway that owns it, derived from the current
// root of the gateway's class; the previous roots only open values sealed
// before a rotation.
type SealingKeyring struct {
	current  string
	previous string
	set      *SealingKeySet
}

// NewSealingKeyring derives a hosted and an own-plane root from each KEK.
func NewSealingKeyring(current SealingKEK, opts ...SealingKeyringOption) (*SealingKeyring, error) {
	var o keyringOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	keks := []SealingKEK{current}
	if o.previous != nil {
		if o.previous.ID == current.ID {
			return nil, fmt.Errorf("%w: current and previous key ids must differ", ErrInvalidSealingKey)
		}
		keks = append(keks, *o.previous)
	}
	var roots []SealingKey
	for _, kek := range keks {
		if err := validateSealingKey(kek.ID, kek.Material); err != nil {
			return nil, err
		}
		for _, ownPlane := range []bool{false, true} {
			root, err := deriveRoot(kek, ownPlane)
			if err != nil {
				return nil, err
			}
			roots = append(roots, SealingKey{KID: kek.ID, Key: root, Root: true, OwnPlane: ownPlane})
		}
	}
	set, err := NewSealingKeySet(roots...)
	if err != nil {
		return nil, err
	}
	k := &SealingKeyring{current: current.ID, set: set}
	if o.previous != nil {
		k.previous = o.previous.ID
	}
	return k, nil
}

// Seal seals plaintext for gatewayID under the current key of the gateway's
// class. Sealing is deterministic, so an unchanged value seals to the same
// bytes. An empty value stays empty.
func (k *SealingKeyring) Seal(gatewayID string, ownPlane bool, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	c, err := k.set.classCipher(k.current, gatewayID, ownPlane)
	if err != nil {
		return "", err
	}
	return c.seal(k.current, plaintext), nil
}

// Open returns the plaintext of a value Seal produced for gatewayID under the
// current or previous key, of either class. A value without the sealed prefix
// is returned unchanged.
func (k *SealingKeyring) Open(gatewayID, value string) (string, error) {
	return k.set.Open(gatewayID, value)
}

// RootKeys returns the hosted roots of the current and previous keys. They
// open the values of every gateway the shared data planes serve, and none of
// a gateway served by its own data plane.
func (k *SealingKeyring) RootKeys() []SealingKey {
	var out []SealingKey
	for _, kid := range k.kids() {
		if root, ok := k.set.root(kid, false); ok {
			out = append(out, SealingKey{KID: kid, Key: root, Root: true})
		}
	}
	return out
}

// GatewayKeys returns gatewayID's keys of both classes under the current and
// previous keys: they open only that gateway's values, whichever data plane
// serves it.
func (k *SealingKeyring) GatewayKeys(gatewayID string) ([]SealingKey, error) {
	var out []SealingKey
	for _, kid := range k.kids() {
		for _, ownPlane := range []bool{false, true} {
			root, ok := k.set.root(kid, ownPlane)
			if !ok {
				continue
			}
			key, err := deriveGatewayKey(root, gatewayID)
			if err != nil {
				return nil, err
			}
			out = append(out, SealingKey{KID: kid, Key: key, OwnPlane: ownPlane, GatewayID: gatewayID})
		}
	}
	return out, nil
}

func (k *SealingKeyring) kids() []string {
	if k.previous == "" {
		return []string{k.current}
	}
	return []string{k.current, k.previous}
}

type keyClass struct {
	kid      string
	ownPlane bool
}

// SealingKeySet holds the keys a data plane received and opens the values
// they cover. It is safe for concurrent use.
type SealingKeySet struct {
	mu       sync.RWMutex
	roots    map[keyClass][]byte
	gateways map[keyClass]map[string][]byte
	cache    *gatewayCiphers
}

// NewSealingKeySet builds a set from received keys.
func NewSealingKeySet(keys ...SealingKey) (*SealingKeySet, error) {
	s := &SealingKeySet{cache: newGatewayCiphers()}
	if err := s.Replace(keys...); err != nil {
		return nil, err
	}
	return s, nil
}

// Replace makes keys the whole content of the set, so keys the control plane
// no longer hands out are dropped. On an invalid key the set is unchanged.
func (s *SealingKeySet) Replace(keys ...SealingKey) error {
	roots := map[keyClass][]byte{}
	gateways := map[keyClass]map[string][]byte{}
	for _, key := range keys {
		if err := validateSealingKey(key.KID, key.Key); err != nil {
			return err
		}
		class := keyClass{kid: key.KID, ownPlane: key.OwnPlane}
		material := bytes.Clone(key.Key)
		if key.Root {
			roots[class] = material
			continue
		}
		if key.GatewayID == "" {
			return fmt.Errorf("%w: a gateway key needs its gateway id", ErrInvalidSealingKey)
		}
		if gateways[class] == nil {
			gateways[class] = map[string][]byte{}
		}
		gateways[class][key.GatewayID] = material
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roots, s.gateways = roots, gateways
	s.cache.reset()
	return nil
}

// HasKID reports whether the set holds any key under kid.
func (s *SealingKeySet) HasKID(kid string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ownPlane := range []bool{false, true} {
		class := keyClass{kid: kid, ownPlane: ownPlane}
		if _, ok := s.roots[class]; ok || len(s.gateways[class]) > 0 {
			return true
		}
	}
	return false
}

// Keys returns a copy of every key held, sorted by key id, class and gateway.
func (s *SealingKeySet) Keys() []SealingKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []SealingKey
	for class, root := range s.roots {
		out = append(out, SealingKey{KID: class.kid, Key: bytes.Clone(root), Root: true, OwnPlane: class.ownPlane})
	}
	for class, gws := range s.gateways {
		for gw, key := range gws {
			out = append(out, SealingKey{KID: class.kid, Key: bytes.Clone(key), OwnPlane: class.ownPlane, GatewayID: gw})
		}
	}
	slices.SortFunc(out, func(a, b SealingKey) int {
		if c := strings.Compare(a.KID, b.KID); c != 0 {
			return c
		}
		if a.OwnPlane != b.OwnPlane {
			if a.OwnPlane {
				return 1
			}
			return -1
		}
		if a.Root != b.Root {
			if a.Root {
				return -1
			}
			return 1
		}
		return strings.Compare(a.GatewayID, b.GatewayID)
	})
	return out
}

// Open returns the plaintext of a sealed value of gatewayID, trying the keys
// of both classes the set holds. A value without the sealed prefix is
// returned unchanged.
func (s *SealingKeySet) Open(gatewayID, value string) (string, error) {
	if !IsSnapshotSealed(value) {
		return value, nil
	}
	kid, payload, err := parseSnapshotSealed(value)
	if err != nil {
		return "", err
	}
	held := false
	for _, ownPlane := range []bool{false, true} {
		c, err := s.classCipher(kid, gatewayID, ownPlane)
		if errors.Is(err, ErrUnknownSealingKey) {
			continue
		}
		if err != nil {
			return "", err
		}
		held = true
		if plain, err := c.open(kid, payload); err == nil {
			return plain, nil
		}
	}
	if !held {
		return "", fmt.Errorf("%w: %q", ErrUnknownSealingKey, kid)
	}
	return "", ErrSealedOpen
}

func (s *SealingKeySet) root(kid string, ownPlane bool) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	root, ok := s.roots[keyClass{kid: kid, ownPlane: ownPlane}]
	return bytes.Clone(root), ok
}

// classCipher reads the key and fills the cache under one read lock, so a
// Replace that swaps the keys and resets the cache cannot be followed by a
// cipher built from the replaced material.
func (s *SealingKeySet) classCipher(kid, gatewayID string, ownPlane bool) (*gatewayCipher, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	class := keyClass{kid: kid, ownPlane: ownPlane}
	root, hasRoot := s.roots[class]
	gwKey, hasGW := s.gateways[class][gatewayID]
	if !hasRoot && !hasGW {
		return nil, fmt.Errorf("%w: %q", ErrUnknownSealingKey, kid)
	}
	return s.cache.get(class, gatewayID, func() ([]byte, error) {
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

func validateSealingKey(kid string, material []byte) error {
	if !sealingKIDPattern.MatchString(kid) {
		return fmt.Errorf("%w: key id must match [A-Za-z0-9._-]{1,64}", ErrInvalidSealingKey)
	}
	if len(material) != sealingKeyLen {
		return fmt.Errorf("%w: key material must be exactly %d bytes", ErrInvalidSealingKey, sealingKeyLen)
	}
	return nil
}

func deriveRoot(kek SealingKEK, ownPlane bool) ([]byte, error) {
	info := sealingHostedRoot
	if ownPlane {
		info = sealingOwnPlaneRoot
	}
	root, err := hkdf.Key(sha256.New, kek.Material, nil, info+kek.ID, sealingKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive sealing root: %w", err)
	}
	return root, nil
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
	macs sync.Pool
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
	c := &gatewayCipher{aead: aead}
	c.macs.New = func() any { return hmac.New(sha256.New, mac) }
	return c, nil
}

// seal derives the nonce from the plaintext (a synthetic IV) so recompiles stay
// byte-identical. Equal plaintexts of one gateway seal to equal values, the
// length is visible, and two different plaintexts share a nonce only on a
// 96-bit HMAC collision.
func (c *gatewayCipher) seal(kid, plaintext string) string {
	plain := []byte(plaintext)
	h := c.macs.Get().(hash.Hash)
	h.Reset()
	h.Write(plain)
	var sum [sha256.Size]byte
	nonce := h.Sum(sum[:0])[:sealingNonceLen]
	c.macs.Put(h)
	sealed := c.aead.Seal(append(make([]byte, 0, sealingNonceLen+len(plain)+c.aead.Overhead()), nonce...), nonce, plain, []byte(sealingAADPrefix+kid))
	out := make([]byte, 0, len(SnapshotSealPrefix)+len(kid)+1+base64.RawURLEncoding.EncodedLen(len(sealed)))
	out = append(out, SnapshotSealPrefix...)
	out = append(out, kid...)
	out = append(out, ':')
	return string(base64.RawURLEncoding.AppendEncode(out, sealed))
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
	m  map[gatewayCipherKey]*gatewayCipher
}

type gatewayCipherKey struct {
	class     keyClass
	gatewayID string
}

func newGatewayCiphers() *gatewayCiphers {
	return &gatewayCiphers{m: map[gatewayCipherKey]*gatewayCipher{}}
}

// get returns the cached cipher of a gateway's key, building it on a miss. The
// cache is cleared when it reaches maxGatewayCiphers, so deleted gateways do
// not pin ciphers for the life of the process.
func (g *gatewayCiphers) get(class keyClass, gatewayID string, dek func() ([]byte, error)) (*gatewayCipher, error) {
	key := gatewayCipherKey{class: class, gatewayID: gatewayID}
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
	if len(g.m) >= maxGatewayCiphers {
		clear(g.m)
	}
	g.m[key] = c
	return c, nil
}

func (g *gatewayCiphers) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	clear(g.m)
}
