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

package crypto_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
)

func kek(id string, fill byte) *crypto.SealingKEK {
	return &crypto.SealingKEK{ID: id, Material: bytes.Repeat([]byte{fill}, 32)}
}

func mustKeyring(t *testing.T, current, previous *crypto.SealingKEK) *crypto.SealingKeyring {
	t.Helper()
	k, err := crypto.NewSealingKeyring(current, previous)
	require.NoError(t, err)
	return k
}

func TestNewSealingKeyring_Validation(t *testing.T) {
	tests := []struct {
		name     string
		current  *crypto.SealingKEK
		previous *crypto.SealingKEK
	}{
		{name: "no current", current: nil},
		{name: "short key", current: &crypto.SealingKEK{ID: "k1", Material: []byte("short")}},
		{name: "bad id", current: &crypto.SealingKEK{ID: "k 1", Material: bytes.Repeat([]byte{1}, 32)}},
		{name: "empty id", current: &crypto.SealingKEK{ID: "", Material: bytes.Repeat([]byte{1}, 32)}},
		{name: "same ids", current: kek("k1", 1), previous: kek("k1", 2)},
		{name: "bad previous", current: kek("k1", 1), previous: &crypto.SealingKEK{ID: "k0", Material: []byte("x")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := crypto.NewSealingKeyring(tt.current, tt.previous)
			assert.ErrorIs(t, err, crypto.ErrInvalidSealingKey)
		})
	}
}

func TestSealingKeyring_SealIsDeterministicAndOpens(t *testing.T) {
	k := mustKeyring(t, kek("k1", 1), nil)

	a, err := k.Seal("gw-a", "sk-secret")
	require.NoError(t, err)
	b, err := k.Seal("gw-a", "sk-secret")
	require.NoError(t, err)
	assert.Equal(t, a, b)
	assert.True(t, strings.HasPrefix(a, "tgsealed1:k1:"))
	assert.NotContains(t, a, "sk-secret")

	other, err := k.Seal("gw-a", "sk-other")
	require.NoError(t, err)
	assert.NotEqual(t, a, other)
	otherGW, err := k.Seal("gw-b", "sk-secret")
	require.NoError(t, err)
	assert.NotEqual(t, a, otherGW)

	plain, err := k.Open("gw-a", a)
	require.NoError(t, err)
	assert.Equal(t, "sk-secret", plain)

	_, err = k.Open("gw-b", a)
	assert.ErrorIs(t, err, crypto.ErrSealedOpen)
}

func TestSealingKeyring_EmptyAndUnsealedPassThrough(t *testing.T) {
	k := mustKeyring(t, kek("k1", 1), nil)
	sealed, err := k.Seal("gw-a", "")
	require.NoError(t, err)
	assert.Empty(t, sealed)

	for _, v := range []string{"", "plain", "enc:v1:abc:def", "secret://store/path#f"} {
		got, err := k.Open("gw-a", v)
		require.NoError(t, err)
		assert.Equal(t, v, got)
		assert.False(t, crypto.IsSnapshotSealed(v))
	}
}

func TestSealingKeyring_SealNeedsGateway(t *testing.T) {
	k := mustKeyring(t, kek("k1", 1), nil)
	_, err := k.Seal("", "x")
	assert.ErrorIs(t, err, crypto.ErrInvalidSealingKey)
}

func TestSealingKeyring_OpenFailures(t *testing.T) {
	k := mustKeyring(t, kek("k1", 1), nil)
	sealed, err := k.Seal("gw-a", "sk-secret")
	require.NoError(t, err)
	payload := strings.TrimPrefix(sealed, "tgsealed1:k1:")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	require.NoError(t, err)
	raw[len(raw)-1] ^= 0xff
	tampered := "tgsealed1:k1:" + base64.RawURLEncoding.EncodeToString(raw)

	other := mustKeyring(t, kek("k2", 1), nil)
	swappedKID, err := other.Seal("gw-a", "sk-secret")
	require.NoError(t, err)
	relabelled := strings.Replace(swappedKID, "tgsealed1:k2:", "tgsealed1:k1:", 1)

	tests := []struct {
		name  string
		value string
		want  error
	}{
		{name: "tampered", value: tampered, want: crypto.ErrSealedOpen},
		{name: "kid relabelled", value: relabelled, want: crypto.ErrSealedOpen},
		{name: "unknown kid", value: swappedKID, want: crypto.ErrUnknownSealingKey},
		{name: "no kid separator", value: "tgsealed1:abc", want: crypto.ErrMalformedSealedValue},
		{name: "bad base64", value: "tgsealed1:k1:!!!", want: crypto.ErrMalformedSealedValue},
		{name: "short payload", value: "tgsealed1:k1:AAAA", want: crypto.ErrMalformedSealedValue},
		{name: "bad kid", value: "tgsealed1:k 1:" + payload, want: crypto.ErrMalformedSealedValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := k.Open("gw-a", tt.value)
			assert.ErrorIs(t, err, tt.want)
		})
	}
}

func TestSealingKeyring_PreviousKeyOpensAfterRotation(t *testing.T) {
	old := mustKeyring(t, kek("k1", 1), nil)
	sealed, err := old.Seal("gw-a", "sk-secret")
	require.NoError(t, err)

	rotated := mustKeyring(t, kek("k2", 2), kek("k1", 1))
	assert.Equal(t, "k2", rotated.CurrentKID())
	plain, err := rotated.Open("gw-a", sealed)
	require.NoError(t, err)
	assert.Equal(t, "sk-secret", plain)

	resealed, err := rotated.Seal("gw-a", "sk-secret")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(resealed, "tgsealed1:k2:"))
}

func TestSealingKeyring_KeysFor(t *testing.T) {
	current, previous := kek("k2", 2), kek("k1", 1)
	k := mustKeyring(t, current, previous)

	roots, err := k.KeysFor("")
	require.NoError(t, err)
	require.Len(t, roots, 2)
	for _, key := range roots {
		assert.True(t, key.Root)
		assert.Empty(t, key.GatewayID)
		assert.NotEqual(t, current.Material, key.Key)
		assert.NotEqual(t, previous.Material, key.Key)
	}
	assert.Equal(t, []string{"k2", "k1"}, []string{roots[0].KID, roots[1].KID})

	scoped, err := k.KeysFor("gw-a")
	require.NoError(t, err)
	require.Len(t, scoped, 2)
	for _, key := range scoped {
		assert.False(t, key.Root)
		assert.Equal(t, "gw-a", key.GatewayID)
	}

	single, err := mustKeyring(t, kek("k1", 1), nil).KeysFor("gw-a")
	require.NoError(t, err)
	assert.Len(t, single, 1)
}

func TestSealingKeySet_OpensWithRootOrGatewayKey(t *testing.T) {
	k := mustKeyring(t, kek("k1", 1), nil)
	sealedA, err := k.Seal("gw-a", "sk-a")
	require.NoError(t, err)
	sealedB, err := k.Seal("gw-b", "sk-b")
	require.NoError(t, err)

	roots, err := k.KeysFor("")
	require.NoError(t, err)
	rootSet, err := crypto.NewSealingKeySet(roots...)
	require.NoError(t, err)
	for gw, sealed := range map[string]string{"gw-a": sealedA, "gw-b": sealedB} {
		plain, err := rootSet.Open(gw, sealed)
		require.NoError(t, err)
		assert.Equal(t, "sk-"+strings.TrimPrefix(gw, "gw-"), plain)
	}

	scoped, err := k.KeysFor("gw-a")
	require.NoError(t, err)
	gwSet, err := crypto.NewSealingKeySet(scoped...)
	require.NoError(t, err)
	plain, err := gwSet.Open("gw-a", sealedA)
	require.NoError(t, err)
	assert.Equal(t, "sk-a", plain)

	_, err = gwSet.Open("gw-b", sealedB)
	assert.ErrorIs(t, err, crypto.ErrUnknownSealingKey)
	_, err = gwSet.Open("gw-a", sealedB)
	assert.ErrorIs(t, err, crypto.ErrSealedOpen)
}

func TestSealingKeySet_AddAndKeys(t *testing.T) {
	set, err := crypto.NewSealingKeySet()
	require.NoError(t, err)
	assert.False(t, set.HasKID("k1"))

	k := mustKeyring(t, kek("k1", 1), nil)
	sealed, err := k.Seal("gw-a", "sk-a")
	require.NoError(t, err)
	_, err = set.Open("gw-a", sealed)
	assert.ErrorIs(t, err, crypto.ErrUnknownSealingKey)

	keys, err := k.KeysFor("gw-a")
	require.NoError(t, err)
	require.NoError(t, set.Add(keys...))
	assert.True(t, set.HasKID("k1"))
	plain, err := set.Open("gw-a", sealed)
	require.NoError(t, err)
	assert.Equal(t, "sk-a", plain)

	held := set.Keys()
	require.Len(t, held, 1)
	assert.Equal(t, keys[0], held[0])
	held[0].Key[0] ^= 0xff
	plain, err = set.Open("gw-a", sealed)
	require.NoError(t, err)
	assert.Equal(t, "sk-a", plain)
}

func TestSealingKeySet_RejectsInvalidKeys(t *testing.T) {
	tests := []struct {
		name string
		key  crypto.SealingKey
	}{
		{name: "short", key: crypto.SealingKey{KID: "k1", Key: []byte("x"), Root: true}},
		{name: "bad kid", key: crypto.SealingKey{KID: "", Key: bytes.Repeat([]byte{1}, 32), Root: true}},
		{name: "gateway key without gateway", key: crypto.SealingKey{KID: "k1", Key: bytes.Repeat([]byte{1}, 32)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := crypto.NewSealingKeySet(tt.key)
			assert.ErrorIs(t, err, crypto.ErrInvalidSealingKey)
		})
	}
}

func TestSealingKeySet_ConcurrentOpenAndAdd(t *testing.T) {
	k := mustKeyring(t, kek("k1", 1), nil)
	sealed, err := k.Seal("gw-a", "sk-a")
	require.NoError(t, err)
	roots, err := k.KeysFor("")
	require.NoError(t, err)
	set, err := crypto.NewSealingKeySet(roots...)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				plain, err := set.Open("gw-a", sealed)
				if err != nil || plain != "sk-a" {
					t.Errorf("open: %q %v", plain, err)
					return
				}
			}
		})
		wg.Go(func() {
			if err := set.Add(roots...); err != nil {
				t.Errorf("add: %v", err)
			}
		})
	}
	wg.Wait()
}

func TestSealingKeySet_ReplacedKeyOpensAfterAdd(t *testing.T) {
	oldRing := mustKeyring(t, kek("k1", 1), nil)
	newRing := mustKeyring(t, kek("k1", 9), nil)
	oldValue, err := oldRing.Seal("gw-a", "old")
	require.NoError(t, err)
	newValue, err := newRing.Seal("gw-a", "new")
	require.NoError(t, err)
	oldKeys, err := oldRing.KeysFor("gw-a")
	require.NoError(t, err)
	newKeys, err := newRing.KeysFor("gw-a")
	require.NoError(t, err)

	for range 20 {
		set, err := crypto.NewSealingKeySet(oldKeys...)
		require.NoError(t, err)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 20 {
					_, _ = set.Open("gw-a", oldValue)
				}
			})
		}
		require.NoError(t, set.Add(newKeys...))
		plain, err := set.Open("gw-a", newValue)
		require.NoError(t, err)
		require.Equal(t, "new", plain)
		wg.Wait()
		plain, err = set.Open("gw-a", newValue)
		require.NoError(t, err)
		require.Equal(t, "new", plain)
	}
}

func TestSnapshotSealedKIDs(t *testing.T) {
	k1 := mustKeyring(t, kek("k1", 1), nil)
	k2 := mustKeyring(t, kek("k2", 2), nil)
	a, err := k1.Seal("gw-a", "x")
	require.NoError(t, err)
	b, err := k2.Seal("gw-a", "y")
	require.NoError(t, err)
	c, err := k1.Seal("gw-b", "z")
	require.NoError(t, err)

	raw := []byte(`{"api_key":"` + b + `","x":"` + a + `"}` + "\x00\x12" + c + `tgsealed1:` + `tgsealed1:bad kid:zz`)
	assert.Equal(t, []string{"k1", "k2"}, crypto.SnapshotSealedKIDs(raw))
	assert.Empty(t, crypto.SnapshotSealedKIDs([]byte("enc:v1:abc:def secret://x")))
}

func TestValidSealingKID(t *testing.T) {
	assert.True(t, crypto.ValidSealingKID("2026-12.a_b"))
	assert.False(t, crypto.ValidSealingKID(""))
	assert.False(t, crypto.ValidSealingKID(strings.Repeat("a", 65)))
	assert.False(t, crypto.ValidSealingKID("a:b"))
}

func TestSealingErrorsAreDistinct(t *testing.T) {
	errs := []error{crypto.ErrUnknownSealingKey, crypto.ErrMalformedSealedValue, crypto.ErrSealedOpen, crypto.ErrInvalidSealingKey}
	for i, a := range errs {
		for j, b := range errs {
			if i != j {
				assert.False(t, errors.Is(a, b))
			}
		}
	}
}
