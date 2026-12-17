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

package usertoken

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	maxJWKSBody  = 1 << 20
	fetchTimeout = 5 * time.Second
)

var errRateLimited = errors.New("refresh rate limited")

type jwksCache struct {
	url        string
	client     *http.Client
	ttl        time.Duration
	minRefresh time.Duration
	maxStale   time.Duration
	now        func() time.Time

	mu          sync.RWMutex
	keys        map[string]*ecdsa.PublicKey
	fetchedAt   time.Time // last successful fetch
	lastAttempt time.Time // last fetch attempt, successful or not
	lastFailed  bool      // the last fetch attempt failed

	fetchSem chan struct{} // one slot: serializes fetches so concurrent misses do one request
}

func (c *jwksCache) tryAcquire() bool {
	select {
	case c.fetchSem <- struct{}{}:
		return true
	default:
		return false
	}
}

// acquire waits for the fetch slot, or until the caller gives up. A free slot is
// taken even by a cancelled caller: the fetch itself does not use its deadline.
func (c *jwksCache) acquire(ctx context.Context) error {
	if c.tryAcquire() {
		return nil
	}
	select {
	case c.fetchSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *jwksCache) snapshot() (map[string]*ecdsa.PublicKey, time.Time) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.keys, c.fetchedAt
}

// usable is the cached set, or nil once no fetch has succeeded for maxStale: a key
// removed from the JWKS must not stay valid forever while the JWKS is failing.
func (c *jwksCache) usable() (map[string]*ecdsa.PublicKey, time.Time) {
	keys, fetchedAt := c.snapshot()
	if keys != nil && c.now().Sub(fetchedAt) > c.maxStale {
		return nil, fetchedAt
	}
	return keys, fetchedAt
}

func (c *jwksCache) failed() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastFailed
}

func (c *jwksCache) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	keys, fetchedAt := c.usable()
	k := keys[kid]
	var err error
	switch {
	case k != nil && c.now().Sub(fetchedAt) <= c.ttl:
		return k, nil
	case k != nil:
		// Stale but known: one request refreshes, the rest keep the cached key instead of queueing.
		if !c.tryAcquire() {
			return k, nil
		}
		_ = c.refreshHeld(ctx)
	default:
		if werr := c.acquire(ctx); werr != nil {
			return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, werr)
		}
		err = c.refreshHeld(ctx)
	}
	keys, _ = c.usable()
	if k := keys[kid]; k != nil {
		return k, nil
	}
	// A kid missing from a set we could not refresh may be a rotation we have
	// not seen yet: that is the JWKS being down, not an unknown key.
	if keys == nil || c.failed() {
		if err == nil || errors.Is(err, errRateLimited) {
			err = ErrJWKSUnavailable
		}
		return nil, err
	}
	return nil, ErrUnknownKey
}

// refreshHeld runs with the fetch slot held and releases it, even on panic.
func (c *jwksCache) refreshHeld(ctx context.Context) error {
	defer func() { <-c.fetchSem }()
	return c.refreshLocked(ctx)
}

// refreshLocked must be called with the fetch slot held.
func (c *jwksCache) refreshLocked(ctx context.Context) error {
	c.mu.RLock()
	last := c.lastAttempt
	c.mu.RUnlock()
	if !last.IsZero() && c.now().Sub(last) < c.minRefresh {
		return errRateLimited
	}

	c.mu.Lock()
	c.lastAttempt = c.now()
	c.mu.Unlock()

	keys, err := c.fetch(ctx)
	if err != nil {
		c.mu.Lock()
		c.lastFailed = true
		c.mu.Unlock()
		return err // cached keys, if any, keep being served
	}
	c.mu.Lock()
	c.keys = keys
	c.fetchedAt = c.now()
	c.lastFailed = false
	c.mu.Unlock()
	return nil
}

func (c *jwksCache) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	// Detached from the caller (one cancelled request must not burn the refresh slot for everyone),
	// but bounded, so a client without Timeout cannot hold the fetch slot forever.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("%w: status %d", ErrJWKSUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBody+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	if len(body) > maxJWKSBody {
		return nil, fmt.Errorf("%w: response too large", ErrJWKSUnavailable)
	}
	return parseJWKS(body)
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWKS(body []byte) (map[string]*ecdsa.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJWKSUnavailable, err)
	}
	// A missing or null array, or one with no usable key, must not evict cached keys.
	// Only an explicit empty array does.
	if set.Keys == nil {
		return nil, fmt.Errorf("%w: missing or null keys array", ErrJWKSUnavailable)
	}
	keys := make(map[string]*ecdsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kid == "" || k.Kty != "EC" || k.Crv != "P-256" ||
			(k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "ES256") {
			continue
		}
		if pub := toPublicKey(k); pub != nil {
			keys[k.Kid] = pub
		}
	}
	if len(set.Keys) > 0 && len(keys) == 0 {
		return nil, fmt.Errorf("%w: no usable keys", ErrJWKSUnavailable)
	}
	return keys, nil
}

func toPublicKey(k jwk) *ecdsa.PublicKey {
	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(x) != 32 {
		return nil
	}
	y, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(y) != 32 {
		return nil
	}
	// ParseUncompressedPublicKey rejects points that are not on the curve.
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil
	}
	return pub
}
