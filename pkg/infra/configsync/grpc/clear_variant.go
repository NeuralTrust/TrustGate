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

package grpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/NeuralTrust/TrustGate/pkg/common/otelcount"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
)

const (
	clearSnapshotServedMetric = "trustgate.configsync.clear_snapshot_served"
	clearVariantIdle          = 15 * time.Minute
	maxClearVariants          = 128
)

// SnapshotUnsealer turns a snapshot with sealed credentials into the one a
// data plane that cannot open them is served. *configsnapshot.Codec built
// with an opener satisfies it.
type SnapshotUnsealer interface {
	Unseal(raw []byte) ([]byte, error)
}

// clearVariants holds, per scope, the unsealed copy of the latest snapshot a
// data plane without the capability asked for. It is built on the first such
// request and only for the scopes those planes pull, so a fleet that opens
// sealed credentials never pays for it. A copy no pull asked for in
// clearVariantIdle is dropped, and at most maxClearVariants are kept, so
// credentials in clear do not stay in memory once old planes are gone.
type clearVariants struct {
	unsealer SnapshotUnsealer
	now      func() time.Time
	mu       sync.Mutex
	entries  map[string]*clearEntry
	logged   map[string]struct{}
}

type clearEntry struct {
	mu       sync.Mutex
	primary  string
	raw      []byte
	version  string
	lastUsed time.Time
}

func newClearVariants(u SnapshotUnsealer) *clearVariants {
	return &clearVariants{unsealer: u, now: time.Now, entries: map[string]*clearEntry{}, logged: map[string]struct{}{}}
}

func (c *clearVariants) entry(scope string) *clearEntry {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	var oldest string
	for s, e := range c.entries {
		if s == scope {
			continue
		}
		if now.Sub(e.lastUsed) > clearVariantIdle {
			delete(c.entries, s)
			continue
		}
		if oldest == "" || e.lastUsed.Before(c.entries[oldest].lastUsed) {
			oldest = s
		}
	}
	e, ok := c.entries[scope]
	if !ok {
		if len(c.entries) >= maxClearVariants && oldest != "" {
			delete(c.entries, oldest)
		}
		e = &clearEntry{}
		c.entries[scope] = e
	}
	e.lastUsed = now
	return e
}

func (c *clearVariants) get(scope, primary string, parts [][]byte) ([]byte, string, error) {
	e := c.entry(scope)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.raw != nil && e.primary == primary {
		return e.raw, e.version, nil
	}
	raw, err := c.unseal(parts)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	e.primary, e.raw, e.version = primary, raw, hex.EncodeToString(sum[:])
	return e.raw, e.version, nil
}

// unseal opens only the parts that hold a sealed value. The others, such as
// the catalog, are joined as they are: a part that carries the
// credentials_sealed flag always holds a sealed value too.
func (c *clearVariants) unseal(parts [][]byte) ([]byte, error) {
	prefix := []byte(crypto.SnapshotSealPrefix)
	out := make([][]byte, len(parts))
	for i, part := range parts {
		if !bytes.Contains(part, prefix) {
			out[i] = part
			continue
		}
		opened, err := c.unsealer.Unseal(part)
		if err != nil {
			return nil, err
		}
		out[i] = opened
	}
	return bytes.Join(out, nil), nil
}

// served records that a data plane without the capability got credentials in
// clear: a counter labeled only by where it happened, and a log once per
// scope, instance and version that never carries snapshot content.
func (c *clearVariants) served(ctx context.Context, logger *slog.Logger, op, scope, instanceID, version string) {
	otelcount.Add(ctx, "trustgate/configsync", clearSnapshotServedMetric,
		"Snapshots served in clear to data planes that do not open sealed credentials", 1, attribute.String("op", op))
	key := op + "\x00" + scope + "\x00" + instanceID + "\x00" + version
	c.mu.Lock()
	_, seen := c.logged[key]
	if !seen {
		if len(c.logged) >= maxRefGateEntries {
			clear(c.logged)
		}
		c.logged[key] = struct{}{}
	}
	c.mu.Unlock()
	if seen {
		return
	}
	logger.Warn("clear_credentials_on_old_data_plane",
		slog.String("component", component),
		slog.String("op", op),
		slog.String("scope", scope),
		slog.String("instance_id", instanceID),
		slog.String("version", version))
}

func (s *Service) sealingActive() bool { return s.clear != nil }

// servesSealed reports whether a request is served the snapshot as compiled:
// sealing is off, or the data plane opens sealed credentials and its scope is
// one GetSealingKeys hands keys to.
func (s *Service) servesSealed(ctx context.Context, accepts bool) bool {
	if !s.sealingActive() {
		return true
	}
	if !accepts {
		return false
	}
	_, ok := sealingScope(ctx)
	return ok
}
