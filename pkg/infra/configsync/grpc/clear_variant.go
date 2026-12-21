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

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const clearSnapshotServedMetric = "trustgate.configsync.clear_snapshot_served"

// SnapshotUnsealer turns a snapshot with sealed credentials into the one a
// data plane that cannot open them is served. *configsnapshot.Codec built
// with an opener satisfies it.
type SnapshotUnsealer interface {
	Unseal(raw []byte) ([]byte, error)
}

// WithClearVariants turns sealing on for the snapshots this service serves:
// data planes that announce accepts_sealed_credentials, for a scope that may
// hold keys, get the snapshot as compiled, and every other one a copy with the
// credentials opened, pulled only as a single blob.
func WithClearVariants(u SnapshotUnsealer) ServiceOption {
	return func(s *Service) {
		s.clear = &clearVariants{unsealer: u, entries: map[string]*clearEntry{}, logged: map[string]struct{}{}}
	}
}

// clearVariants holds, per scope, the unsealed copy of the latest snapshot a
// data plane without the capability asked for. It is built on the first such
// request and only for the scopes those planes pull, so a fleet that opens
// sealed credentials never pays for it.
type clearVariants struct {
	unsealer SnapshotUnsealer
	mu       sync.Mutex
	entries  map[string]*clearEntry
	logged   map[string]struct{}

	counterOnce sync.Once
	counter     metric.Int64Counter
}

type clearEntry struct {
	mu      sync.Mutex
	primary string
	raw     []byte
	version string
}

func (c *clearVariants) get(scope, primary string, parts [][]byte) ([]byte, string, error) {
	c.mu.Lock()
	e, ok := c.entries[scope]
	if !ok {
		e = &clearEntry{}
		c.entries[scope] = e
	}
	c.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.raw != nil && e.primary == primary {
		return e.raw, e.version, nil
	}
	raw, err := c.unsealer.Unseal(bytes.Join(parts, nil))
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	e.primary, e.raw, e.version = primary, raw, hex.EncodeToString(sum[:])
	return e.raw, e.version, nil
}

// served records that a data plane without the capability got credentials in
// clear: a counter labeled only by where it happened, and a log once per
// scope, instance and version that never carries snapshot content.
func (c *clearVariants) served(ctx context.Context, logger *slog.Logger, op, scope, instanceID, version string) {
	c.counterOnce.Do(func() {
		if c.counter != nil {
			return
		}
		counter, err := otel.Meter("trustgate/configsync").Int64Counter(clearSnapshotServedMetric,
			metric.WithDescription("Snapshot pulls answered for data planes that do not open sealed credentials"))
		if err != nil {
			logger.Warn("failed to create config-sync metric", slog.String("metric", clearSnapshotServedMetric), slog.String("error", err.Error()))
			return
		}
		c.counter = counter
	})
	if c.counter != nil {
		c.counter.Add(ctx, 1, metric.WithAttributes(attribute.String("op", op)))
	}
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
