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
	"context"
	"crypto/sha256"
	"log/slog"
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/logref"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
)

const (
	eventTokenPreviousKey        = "configsync_token_previous_key"        // #nosec G101 -- log event name, not a credential
	eventTokenWithoutInstanceID  = "configsync_token_without_instance_id" // #nosec G101 -- log event name, not a credential
	eventTokenWarningsSuppressed = "configsync_token_warnings_suppressed" // #nosec G101 -- log event name, not a credential
	legacyTokenComponent         = "configsync-auth"                      // #nosec G101 -- log component name, not a credential

	legacyTokenLogInterval = 10 * time.Minute
	legacyTokenLogMaxLines = 200
	legacyTokenLogMaxScope = 128
)

// legacyTokenLog warns about accepted config-sync tokens that stand in the way
// of finishing a key rotation: ones only the previous signing secret verifies,
// and signed ones without instance_id, which revocation cannot address.
//
// It never changes a sync call. A current-key instance token returns before
// any lock or allocation, and a panic while logging is swallowed. Per interval
// it logs each (event, scope) once and at most legacyTokenLogMaxLines lines in
// all, remembering only fixed-size digests, then reports how many it dropped.
type legacyTokenLog struct {
	logger *slog.Logger
	now    func() time.Time

	mu         sync.Mutex
	window     time.Time
	seen       map[[sha256.Size]byte]struct{}
	suppressed int
}

func newLegacyTokenLog(logger *slog.Logger) *legacyTokenLog {
	return &legacyTokenLog{logger: logger, now: time.Now, seen: make(map[[sha256.Size]byte]struct{})}
}

func (l *legacyTokenLog) observe(ctx context.Context, id configsyncrevocation.Identity) {
	if l == nil || !id.Signed || (!id.PreviousKey && id.InstanceScoped) {
		return
	}
	defer func() { _ = recover() }()
	if id.PreviousKey {
		l.warn(ctx, eventTokenPreviousKey, "config-sync token accepted with the previous signing secret", id)
	}
	if !id.InstanceScoped {
		l.warn(ctx, eventTokenWithoutInstanceID, "config-sync token accepted without instance_id; it cannot be revoked", id)
	}
}

func (l *legacyTokenLog) warn(ctx context.Context, event, msg string, id configsyncrevocation.Identity) {
	ok, dropped := l.admit(sha256.Sum256([]byte(event + "\x00" + id.Scope)))
	if dropped > 0 {
		l.logger.WarnContext(ctx, "config-sync token warnings suppressed", slog.String("component", legacyTokenComponent),
			slog.String("event", eventTokenWarningsSuppressed), slog.Int("suppressed", dropped))
	}
	if !ok {
		return
	}
	scope := truncateUTF8(id.Scope, legacyTokenLogMaxScope)
	attrs := []any{slog.String("component", legacyTokenComponent), slog.String("event", event), slog.String("scope", scope)}
	if len(id.Scope) > legacyTokenLogMaxScope {
		attrs = append(attrs, slog.Bool("scope_truncated", true))
	}
	if id.InstanceScoped {
		attrs = append(attrs, slog.String("instance_id", scope))
	}
	if id.JTI != "" {
		attrs = append(attrs, slog.String("jti_ref", logref.Opaque(id.JTI)))
	}
	l.logger.WarnContext(ctx, msg, attrs...)
}

// admit reports whether a warning with this key may be logged, and how many
// warnings the previous interval dropped when this call opens a new one.
func (l *legacyTokenLog) admit(key [sha256.Size]byte) (ok bool, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := l.now(); now.Sub(l.window) >= legacyTokenLogInterval {
		dropped, l.window, l.suppressed = l.suppressed, now, 0
		clear(l.seen)
	}
	if _, dup := l.seen[key]; dup {
		return false, dropped
	}
	if len(l.seen) >= legacyTokenLogMaxLines {
		l.suppressed++
		return false, dropped
	}
	l.seen[key] = struct{}{}
	return true, dropped
}
