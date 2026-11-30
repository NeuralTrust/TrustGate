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
	"log/slog"
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/logref"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
)

const (
	// eventTokenPreviousKey marks a config-sync token accepted only because
	// CONFIG_SYNC_JWT_SECRET_PREVIOUS verified it.
	eventTokenPreviousKey = "configsync_token_previous_key" // #nosec G101 -- log event name, not a credential
	// eventTokenWithoutInstanceID marks a signed config-sync token accepted
	// without an instance_id claim, which revocation cannot address.
	eventTokenWithoutInstanceID = "configsync_token_without_instance_id" // #nosec G101 -- log event name, not a credential

	legacyTokenLogInterval = 10 * time.Minute
	legacyTokenLogMaxKeys  = 10_000
)

// legacyTokenLog warns about accepted config-sync tokens that stand in the way
// of finishing a key rotation. It never changes whether a token is accepted.
// Data planes call several RPCs a minute, so each warning is logged at most
// once per scope per interval.
type legacyTokenLog struct {
	logger   *slog.Logger
	interval time.Duration
	now      func() time.Time

	mu   sync.Mutex
	last map[legacyTokenKey]time.Time
}

type legacyTokenKey struct {
	event string
	scope string
}

func newLegacyTokenLog(logger *slog.Logger) *legacyTokenLog {
	return &legacyTokenLog{
		logger:   logger,
		interval: legacyTokenLogInterval,
		now:      time.Now,
		last:     make(map[legacyTokenKey]time.Time),
	}
}

func (l *legacyTokenLog) observe(ctx context.Context, id configsyncrevocation.Identity) {
	if l == nil || !id.Signed {
		return
	}
	if id.PreviousKey && l.due(eventTokenPreviousKey, id.Scope) {
		l.logger.WarnContext(ctx, "config-sync token accepted with the previous signing secret",
			legacyTokenAttrs(eventTokenPreviousKey, id)...)
	}
	if !id.InstanceScoped && l.due(eventTokenWithoutInstanceID, id.Scope) {
		l.logger.WarnContext(ctx, "config-sync token accepted without instance_id; it cannot be revoked",
			legacyTokenAttrs(eventTokenWithoutInstanceID, id)...)
	}
}

func (l *legacyTokenLog) due(event, scope string) bool {
	key := legacyTokenKey{event: event, scope: scope}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if last, ok := l.last[key]; ok && now.Sub(last) < l.interval {
		return false
	}
	if len(l.last) >= legacyTokenLogMaxKeys {
		clear(l.last)
	}
	l.last[key] = now
	return true
}

// legacyTokenAttrs names the credential without exposing it: the jti is
// reduced to an opaque reference, and the token itself is never logged.
func legacyTokenAttrs(event string, id configsyncrevocation.Identity) []any {
	attrs := []any{
		slog.String("component", component),
		slog.String("event", event),
		slog.String("scope", id.Scope),
	}
	if id.InstanceScoped {
		attrs = append(attrs, slog.String("instance_id", id.Scope))
	}
	if id.Subject != "" {
		attrs = append(attrs, slog.String("sub", id.Subject))
	}
	if id.JTI != "" {
		attrs = append(attrs, slog.String("jti_ref", logref.Opaque(id.JTI)))
	}
	if id.IssuedAt > 0 {
		attrs = append(attrs, slog.Time("issued_at", time.Unix(id.IssuedAt, 0).UTC()))
	}
	return attrs
}
