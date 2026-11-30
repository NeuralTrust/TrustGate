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
	// eventTokenPreviousKey marks a config-sync token accepted only because
	// CONFIG_SYNC_JWT_SECRET_PREVIOUS verified it.
	eventTokenPreviousKey = "configsync_token_previous_key" // #nosec G101 -- log event name, not a credential
	// eventTokenWithoutInstanceID marks a signed config-sync token accepted
	// without an instance_id claim, which revocation cannot address.
	eventTokenWithoutInstanceID = "configsync_token_without_instance_id" // #nosec G101 -- log event name, not a credential
	// eventTokenWarningsSuppressed reports how many of the warnings above the
	// global budget dropped in the interval that just ended.
	eventTokenWarningsSuppressed = "configsync_token_warnings_suppressed" // #nosec G101 -- log event name, not a credential

	// legacyTokenComponent is shared with TrustGuard, so one filter finds
	// these events in both products.
	legacyTokenComponent = "configsync-auth" // #nosec G101 -- log component name, not a credential

	legacyTokenLogInterval       = 10 * time.Minute
	legacyTokenLogMaxKeys        = 1024
	legacyTokenLogMaxLines       = 200
	legacyTokenLogMaxScopeLength = 128
)

// legacyTokenLog warns about accepted config-sync tokens that stand in the way
// of finishing a key rotation. It never changes whether a token is accepted.
//
// The scope is chosen by whoever signs the token, so nothing here grows with
// it: the throttle remembers a fixed-size digest per (event, scope), at most
// legacyTokenLogMaxKeys of them; each warning is logged at most once per scope
// per interval; at most legacyTokenLogMaxLines warnings are logged per
// interval in total, and the first warning of a later interval is preceded by
// a count of the ones dropped; and the logged scope is truncated.
type legacyTokenLog struct {
	logger   *slog.Logger
	interval time.Duration
	maxLines int
	now      func() time.Time

	mu          sync.Mutex
	last        map[[sha256.Size]byte]time.Time
	windowStart time.Time
	lines       int
	suppressed  int
}

func newLegacyTokenLog(logger *slog.Logger) *legacyTokenLog {
	return &legacyTokenLog{
		logger:   logger,
		interval: legacyTokenLogInterval,
		maxLines: legacyTokenLogMaxLines,
		now:      time.Now,
		last:     make(map[[sha256.Size]byte]time.Time),
	}
}

func (l *legacyTokenLog) observe(ctx context.Context, id configsyncrevocation.Identity) {
	if l == nil || !id.Signed {
		return
	}
	if id.PreviousKey {
		l.warn(ctx, eventTokenPreviousKey, "config-sync token accepted with the previous signing secret", id)
	}
	if !id.InstanceScoped {
		l.warn(ctx, eventTokenWithoutInstanceID, "config-sync token accepted without instance_id; it cannot be revoked", id)
	}
}

func (l *legacyTokenLog) warn(ctx context.Context, event, msg string, id configsyncrevocation.Identity) {
	ok, dropped := l.admit(event, id.Scope)
	if dropped > 0 {
		l.logger.WarnContext(ctx, "config-sync token warnings suppressed",
			slog.String("component", legacyTokenComponent),
			slog.String("event", eventTokenWarningsSuppressed),
			slog.Int("suppressed", dropped),
			slog.Duration("interval", l.interval))
	}
	if ok {
		l.logger.WarnContext(ctx, msg, legacyTokenAttrs(event, id)...)
	}
}

// admit reports whether this warning may be logged now, and how many warnings
// the global budget dropped in the interval that just ended, if one did.
func (l *legacyTokenLog) admit(event, scope string) (ok bool, dropped int) {
	key := legacyTokenKey(event, scope)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.windowStart) >= l.interval {
		dropped = l.suppressed
		l.windowStart, l.lines, l.suppressed = now, 0, 0
	}
	if last, seen := l.last[key]; seen && now.Sub(last) < l.interval {
		return false, dropped
	}
	if l.lines >= l.maxLines {
		l.suppressed++
		return false, dropped
	}
	if len(l.last) >= legacyTokenLogMaxKeys {
		clear(l.last)
	}
	l.last[key] = now
	l.lines++
	return true, dropped
}

func legacyTokenKey(event, scope string) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(event))
	h.Write([]byte{0})
	h.Write([]byte(scope))
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}

// legacyTokenAttrs names the credential without exposing it: the jti and the
// subject are reduced to opaque references, the scope is truncated, and the
// token itself is never logged.
func legacyTokenAttrs(event string, id configsyncrevocation.Identity) []any {
	scope := truncateUTF8(id.Scope, legacyTokenLogMaxScopeLength)
	truncated := len(id.Scope) > legacyTokenLogMaxScopeLength
	attrs := []any{
		slog.String("component", legacyTokenComponent),
		slog.String("event", event),
		slog.String("scope", scope),
	}
	if truncated {
		attrs = append(attrs, slog.Bool("scope_truncated", true), slog.String("scope_ref", logref.Opaque(id.Scope)))
	}
	if id.InstanceScoped {
		attrs = append(attrs, slog.String("instance_id", scope))
	}
	if id.Subject != "" {
		attrs = append(attrs, slog.String("principal_ref", logref.Opaque(id.Subject)))
	}
	if id.JTI != "" {
		attrs = append(attrs, slog.String("jti_ref", logref.Opaque(id.JTI)))
	}
	if id.IssuedAt > 0 {
		attrs = append(attrs, slog.Time("issued_at", time.Unix(id.IssuedAt, 0).UTC()))
	}
	return attrs
}
