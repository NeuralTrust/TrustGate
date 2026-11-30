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
	"sync/atomic"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/common/logref"
	"github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	eventTokenPreviousKey        = "configsync_token_previous_key"        // #nosec G101 -- log event name, not a credential
	eventTokenWithoutInstanceID  = "configsync_token_without_instance_id" // #nosec G101 -- log event name, not a credential
	eventTokenWarningsSuppressed = "configsync_token_warnings_suppressed" // #nosec G101 -- log event name, not a credential
	legacyTokenComponent         = "configsync-auth"                      // #nosec G101 -- log component name, not a credential

	legacyTokenAcceptsMetric = "trustgate.configsync.legacy_token_accepts"       // #nosec G101 -- metric name, not a credential
	legacyTokenStreamsMetric = "trustgate.configsync.legacy_token_streams"       // #nosec G101 -- metric name, not a credential
	legacyTokenPanicsMetric  = "trustgate.configsync.legacy_token_report_panics" // #nosec G101 -- metric name, not a credential

	legacyTokenLogInterval = 10 * time.Minute
	legacyTokenLogMaxLines = 200
	legacyTokenLogMaxAttr  = 128
)

var (
	legacyTokenPreviousKeyAttrs = metric.WithAttributeSet(attribute.NewSet(attribute.String("event", eventTokenPreviousKey)))
	legacyTokenUnscopedAttrs    = metric.WithAttributeSet(attribute.NewSet(attribute.String("event", eventTokenWithoutInstanceID)))
)

// legacyTokenLog reports accepted config-sync tokens that stand in the way of
// finishing a key rotation: ones only the previous signing secret verifies,
// and signed ones without instance_id, which revocation cannot address.
//
// Metrics carry the complete picture: legacy_token_streams counts the open
// Sync streams per event and drops back only when they close, so it reaches
// zero on every replica only once no data plane still depends on the
// previous secret. Logs name a sample: each (event, scope, data plane) at most
// once per interval, re-logged while its Sync stream keeps sending
// heartbeats, and at most legacyTokenLogMaxLines lines per interval in all.
// Data planes older than stream heartbeats are logged only when they connect
// or fetch a snapshot, so log silence never proves the previous secret is
// unused; the streams metric does.
//
// It never changes a sync call. Tokens signed with the current key and bound
// to an instance cost one atomic load, and a panic while reporting is
// swallowed and counted.
type legacyTokenLog struct {
	logger       *slog.Logger
	now          func() time.Time
	pendingUntil atomic.Int64

	meters      metric.MeterProvider
	metricsOnce sync.Once
	accepts     metric.Int64Counter
	streams     metric.Int64UpDownCounter
	panics      metric.Int64Counter

	mu         sync.Mutex
	window     time.Time
	seen       map[[sha256.Size]byte]struct{}
	suppressed int
}

func newLegacyTokenLog(logger *slog.Logger) *legacyTokenLog {
	return &legacyTokenLog{logger: logger, now: time.Now, seen: make(map[[sha256.Size]byte]struct{})}
}

func isLegacyToken(id configsyncrevocation.Identity) bool {
	return id.Signed && (id.PreviousKey || !id.InstanceScoped)
}

// Sync streams pass warn=false: the stream logs them once Hello names the
// data plane.
func (l *legacyTokenLog) accepted(ctx context.Context, id configsyncrevocation.Identity, warn bool) {
	if l == nil {
		return
	}
	if !isLegacyToken(id) {
		l.flushIfPending(ctx)
		return
	}
	defer l.recoverReport()
	l.initMetrics()
	l.addAccepts(ctx, id)
	if warn {
		l.warnAll(ctx, id, "")
	}
}

func (l *legacyTokenLog) streamOpened(ctx context.Context, id configsyncrevocation.Identity, instanceID string) {
	if l == nil || !isLegacyToken(id) {
		return
	}
	defer l.recoverReport()
	l.initMetrics()
	l.addStreams(ctx, id, 1)
	l.warnAll(ctx, id, instanceID)
}

func (l *legacyTokenLog) streamAlive(ctx context.Context, id configsyncrevocation.Identity, instanceID string) {
	if l == nil {
		return
	}
	if !isLegacyToken(id) {
		l.flushIfPending(ctx)
		return
	}
	defer l.recoverReport()
	l.warnAll(ctx, id, instanceID)
}

func (l *legacyTokenLog) streamClosed(ctx context.Context, id configsyncrevocation.Identity) {
	if l == nil || !isLegacyToken(id) {
		return
	}
	defer l.recoverReport()
	l.addStreams(context.WithoutCancel(ctx), id, -1)
}

func (l *legacyTokenLog) initMetrics() {
	l.metricsOnce.Do(func() {
		meters := l.meters
		if meters == nil {
			meters = otel.GetMeterProvider()
		}
		meter := meters.Meter("trustgate/configsync")
		accepts, err := meter.Int64Counter(legacyTokenAcceptsMetric,
			metric.WithDescription("Config-sync RPCs accepted with the previous signing secret or without instance_id"))
		if err != nil {
			l.logger.Warn("failed to create config-sync metric", slog.String("metric", legacyTokenAcceptsMetric), slog.String("error", err.Error()))
		} else {
			l.accepts = accepts
		}
		streams, err := meter.Int64UpDownCounter(legacyTokenStreamsMetric,
			metric.WithDescription("Open config-sync Sync streams authenticated with the previous signing secret or without instance_id"))
		if err != nil {
			l.logger.Warn("failed to create config-sync metric", slog.String("metric", legacyTokenStreamsMetric), slog.String("error", err.Error()))
		} else {
			l.streams = streams
		}
		panics, err := meter.Int64Counter(legacyTokenPanicsMetric,
			metric.WithDescription("Panics swallowed while reporting legacy config-sync tokens"))
		if err != nil {
			l.logger.Warn("failed to create config-sync metric", slog.String("metric", legacyTokenPanicsMetric), slog.String("error", err.Error()))
		} else {
			l.panics = panics
		}
	})
}

func (l *legacyTokenLog) addAccepts(ctx context.Context, id configsyncrevocation.Identity) {
	if l.accepts == nil {
		return
	}
	if id.PreviousKey {
		l.accepts.Add(ctx, 1, legacyTokenPreviousKeyAttrs)
	}
	if !id.InstanceScoped {
		l.accepts.Add(ctx, 1, legacyTokenUnscopedAttrs)
	}
}

func (l *legacyTokenLog) addStreams(ctx context.Context, id configsyncrevocation.Identity, delta int64) {
	if l.streams == nil {
		return
	}
	if id.PreviousKey {
		l.streams.Add(ctx, delta, legacyTokenPreviousKeyAttrs)
	}
	if !id.InstanceScoped {
		l.streams.Add(ctx, delta, legacyTokenUnscopedAttrs)
	}
}

func (l *legacyTokenLog) warnAll(ctx context.Context, id configsyncrevocation.Identity, instanceID string) {
	if id.PreviousKey {
		l.warn(ctx, eventTokenPreviousKey, "config-sync token accepted with the previous signing secret", id, instanceID)
	}
	if !id.InstanceScoped {
		l.warn(ctx, eventTokenWithoutInstanceID, "config-sync token accepted without instance_id; it cannot be revoked", id, instanceID)
	}
}

func (l *legacyTokenLog) warn(ctx context.Context, event, msg string, id configsyncrevocation.Identity, instanceID string) {
	// An instance-bound token already names its data plane through scope, so
	// the interceptor and the stream share one key for it. Tokens without
	// instance_id can be shared by several data planes, which Hello tells
	// apart.
	keyInstance := instanceID
	if id.InstanceScoped {
		keyInstance = ""
	}
	ok, dropped := l.admit(sha256.Sum256([]byte(event + "\x00" + id.Scope + "\x00" + keyInstance)))
	l.logSuppressed(ctx, dropped)
	if !ok {
		return
	}
	attrs := []any{slog.String("component", legacyTokenComponent), slog.String("event", event),
		slog.String("scope", truncateUTF8(id.Scope, legacyTokenLogMaxAttr))}
	if len(id.Scope) > legacyTokenLogMaxAttr {
		attrs = append(attrs, slog.Bool("scope_truncated", true))
	}
	if instanceID != "" {
		attrs = append(attrs, slog.String("instance_id", truncateUTF8(instanceID, legacyTokenLogMaxAttr)))
	}
	if id.JTI != "" {
		attrs = append(attrs, slog.String("jti_ref", logref.Opaque(id.JTI)))
	}
	l.logger.WarnContext(ctx, msg, attrs...)
}

func (l *legacyTokenLog) logSuppressed(ctx context.Context, dropped int) {
	if dropped > 0 {
		l.logger.WarnContext(ctx, "config-sync token warnings suppressed", slog.String("component", legacyTokenComponent),
			slog.String("event", eventTokenWarningsSuppressed), slog.Int("suppressed", dropped))
	}
}

func (l *legacyTokenLog) admit(key [sha256.Size]byte) (ok bool, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	dropped = l.rollLocked(now)
	if _, dup := l.seen[key]; dup {
		return false, dropped
	}
	if len(l.seen) >= legacyTokenLogMaxLines {
		l.suppressed++
		l.markPendingLocked(now)
		return false, dropped
	}
	l.seen[key] = struct{}{}
	return true, dropped
}

func (l *legacyTokenLog) rollLocked(now time.Time) int {
	if now.Sub(l.window) < legacyTokenLogInterval {
		return 0
	}
	dropped := l.suppressed
	l.window, l.suppressed = now, 0
	l.pendingUntil.Store(0)
	clear(l.seen)
	return dropped
}

// markPendingLocked records when the current interval ends in wall-clock
// time, measured from the monotonic window start, so a wall-clock step cannot
// keep the lock-free check reporting an interval that has not ended.
func (l *legacyTokenLog) markPendingLocked(now time.Time) {
	l.pendingUntil.Store(now.Add(legacyTokenLogInterval - now.Sub(l.window)).UnixNano())
}

// flushIfPending reports the suppressed count of an interval that has ended,
// so it is not lost when no further legacy token arrives. Until then it costs
// one atomic load, and one clock read while a count waits.
func (l *legacyTokenLog) flushIfPending(ctx context.Context) {
	if until := l.pendingUntil.Load(); until == 0 || l.now().UnixNano() < until {
		return
	}
	defer l.recoverReport()
	l.mu.Lock()
	now := l.now()
	dropped := l.rollLocked(now)
	if l.suppressed > 0 {
		l.markPendingLocked(now)
	}
	l.mu.Unlock()
	l.logSuppressed(ctx, dropped)
}

// recoverReport is deferred by every reporting entry point: a logger or
// exporter failure must never fail a sync call. It counts instead of logging,
// since the logger is the likely culprit.
func (l *legacyTokenLog) recoverReport() {
	if recover() != nil && l.panics != nil {
		l.panics.Add(context.Background(), 1)
	}
}

// WithLegacyTokenReports makes Sync streams report legacy tokens through the
// interceptor's reporter, so one data plane is deduplicated across its RPCs
// and its open stream keeps being reported while it lives.
func WithLegacyTokenReports(auth *AuthInterceptor) ServiceOption {
	return func(s *Service) {
		if auth != nil {
			s.legacyTokens = auth.legacyTokens
		}
	}
}
