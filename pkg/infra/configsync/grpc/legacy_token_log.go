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

const (
	legacyEventPreviousKey = iota
	legacyEventUnscoped
	legacyEventCount
)

var legacyEventAttrs = [legacyEventCount]metric.ObserveOption{
	legacyEventPreviousKey: metric.WithAttributeSet(attribute.NewSet(attribute.String("event", eventTokenPreviousKey))),
	legacyEventUnscoped:    metric.WithAttributeSet(attribute.NewSet(attribute.String("event", eventTokenWithoutInstanceID))),
}

// legacyTokenLog reports accepted tokens that block finishing a signing-key
// rotation: ones only the previous secret verifies, and signed ones without
// instance_id, which revocation cannot address. No single signal proves the
// previous secret unused: legacy_token_accepts sees every RPC but a Sync
// stream only when it opens, and legacy_token_streams sees open Sync streams
// only. Both are observed from atomic counts, so every replica exports both
// events from boot, at zero while idle, and an absent series means metrics
// are off rather than no legacy tokens. Logs are a deduplicated, capped
// sample.
type legacyTokenLog struct {
	logger *slog.Logger
	now    func() time.Time
	// base anchors pendingUntil to the monotonic clock: the lock-free flush
	// check compares offsets from it, so a wall-clock step cannot move it.
	base         time.Time
	pendingUntil atomic.Int64

	accepts [legacyEventCount]atomic.Int64
	streams [legacyEventCount]atomic.Int64
	panics  atomic.Int64

	mu         sync.Mutex
	window     time.Time
	seen       map[[sha256.Size]byte]struct{}
	suppressed int
}

func newLegacyTokenLog(logger *slog.Logger) *legacyTokenLog {
	return newLegacyTokenLogWithMeters(logger, otel.GetMeterProvider())
}

func newLegacyTokenLogWithMeters(logger *slog.Logger, meters metric.MeterProvider) *legacyTokenLog {
	l := &legacyTokenLog{logger: logger, now: time.Now, base: time.Now(), seen: make(map[[sha256.Size]byte]struct{})}
	l.registerMetrics(meters)
	return l
}

func (l *legacyTokenLog) registerMetrics(meters metric.MeterProvider) {
	meter := meters.Meter("trustgate/configsync")
	accepts, err := meter.Int64ObservableCounter(legacyTokenAcceptsMetric,
		metric.WithDescription("Config-sync RPCs accepted with the previous signing secret or without instance_id"))
	if err != nil {
		l.metricError(legacyTokenAcceptsMetric, err)
		return
	}
	streams, err := meter.Int64ObservableUpDownCounter(legacyTokenStreamsMetric,
		metric.WithDescription("Open config-sync Sync streams authenticated with the previous signing secret or without instance_id"))
	if err != nil {
		l.metricError(legacyTokenStreamsMetric, err)
		return
	}
	panics, err := meter.Int64ObservableCounter(legacyTokenPanicsMetric,
		metric.WithDescription("Panics swallowed while reporting legacy config-sync tokens"))
	if err != nil {
		l.metricError(legacyTokenPanicsMetric, err)
		return
	}
	_, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		for event, attrs := range legacyEventAttrs {
			o.ObserveInt64(accepts, l.accepts[event].Load(), attrs)
			o.ObserveInt64(streams, l.streams[event].Load(), attrs)
		}
		o.ObserveInt64(panics, l.panics.Load())
		return nil
	}, accepts, streams, panics)
	if err != nil {
		l.metricError("trustgate.configsync.legacy_token callback", err)
	}
}

func (l *legacyTokenLog) metricError(name string, err error) {
	l.logger.Warn("failed to create config-sync metric", slog.String("metric", name), slog.String("error", err.Error()))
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
	l.add(&l.accepts, id, 1)
	defer l.recoverReport()
	if warn {
		l.warnAll(ctx, id, "")
	}
}

func (l *legacyTokenLog) streamOpened(ctx context.Context, id configsyncrevocation.Identity, instanceID string) {
	if l == nil || !isLegacyToken(id) {
		return
	}
	l.add(&l.streams, id, 1)
	defer l.recoverReport()
	l.warnAll(ctx, id, boundInstanceID(instanceID))
}

func (l *legacyTokenLog) streamAlive(ctx context.Context, id configsyncrevocation.Identity, instanceID string) {
	if l == nil {
		return
	}
	if !isLegacyToken(id) {
		l.flushIfPending(ctx)
		return
	}
	if ctx.Err() != nil {
		return
	}
	defer l.recoverReport()
	l.warnAll(ctx, id, boundInstanceID(instanceID))
}

func (l *legacyTokenLog) streamClosed(id configsyncrevocation.Identity) {
	if l == nil || !isLegacyToken(id) {
		return
	}
	l.add(&l.streams, id, -1)
}

// boundInstanceID caps the client-chosen Hello instance_id before it is
// hashed or logged, so a huge id costs nothing per heartbeat.
func boundInstanceID(instanceID string) string {
	if len(instanceID) <= legacyTokenLogMaxAttr {
		return instanceID
	}
	return truncateUTF8(instanceID, legacyTokenLogMaxAttr)
}

func (l *legacyTokenLog) add(counts *[legacyEventCount]atomic.Int64, id configsyncrevocation.Identity, delta int64) {
	if id.PreviousKey {
		counts[legacyEventPreviousKey].Add(delta)
	}
	if !id.InstanceScoped {
		counts[legacyEventUnscoped].Add(delta)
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
		attrs = append(attrs, slog.String("instance_id", instanceID))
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
		l.markPendingLocked()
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

func (l *legacyTokenLog) markPendingLocked() {
	l.pendingUntil.Store(int64(l.window.Add(legacyTokenLogInterval).Sub(l.base)))
}

// flushIfPending reports the suppressed count of an interval that has ended,
// so it is not lost when no further legacy token arrives. Until then it costs
// one atomic load, and one clock read while a count waits.
func (l *legacyTokenLog) flushIfPending(ctx context.Context) {
	if until := l.pendingUntil.Load(); until == 0 || int64(l.now().Sub(l.base)) < until {
		return
	}
	defer l.recoverReport()
	l.logSuppressed(ctx, l.rollPending())
}

func (l *legacyTokenLog) rollPending() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rollLocked(l.now())
}

// recoverReport is deferred by every reporting entry point: a logger failure
// must never fail a sync call. It counts instead of logging, since the logger
// is the likely culprit.
func (l *legacyTokenLog) recoverReport() {
	if recover() != nil {
		l.panics.Add(1)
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
