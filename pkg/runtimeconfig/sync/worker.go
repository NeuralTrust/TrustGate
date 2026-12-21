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

package configsync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"sync"
	"time"
)

const component = "configsync"

const (
	defaultPollInterval = 5 * time.Minute
	defaultMinBackoff   = 1 * time.Second
	defaultMaxBackoff   = 30 * time.Second

	lkgStaleWarnAge = 24 * time.Hour

	backstopJitterFraction = 0.1
)

type WorkerConfig struct {
	PollInterval time.Duration
	MinBackoff   time.Duration
	MaxBackoff   time.Duration
}

type Worker[T any] struct {
	fetcher      ConfigFetcher
	store        ConfigStore[T]
	transport    StreamTransport
	lkg          *LKGStore[T]
	codec        SnapshotCodec[T]
	logger       *slog.Logger
	pollInterval time.Duration
	minBackoff   time.Duration
	maxBackoff   time.Duration
	onApplied    func(context.Context)
	status       *SnapshotStatus
	convergeMu   sync.Mutex
}

// WorkerOption customizes a Worker at construction time.
type WorkerOption[T any] func(*Worker[T])

// WithOnApplied registers a hook run after a new snapshot version is swapped
// into the store. The data plane uses it to invalidate caches derived from the
// snapshot so edits to already-served gateways take effect without a restart.
func WithOnApplied[T any](fn func(context.Context)) WorkerOption[T] {
	return func(w *Worker[T]) {
		w.onApplied = fn
	}
}

// WithStatus makes the worker report the snapshot source into status, so the
// readiness endpoint and gauges can read it. Without it the worker keeps its
// own tracker, reachable through Status.
func WithStatus[T any](status *SnapshotStatus) WorkerOption[T] {
	return func(w *Worker[T]) {
		if status != nil {
			w.status = status
		}
	}
}

// NewWorker builds a convergence worker that drives the config-sync stream
// transport for change notices/acks and the fetcher for chunked snapshot pulls.
func NewWorker[T any](
	fetcher ConfigFetcher,
	store ConfigStore[T],
	transport StreamTransport,
	lkg *LKGStore[T],
	codec SnapshotCodec[T],
	logger *slog.Logger,
	cfg WorkerConfig,
	opts ...WorkerOption[T],
) *Worker[T] {
	if logger == nil {
		logger = slog.Default()
	}
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	minBackoff := cfg.MinBackoff
	if minBackoff <= 0 {
		minBackoff = defaultMinBackoff
	}
	maxBackoff := cfg.MaxBackoff
	if maxBackoff < minBackoff {
		maxBackoff = defaultMaxBackoff
	}
	if maxBackoff < minBackoff {
		maxBackoff = minBackoff
	}
	w := &Worker[T]{
		fetcher:      fetcher,
		store:        store,
		transport:    transport,
		lkg:          lkg,
		codec:        codec,
		logger:       logger,
		pollInterval: pollInterval,
		minBackoff:   minBackoff,
		maxBackoff:   maxBackoff,
		status:       NewSnapshotStatus(nil),
	}
	for _, opt := range opts {
		opt(w)
	}
	return w
}

// Status returns the tracker of where the served snapshot came from.
func (w *Worker[T]) Status() *SnapshotStatus { return w.status }

func (w *Worker[T]) Run(ctx context.Context) error {
	w.restoreLKG()

	if err := w.Converge(ctx); err != nil && ctx.Err() == nil {
		w.logger.Error("initial converge failed",
			slog.String("component", component), slog.String("error", err.Error()))
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		w.watchLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		w.backstopLoop(ctx)
	}()
	wg.Wait()
	return ctx.Err()
}

func (w *Worker[T]) Converge(ctx context.Context) error {
	w.convergeMu.Lock()
	defer w.convergeMu.Unlock()
	sent := w.store.Version()
	raw, version, notModified, err := w.fetcher.Fetch(ctx, sent)
	if err != nil {
		return fmt.Errorf("configsync: fetch snapshot: %w", err)
	}
	if notModified {
		// The header confirms this snapshot only when its version is the etag
		// we sent. A mismatch is not a converge, so LastConvergedAt stays put.
		if version != sent {
			w.logger.Warn("not-modified snapshot version does not match the etag sent",
				slog.String("component", component),
				slog.String("etag", sent),
				slog.String("version", version))
			return nil
		}
		w.status.ConfirmLive()
		return nil
	}
	if version == "" {
		return fmt.Errorf("%w: snapshot response has no version", ErrIntegrity)
	}
	if !w.fetcherVerifies(version) {
		if computed := w.codec.Version(raw); version != computed {
			return fmt.Errorf("%w: etag %q != body sha256 %q", ErrIntegrity, version, computed)
		}
	}
	snapshot, err := w.decode(ctx, raw)
	if err != nil {
		return fmt.Errorf("configsync: decode snapshot: %w", err)
	}
	versioned := &Versioned[T]{Version: version, Snapshot: snapshot, Raw: raw}
	w.status.MarkLive(version)
	w.store.Swap(versioned)
	if w.onApplied != nil {
		w.onApplied(ctx)
	}
	w.persist(versioned)
	w.logger.Info("applied config snapshot",
		slog.String("component", component),
		slog.String("version", versioned.Version),
		slog.Int("bytes", len(raw)))
	if err := w.transport.Ack(ctx, versioned.Version); err != nil && ctx.Err() == nil {
		w.logger.Warn("failed to ack applied version",
			slog.String("component", component),
			slog.String("version", versioned.Version),
			slog.String("error", err.Error()))
	}
	return nil
}

func (w *Worker[T]) decode(ctx context.Context, raw []byte) (T, error) {
	snapshot, err := w.codec.Decode(raw)
	if err == nil {
		return snapshot, nil
	}
	if recoverer, ok := w.fetcher.(DecodeRecoverer); ok && recoverer.RecoverDecode(ctx, err) {
		return w.codec.Decode(raw)
	}
	return snapshot, err
}

func (w *Worker[T]) fetcherVerifies(version string) bool {
	verifier, ok := w.fetcher.(VerifyingFetcher)
	return ok && verifier.Verifies(version)
}

func (w *Worker[T]) restoreLKG() {
	if w.lkg == nil {
		return
	}
	v, err := w.lkg.Load()
	if err != nil {
		if errors.Is(err, ErrLKGCorrupt) {
			w.logger.Warn("discarding corrupt last-known-good snapshot",
				slog.String("component", component), slog.String("error", err.Error()))
			return
		}
		w.logger.Warn("failed to load last-known-good snapshot",
			slog.String("component", component), slog.String("error", err.Error()))
		return
	}
	if v != nil {
		age, ageKnown := w.lkg.Age()
		// Mark before the swap so the status never reads none while the store is loaded.
		w.status.MarkLKG(v.Version, age)
		w.store.Swap(v)
		attrs := []any{
			slog.String("component", component),
			slog.String("version", v.Version),
		}
		if ageKnown {
			attrs = append(attrs, slog.Duration("age", age))
			if age > lkgStaleWarnAge {
				w.logger.Warn("restored last-known-good snapshot is stale; serving old config until the control plane is reachable", attrs...)
				return
			}
		}
		w.logger.Info("restored last-known-good snapshot", attrs...)
	}
}

func (w *Worker[T]) persist(v *Versioned[T]) {
	if w.lkg == nil {
		return
	}
	if err := w.lkg.Persist(v); err != nil {
		w.logger.Warn("failed to persist last-known-good snapshot",
			slog.String("component", component), slog.String("error", err.Error()))
	}
}

func (w *Worker[T]) watchLoop(ctx context.Context) {
	backoff := w.minBackoff
	refused := false
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		_, err := w.transport.Watch(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// A stream that stayed up at least maxBackoff was healthy: its
			// break starts a fresh backoff, not the old streak.
			if time.Since(started) >= w.maxBackoff {
				backoff = w.minBackoff
			}
			// A refused token stays refused until it is replaced: report the
			// streak once, retry at the slowest pace, and skip the catch-up
			// converge, which the control plane would refuse too.
			if errors.Is(err, ErrTransportUnauthenticated) {
				if !refused {
					w.logger.Error("config-sync token refused by the control plane; serving the last applied snapshot until the token is replaced",
						slog.String("component", component), slog.String("error", err.Error()))
					refused = true
				}
				backoff = w.maxBackoff
				if !sleep(ctx, backoff) {
					return
				}
				continue
			}
			refused = false
			w.logWatchError(err)
			if !sleep(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff, w.maxBackoff)
			// A version broadcast while the stream was down is never replayed on
			// reconnect, so converge to catch up; when nothing changed this is a
			// cheap not-modified fetch. Without it a missed notice would wait for
			// the poll backstop.
			if cerr := w.Converge(ctx); cerr != nil && ctx.Err() == nil {
				w.logger.Warn("catch-up converge after stream break failed",
					slog.String("component", component), slog.String("error", cerr.Error()))
			}
			continue
		}
		backoff = w.minBackoff
		refused = false
		if err := w.Converge(ctx); err != nil && ctx.Err() == nil {
			w.logger.Error("converge after notification failed",
				slog.String("component", component), slog.String("error", err.Error()))
		}
	}
}

// logWatchError records a broken watch stream, demoting expected, self-healing
// disconnects (control-plane rollout GOAWAY, transient unavailability) to WARN
// so routine control-plane restarts do not raise ERROR alarms; unexpected
// failures stay at ERROR.
func (w *Worker[T]) logWatchError(err error) {
	if errors.Is(err, ErrTransportUnavailable) {
		w.logger.Warn("config stream disconnected; reconnecting",
			slog.String("component", component), slog.String("error", err.Error()))
		return
	}
	w.logger.Error("change stream watch failed",
		slog.String("component", component), slog.String("error", err.Error()))
}

// logBackstopError logs a transient transport failure at WARN, like
// logWatchError; the next poll retries it.
func (w *Worker[T]) logBackstopError(err error) {
	if errors.Is(err, ErrTransportUnavailable) {
		w.logger.Warn("backstop converge failed; retrying at the next poll",
			slog.String("component", component), slog.String("error", err.Error()))
		return
	}
	w.logger.Error("backstop converge failed",
		slog.String("component", component), slog.String("error", err.Error()))
}

func (w *Worker[T]) backstopLoop(ctx context.Context) {
	timer := time.NewTimer(jittered(w.pollInterval))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := w.Converge(ctx); err != nil && ctx.Err() == nil {
				w.logBackstopError(err)
			}
			timer.Reset(jittered(w.pollInterval))
		}
	}
}

func jittered(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	spread := float64(base) * backstopJitterFraction
	return base + time.Duration((rand.Float64()*2-1)*spread) // #nosec G404
}

func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextBackoff(current, max time.Duration) time.Duration {
	next := current * 2
	if next > max {
		return max
	}
	return next
}
