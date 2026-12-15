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

package loadbalancer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/secretref"

	"github.com/NeuralTrust/TrustGate/pkg/domain/embedding"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
	"github.com/redis/go-redis/v9"
)

// RedisProvider is the narrow cache dependency the load balancer needs: access
// to the shared Redis client used for backend health reads and writes. It is a
// segregated view of the broader cache client so the balancer does not depend
// on gateway caching or TTL-map management it never uses.
type RedisProvider interface {
	RedisClient() redis.UniversalClient
}

type Pool struct {
	ID                 string
	Routes             []routingdomain.Route
	Algorithm          string
	EmbeddingConfig    *registry.EmbeddingConfig
	SmartRoutingConfig *registry.SmartRoutingConfig
	// LatencyConfig tunes lowest-latency; nil means the defaults.
	LatencyConfig *latencydomain.Config
	// ProbeLease is how long a readmission probe keeps other requests off a
	// registry that is past its retry window; zero means the default, 70 s.
	ProbeLease time.Duration
}

type LoadBalancer struct {
	strategy         Strategy
	healthAware      HealthAware
	observer         LatencyObserver
	explainer        Explainer
	ejector          Ejector
	logger           *slog.Logger
	cache            RedisProvider
	poolID           string
	poolSize         int
	probeLease       time.Duration
	probes           probeState
	routes           []routingdomain.Route
	backendIDs       []string
	healthRetryAfter []time.Duration
	smart            *registry.SmartRoutingConfig
	successCh        chan successReport
	factory          Factory
	done             chan struct{}
	closeOnce        sync.Once
}

func NewLoadBalancer(
	factory Factory,
	pool Pool,
	logger *slog.Logger,
	cacheClient RedisProvider,
) (*LoadBalancer, error) {
	ctx := context.Background()

	// Health is tracked per registry, not per route.
	poolRegistries := routingdomain.DistinctRegistries(pool.Routes)
	seedInitialHealth(ctx, cacheClient, poolRegistries, logger)

	var embeddingCfg *embedding.Config
	if pool.EmbeddingConfig != nil {
		embeddingCfg = backendEmbeddingToDomain(pool.EmbeddingConfig)
	}

	strategy, err := factory.CreateStrategy(StrategyInput{
		Algorithm:          pool.Algorithm,
		Routes:             pool.Routes,
		EmbeddingConfig:    embeddingCfg,
		SmartRoutingConfig: pool.SmartRoutingConfig,
		LatencyConfig:      pool.LatencyConfig,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create load balancing strategy: %w", err)
	}

	backendIDs := make([]string, 0, len(poolRegistries))
	healthRetryAfter := make([]time.Duration, 0, len(poolRegistries))
	for _, b := range poolRegistries {
		backendIDs = append(backendIDs, b.ID.String())
		healthRetryAfter = append(healthRetryAfter, healthRetryInterval(b))
	}

	healthAware, _ := strategy.(HealthAware)
	observer, _ := strategy.(LatencyObserver)
	explainer, _ := strategy.(Explainer)
	ejector, _ := strategy.(Ejector)
	lb := &LoadBalancer{
		strategy:         strategy,
		healthAware:      healthAware,
		observer:         observer,
		explainer:        explainer,
		ejector:          ejector,
		logger:           logger,
		cache:            cacheClient,
		poolID:           pool.ID,
		poolSize:         len(pool.Routes),
		probeLease:       probeLeaseOrDefault(pool.ProbeLease),
		routes:           pool.Routes,
		backendIDs:       backendIDs,
		healthRetryAfter: healthRetryAfter,
		smart:            pool.SmartRoutingConfig,
		successCh:        make(chan successReport, 1000),
		factory:          factory,
		done:             make(chan struct{}),
	}
	go lb.processSuccessReports()
	return lb, nil
}

// healthRetryInterval is how long after a registry is marked down it is
// offered for selection again, whatever the algorithm: without it, a registry
// that gets no traffic never records the success that would clear it, and is
// skipped until its health key expires. The down record itself expires after
// healthRecordTTL, so a longer interval would never take effect.
func healthRetryInterval(b *registry.Registry) time.Duration {
	if checks := b.HealthChecks(); checks != nil && checks.Interval > 0 {
		return min(time.Duration(checks.Interval)*time.Second, healthRecordTTL)
	}
	return defaultHealthRetryInterval
}

func probeLeaseOrDefault(lease time.Duration) time.Duration {
	if lease > 0 {
		return lease
	}
	return defaultProbeLease
}

func (lb *LoadBalancer) Routes() []routingdomain.Route {
	return lb.routes
}

func (lb *LoadBalancer) Algorithm() string {
	return lb.strategy.Name()
}

func (lb *LoadBalancer) SmartRouting() *registry.SmartRoutingConfig {
	return lb.smart
}

func healthKey(backendID string) string {
	return fmt.Sprintf("lb:health:%s", backendID)
}

func failuresKey(backendID string) string {
	return healthKey(backendID) + ":failures"
}

func seedInitialHealth(
	ctx context.Context,
	cacheClient RedisProvider,
	registries []*registry.Registry,
	logger *slog.Logger,
) {
	redisClient := cacheClient.RedisClient()
	if redisClient == nil {
		return
	}
	now := time.Now()
	for _, b := range registries {
		key := healthKey(b.ID.String())
		if exists, err := redisClient.Exists(ctx, key).Result(); err == nil && exists > 0 {
			continue
		}
		status := &HealthStatus{Healthy: true, LastCheck: now}
		statusJSON, err := json.Marshal(status)
		if err != nil {
			logger.Warn("failed to marshal health status for cache", slog.Any("error", err))
			continue
		}
		if err := redisClient.Set(ctx, key, statusJSON, healthRecordTTL).Err(); err != nil {
			logger.Warn("failed to seed backend health in cache",
				slog.String("registry_id", b.ID.String()), slog.Any("error", err))
		}
	}
}

func (lb *LoadBalancer) processSuccessReports() {
	for {
		select {
		case report := <-lb.successCh:
			lb.performSuccessUpdate(report)
		case <-lb.done:
			return
		}
	}
}

func (lb *LoadBalancer) Close() {
	lb.closeOnce.Do(func() { close(lb.done) })
}

type successReport struct {
	registry *registry.Registry
	at       time.Time
}

func (lb *LoadBalancer) ReportSuccess(b *registry.Registry) {
	select {
	case lb.successCh <- successReport{registry: b, at: time.Now()}:
	default:
	}
}

func (lb *LoadBalancer) performSuccessUpdate(report successReport) {
	redisClient := lb.cache.RedisClient()
	if redisClient == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthWriteTimeout)
	defer cancel()
	if err := markHealthy(ctx, redisClient, report.registry.ID.String(), report.at); err != nil {
		lb.logger.Debug("failed to persist backend health",
			slog.String("registry_id", report.registry.ID.String()), slog.Any("error", err))
	}
}

// markHealthy records a success observed at the given time. Only a recovery
// writes: a registry that is already healthy keeps its failure count, so
// failures within one interval still add up to the threshold even with
// successes (or a client's 4xx) between them. A success observed before the
// registry was marked down is stale, because the asynchronous success worker
// can run after a newer failure, and is dropped.
func markHealthy(ctx context.Context, redisClient redis.UniversalClient, backendID string, at time.Time) error {
	key := healthKey(backendID)
	raw, err := redisClient.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read backend health: %w", err)
	}
	var stored struct {
		Healthy   bool
		LastCheck time.Time
	}
	if json.Unmarshal([]byte(raw), &stored) == nil && (stored.Healthy || stored.LastCheck.After(at)) {
		return nil
	}
	statusJSON, err := json.Marshal(HealthStatus{Healthy: true, LastCheck: at})
	if err != nil {
		return fmt.Errorf("marshal backend health: %w", err)
	}
	pipe := redisClient.Pipeline()
	pipe.Set(ctx, key, statusJSON, healthRecordTTL)
	pipe.Del(ctx, failuresKey(backendID))
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("write backend recovery: %w", err)
	}
	return nil
}

func (lb *LoadBalancer) NextRoute(
	ctx context.Context,
	req *infracontext.RequestContext,
	exclude map[routingdomain.RouteKey]struct{},
) (*routingdomain.Route, error) {
	sel, err := lb.Select(ctx, req, exclude)
	return sel.Route, err
}

// Select picks the next route as NextRoute does and, for a health-aware
// strategy that explains its choices, says why and on which latency estimate.
// For any other strategy the Selection carries only the route.
func (lb *LoadBalancer) Select(
	ctx context.Context,
	req *infracontext.RequestContext,
	exclude map[routingdomain.RouteKey]struct{},
) (routingdomain.Selection, error) {
	attempts := lb.poolSize
	if attempts < 1 {
		attempts = 1
	}
	health := lb.healthMap(ctx)
	if lb.healthAware != nil {
		filtered := cloneExclude(exclude, len(lb.routes))
		for _, route := range lb.routes {
			if route.Registry == nil || !isHealthy(health, route.Registry.ID.String()) {
				filtered[route.Key()] = struct{}{}
			}
		}
		sel := lb.choose(ctx, req, filtered)
		if sel.Route == nil {
			return routingdomain.Selection{}, lb.healthAware.NoRouteError()
		}
		return sel, nil
	}
	var last *routingdomain.Route
	skip, copied := exclude, false
	for i := 0; i < attempts; i++ {
		route := lb.strategy.Next(ctx, req, skip)
		if route == nil || route.Registry == nil {
			break
		}
		last = route
		if isHealthy(health, route.Registry.ID.String()) {
			return routingdomain.Selection{Route: route}, nil
		}
		// Concurrent requests move a rotating strategy on between two calls,
		// so the same unhealthy route can come back; without excluding it the
		// loop would run out and fail open on it while healthy routes remain.
		if !copied {
			skip, copied = cloneExclude(exclude, len(lb.routes)), true
		}
		skip[route.Key()] = struct{}{}
	}
	if last != nil {
		lb.logger.Info("all routes unhealthy; using last candidate as fallback",
			slog.String("registry_id", last.Registry.ID.String()),
			slog.String("provider", last.Registry.Provider()),
			slog.String("model", last.Model),
		)
		return routingdomain.Selection{Route: last}, nil
	}
	return routingdomain.Selection{}, fmt.Errorf("no available routes")
}

func (lb *LoadBalancer) choose(
	ctx context.Context,
	req *infracontext.RequestContext,
	exclude map[routingdomain.RouteKey]struct{},
) routingdomain.Selection {
	if lb.explainer != nil {
		return lb.explainer.Select(exclude)
	}
	return routingdomain.Selection{Route: lb.strategy.Next(ctx, req, exclude)}
}

func cloneExclude(exclude map[routingdomain.RouteKey]struct{}, extra int) map[routingdomain.RouteKey]struct{} {
	out := make(map[routingdomain.RouteKey]struct{}, len(exclude)+extra)
	for key := range exclude {
		out[key] = struct{}{}
	}
	return out
}

// ObservesLatency reports whether the strategy learns from call latencies, so
// the forwarder measures a call only when someone reads the measurement.
func (lb *LoadBalancer) ObservesLatency() bool {
	return lb.observer != nil
}

// ReportLatency hands what the forwarder observed of a call to route to the
// strategy. It does nothing for a strategy that does not route by latency.
func (lb *LoadBalancer) ReportLatency(route routingdomain.Route, obs latency.Observation) {
	if lb.observer != nil {
		lb.observer.Observe(route, obs)
	}
}

// LastResort returns, for a health-aware strategy whose pool has no healthy
// route left, the route not in exclude that was taken out longest ago, either
// marked down in the shared health records or ejected by the strategy: the one
// most likely to have recovered. The request fails open on it rather than
// being refused; for an ejected route, AdmitRoute makes that call its probe
// when no other probe holds the slot. A route both marked down and ejected
// counts from the earlier of the two: each signal moves its time on every new
// failure, and the route has been out at least since the earlier one. A
// registry this load balancer saw held by another request's readmission probe
// in the last few seconds is chosen only when no other route is left, so a
// hung probe draws less of the fail-open traffic. It returns nil when there is
// no such route.
func (lb *LoadBalancer) LastResort(
	ctx context.Context,
	exclude map[routingdomain.RouteKey]struct{},
) *routingdomain.Route {
	if lb.healthAware == nil {
		return nil
	}
	down := lb.downRecords(ctx)
	var chosen *routingdomain.Route
	var oldest time.Time
	var chosenEjected, chosenHeld bool
	for i := range lb.routes {
		route := lb.routes[i]
		if route.Registry == nil {
			continue
		}
		if _, skip := exclude[route.Key()]; skip {
			continue
		}
		record, isDown := down[route.Registry.ID.String()]
		since, held := record.since, isDown && record.held
		ejectedAt, ejected := lb.ejectedSince(route)
		if ejected && (!isDown || ejectedAt.Before(since)) {
			since = ejectedAt
		}
		if !isDown && !ejected {
			continue
		}
		better := chosen == nil ||
			(chosenHeld && !held) ||
			(chosenHeld == held && since.Before(oldest))
		if better {
			chosen, oldest, chosenEjected, chosenHeld = &route, since, ejected, held
		}
	}
	if chosen == nil {
		return nil
	}
	// Every request picks a last resort while no route is left, so this
	// repeats; the route going out is logged once, by the breaker or the
	// readmission probe.
	lb.logger.Debug("no healthy route left; trying the route taken out longest ago",
		slog.String("registry_id", chosen.Registry.ID.String()),
		slog.String("model", chosen.Model),
		slog.Bool("breaker_ejected", chosenEjected),
	)
	return chosen
}

// downRecord is a registry marked down in the shared health records: since
// when, and whether this load balancer saw another request holding its
// readmission probe.
type downRecord struct {
	since time.Time
	held  bool
}

func (lb *LoadBalancer) downRecords(ctx context.Context) map[string]downRecord {
	raws, ok := lb.healthRecords(ctx)
	if !ok {
		return nil
	}
	down := make(map[string]downRecord, len(raws))
	now := time.Now()
	for i, raw := range raws {
		healthy, probe, downAt := parseHealthState(raw, lb.healthRetryAfter[i], now)
		if healthy {
			continue
		}
		id := lb.backendIDs[i]
		down[id] = downRecord{since: downAt, held: probe && lb.heldElsewhere(newHeldKey(id, downAt), lb.probeClock())}
	}
	return down
}

func (lb *LoadBalancer) ejectedSince(route routingdomain.Route) (time.Time, bool) {
	if lb.ejector == nil {
		return time.Time{}, false
	}
	return lb.ejector.EjectedSince(route)
}

// ReportResult hands the result of a call to route to a strategy that ejects
// failing routes. It does nothing for any other strategy.
func (lb *LoadBalancer) ReportResult(route routingdomain.Route, result routingdomain.CallResult) {
	if lb.ejector == nil {
		return
	}
	switch lb.ejector.ObserveResult(route, result) {
	case latency.Ejected:
		lb.logger.Info("circuit breaker ejected a route", breakerAttrs(route, result)...)
	case latency.ProbeFailed:
		lb.logger.Info("circuit breaker probe failed; the route stays out", breakerAttrs(route, result)...)
	case latency.LastResortFailed:
		// Every request tries a route while none is left, so this repeats.
		lb.logger.Debug("last resort call to an ejected route failed", breakerAttrs(route, result)...)
	case latency.Readmitted:
		lb.logger.Info("circuit breaker readmitted a route", breakerAttrs(route, routingdomain.CallResult{})...)
	case latency.Unchanged:
	}
}

func breakerAttrs(route routingdomain.Route, result routingdomain.CallResult) []any {
	attrs := []any{
		slog.String("registry_id", route.RegistryID().String()),
		slog.String("model", route.KeyModel()),
	}
	if result.RetryAfter > 0 {
		attrs = append(attrs, slog.String("retry_after", result.RetryAfter.String()))
	}
	return attrs
}

// EjectsRoutes reports whether the strategy takes failing routes out of the
// pool from call results, so callers read a result only when it is used.
func (lb *LoadBalancer) EjectsRoutes() bool {
	return lb.ejector != nil
}

// AdmitRoute asks the strategy's circuit breaker, right before a call to route
// is sent, whether the route may take it. For a strategy that ejects failing
// routes, a half-open route takes
// it as its probe and the returned token must be set on the call's result; an
// ejected route refuses it unless the call is a last resort. Any other
// strategy admits every call.
func (lb *LoadBalancer) AdmitRoute(route routingdomain.Route, lastResort bool) (uint64, bool) {
	if lb.ejector == nil {
		return 0, true
	}
	return lb.ejector.AdmitCall(route, lastResort)
}

// RouteEjected reports whether the strategy currently holds route out of the
// pool, so the caller stops retrying it within the same request.
func (lb *LoadBalancer) RouteEjected(route routingdomain.Route) bool {
	_, ejected := lb.ejectedSince(route)
	return ejected
}

// healthMap fetches the health status of every backend in the pool. A down
// backend past its retry window is offered for selection, unless this replica
// knows another request holds its readmission probe; AdmitCall then decides,
// at send, which single call may probe it. It returns nil when Redis is
// unavailable so callers fail open.
func (lb *LoadBalancer) healthMap(ctx context.Context) map[string]bool {
	raws, ok := lb.healthRecords(ctx)
	if !ok {
		if ctx.Err() == nil {
			lb.publishDown(nil)
		}
		return nil
	}
	health := make(map[string]bool, len(lb.backendIDs))
	var down map[string]downState
	now := time.Now()
	clock := lb.probeClock()
	for i, raw := range raws {
		id := lb.backendIDs[i]
		healthy, probe, downAt := parseHealthState(raw, lb.healthRetryAfter[i], now)
		health[id] = healthy
		if healthy {
			continue
		}
		if down == nil {
			down = make(map[string]downState, len(raws))
		}
		down[id] = downState{downAt: downAt, probe: probe}
		if probe {
			health[id] = !lb.heldElsewhere(newHeldKey(id, downAt), clock)
		}
	}
	lb.publishDown(down)
	return health
}

// healthRecords reads the stored health of every backend in the pool, in
// backendIDs order, with one pipelined round trip of single-key GETs, avoiding
// a round trip per candidate on the hot path. It is not an MGET: the keys hash
// to different slots, which a cluster-mode Redis rejects with CROSSSLOT. A
// missing key reads as nil; ok is false when Redis is unavailable.
func (lb *LoadBalancer) healthRecords(ctx context.Context) ([]any, bool) {
	redisClient := lb.cache.RedisClient()
	if redisClient == nil || len(lb.backendIDs) == 0 {
		return nil, false
	}
	pipe := redisClient.Pipeline()
	cmds := make([]*redis.StringCmd, len(lb.backendIDs))
	for i, id := range lb.backendIDs {
		cmds[i] = pipe.Get(ctx, healthKey(id))
	}
	// Exec returns the first command error, including redis.Nil for a missing
	// key; each command is inspected below instead.
	_, _ = pipe.Exec(ctx)
	raws := make([]any, len(cmds))
	for i, cmd := range cmds {
		raw, err := cmd.Result()
		switch {
		case err == nil:
			raws[i] = raw
		case errors.Is(err, redis.Nil):
			raws[i] = nil
		default:
			return nil, false
		}
	}
	return raws, true
}

const (
	defaultHealthRetryInterval = 30 * time.Second
	healthRecordTTL            = time.Hour
	healthWriteTimeout         = 2 * time.Second
)

func parseHealthy(v any) bool {
	healthy, _, _ := parseHealthState(v, 0, time.Time{})
	return healthy
}

func isHealthy(health map[string]bool, backendID string) bool {
	if health == nil {
		return true
	}
	healthy, ok := health[backendID]
	return !ok || healthy
}

func (lb *LoadBalancer) ReportFailure(ctx context.Context, b *registry.Registry, err error) {
	lb.UpdateBackendHealth(ctx, b, false, err)
}

func (lb *LoadBalancer) UpdateBackendHealth(ctx context.Context, b *registry.Registry, healthy bool, err error) {
	hc := b.HealthChecks()
	if hc == nil || !hc.Passive {
		return
	}
	backendID := b.ID.String()
	redisClient := lb.cache.RedisClient()
	if redisClient == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	healthCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthWriteTimeout)
	defer cancel()

	if healthy {
		if markErr := markHealthy(healthCtx, redisClient, backendID, time.Now()); markErr != nil {
			lb.logger.ErrorContext(healthCtx, "failed to record backend recovery", slog.Any("error", markErr))
		}
		return
	}
	lb.recordFailure(healthCtx, redisClient, backendID, hc, err)
}

func (lb *LoadBalancer) recordFailure(
	ctx context.Context,
	redisClient redis.UniversalClient,
	backendID string,
	hc *registry.HealthChecks,
	cause error,
) {
	counterKey := failuresKey(backendID)
	interval := time.Duration(hc.Interval) * time.Second
	pipe := redisClient.Pipeline()
	incr := pipe.Incr(ctx, counterKey)
	if interval > 0 {
		pipe.Expire(ctx, counterKey, interval)
	}
	_, _ = pipe.Exec(ctx)
	failures, incrErr := incr.Result()
	if incrErr != nil {
		lb.logger.ErrorContext(ctx, "failed to increment backend failures", slog.Any("error", incrErr))
		return
	}
	if failures < int64(hc.Threshold) {
		return
	}
	statusJSON, marshalErr := json.Marshal(HealthStatus{
		Healthy:   false,
		LastCheck: time.Now(),
		LastError: cause,
		Failures:  int(failures),
	})
	if marshalErr != nil {
		lb.logger.ErrorContext(ctx, "failed to marshal health status", slog.Any("error", marshalErr))
		return
	}
	// Once a registry is marked down, its failure count lives as long as the
	// down record, so the first failure after readmission marks it down again
	// instead of counting to the threshold from zero. Only a recovery, or the
	// record expiring, clears it.
	pipe = redisClient.Pipeline()
	set := pipe.Set(ctx, healthKey(backendID), statusJSON, healthRecordTTL)
	pipe.Expire(ctx, counterKey, healthRecordTTL)
	_, _ = pipe.Exec(ctx)
	if setErr := set.Err(); setErr != nil {
		lb.logger.ErrorContext(ctx, "failed to cache health status", slog.Any("error", setErr))
		if interval > 0 {
			_ = redisClient.Expire(ctx, counterKey, interval).Err()
		}
	}
}

func backendEmbeddingToDomain(c *registry.EmbeddingConfig) *embedding.Config {
	out := &embedding.Config{
		Provider: c.Provider,
		Model:    c.Model,
	}
	if c.Auth != nil {
		out.Credentials = embedding.Credentials{
			APIKey:      secretref.Literal(c.Auth.APIKey),
			HeaderName:  c.Auth.HeaderName,
			HeaderValue: secretref.Literal(c.Auth.HeaderValue),
		}
		if out.Credentials.APIKey == "" && out.Credentials.HeaderValue != "" {
			out.Credentials.APIKey = out.Credentials.HeaderValue
		}
	}
	return out
}
