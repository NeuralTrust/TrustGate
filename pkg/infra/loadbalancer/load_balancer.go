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
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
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
	routes           []routingdomain.Route
	backendIDs       []string
	healthRetryAfter []time.Duration
	smart            *registry.SmartRoutingConfig
	successCh        chan *registry.Registry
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
		retryAfter := time.Duration(0)
		if readmitsUnhealthy(pool.Algorithm) {
			retryAfter = defaultSmartHealthRetryInterval
			if checks := b.HealthChecks(); checks != nil && checks.Interval > 0 {
				retryAfter = time.Duration(checks.Interval) * time.Second
			}
		}
		healthRetryAfter = append(healthRetryAfter, retryAfter)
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
		routes:           pool.Routes,
		backendIDs:       backendIDs,
		healthRetryAfter: healthRetryAfter,
		smart:            pool.SmartRoutingConfig,
		successCh:        make(chan *registry.Registry, 1000),
		factory:          factory,
		done:             make(chan struct{}),
	}
	go lb.processSuccessReports()
	return lb, nil
}

// readmitsUnhealthy reports whether an unhealthy registry is offered again
// once its health-check interval has passed since it was marked down, so a
// recovered destination comes back without waiting for its health key to
// expire.
func readmitsUnhealthy(name string) bool {
	return name == algorithm.SmartRouting || name == algorithm.LowestLatency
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
		if err := redisClient.Set(ctx, key, statusJSON, time.Hour).Err(); err != nil {
			logger.Warn("failed to seed backend health in cache",
				slog.String("registry_id", b.ID.String()), slog.Any("error", err))
		}
	}
}

func (lb *LoadBalancer) processSuccessReports() {
	for {
		select {
		case b := <-lb.successCh:
			lb.performSuccessUpdate(b)
		case <-lb.done:
			return
		}
	}
}

func (lb *LoadBalancer) Close() {
	lb.closeOnce.Do(func() { close(lb.done) })
}

func (lb *LoadBalancer) ReportSuccess(b *registry.Registry) {
	select {
	case lb.successCh <- b:
	default:
	}
}

func (lb *LoadBalancer) performSuccessUpdate(b *registry.Registry) {
	ctx := context.Background()
	key := healthKey(b.ID.String())
	redisClient := lb.cache.RedisClient()
	if redisClient == nil {
		return
	}
	pipe := redisClient.Pipeline()
	status := HealthStatus{
		Healthy:   true,
		LastCheck: time.Now(),
		LastError: nil,
		Failures:  0,
	}
	statusJSON, err := json.Marshal(status)
	if err != nil {
		lb.logger.Warn("failed to marshal backend health status",
			slog.String("registry_id", b.ID.String()), slog.Any("error", err))
		return
	}
	pipe.Set(ctx, key, statusJSON, time.Hour)
	if _, err := pipe.Exec(ctx); err != nil {
		lb.logger.Debug("failed to persist backend health",
			slog.String("registry_id", b.ID.String()), slog.Any("error", err))
	}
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
		filtered := make(map[routingdomain.RouteKey]struct{}, len(exclude)+len(lb.routes))
		for key := range exclude {
			filtered[key] = struct{}{}
		}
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
	for i := 0; i < attempts; i++ {
		route := lb.strategy.Next(ctx, req, exclude)
		if route == nil || route.Registry == nil {
			break
		}
		last = route
		if isHealthy(health, route.Registry.ID.String()) {
			return routingdomain.Selection{Route: route}, nil
		}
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
// being refused; for an ejected route, AdmitCall makes that call its probe
// when no other probe holds the slot. A route both marked down and ejected
// counts from the earlier of the two: each signal moves its time on every new
// failure, and the route has been out at least since the earlier one. It
// returns nil when there is no such route.
func (lb *LoadBalancer) LastResort(
	ctx context.Context,
	exclude map[routingdomain.RouteKey]struct{},
) *routingdomain.Route {
	if lb.healthAware == nil {
		return nil
	}
	downSince := lb.downSince(ctx)
	var chosen *routingdomain.Route
	var oldest time.Time
	var chosenEjected bool
	for i := range lb.routes {
		route := lb.routes[i]
		if route.Registry == nil {
			continue
		}
		if _, skip := exclude[route.Key()]; skip {
			continue
		}
		since, down := downSince[route.Registry.ID.String()]
		ejectedAt, ejected := lb.ejectedSince(route)
		if ejected && (!down || ejectedAt.Before(since)) {
			since = ejectedAt
		}
		if !down && !ejected {
			continue
		}
		if chosen == nil || since.Before(oldest) {
			chosen, oldest, chosenEjected = &route, since, ejected
		}
	}
	if chosen == nil {
		return nil
	}
	lb.logger.Info("no healthy route left; trying the route taken out longest ago",
		slog.String("registry_id", chosen.Registry.ID.String()),
		slog.String("model", chosen.Model),
		slog.Bool("breaker_ejected", chosenEjected),
	)
	return chosen
}

func (lb *LoadBalancer) downSince(ctx context.Context) map[string]time.Time {
	raws, ok := lb.healthRecords(ctx)
	if !ok {
		return nil
	}
	downSince := make(map[string]time.Time, len(raws))
	now := time.Now()
	for i, raw := range raws {
		if parseHealthForSelection(raw, lb.healthRetryAfter[i], now) {
			continue
		}
		downSince[lb.backendIDs[i]] = parseLastCheck(raw)
	}
	return downSince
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
		lb.logger.Info("circuit breaker ejected a route",
			slog.String("registry_id", route.RegistryID().String()),
			slog.String("model", route.KeyModel()),
			slog.Bool("probe", result.Probe != 0),
			slog.Duration("retry_after", result.RetryAfter),
		)
	case latency.Readmitted:
		lb.logger.Info("circuit breaker readmitted a route",
			slog.String("registry_id", route.RegistryID().String()),
			slog.String("model", route.KeyModel()),
		)
	case latency.Unchanged:
	}
}

// EjectsRoutes reports whether the strategy takes failing routes out of the
// pool from call results, so callers read a result only when it is used.
func (lb *LoadBalancer) EjectsRoutes() bool {
	return lb.ejector != nil
}

// AdmitCall asks, right before a call to route is sent, whether the route may
// take it. For a strategy that ejects failing routes, a half-open route takes
// it as its probe and the returned token must be set on the call's result; an
// ejected route refuses it unless the call is a last resort. Any other
// strategy admits every call.
func (lb *LoadBalancer) AdmitCall(route routingdomain.Route, lastResort bool) (uint64, bool) {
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

// healthMap fetches the health status of every backend in the pool. It
// returns nil when Redis is unavailable so callers fail open.
func (lb *LoadBalancer) healthMap(ctx context.Context) map[string]bool {
	raws, ok := lb.healthRecords(ctx)
	if !ok {
		return nil
	}
	health := make(map[string]bool, len(lb.backendIDs))
	now := time.Now()
	for i, raw := range raws {
		health[lb.backendIDs[i]] = parseHealthForSelection(raw, lb.healthRetryAfter[i], now)
	}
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

func parseLastCheck(v any) time.Time {
	raw, ok := v.(string)
	if !ok {
		return time.Time{}
	}
	var status struct{ LastCheck time.Time }
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		return time.Time{}
	}
	return status.LastCheck
}

const defaultSmartHealthRetryInterval = 30 * time.Second

func parseHealthy(v any) bool {
	return parseHealthForSelection(v, 0, time.Time{})
}

func parseHealthForSelection(v any, retryAfter time.Duration, now time.Time) bool {
	raw, ok := v.(string)
	if !ok {
		return true
	}
	var status struct {
		Healthy   bool
		LastCheck time.Time
	}
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		return true
	}
	return status.Healthy || (retryAfter > 0 && !now.Before(status.LastCheck.Add(retryAfter)))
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
	key := healthKey(b.ID.String())
	failuresKey := key + ":failures"
	redisClient := lb.cache.RedisClient()
	if redisClient == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	healthCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()

	if !healthy {
		failures, incrErr := redisClient.Incr(healthCtx, failuresKey).Result()
		if incrErr != nil {
			lb.logger.ErrorContext(healthCtx, "failed to increment backend failures", slog.Any("error", incrErr))
			return
		}
		if hc.Interval > 0 {
			if expireErr := redisClient.Expire(healthCtx, failuresKey, time.Duration(hc.Interval)*time.Second).Err(); expireErr != nil {
				lb.logger.ErrorContext(healthCtx, "failed to expire backend failures", slog.Any("error", expireErr))
			}
		}
		if failures >= int64(hc.Threshold) {
			status := HealthStatus{
				Healthy:   false,
				LastCheck: time.Now(),
				LastError: err,
				Failures:  int(failures),
			}
			if cacheErr := cacheHealthStatus(healthCtx, redisClient, key, &status); cacheErr != nil {
				lb.logger.Error("failed to cache health status", slog.Any("error", cacheErr))
			}
		}
	} else {
		if delErr := redisClient.Del(healthCtx, failuresKey).Err(); delErr != nil {
			lb.logger.ErrorContext(healthCtx, "failed to clear backend failures", slog.Any("error", delErr))
		}
		status := HealthStatus{
			Healthy:   true,
			LastCheck: time.Now(),
			LastError: nil,
			Failures:  0,
		}
		if cacheErr := cacheHealthStatus(healthCtx, redisClient, key, &status); cacheErr != nil {
			lb.logger.Error("failed to cache health status", slog.Any("error", cacheErr))
		}
	}
}

func cacheHealthStatus(ctx context.Context, redisClient redis.UniversalClient, key string, status *HealthStatus) error {
	statusJSON, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("failed to marshal health status: %w", err)
	}
	return redisClient.Set(ctx, key, statusJSON, time.Hour).Err()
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
