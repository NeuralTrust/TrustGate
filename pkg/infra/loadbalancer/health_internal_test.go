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
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
)

func TestParseHealthy(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		val  any
		want bool
	}{
		{name: "missing key (nil)", val: nil, want: true},
		{name: "non-string value", val: 42, want: true},
		{name: "malformed json", val: "not-json", want: true},
		{name: "healthy status", val: `{"healthy":true}`, want: true},
		{name: "unhealthy status", val: `{"healthy":false}`, want: false},
		{name: "serialized error", val: `{"Healthy":false,"LastError":{}}`, want: false},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := parseHealthy(tc.val); got != tc.want {
				t.Fatalf("parseHealthy(%v) = %v, want %v", tc.val, got, tc.want)
			}
		})
	}
}

func TestIsHealthy(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		health  map[string]bool
		backend string
		want    bool
	}{
		{name: "nil map fails open", health: nil, backend: "a", want: true},
		{name: "unknown backend fails open", health: map[string]bool{"a": false}, backend: "b", want: true},
		{name: "healthy backend", health: map[string]bool{"a": true}, backend: "a", want: true},
		{name: "unhealthy backend", health: map[string]bool{"a": false}, backend: "a", want: false},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isHealthy(tc.health, tc.backend); got != tc.want {
				t.Fatalf("isHealthy(%v, %q) = %v, want %v", tc.health, tc.backend, got, tc.want)
			}
		})
	}
}

func TestHealthRetryInterval(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		checks *registry.HealthChecks
		want   time.Duration
	}{
		{name: "no health checks", checks: nil, want: defaultHealthRetryInterval},
		{name: "zero interval", checks: &registry.HealthChecks{Passive: true, Threshold: 1}, want: defaultHealthRetryInterval},
		{name: "registry interval", checks: &registry.HealthChecks{Passive: true, Threshold: 1, Interval: 120}, want: 2 * time.Minute},
		{name: "capped at the down record's lifetime", checks: &registry.HealthChecks{Passive: true, Threshold: 1, Interval: 7200}, want: healthRecordTTL},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, err := registry.NewLLMRegistry(
				ids.New[ids.GatewayKind](),
				"interval",
				"",
				&registry.LLMTarget{Provider: "openai", Auth: registry.NewAPIKeyAuth("sk-1")},
			)
			if err != nil {
				t.Fatalf("NewLLMRegistry error: %v", err)
			}
			b.LLMTarget.HealthChecks = tc.checks
			if got := healthRetryInterval(b); got != tc.want {
				t.Fatalf("healthRetryInterval() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHealthMap_OffersAProbeAfterTheIntervalForEveryAlgorithm(t *testing.T) {
	t.Parallel()
	for _, alg := range []string{AlgorithmRoundRobin, AlgorithmRandom, AlgorithmWeightedRoundRobin, AlgorithmLeastConnections, AlgorithmSemantic} {
		alg := alg
		t.Run(alg, func(t *testing.T) {
			t.Parallel()
			mr := miniredis.RunT(t)
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rdb.Close() })
			cacheClient := cachemocks.NewClient(t)
			cacheClient.EXPECT().RedisClient().Return(rdb).Maybe()

			recent, expired := newInternalBackend(t, "recent"), newInternalBackend(t, "expired")
			lb, err := NewLoadBalancer(NewBaseFactory(nil, nil, nil, nil, nil), Pool{
				Routes:    []routingdomain.Route{routingdomain.RouteForRegistry(recent), routingdomain.RouteForRegistry(expired)},
				Algorithm: alg,
			}, slog.New(slog.NewTextHandler(io.Discard, nil)), cacheClient)
			require.NoError(t, err)
			t.Cleanup(lb.Close)
			markInternalDown(t, mr, recent, time.Now().Add(-time.Second))
			markInternalDown(t, mr, expired, time.Now().Add(-time.Minute))

			health := lb.healthMap(context.Background())
			assert.False(t, isHealthy(health, recent.ID.String()), "inside its retry interval")
			assert.True(t, isHealthy(health, expired.ID.String()), "past its retry interval it is offered, and admitted at send")
			down := lb.probes.down.Load()
			require.NotNil(t, down)
			assert.False(t, (*down)[recent.ID.String()].probe, "inside its retry interval it is not probed")
			assert.True(t, (*down)[expired.ID.String()].probe, "only the registry past its retry interval may be probed")
		})
	}
}

func newInternalBackend(t *testing.T, name string) *registry.Registry {
	t.Helper()
	b, err := registry.NewLLMRegistry(
		ids.New[ids.GatewayKind](),
		name,
		"",
		&registry.LLMTarget{Provider: "openai", Auth: registry.NewAPIKeyAuth("sk-1")},
	)
	require.NoError(t, err)
	return b
}

func markInternalDown(t *testing.T, mr *miniredis.Miniredis, reg *registry.Registry, since time.Time) {
	t.Helper()
	status, err := json.Marshal(HealthStatus{Healthy: false, LastCheck: since, Failures: 1})
	require.NoError(t, err)
	require.NoError(t, mr.Set(healthKey(reg.ID.String()), string(status)))
}

func TestPerformSuccessUpdate_DropsASuccessOlderThanTheDownRecord(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(rdb).Maybe()

	reg := newInternalBackend(t, "flaky")
	lb, err := NewLoadBalancer(NewBaseFactory(nil, nil, nil, nil, nil), Pool{
		Routes:    []routingdomain.Route{routingdomain.RouteForRegistry(reg)},
		Algorithm: AlgorithmRoundRobin,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), cacheClient)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	downAt := time.Now()
	markInternalDown(t, mr, reg, downAt)
	require.NoError(t, mr.Set(failuresKey(reg.ID.String()), "3"))

	lb.performSuccessUpdate(successReport{registry: reg, at: downAt.Add(-time.Second)})
	assert.False(t, recordHealthy(t, mr, reg), "a success observed before the failure that marked it down is stale")
	assert.True(t, mr.Exists(failuresKey(reg.ID.String())))

	lb.performSuccessUpdate(successReport{registry: reg, at: downAt.Add(time.Second)})
	assert.True(t, recordHealthy(t, mr, reg), "a success after the down mark is a recovery")
	assert.False(t, mr.Exists(failuresKey(reg.ID.String())), "a recovery clears the failure count")
}

func recordHealthy(t *testing.T, mr *miniredis.Miniredis, reg *registry.Registry) bool {
	t.Helper()
	raw, err := mr.Get(healthKey(reg.ID.String()))
	require.NoError(t, err)
	return parseHealthy(raw)
}

func TestParseHealthState(t *testing.T) {
	t.Parallel()
	now := time.Now()
	record := func(healthy bool, lastCheck time.Time) string {
		raw, err := json.Marshal(HealthStatus{Healthy: healthy, LastCheck: lastCheck})
		require.NoError(t, err)
		return string(raw)
	}
	tests := []struct {
		name        string
		raw         any
		wantHealthy bool
		wantProbe   bool
	}{
		{"missing", nil, true, false},
		{"unreadable", "{", true, false},
		{"healthy", record(true, now.Add(-time.Hour)), true, false},
		{"down inside its window", record(false, now.Add(-10*time.Second)), false, false},
		{"down at the end of its window", record(false, now.Add(-30*time.Second)), false, true},
		{"down past its window", record(false, now.Add(-time.Minute)), false, true},
		{"down with no LastCheck", record(false, time.Time{}), false, true},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			healthy, probe, _ := parseHealthState(tc.raw, 30*time.Second, now)
			assert.Equal(t, tc.wantHealthy, healthy)
			assert.Equal(t, tc.wantProbe, probe)
		})
	}

	downAt := now.Add(-time.Minute)
	_, _, got := parseHealthState(record(false, downAt), 30*time.Second, now)
	assert.True(t, got.Equal(downAt), "downAt is the record's LastCheck")
	_, probe, _ := parseHealthState(record(false, time.Time{}), 0, now)
	assert.False(t, probe, "without a retry interval a down record is never probed")
}

func TestProbeKey(t *testing.T) {
	t.Parallel()
	downAt := time.UnixMilli(1_700_000_000_123)
	assert.Equal(t, "lb:health:abc:probe:1700000000123", probeKey("abc", downAt))
	assert.NotEqual(t, probeKey("abc", downAt), probeKey("abc", downAt.Add(time.Millisecond)),
		"each down record has its own probe slot")
}

func TestProbeLeaseOrDefault(t *testing.T) {
	t.Parallel()
	assert.Equal(t, 70*time.Second, probeLeaseOrDefault(0), "the 60 s provider default plus SageMaker's 5 s and a 5 s margin")
	assert.Equal(t, 70*time.Second, probeLeaseOrDefault(-time.Second))
	assert.Equal(t, 90*time.Second, probeLeaseOrDefault(90*time.Second))
}

func newInternalPool(t *testing.T, registries ...*registry.Registry) (*LoadBalancer, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(rdb).Maybe()
	routes := make([]routingdomain.Route, len(registries))
	for i, reg := range registries {
		routes[i] = routingdomain.RouteForRegistry(reg)
	}
	lb, err := NewLoadBalancer(NewBaseFactory(nil, nil, nil, nil, nil), Pool{Routes: routes, Algorithm: AlgorithmRoundRobin},
		slog.New(slog.NewTextHandler(io.Discard, nil)), cacheClient)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	return lb, mr
}

func TestAdmitCall_ALostSlotIsTrustedForAFewSecondsAtMost(t *testing.T) {
	t.Parallel()
	down, up := newInternalBackend(t, "down"), newInternalBackend(t, "up")
	lb, mr := newInternalPool(t, down, up)
	clock := time.Now()
	lb.probes.now = func() time.Time { return clock }
	downAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	markInternalDown(t, mr, down, downAt)
	lb.healthMap(context.Background())
	held := newHeldKey(down.ID.String(), downAt)

	require.NoError(t, mr.Set(probeKey(down.ID.String(), downAt), "another-replica"))
	mr.SetTTL(probeKey(down.ID.String(), downAt), time.Minute)
	_, admitted := lb.AdmitCall(context.Background(), routingdomain.RouteForRegistry(down), false)
	require.False(t, admitted)
	assert.True(t, lb.heldElsewhere(held, clock.Add(4*time.Second)), "remembered while the recheck interval runs")
	assert.False(t, lb.heldElsewhere(held, clock.Add(heldRecheck)), "then asked again, in case the holder released it")

	clock = clock.Add(heldRecheck)
	mr.SetTTL(probeKey(down.ID.String(), downAt), 2*time.Second)
	_, admitted = lb.AdmitCall(context.Background(), routingdomain.RouteForRegistry(down), false)
	require.False(t, admitted, "asked again: still held")
	assert.True(t, lb.heldElsewhere(held, clock.Add(time.Second)))
	assert.False(t, lb.heldElsewhere(held, clock.Add(2*time.Second)), "never longer than the slot's remaining lease")
}

func TestHealthMap_PublishesTheDownSetOnlyWhenItChanges(t *testing.T) {
	t.Parallel()
	down, up := newInternalBackend(t, "down"), newInternalBackend(t, "up")
	lb, mr := newInternalPool(t, down, up)
	lb.healthMap(context.Background())
	assert.Nil(t, lb.probes.down.Load(), "every registry healthy: nothing published")

	markInternalDown(t, mr, down, time.Now().Add(-time.Minute))
	lb.healthMap(context.Background())
	first := lb.probes.down.Load()
	require.NotNil(t, first)
	lb.healthMap(context.Background())
	assert.Same(t, first, lb.probes.down.Load(), "the same down set is not stored again")

	mr.Del(healthKey(down.ID.String()))
	lb.healthMap(context.Background())
	assert.Nil(t, lb.probes.down.Load())
}

func TestHealthMap_AFailedReadClearsTheDownSet(t *testing.T) {
	t.Parallel()
	down, up := newInternalBackend(t, "down"), newInternalBackend(t, "up")
	lb, mr := newInternalPool(t, down, up)
	markInternalDown(t, mr, down, time.Now().Add(-time.Minute))
	lb.healthMap(context.Background())
	require.NotNil(t, lb.probes.down.Load())

	mr.SetError("LOADING Redis is loading the dataset in memory")
	assert.Nil(t, lb.healthMap(context.Background()), "a failed read fails open")
	assert.Nil(t, lb.probes.down.Load(), "and admission fails open with it, without claiming against the failing Redis")
	mr.SetError("")
}
