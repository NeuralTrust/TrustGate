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

package loadbalancer_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type preferenceStrategy struct {
	order  []*registry.Registry
	routes map[string]routingdomain.Route
	calls  atomic.Int32
}

func newPreferenceStrategy(order ...*registry.Registry) *preferenceStrategy {
	s := &preferenceStrategy{order: order, routes: make(map[string]routingdomain.Route, len(order))}
	for _, reg := range order {
		s.routes[reg.ID.String()] = routingdomain.RouteForRegistry(reg)
	}
	return s
}

func (s *preferenceStrategy) Next(
	_ context.Context,
	_ *infracontext.RequestContext,
	exclude map[routingdomain.RouteKey]struct{},
) *routingdomain.Route {
	s.calls.Add(1)
	for _, reg := range s.order {
		route := s.routes[reg.ID.String()]
		if _, skip := exclude[route.Key()]; !skip {
			return &route
		}
	}
	return nil
}

func (s *preferenceStrategy) Name() string { return "preference" }

func (s *preferenceStrategy) NoRouteError() error { return routingdomain.ErrNoHealthyRoute }

type fixedFactory struct{ strategy loadbalancer.Strategy }

func (f fixedFactory) CreateStrategy(loadbalancer.StrategyInput) (loadbalancer.Strategy, error) {
	return f.strategy, nil
}

func buildOn(t *testing.T, cache loadbalancer.RedisProvider, factory loadbalancer.Factory, alg string, lease time.Duration, registries ...*registry.Registry) *loadbalancer.LoadBalancer {
	t.Helper()
	routes := make([]routingdomain.Route, len(registries))
	for i, reg := range registries {
		routes[i] = routingdomain.RouteForRegistry(reg)
	}
	lb, err := loadbalancer.NewLoadBalancer(factory, loadbalancer.Pool{
		ID:         uuid.New().String(),
		Routes:     routes,
		Algorithm:  alg,
		ProbeLease: lease,
	}, newTestLogger(), cache)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	return lb
}

func baseFactory() loadbalancer.Factory {
	return loadbalancer.NewBaseFactory(nil, nil, nil, nil, nil)
}

func probeKeys(mr *miniredis.Miniredis) []string {
	var keys []string
	for _, key := range mr.Keys() {
		if strings.Contains(key, ":probe:") {
			keys = append(keys, key)
		}
	}
	return keys
}

func probeKeyFor(reg *registry.Registry, downAt time.Time) string {
	return fmt.Sprintf("lb:health:%s:probe:%d", reg.ID.String(), downAt.UnixMilli())
}

func holdElsewhere(t *testing.T, mr *miniredis.Miniredis, key string) {
	t.Helper()
	require.NoError(t, mr.Set(key, "another-replica"))
	mr.SetTTL(key, time.Minute)
}

func storedLastCheck(t *testing.T, mr *miniredis.Miniredis, reg *registry.Registry) time.Time {
	t.Helper()
	raw, err := mr.Get(fmt.Sprintf("lb:health:%s", reg.ID.String()))
	require.NoError(t, err)
	var status struct{ LastCheck time.Time }
	require.NoError(t, json.Unmarshal([]byte(raw), &status))
	return status.LastCheck
}

func admit(t *testing.T, lb *loadbalancer.LoadBalancer, reg *registry.Registry, lastResort bool) (loadbalancer.ProbeTicket, bool) {
	t.Helper()
	route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	require.Equal(t, reg.ID, route.RegistryID())
	return lb.AdmitCall(context.Background(), *route, lastResort)
}

func admitFirst(t *testing.T, lb *loadbalancer.LoadBalancer, reg *registry.Registry) (loadbalancer.ProbeTicket, bool) {
	t.Helper()
	for i := 0; i <= len(lb.Routes()); i++ {
		route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
		require.NoError(t, err)
		if route.RegistryID() == reg.ID {
			return lb.AdmitCall(context.Background(), *route, false)
		}
	}
	t.Fatalf("%s was never selected", reg.Name)
	return loadbalancer.ProbeTicket{}, false
}

func TestLoadBalancer_OneReadmissionProbeAcrossReplicas(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		build func(t *testing.T, pool *readmissionPool, down, up *registry.Registry) *loadbalancer.LoadBalancer
	}{
		{"rotating", func(t *testing.T, pool *readmissionPool, down, up *registry.Registry) *loadbalancer.LoadBalancer {
			return pool.build(t, loadbalancer.AlgorithmRoundRobin, down, up)
		}},
		{"health-aware", func(t *testing.T, pool *readmissionPool, down, up *registry.Registry) *loadbalancer.LoadBalancer {
			return buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
		}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pool := newReadmissionPool(t)
			down, up := newBackend(t, "down"), newBackend(t, "up")
			replicas := []*loadbalancer.LoadBalancer{tc.build(t, pool, down, up), tc.build(t, pool, down, up)}
			pool.markDown(t, down, time.Now().Add(-time.Minute))

			var sent atomic.Int32
			var wg sync.WaitGroup
			for _, lb := range replicas {
				for i := 0; i < 50; i++ {
					wg.Add(1)
					go func(lb *loadbalancer.LoadBalancer) {
						defer wg.Done()
						if serve(t, lb).RegistryID() == down.ID {
							sent.Add(1)
						}
					}(lb)
				}
			}
			wg.Wait()
			assert.Equal(t, int32(1), sent.Load(), "one request across both replicas is sent to the registry")
		})
	}
}

func TestLoadBalancer_ReadmissionProbeLeaseEnds(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	hung, up := newBackend(t, "hung"), newBackend(t, "up")
	lb := buildOn(t, pool.cache, baseFactory(), loadbalancer.AlgorithmRoundRobin, 5*time.Second, hung, up)
	pool.markDown(t, hung, time.Now().Add(-time.Minute))

	require.Equal(t, 1, hitsOn(t, lb, hung, 10), "the probe")
	assert.Zero(t, hitsOn(t, lb, hung, 10), "a probe that has not reported keeps every other request off")

	pool.mr.FastForward(5 * time.Second)
	replica := buildOn(t, pool.cache, baseFactory(), loadbalancer.AlgorithmRoundRobin, 5*time.Second, hung, up)
	assert.Equal(t, 1, hitsOn(t, replica, hung, 10), "once the lease ends, one more request may probe")
}

func TestLoadBalancer_ReadmissionProbeResultDecides(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newReadmissionPool(t)
	flaky, up := newBackend(t, "flaky"), newBackend(t, "up")
	flaky.LLMTarget.HealthChecks = &registry.HealthChecks{Passive: true, Threshold: 1, Interval: 30}
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, flaky, up)
	downAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	pool.markDown(t, flaky, downAt)

	require.Equal(t, 1, hitsOn(t, lb, flaky, 4), "the probe")
	lb.ReportFailure(ctx, flaky, errors.New("still unavailable"))
	assert.True(t, storedLastCheck(t, pool.mr, flaky).After(downAt), "a failed probe writes a new down record")
	pool.mr.Del(probeKeyFor(flaky, downAt))
	replica := pool.build(t, loadbalancer.AlgorithmRoundRobin, flaky, up)
	assert.Zero(t, hitsOn(t, replica, flaky, 10), "the new record keeps it out for another window, whatever the old slot")

	pool.markDown(t, flaky, time.Now().Add(-time.Minute))
	ticket, admitted := admitFirst(t, replica, flaky)
	require.True(t, admitted)
	require.True(t, ticket.Held(), "the next window has its own probe")
	replica.ReportProbeSuccess(ctx, flaky, ticket)
	assert.True(t, pool.healthy(flaky), "a probe's success is written before it returns")
	assert.Equal(t, 5, hitsOn(t, replica, flaky, 10), "a successful probe readmits it fully")
}

func TestLoadBalancer_ReleasedProbeLetsTheNextRequestProbe(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	down, up := newBackend(t, "down"), newBackend(t, "up")
	first := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
	second := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
	pool.markDown(t, down, time.Now().Add(-time.Minute))

	ticket, admitted := admit(t, first, down, false)
	require.True(t, admitted)
	require.True(t, ticket.Held())
	first.ReleaseProbe(context.Background(), ticket)
	assert.Empty(t, probeKeys(pool.mr), "a probe that never reported frees its slot")

	again, admitted := admit(t, second, down, false)
	assert.True(t, admitted && again.Held(), "another replica can probe at once")
}

func TestLoadBalancer_HealthAwareOffersAndAdmitsAtSend(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	down, up := newBackend(t, "down"), newBackend(t, "up")
	strategy := newPreferenceStrategy(down, up)
	winner := buildOn(t, pool.cache, fixedFactory{strategy}, "preference", 0, down, up)
	loser := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
	pool.markDown(t, down, time.Now().Add(-time.Minute))

	ticket, admitted := admit(t, winner, down, false)
	require.True(t, admitted)
	require.True(t, ticket.Held(), "the first call sent to the registry is its probe")
	assert.Equal(t, int32(1), strategy.calls.Load(), "selection runs once")

	_, admitted = admit(t, loser, down, false)
	assert.False(t, admitted, "a call on another replica is refused while the probe is in flight")

	before := pool.mr.CommandCount()
	assert.Equal(t, "up", serve(t, loser).Registry.Name)
	assert.Equal(t, 2, pool.mr.CommandCount()-before,
		"a replica that lost the slot skips the registry at selection without claiming again")

	lastResort, admitted := loser.AdmitCall(context.Background(), routingdomain.RouteForRegistry(down), true)
	assert.True(t, admitted, "a last resort goes even while the probe is in flight")
	assert.False(t, lastResort.Held())
}

func TestLoadBalancer_UnselectedProbeEligibleRegistryIsNeverClaimed(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	down, up := newBackend(t, "down"), newBackend(t, "up")
	lb := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(up, down)}, "preference", 0, down, up)
	pool.markDown(t, down, time.Now().Add(-time.Minute))
	serve(t, lb)

	before := pool.mr.CommandCount()
	for i := 0; i < 5; i++ {
		assert.Equal(t, "up", serve(t, lb).Registry.Name)
	}
	assert.Equal(t, 10, pool.mr.CommandCount()-before, "only the health reads")
	assert.Empty(t, probeKeys(pool.mr))
}

func TestLoadBalancer_LowestLatencyProbesADownRegistryOnce(t *testing.T) {
	t.Parallel()
	pool := newLatencyPool(t, "fast", "slow")
	lb := pool.build(t, loadbalancer.AlgorithmLowestLatency)
	lb.ReportLatency(pool.routes[0], latency.Observation{Elapsed: 100 * time.Millisecond})
	lb.ReportLatency(pool.routes[1], latency.Observation{Elapsed: 900 * time.Millisecond})
	pool.markDown(t, pool.routes[0].Registry, time.Now().Add(-time.Minute))

	assert.Equal(t, "fast", serve(t, lb).Registry.Name, "the probe goes to the fastest route")
	for i := 0; i < 5; i++ {
		assert.Equal(t, "slow", serve(t, lb).Registry.Name, "the rest wait for the probe's result")
	}
}

func TestLoadBalancer_LastResortPrefersARegistryWithNoProbeInFlight(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	older, newer, up := newBackend(t, "older"), newBackend(t, "newer"), newBackend(t, "up")
	lb := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(older, newer, up)}, "preference", 0, older, newer, up)
	olderAt := time.Now().Add(-2 * time.Minute).Truncate(time.Millisecond)
	newerAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	pool.markDown(t, older, olderAt)
	pool.markDown(t, newer, newerAt)
	holdElsewhere(t, pool.mr, probeKeyFor(older, olderAt))

	route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	_, admitted := lb.AdmitCall(context.Background(), *route, false)
	require.False(t, admitted, "the older registry's probe is held elsewhere")

	exclude := map[routingdomain.RouteKey]struct{}{routingdomain.RouteForRegistry(up).Key(): {}}
	last := lb.LastResort(context.Background(), exclude)
	require.NotNil(t, last)
	assert.Equal(t, newer.ID, last.RegistryID(), "fail-open traffic avoids the registry being probed")

	holdElsewhere(t, pool.mr, probeKeyFor(newer, newerAt))
	_, admitted = lb.AdmitCall(context.Background(), routingdomain.RouteForRegistry(newer), false)
	require.False(t, admitted)
	last = lb.LastResort(context.Background(), exclude)
	require.NotNil(t, last, "with every probe held the request still fails open")
	assert.Equal(t, older.ID, last.RegistryID(), "on the registry marked down longest ago")
}

func TestLoadBalancer_WithEveryRegistryDownEveryCallIsALastResort(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	a, b := newBackend(t, "a"), newBackend(t, "b")
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, a, b)
	aAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	pool.markDown(t, a, aAt)
	pool.markDown(t, b, time.Now())
	holdElsewhere(t, pool.mr, probeKeyFor(a, aAt))
	serve(t, lb)

	for _, reg := range []*registry.Registry{a, b} {
		ticket, admitted := lb.AdmitCall(context.Background(), routingdomain.RouteForRegistry(reg), false)
		assert.True(t, admitted, "%s: with nowhere else to go the pool fails open, as it does without the gate", reg.Name)
		assert.False(t, ticket.Held())
	}
}

type refuseHealthWrites struct{}

func (refuseHealthWrites) DialHook(next redis.DialHook) redis.DialHook { return next }

func (refuseHealthWrites) ProcessHook(next redis.ProcessHook) redis.ProcessHook { return next }

func (refuseHealthWrites) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, cmd := range cmds {
			if key, ok := cmd.Args()[1].(string); ok && cmd.Name() == "set" && !strings.Contains(key, ":probe:") {
				err := errors.New("READONLY You can't write against a read only replica")
				for _, c := range cmds {
					c.SetErr(err)
				}
				return err
			}
		}
		return next(ctx, cmds)
	}
}

func TestLoadBalancer_AProbeWhoseSuccessCannotBeWrittenFreesItsSlot(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	rdb.AddHook(refuseHealthWrites{})
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(rdb).Maybe()

	down, up := newBackend(t, "down"), newBackend(t, "up")
	lb := buildOn(t, cacheClient, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
	require.NoError(t, mr.Set(fmt.Sprintf("lb:health:%s", down.ID.String()), downSince(t, time.Now().Add(-time.Minute))))

	ticket, admitted := admit(t, lb, down, false)
	require.True(t, admitted && ticket.Held())
	lb.ReportProbeSuccess(context.Background(), down, ticket)
	assert.Empty(t, probeKeys(mr), "the slot is released so another request can probe and write the recovery")
}

type refuseSet struct{}

func (refuseSet) DialHook(next redis.DialHook) redis.DialHook { return next }

func (refuseSet) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == "set" {
			err := errors.New("OOM command not allowed")
			cmd.SetErr(err)
			return err
		}
		return next(ctx, cmd)
	}
}

func (refuseSet) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, cmd := range cmds {
			if cmd.Name() == "set" {
				err := errors.New("OOM command not allowed")
				for _, c := range cmds {
					c.SetErr(err)
				}
				return err
			}
		}
		return next(ctx, cmds)
	}
}

func TestLoadBalancer_AFailedProbeClaimFailsOpen(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	rdb.AddHook(refuseSet{})
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(rdb).Maybe()

	down, up := newBackend(t, "down"), newBackend(t, "up")
	lb := buildOn(t, cacheClient, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
	require.NoError(t, mr.Set(fmt.Sprintf("lb:health:%s", down.ID.String()), downSince(t, time.Now().Add(-time.Minute))))

	ticket, admitted := admit(t, lb, down, false)
	assert.True(t, admitted, "a claim Redis refuses lets the call through, as a failed health read does")
	assert.False(t, ticket.Held())
}

func TestLoadBalancer_NextRouteRedisCommands(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		factory func(regs ...*registry.Registry) loadbalancer.Factory
		alg     string
	}{
		{"rotating", func(...*registry.Registry) loadbalancer.Factory { return baseFactory() }, loadbalancer.AlgorithmRoundRobin},
		{"health-aware", func(regs ...*registry.Registry) loadbalancer.Factory {
			return fixedFactory{newPreferenceStrategy(regs...)}
		}, "preference"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pool := newReadmissionPool(t)
			a, b, c := newBackend(t, "a"), newBackend(t, "b"), newBackend(t, "c")
			lb := buildOn(t, pool.cache, tc.factory(a, b, c), tc.alg, 0, a, b, c)
			measure := func() (string, int) {
				before := pool.mr.CommandCount()
				route := serve(t, lb)
				return route.Registry.Name, pool.mr.CommandCount() - before
			}
			measure()
			for i := 0; i < 3; i++ {
				_, n := measure()
				assert.Equal(t, 3, n, "all healthy: one GET per registry, nothing at send")
			}
			pool.markDown(t, a, time.Now())
			for i := 0; i < 3; i++ {
				_, n := measure()
				assert.Equal(t, 3, n, "a registry down inside its window costs nothing more")
			}
			pool.markDown(t, a, time.Now().Add(-time.Minute))
			for i := 0; i < 3; i++ {
				if name, n := measure(); name == "a" {
					assert.Equal(t, 5, n, "the probe adds one pipelined claim (SET NX and PTTL)")
					return
				}
			}
			t.Fatal("the probe-eligible registry was never sent to")
		})
	}
}

func TestLoadBalancer_AdmitCallOnAHealthyRegistryTouchesNoRedis(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	a, b := newBackend(t, "a"), newBackend(t, "b")
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, a, b)
	pool.markDown(t, b, time.Now().Add(-time.Minute))
	serve(t, lb)

	before := pool.mr.CommandCount()
	ticket, admitted := lb.AdmitCall(context.Background(), routingdomain.RouteForRegistry(a), false)
	assert.True(t, admitted)
	assert.False(t, ticket.Held())
	outside, admitted := lb.AdmitCall(context.Background(), routingdomain.RouteForRegistry(newBackend(t, "outside")), false)
	assert.True(t, admitted, "a registry outside the pool, such as a consumer fallback, is admitted")
	assert.False(t, outside.Held())
	assert.Zero(t, pool.mr.CommandCount()-before)
}

func TestLoadBalancer_ARegistryMarkedDownAgainSinceSelectionIsRefused(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	down, up := newBackend(t, "down"), newBackend(t, "up")
	lb := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
	pool.markDown(t, down, time.Now().Add(-time.Minute))

	selected, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	require.Equal(t, down.ID, selected.RegistryID(), "offered as a probe candidate")

	pool.markDown(t, down, time.Now())
	assert.Equal(t, "up", serve(t, lb).Registry.Name, "another request reads the new down record")

	ticket, admitted := lb.AdmitCall(context.Background(), *selected, false)
	assert.False(t, admitted, "the earlier selection is not sent to a registry that just failed again")
	assert.False(t, ticket.Held())
}

func TestLoadBalancer_ReleaseLetsTheSameReplicaProbeAtOnce(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	down, up := newBackend(t, "down"), newBackend(t, "up")
	lb := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", 0, down, up)
	pool.markDown(t, down, time.Now().Add(-time.Minute))

	ticket, admitted := admit(t, lb, down, false)
	require.True(t, admitted && ticket.Held())
	_, admitted = admit(t, lb, down, false)
	require.False(t, admitted, "a concurrent request on the same replica loses the slot")

	lb.ReleaseProbe(context.Background(), ticket)
	again, admitted := admit(t, lb, down, false)
	assert.True(t, admitted && again.Held(), "after the release this replica no longer treats the slot as held")
}

func TestLoadBalancer_AnExpiredHolderCannotReleaseANewerProbe(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	down, up := newBackend(t, "down"), newBackend(t, "up")
	first := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", time.Second, down, up)
	second := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(down, up)}, "preference", time.Minute, down, up)
	pool.markDown(t, down, time.Now().Add(-time.Minute))

	stale, admitted := admit(t, first, down, false)
	require.True(t, admitted && stale.Held())
	pool.mr.FastForward(time.Second)
	current, admitted := admit(t, second, down, false)
	require.True(t, admitted && current.Held(), "the lease ended, so another call probes")

	first.ReleaseProbe(context.Background(), stale)
	assert.Len(t, probeKeys(pool.mr), 1, "the late release leaves the newer probe's slot alone")
}

func TestLoadBalancer_AnAllDownHealthAwarePoolStillRefusesAHeldProbe(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	probed, recent := newBackend(t, "probed"), newBackend(t, "recent")
	lb := buildOn(t, pool.cache, fixedFactory{newPreferenceStrategy(probed, recent)}, "preference", 0, probed, recent)
	probedAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	pool.markDown(t, probed, probedAt)
	pool.markDown(t, recent, time.Now())
	holdElsewhere(t, pool.mr, probeKeyFor(probed, probedAt))

	ticket, admitted := admit(t, lb, probed, false)
	assert.False(t, admitted, "a health-aware pool fails open only through LastResort; smart routing never does")
	assert.False(t, ticket.Held())
}

type stickyStrategy struct{ order []routingdomain.Route }

func (s stickyStrategy) Next(_ context.Context, _ *infracontext.RequestContext, exclude map[routingdomain.RouteKey]struct{}) *routingdomain.Route {
	for i := range s.order {
		if _, skip := exclude[s.order[i].Key()]; !skip {
			route := s.order[i]
			return &route
		}
	}
	return nil
}

func (s stickyStrategy) Name() string { return "sticky" }

func TestLoadBalancer_RotatingSelectionSkipsAnUnhealthyRouteItWasHandedTwice(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	down, up := newBackend(t, "down"), newBackend(t, "up")
	strategy := stickyStrategy{order: []routingdomain.Route{routingdomain.RouteForRegistry(down), routingdomain.RouteForRegistry(up)}}
	lb := buildOn(t, pool.cache, fixedFactory{strategy}, "sticky", 0, down, up)
	pool.markDown(t, down, time.Now())

	route, err := lb.NextRoute(context.Background(), &infracontext.RequestContext{}, nil)
	require.NoError(t, err)
	assert.Equal(t, "up", route.Registry.Name,
		"a strategy that hands back the same unhealthy route does not exhaust the attempts and fail open on it")
}
