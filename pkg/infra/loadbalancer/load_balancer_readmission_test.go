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
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type readmissionPool struct {
	mr    *miniredis.Miniredis
	cache *cachemocks.Client
}

func newReadmissionPool(t *testing.T) *readmissionPool {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(rdb).Maybe()
	return &readmissionPool{mr: mr, cache: cacheClient}
}

func (p *readmissionPool) build(t *testing.T, alg string, registries ...*registry.Registry) *loadbalancer.LoadBalancer {
	t.Helper()
	routes := make([]routingdomain.Route, len(registries))
	for i, reg := range registries {
		routes[i] = routingdomain.RouteForRegistry(reg)
	}
	lb, err := loadbalancer.NewLoadBalancer(loadbalancer.NewBaseFactory(nil, nil, nil, nil, nil), loadbalancer.Pool{
		ID:        uuid.New().String(),
		Routes:    routes,
		Algorithm: alg,
	}, newTestLogger(), p.cache)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	return lb
}

func (p *readmissionPool) markDown(t *testing.T, reg *registry.Registry, since time.Time) {
	t.Helper()
	require.NoError(t, p.mr.Set(fmt.Sprintf("lb:health:%s", reg.ID.String()), downSince(t, since)))
}

func (p *readmissionPool) healthy(reg *registry.Registry) bool {
	raw, err := p.mr.Get(fmt.Sprintf("lb:health:%s", reg.ID.String()))
	if err != nil {
		return false
	}
	var status struct{ Healthy bool }
	return json.Unmarshal([]byte(raw), &status) == nil && status.Healthy
}

// serve routes one request the way the forwarder does: select, then admit
// right before sending, and select again without a route whose admission was
// refused. A probe it wins is left in flight.
func serve(t *testing.T, lb *loadbalancer.LoadBalancer) *routingdomain.Route {
	t.Helper()
	ctx := context.Background()
	exclude := map[routingdomain.RouteKey]struct{}{}
	for i := 0; i <= len(lb.Routes()); i++ {
		route, err := lb.NextRoute(ctx, &infracontext.RequestContext{}, exclude)
		if err != nil {
			break
		}
		if _, admitted := lb.AdmitCall(ctx, *route, false); admitted {
			return route
		}
		exclude[route.Key()] = struct{}{}
	}
	route := lb.LastResort(ctx, exclude)
	require.NotNil(t, route, "no route admitted")
	return route
}

func hitsOn(t *testing.T, lb *loadbalancer.LoadBalancer, reg *registry.Registry, calls int) int {
	t.Helper()
	hits := 0
	for i := 0; i < calls; i++ {
		if serve(t, lb).RegistryID() == reg.ID {
			hits++
		}
	}
	return hits
}

func TestLoadBalancer_RotatingAlgorithmsProbeDownRegistries(t *testing.T) {
	t.Parallel()
	for _, alg := range []string{
		loadbalancer.AlgorithmRoundRobin,
		loadbalancer.AlgorithmRandom,
		loadbalancer.AlgorithmWeightedRoundRobin,
		loadbalancer.AlgorithmLeastConnections,
	} {
		alg := alg
		t.Run(alg, func(t *testing.T) {
			t.Parallel()
			const calls = 20

			pool := newReadmissionPool(t)
			down, up := newBackend(t, "down"), newBackend(t, "up")
			lb := pool.build(t, alg, down, up)
			pool.markDown(t, down, time.Now().Add(-time.Second))
			assert.Zero(t, hitsOn(t, lb, down, calls), "a registry marked down inside its retry interval is skipped")

			pool = newReadmissionPool(t)
			recovered, up := newBackend(t, "recovered"), newBackend(t, "up")
			lb = pool.build(t, alg, recovered, up)
			pool.markDown(t, recovered, time.Now().Add(-time.Minute))
			assert.Equal(t, 1, hitsOn(t, lb, recovered, calls), "a registry down longer than its retry interval gets one probe until it reports")
		})
	}
}

func TestLoadBalancer_ReadmissionUsesEachRegistryInterval(t *testing.T) {
	t.Parallel()
	pool := newReadmissionPool(t)
	slow, quick, up := newBackend(t, "slow"), newBackend(t, "quick"), newBackend(t, "up")
	slow.LLMTarget.HealthChecks = &registry.HealthChecks{Passive: true, Threshold: 1, Interval: 120}
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, slow, quick, up)
	downAt := time.Now().Add(-time.Minute)
	pool.markDown(t, slow, downAt)
	pool.markDown(t, quick, downAt)

	hits := map[ids.RegistryID]int{}
	for i := 0; i < 12; i++ {
		hits[serve(t, lb).RegistryID()]++
	}
	assert.Zero(t, hits[slow.ID], "a registry with a 120 s interval stays out after 60 s")
	assert.Equal(t, 1, hits[quick.ID], "a registry without health checks is probed after the default 30 s")
}

func TestLoadBalancer_ReadmittedRegistryFollowsItsNextReport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newReadmissionPool(t)
	flaky, up := newBackend(t, "flaky"), newBackend(t, "up")
	flaky.LLMTarget.HealthChecks = &registry.HealthChecks{Passive: true, Threshold: 1, Interval: 30}
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, flaky, up)

	pool.markDown(t, flaky, time.Now().Add(-time.Minute))
	require.Positive(t, hitsOn(t, lb, flaky, 2), "readmitted after its interval")

	lb.ReportFailure(ctx, flaky, errors.New("provider unavailable"))
	assert.False(t, pool.healthy(flaky))
	assert.Zero(t, hitsOn(t, lb, flaky, 10), "a failure after readmission keeps it out for another interval")

	pool.markDown(t, flaky, time.Now().Add(-time.Minute))
	lb.ReportSuccess(flaky)
	require.Eventually(t, func() bool { return pool.healthy(flaky) }, 2*time.Second, 10*time.Millisecond,
		"a success after readmission clears the down record")
	assert.Equal(t, 5, hitsOn(t, lb, flaky, 10))
}

func TestLoadBalancer_FirstFailureAfterReadmissionMarksDownWhateverTheThreshold(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newReadmissionPool(t)
	flaky, up := newBackend(t, "flaky"), newBackend(t, "up")
	flaky.LLMTarget.HealthChecks = &registry.HealthChecks{Passive: true, Threshold: 3, Interval: 30}
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, flaky, up)
	failuresKey := fmt.Sprintf("lb:health:%s:failures", flaky.ID.String())

	for i := 0; i < 3; i++ {
		lb.ReportFailure(ctx, flaky, errors.New("provider unavailable"))
	}
	require.False(t, pool.healthy(flaky), "three failures reach the threshold")

	pool.mr.FastForward(time.Minute)
	pool.markDown(t, flaky, time.Now().Add(-time.Minute))
	require.True(t, pool.mr.Exists(failuresKey), "the failure count outlives the retry interval while the registry is down")
	require.Positive(t, hitsOn(t, lb, flaky, 2), "readmitted after its interval")

	lb.ReportFailure(ctx, flaky, errors.New("still unavailable"))
	assert.Zero(t, hitsOn(t, lb, flaky, 10), "one failure after readmission marks it down again")

	pool.markDown(t, flaky, time.Now().Add(-time.Minute))
	lb.ReportSuccess(flaky)
	require.Eventually(t, func() bool { return pool.healthy(flaky) && !pool.mr.Exists(failuresKey) }, 2*time.Second, 10*time.Millisecond,
		"a success clears the down record and the failure count")

	lb.ReportFailure(ctx, flaky, errors.New("one-off error"))
	assert.True(t, pool.healthy(flaky), "after a success the threshold applies again")

	require.True(t, pool.mr.Exists(failuresKey))
	lb.UpdateBackendHealth(ctx, flaky, true, nil)
	assert.True(t, pool.mr.Exists(failuresKey), "a success on a healthy registry keeps its failure count")

	pool.markDown(t, flaky, time.Now().Add(-time.Minute))
	lb.UpdateBackendHealth(ctx, flaky, true, nil)
	assert.True(t, pool.healthy(flaky))
	assert.False(t, pool.mr.Exists(failuresKey), "a synchronous recovery clears the failure count too")
}

func TestLoadBalancer_SuccessesBetweenFailuresDoNotResetTheThreshold(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newReadmissionPool(t)
	flaky, up := newBackend(t, "flaky"), newBackend(t, "up")
	flaky.LLMTarget.HealthChecks = &registry.HealthChecks{Passive: true, Threshold: 3, Interval: 60}
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, flaky, up)

	lb.ReportFailure(ctx, flaky, errors.New("500"))
	lb.ReportFailure(ctx, flaky, errors.New("500"))
	lb.UpdateBackendHealth(ctx, flaky, true, nil)
	require.True(t, pool.healthy(flaky))
	lb.ReportFailure(ctx, flaky, errors.New("500"))
	assert.False(t, pool.healthy(flaky), "three failures within the interval mark it down, whatever succeeded between them")
}

func TestLoadBalancer_FailuresBelowTheThresholdExpireAfterTheInterval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newReadmissionPool(t)
	flaky, up := newBackend(t, "flaky"), newBackend(t, "up")
	flaky.LLMTarget.HealthChecks = &registry.HealthChecks{Passive: true, Threshold: 3, Interval: 30}
	lb := pool.build(t, loadbalancer.AlgorithmRoundRobin, flaky, up)
	failuresKey := fmt.Sprintf("lb:health:%s:failures", flaky.ID.String())

	lb.ReportFailure(ctx, flaky, errors.New("blip"))
	lb.ReportFailure(ctx, flaky, errors.New("blip"))
	require.True(t, pool.mr.Exists(failuresKey))
	pool.mr.FastForward(31 * time.Second)
	assert.False(t, pool.mr.Exists(failuresKey), "failures spread over more than the interval do not add up")

	lb.ReportFailure(ctx, flaky, errors.New("blip"))
	assert.Positive(t, hitsOn(t, lb, flaky, 4), "a registry below its threshold stays in rotation")
}
