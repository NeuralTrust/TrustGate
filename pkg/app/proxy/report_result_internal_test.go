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

package proxy

import (
	"bytes"
	"context"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

func newBreakerTestPool(t *testing.T) (*loadbalancer.LoadBalancer, routingdomain.Route) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(nil).Maybe()
	reg, err := registrydomain.NewLLMRegistry(ids.New[ids.GatewayKind](), "pool-member", "",
		&registrydomain.LLMTarget{Provider: "openai", Auth: registrydomain.NewAPIKeyAuth("sk-1")})
	require.NoError(t, err)
	route := routingdomain.RouteForRegistry(reg)
	route.Default = "gpt-4o"
	lb, err := loadbalancer.NewLoadBalancer(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, logger),
		loadbalancer.Pool{ID: "pool", Routes: []routingdomain.Route{route}, Algorithm: algorithm.LowestLatency},
		logger, cacheClient,
	)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	return lb, route
}

func TestReportResult_SkipsFallbackCalls(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	failed := &ProviderResponse{StatusCode: 500}

	for range latency.FailureThreshold {
		callFor(lb, route, true, nil, 0, new(bool)).report(failed, nil)
	}
	assert.False(t, routeEjected(lb, route, false), "a consumer fallback call never feeds the pool's breaker")

	for range latency.FailureThreshold {
		callFor(lb, route, false, nil, 0, new(bool)).report(failed, nil)
	}
	assert.True(t, routeEjected(lb, route, false))
	assert.False(t, routeEjected(lb, route, true), "a fallback route is never treated as ejected")
	assert.False(t, routeEjected(nil, route, false))
	callFor(nil, route, false, nil, 0, new(bool)).report(failed, nil)
}

func TestAdmitCall_RefusesAnEjectedRouteUnlessLastResort(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	ok := callFor(lb, route, false, nil, 0, new(bool)).admit(false)
	require.True(t, ok, "a closed route takes every call")
	for range latency.FailureThreshold {
		callFor(lb, route, false, nil, 0, new(bool)).report(&ProviderResponse{StatusCode: 500}, nil)
	}

	ok = callFor(lb, route, false, nil, 0, new(bool)).admit(false)
	assert.False(t, ok, "a route chosen before it was ejected is not called after")
	ok = callFor(lb, route, true, nil, 0, new(bool)).admit(false)
	assert.True(t, ok, "a consumer fallback call is not the breaker's to refuse")
	ok = callFor(nil, route, false, nil, 0, new(bool)).admit(false)
	assert.True(t, ok)

	last := callFor(lb, route, false, nil, 0, new(bool))
	ok = last.admit(true)
	probe := last.probe
	require.True(t, ok, "a last resort goes out although the route is ejected")
	require.NotZero(t, probe, "and it is the route's probe")
	last.report(&ProviderResponse{StatusCode: 200}, nil)
	assert.False(t, routeEjected(lb, route, false), "the last resort's success readmits the route")
}

type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

// newClockedPool builds a lowest-latency pool of the named members whose
// breaker runs on clock, and returns where its logger writes.
func newClockedPool(t *testing.T, clock *testClock, names ...string) (*loadbalancer.LoadBalancer, map[string]routingdomain.Route, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(nil).Maybe()
	gatewayID := ids.New[ids.GatewayKind]()
	routes := make(map[string]routingdomain.Route, len(names))
	pool := make([]routingdomain.Route, 0, len(names))
	for _, name := range names {
		reg, err := registrydomain.NewLLMRegistry(gatewayID, name, "",
			&registrydomain.LLMTarget{Provider: "openai", Auth: registrydomain.NewAPIKeyAuth("sk-1")})
		require.NoError(t, err)
		route := routingdomain.RouteForRegistry(reg)
		route.Default = "gpt-4o"
		routes[name] = route
		pool = append(pool, route)
	}
	breaker := latency.NewBreaker(latency.WithBreakerClock(clock.Now))
	lb, err := loadbalancer.NewLoadBalancer(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, logger, loadbalancer.WithRouteBreaker(breaker)),
		loadbalancer.Pool{ID: "pool", Routes: pool, Algorithm: algorithm.LowestLatency},
		logger, cacheClient,
	)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	return lb, routes, &logs
}

func TestPreferServing_FailoverSkipsTheRouteToProbe(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, _ := newClockedPool(t, clock, "failed", "healthy", "recovering")
	recovering := routes["recovering"]
	for range latency.FailureThreshold {
		lb.ReportResult(recovering, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	clock.now = clock.now.Add(latency.Cooldown)
	ctx := context.Background()
	req := &infracontext.RequestContext{}

	excluded := map[routingdomain.RouteKey]struct{}{routes["failed"].Key(): {}}
	got, lastResort := preferServing(ctx, lb, req, excluded, routingdomain.Selection{Route: &recovering})
	assert.Equal(t, "healthy", got.Route.Registry.Name, "a failover attempt goes to a serving route before the one to probe")
	assert.False(t, lastResort)
	assert.Len(t, excluded, 1, "the caller's exclusions are left as they were")

	excluded[routes["healthy"].Key()] = struct{}{}
	got, lastResort = preferServing(ctx, lb, req, excluded, routingdomain.Selection{Route: &recovering})
	assert.Equal(t, "recovering", got.Route.Registry.Name, "with no serving route left, the failover probes")
	assert.True(t, lastResort, "with no serving route left, the ejected pick is the last resort")

	healthy := routes["healthy"]
	kept, lastResort := preferServing(ctx, lb, req, nil, routingdomain.Selection{Route: &healthy})
	assert.Same(t, &healthy, kept.Route, "a serving pick is kept")
	assert.False(t, lastResort)
}

func TestNextCandidate_FailoverPastAProbeKeepsTheServingPicksReason(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, _ := newClockedPool(t, clock, "failed", "healthy", "recovering")
	recovering := routes["recovering"]
	for range latency.FailureThreshold {
		lb.ReportResult(recovering, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	clock.now = clock.now.Add(latency.Cooldown)
	excluded := map[routingdomain.RouteKey]struct{}{routes["failed"].Key(): {}}

	next, ok := (&forwarder{}).nextCandidate(context.Background(), nil, &infracontext.RequestContext{}, routedBackend{lb: lb}, excluded, false)
	require.True(t, ok)
	assert.Equal(t, "healthy", next.route.Registry.Name, "the failover skips the route waiting for its probe")
	assert.NotEqual(t, routingdomain.SelectionHalfOpen, next.selection.Reason, "the reason is the serving pick's, not the skipped probe's")
	assert.NotEmpty(t, next.selection.Reason)
	assert.False(t, next.lastResort)
}

func TestPreferServing_KeepsThePickWhenOnlyProbesAreLeft(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, _ := newClockedPool(t, clock, "failed", "first", "second")
	for _, name := range []string{"first", "second"} {
		for range latency.FailureThreshold {
			lb.ReportResult(routes[name], routingdomain.CallResult{Kind: routingdomain.CallFailure})
		}
	}
	clock.now = clock.now.Add(latency.Cooldown)
	first := routes["first"]
	excluded := map[routingdomain.RouteKey]struct{}{routes["failed"].Key(): {}}

	kept, lastResort := preferServing(context.Background(), lb, &infracontext.RequestContext{}, excluded, routingdomain.Selection{Route: &first})
	assert.Same(t, &first, kept.Route, "another route waiting for its probe is no better than the one picked")
	assert.True(t, lastResort)
}

func TestLoadBalancer_LogsEjectionAndReadmission(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, logs := newClockedPool(t, clock, "member")
	member := routes["member"]

	for range latency.FailureThreshold {
		lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker ejected a route"), logs.String())
	assert.Contains(t, logs.String(), "registry_id="+member.RegistryID().String())

	assert.Contains(t, logs.String(), "model=gpt-4o", "a route keyed by its default model logs that model")
	lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker ejected a route"), "a failure while out changes nothing")

	clock.now = clock.now.Add(latency.Cooldown)
	probe, ok := lb.AdmitRoute(member, false)
	require.True(t, ok)
	lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallNeutral, Probe: probe})
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker ejected a route"), "a neutral probe changes nothing")

	probe, ok = lb.AdmitRoute(member, false)
	require.True(t, ok)
	lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure, Probe: probe})
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker ejected a route"))
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker probe failed; the route stays out"), "a failed probe takes the route out again")

	clock.now = clock.now.Add(latency.Cooldown)
	stale := probe
	probe, ok = lb.AdmitRoute(member, false)
	require.True(t, ok)
	lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure, Probe: stale})
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker probe failed; the route stays out"), "a stale probe's failure is not an ejection")

	lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: probe})
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker readmitted a route"))
}

func TestLoadBalancer_LastResortFailuresStayOffTheInfoLog(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, logs := newClockedPool(t, clock, "member")
	member := routes["member"]

	lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure, RetryAfter: time.Minute})
	assert.Contains(t, logs.String(), "retry_after=1m0s", "the provider's Retry-After is logged readable")

	for range 3 {
		clock.now = clock.now.Add(time.Second)
		require.NotNil(t, lb.LastResort(context.Background(), nil))
		probe, ok := lb.AdmitRoute(member, true)
		require.True(t, ok)
		require.NotZero(t, probe)
		lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure, Probe: probe})
	}
	assert.Equal(t, 1, strings.Count(logs.String(), "level=INFO"),
		"while no route is left every request fails on the ejected one: only the ejection is logged at info")

	clock.now = clock.now.Add(latency.Cooldown)
	probe, ok := lb.AdmitRoute(member, false)
	require.True(t, ok)
	lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure, Probe: probe})
	assert.Equal(t, 1, strings.Count(logs.String(), "circuit breaker probe failed; the route stays out"),
		"the probe sent once the cooldown ended is still logged")
}

func TestPreferServing_SkipsEveryRouteWaitingForItsProbe(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, _ := newClockedPool(t, clock, "failed", "healthy", "first", "second")
	for _, name := range []string{"first", "second"} {
		for range latency.FailureThreshold {
			lb.ReportResult(routes[name], routingdomain.CallResult{Kind: routingdomain.CallFailure})
		}
	}
	clock.now = clock.now.Add(latency.Cooldown)
	first := routes["first"]
	excluded := map[routingdomain.RouteKey]struct{}{routes["failed"].Key(): {}}

	got, lastResort := preferServing(context.Background(), lb, &infracontext.RequestContext{}, excluded, routingdomain.Selection{Route: &first})
	assert.Equal(t, "healthy", got.Route.Registry.Name, "with two routes waiting for a probe, the failover still goes to the serving one")
	assert.False(t, lastResort)
}

// callFor is the circuit breaker's view of a call to route made with bk's
// credential, carrying probe.
func callFor(
	lb *loadbalancer.LoadBalancer,
	route routingdomain.Route,
	fromFallback bool,
	bk *registrydomain.Registry,
	probe uint64,
	failureCounted *bool,
) *breakerCall {
	call := newBreakerCall(lb, route, fromFallback, nil, bk)
	if call.active() {
		call.failureCounted = failureCounted
	}
	call.probe = probe
	return &call
}

func (c *breakerCall) withOwnModel(own bool) *breakerCall {
	c.ownModel = own
	return c
}
