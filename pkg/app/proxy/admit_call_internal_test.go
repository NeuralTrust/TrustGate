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
	"context"
	"errors"
	"io"
	"iter"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

type recordingInvoker struct {
	mu    sync.Mutex
	calls []ids.RegistryID
}

func (r *recordingInvoker) Invoke(_ context.Context, bk *registrydomain.Registry, _ *infracontext.RequestContext) (*ProviderResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, bk.ID)
	return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}, nil
}

func (r *recordingInvoker) InvokeStream(ctx context.Context, bk *registrydomain.Registry, req *infracontext.RequestContext) (*ProviderResponse, error) {
	return r.Invoke(ctx, bk, req)
}

func (r *recordingInvoker) called() []ids.RegistryID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ids.RegistryID(nil), r.calls...)
}

func llmRegistry(t *testing.T, gatewayID ids.GatewayID, name string) *registrydomain.Registry {
	t.Helper()
	reg, err := registrydomain.NewLLMRegistry(gatewayID, name, "",
		&registrydomain.LLMTarget{Provider: "openai", Auth: registrydomain.NewAPIKeyAuth("sk-1")})
	require.NoError(t, err)
	return reg
}

type ejectedAfterSelection struct {
	fwd     *forwarder
	invoker *recordingInvoker
	rc      *appconsumer.RoutableConsumer
	lb      *loadbalancer.LoadBalancer
	chosen  routingdomain.Route
}

// newEjectedAfterSelection routes a request to the first pool member while it
// is closed, then ejects that member, as a burst of failures from other
// requests would while this one runs its pre_request plugins.
func newEjectedAfterSelection(t *testing.T, pool []*registrydomain.Registry, fallback *registrydomain.Registry) *ejectedAfterSelection {
	t.Helper()
	members := make([]domainconsumer.LBPoolMember, 0, len(pool))
	policies := domainconsumer.ModelPolicies{}
	for _, reg := range pool {
		members = append(members, domainconsumer.LBPoolMember{RegistryID: reg.ID, Model: "gpt-4o"})
		policies[reg.ID] = domainconsumer.ModelPolicy{Default: "gpt-4o"}
	}
	s := newBreakerPool(t, pool, members, policies, fallback)
	for range latency.FailureThreshold {
		s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	require.True(t, s.lb.RouteEjected(s.chosen))
	return s
}

// newBreakerPool builds a lowest-latency pool of the given members, with the
// first registry's route as the one a request is routed to.
func newBreakerPool(
	t *testing.T,
	pool []*registrydomain.Registry,
	members []domainconsumer.LBPoolMember,
	policies domainconsumer.ModelPolicies,
	fallback *registrydomain.Registry,
) *ejectedAfterSelection {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(nil).Maybe()
	invoker := &recordingInvoker{}
	fwd, ok := NewForwarder(loadbalancer.NewBaseFactory(nil, nil, nil, nil, logger), cacheClient,
		cache.NewTTLMapManager(time.Minute), invoker, nil, nil, approuting.NewResolver(), nil, nil, nil, logger).(*forwarder)
	require.True(t, ok)

	rc := &appconsumer.RoutableConsumer{
		Consumer: &domainconsumer.Consumer{
			ID:            ids.New[ids.ConsumerKind](),
			GatewayID:     pool[0].GatewayID,
			Name:          "breaker-consumer",
			Slug:          "breaker1",
			LBConfig:      &domainconsumer.LBConfig{Enabled: true, Algorithm: algorithm.LowestLatency, Members: members},
			ModelPolicies: policies,
		},
		Registries: pool,
	}
	if fallback != nil {
		rc.Consumer.Fallback = &domainconsumer.Fallback{Enabled: true, Chain: registrydomain.Registries{fallback.ID}}
		rc.FallbackBackends = []*registrydomain.Registry{fallback}
	}
	lb, err := fwd.balancers.For(rc)
	require.NoError(t, err)
	var chosen routingdomain.Route
	for _, route := range lb.Routes() {
		if route.Registry.ID == pool[0].ID {
			chosen = route
		}
	}
	require.NotNil(t, chosen.Registry)
	return &ejectedAfterSelection{fwd: fwd, invoker: invoker, rc: rc, lb: lb, chosen: chosen}
}

func (s *ejectedAfterSelection) route(t *testing.T, reg *registrydomain.Registry) routingdomain.Route {
	t.Helper()
	for _, route := range s.lb.Routes() {
		if route.Registry.ID == reg.ID {
			return route
		}
	}
	t.Fatalf("no route for %s", reg.Name)
	return routingdomain.Route{}
}

func (s *ejectedAfterSelection) sendBody(t *testing.T, body string) {
	t.Helper()
	model, _ := adapter.ExtractModel([]byte(body))
	dto := &forwardRequestDTO{request: &infracontext.RequestContext{Body: []byte(body), RequestedModel: model}, response: &infracontext.ResponseContext{}}
	_, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, false,
		routedBackend{lb: s.lb, route: s.chosen, excluded: map[routingdomain.RouteKey]struct{}{}})
	require.NoError(t, err)
}

func (s *ejectedAfterSelection) send(t *testing.T) {
	t.Helper()
	dto := &forwardRequestDTO{request: &infracontext.RequestContext{}, response: &infracontext.ResponseContext{}}
	res, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, false,
		routedBackend{lb: s.lb, route: s.chosen, excluded: map[routingdomain.RouteKey]struct{}{}})
	require.NoError(t, err)
	require.Equal(t, 200, res.StatusCode)
}

func TestInvokeWithFailover_RouteEjectedAfterSelectionGoesToAnotherMember(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	ejected, healthy := llmRegistry(t, gatewayID, "ejected"), llmRegistry(t, gatewayID, "healthy")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{ejected, healthy}, nil)

	s.send(t)

	assert.Equal(t, []ids.RegistryID{healthy.ID}, s.invoker.called(),
		"a route ejected between selection and send is not called; the request goes to a member still in the pool")
}

func TestInvokeWithFailover_RouteEjectedAfterSelectionTriesTheConsumerFallback(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	ejected, fallback := llmRegistry(t, gatewayID, "ejected"), llmRegistry(t, gatewayID, "fallback")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{ejected}, fallback)

	s.send(t)

	assert.Equal(t, []ids.RegistryID{fallback.ID}, s.invoker.called(),
		"with no pool member left the consumer fallback comes before the last resort, as when routing")
	assert.True(t, s.lb.RouteEjected(s.chosen))
}

func TestInvokeWithFailover_RouteEjectedAfterSelectionFailsOpenAsLastResort(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	ejected := llmRegistry(t, gatewayID, "ejected")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{ejected}, nil)

	s.send(t)

	assert.Equal(t, []ids.RegistryID{ejected.ID}, s.invoker.called(),
		"with nothing else left the request still goes out, to the ejected route as a last resort")
	assert.False(t, s.lb.RouteEjected(s.chosen), "the last resort was the route's probe and its success readmits it")
}

type scriptedInvoker struct {
	recordingInvoker
	respond func(bk *registrydomain.Registry, call int) *ProviderResponse
}

func (s *scriptedInvoker) Invoke(ctx context.Context, bk *registrydomain.Registry, req *infracontext.RequestContext) (*ProviderResponse, error) {
	if _, err := s.recordingInvoker.Invoke(ctx, bk, req); err != nil {
		return nil, err
	}
	calls := 0
	for _, id := range s.called() {
		if id == bk.ID {
			calls++
		}
	}
	return s.respond(bk, calls), nil
}

func (s *scriptedInvoker) InvokeStream(ctx context.Context, bk *registrydomain.Registry, req *infracontext.RequestContext) (*ProviderResponse, error) {
	return s.Invoke(ctx, bk, req)
}

func countCalls(calls []ids.RegistryID, id ids.RegistryID) int {
	n := 0
	for _, c := range calls {
		if c == id {
			n++
		}
	}
	return n
}

func TestInvokeWithFailover_RetriesOfOneRequestCountOnce(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	failing, healthy := llmRegistry(t, gatewayID, "failing"), llmRegistry(t, gatewayID, "healthy")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{failing, healthy}, nil)
	invoker := &scriptedInvoker{respond: func(bk *registrydomain.Registry, _ int) *ProviderResponse {
		if bk.ID == failing.ID {
			return &ProviderResponse{StatusCode: 500, Body: []byte("boom")}
		}
		return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
	}}
	s.fwd.invoker = invoker
	s.fwd.maxRetries = 2
	s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: mustClaim(t, s)})
	require.False(t, s.lb.RouteEjected(s.chosen))

	s.send(t)

	calls := invoker.called()
	assert.Equal(t, 3, countCalls(calls, failing.ID), "the request retries the failing member as configured")
	assert.Equal(t, 1, countCalls(calls, healthy.ID))
	assert.False(t, s.lb.RouteEjected(s.chosen), "three attempts of one request are one failure, not three")
}

func TestInvokeWithFailover_LastResortStillRetries(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	only := llmRegistry(t, gatewayID, "only")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{only}, nil)
	invoker := &scriptedInvoker{respond: func(_ *registrydomain.Registry, call int) *ProviderResponse {
		if call == 1 {
			return &ProviderResponse{StatusCode: 503, Body: []byte("busy")}
		}
		return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
	}}
	s.fwd.invoker = invoker
	s.fwd.maxRetries = 2

	s.send(t)

	assert.Equal(t, []ids.RegistryID{only.ID, only.ID}, invoker.called(),
		"with nothing else left, the last resort keeps the configured retries")
}

func mustClaim(t *testing.T, s *ejectedAfterSelection) uint64 {
	t.Helper()
	probe, ok := s.lb.AdmitRoute(s.chosen, true)
	require.True(t, ok)
	return probe
}

func TestChainAllowed(t *testing.T) {
	noTriggers := fallbackTriggers{}
	on5xx := fallbackTriggers{http5xx: true}
	cases := []struct {
		name     string
		admitted bool
		lastKind failureKind
		triggers fallbackTriggers
		want     bool
	}{
		{name: "refused before any call", admitted: false, lastKind: failureNone, triggers: noTriggers, want: true},
		{name: "refused after a failure the triggers do not allow", admitted: false, lastKind: failureHTTP5xx, triggers: noTriggers, want: true},
		{name: "refused after a failure the triggers allow", admitted: false, lastKind: failureHTTP5xx, triggers: on5xx, want: true},
		{name: "called and failed, triggers allow", admitted: true, lastKind: failureHTTP5xx, triggers: on5xx, want: true},
		{name: "called and failed, triggers do not allow", admitted: true, lastKind: failureHTTP5xx, triggers: noTriggers, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, chainAllowed(tc.admitted, tc.lastKind, tc.triggers))
		})
	}
}

func readmit(t *testing.T, s *ejectedAfterSelection) {
	t.Helper()
	s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: mustClaim(t, s)})
	require.False(t, s.lb.RouteEjected(s.chosen))
}

func TestInvokeWithFailover_RetriesStopOnARouteJustEjected(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	limited, healthy := llmRegistry(t, gatewayID, "limited"), llmRegistry(t, gatewayID, "healthy")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{limited, healthy}, nil)
	readmit(t, s)
	invoker := &scriptedInvoker{respond: func(bk *registrydomain.Registry, _ int) *ProviderResponse {
		if bk.ID == limited.ID {
			return &ProviderResponse{StatusCode: 429, Headers: map[string][]string{"Retry-After": {"30"}}, Body: []byte("slow down")}
		}
		return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
	}}
	s.fwd.invoker = invoker
	s.fwd.maxRetries = 2

	s.send(t)

	calls := invoker.called()
	assert.Equal(t, 1, countCalls(calls, limited.ID), "a route the breaker just ejected is not retried")
	assert.Equal(t, 1, countCalls(calls, healthy.ID))
	assert.True(t, s.lb.RouteEjected(s.chosen))
}

func TestInvokeWithFailover_LastResortRetryReclaimsTheProbe(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	only := llmRegistry(t, gatewayID, "only")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{only}, nil)
	invoker := &scriptedInvoker{respond: func(_ *registrydomain.Registry, call int) *ProviderResponse {
		if call == 1 {
			return &ProviderResponse{StatusCode: 502, Body: []byte("bad gateway")}
		}
		return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
	}}
	s.fwd.invoker = invoker
	s.fwd.maxRetries = 2

	s.send(t)

	assert.Equal(t, 2, countCalls(invoker.called(), only.ID))
	assert.False(t, s.lb.RouteEjected(s.chosen), "the retry that succeeded is the route's probe and readmits it")
}

type streamingInvoker struct {
	recordingInvoker
	stream iter.Seq2[[]byte, error]
	ending *streamEnding
}

func (s *streamingInvoker) InvokeStream(ctx context.Context, bk *registrydomain.Registry, req *infracontext.RequestContext) (*ProviderResponse, error) {
	if _, err := s.Invoke(ctx, bk, req); err != nil {
		return nil, err
	}
	return &ProviderResponse{StatusCode: 200, Stream: s.stream, ending: s.ending}, nil
}

func TestInvokeWithFailover_StreamedLastResortProbeReadmitsOnACleanEnd(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	only := llmRegistry(t, gatewayID, "only")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{only}, nil)
	s.fwd.invoker = &streamingInvoker{stream: streamOf("data: {}", "data: {}")}

	dto := &forwardRequestDTO{request: &infracontext.RequestContext{Body: []byte(`{"stream":true}`)}, response: &infracontext.ResponseContext{}}
	res, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, true,
		routedBackend{lb: s.lb, route: s.chosen, excluded: map[routingdomain.RouteKey]struct{}{}, lastResort: true})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)
	assert.True(t, s.lb.RouteEjected(s.chosen), "the stream's headers alone do not readmit the route")
	for _, err := range res.Stream {
		require.NoError(t, err)
	}

	assert.False(t, s.lb.RouteEjected(s.chosen), "the streamed probe read to its end readmits the route")
}

func TestInvokeWithFailover_StreamedProbeEndingOnAnInBandErrorKeepsTheRouteOut(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	only := llmRegistry(t, gatewayID, "only")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{only}, nil)
	s.fwd.invoker = &streamingInvoker{
		stream: streamOf("data: {}", `data: {"type":"error","error":{"type":"overloaded_error"}}`),
		ending: &streamEnding{upstream: &adapter.UpstreamStreamError{Type: "overloaded_error", Cause: "overloaded_error"}},
	}

	dto := &forwardRequestDTO{request: &infracontext.RequestContext{Body: []byte(`{"stream":true}`)}, response: &infracontext.ResponseContext{}}
	res, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, true,
		routedBackend{lb: s.lb, route: s.chosen, excluded: map[routingdomain.RouteKey]struct{}{}, lastResort: true})
	require.NoError(t, err)
	for _, err := range res.Stream {
		require.NoError(t, err)
	}

	assert.True(t, s.lb.RouteEjected(s.chosen), "a probe whose stream ended on an in-band overloaded error does not readmit the route")
}

func passthroughRegistry(t *testing.T, gatewayID ids.GatewayID) *registrydomain.Registry {
	t.Helper()
	reg, err := registrydomain.NewLLMRegistry(gatewayID, "passthrough", "",
		&registrydomain.LLMTarget{Provider: "openai", Auth: &registrydomain.TargetAuth{Type: registrydomain.AuthTypePassthrough}})
	require.NoError(t, err)
	return reg
}

func TestReportResult_CallerKeyRateLimitIsNotTheRoutes(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	caller := passthroughRegistry(t, route.Registry.GatewayID)
	limited := &ProviderResponse{StatusCode: 429, Headers: map[string][]string{"Retry-After": {"30"}}}

	for range latency.FailureThreshold {
		callFor(lb, route, false, caller, 0, new(bool)).report(limited, nil)
	}
	assert.False(t, routeEjected(lb, route, false), "a 429 on the caller's own key says nothing about the route")

	callFor(lb, route, false, route.Registry, 0, new(bool)).report(limited, nil)
	assert.True(t, routeEjected(lb, route, false), "a 429 with Retry-After on the registry's own key ejects at once")
}

func TestJudgeStreamFor_CallerKeyRateLimitIsNotTheRoutes(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	caller := passthroughRegistry(t, route.Registry.GatewayID)
	rateLimited := &ClientNotifiedStreamError{Err: &adapter.UpstreamStreamError{Type: "rate_limit_error", Message: "slow down", Cause: "rate_limit_error"}}
	judge := func(key *registrydomain.Registry) {
		for range latency.FailureThreshold {
			resp := &ProviderResponse{StatusCode: 200, Stream: streamOf("data: {}", rateLimited)}
			callFor(lb, route, false, key, 0, new(bool)).withOwnModel(true).judgeStream(resp)
			for _, err := range resp.Stream {
				if err != nil {
					break
				}
			}
		}
	}

	judge(caller)
	assert.False(t, routeEjected(lb, route, false), "a mid-stream rate limit on the caller's own key says nothing about the route")

	judge(route.Registry)
	assert.True(t, routeEjected(lb, route, false), "a mid-stream rate limit on the registry's own key counts")
}

func TestJudgeStreamFor_CountsOncePerRequest(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	reset := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}

	for range latency.FailureThreshold - 1 {
		counted := new(bool)
		callFor(lb, route, false, route.Registry, 0, counted).report(&ProviderResponse{StatusCode: 503}, nil)
		resp := &ProviderResponse{StatusCode: 200, Stream: streamOf("data: {}", reset)}
		callFor(lb, route, false, route.Registry, 0, counted).withOwnModel(true).judgeStream(resp)
		for _, err := range resp.Stream {
			if err != nil {
				break
			}
		}
	}
	assert.False(t, routeEjected(lb, route, false), "a request whose retry also fails mid-stream counts one failure, not two")
}

func TestReportResult_RetryAfterCountsAfterAnEarlierFailure(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	counted := new(bool)

	callFor(lb, route, false, route.Registry, 0, counted).report(&ProviderResponse{StatusCode: 503}, nil)
	require.False(t, routeEjected(lb, route, false))
	callFor(lb, route, false, route.Registry, 0, counted).report(&ProviderResponse{StatusCode: 429, Headers: map[string][]string{"Retry-After": {"30"}}}, nil)

	assert.True(t, routeEjected(lb, route, false),
		"a 429 with Retry-After on a retry ejects at once, although the request already counted a failure")
}

func TestInvokeWithFailover_FailedLastResortLeavesTheProbeSlotFree(t *testing.T) {
	cases := []struct {
		name       string
		maxRetries int
		budget     int
	}{
		{name: "no retries configured", maxRetries: 0},
		{name: "retries used up", maxRetries: 1},
		{name: "failover budget used up", maxRetries: 2, budget: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gatewayID := ids.New[ids.GatewayKind]()
			only := llmRegistry(t, gatewayID, "only")
			s := newEjectedAfterSelection(t, []*registrydomain.Registry{only}, nil)
			if tc.budget > 0 {
				s.rc.Consumer.Fallback = &domainconsumer.Fallback{Enabled: true, Budget: domainconsumer.FallbackBudget{MaxAttempts: tc.budget}}
			}
			s.fwd.invoker = &scriptedInvoker{respond: func(*registrydomain.Registry, int) *ProviderResponse {
				return &ProviderResponse{StatusCode: 502, Body: []byte("bad gateway")}
			}}
			s.fwd.maxRetries = tc.maxRetries

			dto := &forwardRequestDTO{request: &infracontext.RequestContext{}, response: &infracontext.ResponseContext{}}
			if _, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, false,
				routedBackend{lb: s.lb, route: s.chosen, excluded: map[routingdomain.RouteKey]struct{}{}, lastResort: true}); err != nil {
				t.Logf("request failed as the upstream does: %v", err)
			}

			probe, ok := s.lb.AdmitRoute(s.chosen, true)
			require.True(t, ok)
			assert.NotZero(t, probe, "no probe token is left claimed by a call that never went out")
		})
	}
}

func TestInvokeWithFailover_EachRouteOfARequestCountsItsFailure(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	first, second := llmRegistry(t, gatewayID, "first"), llmRegistry(t, gatewayID, "second")
	s := newEjectedAfterSelection(t, []*registrydomain.Registry{first, second}, nil)
	s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: mustClaim(t, s)})
	invoker := &scriptedInvoker{respond: func(*registrydomain.Registry, int) *ProviderResponse {
		return &ProviderResponse{StatusCode: 500, Body: []byte("boom")}
	}}
	s.fwd.invoker = invoker

	for range latency.FailureThreshold {
		s.sendBody(t, `{}`)
	}

	assert.Equal(t, latency.FailureThreshold, countCalls(invoker.called(), second.ID), "each request fails over to the second member")
	assert.True(t, s.lb.RouteEjected(s.chosen), "the first member's failures count")
	assert.True(t, s.lb.RouteEjected(s.route(t, second)), "the second member's failure in the same request counts as well")
}

func TestInvokeWithFailover_OnlyTheRoutesOwnModelCounts(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	only := llmRegistry(t, gatewayID, "only")
	s := newBreakerPool(t, []*registrydomain.Registry{only},
		[]domainconsumer.LBPoolMember{{RegistryID: only.ID, Models: []string{"gpt-4o", "o3"}}},
		domainconsumer.ModelPolicies{only.ID: {Allowed: []string{"gpt-4o", "o3"}, Default: "gpt-4o"}}, nil)
	require.Empty(t, s.chosen.Model, "the caller picks among the member's models")
	require.Equal(t, "gpt-4o", s.chosen.Default)
	s.fwd.invoker = &scriptedInvoker{respond: func(*registrydomain.Registry, int) *ProviderResponse {
		return &ProviderResponse{StatusCode: 503, Body: []byte("busy")}
	}}

	for range latency.FailureThreshold {
		s.sendBody(t, `{"model":"o3"}`)
	}
	assert.False(t, s.lb.RouteEjected(s.chosen), "another allowed model failing says nothing about the route's own")

	for range latency.FailureThreshold {
		s.sendBody(t, `{"model":"gpt-4o"}`)
	}
	assert.True(t, s.lb.RouteEjected(s.chosen), "the route's own model failing ejects it")
}

func TestRouteOwnsModel(t *testing.T) {
	fixed := routingdomain.Route{Model: "gpt-4o", Default: "gpt-4o"}
	picked := routingdomain.Route{Allowed: []string{"gpt-4o", "o3"}, Default: "gpt-4o"}
	open := routingdomain.Route{}
	routedOn := func(ref string) *infracontext.RequestContext {
		return &infracontext.RequestContext{RequestedModel: ref, Body: []byte(`{"model":"ignored"}`)}
	}
	assert.True(t, routeOwnsModel(fixed, routedOn("o3")), "a route with its own model owns every call")
	assert.True(t, routeOwnsModel(open, routedOn("o3")), "a route with no model to key by owns every call")
	assert.True(t, routeOwnsModel(picked, routedOn("gpt-4o")))
	assert.True(t, routeOwnsModel(picked, routedOn("")), "a call that names no model gets the default")
	assert.True(t, routeOwnsModel(picked, routedOn("auto")), "a call routed on auto gets the default")
	assert.False(t, routeOwnsModel(picked, routedOn("o3")))
	assert.False(t, routeOwnsModel(picked, routedOn("openai/o3")), "routing syntax names the model too")
	native := &infracontext.RequestContext{
		BedrockNative:  &infracontext.BedrockNativeTarget{ModelID: "arn:aws:bedrock:us-east-1:123456789012:inference-profile/o3"},
		RequestedModel: "arn:aws:bedrock:us-east-1:123456789012:inference-profile/o3",
	}
	assert.False(t, routeOwnsModel(picked, native), "a native Bedrock call names its model ID, never routing syntax")
	native.BedrockNative.ModelID = "gpt-4o"
	assert.True(t, routeOwnsModel(picked, native))
	assert.True(t, routeOwnsModel(picked, nil))
}

func TestJudgeStreamFor_AnotherModelIsNeutral(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	reset := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	judge := func(ownModel bool) {
		for range latency.FailureThreshold {
			resp := &ProviderResponse{StatusCode: 200, Stream: streamOf("data: {}", reset)}
			callFor(lb, route, false, route.Registry, 0, new(bool)).withOwnModel(ownModel).judgeStream(resp)
			for _, err := range resp.Stream {
				if err != nil {
					break
				}
			}
		}
	}
	judge(false)
	assert.False(t, routeEjected(lb, route, false), "a stream for another allowed model says nothing about the route's own")
	judge(true)
	assert.True(t, routeEjected(lb, route, false))
}

func TestJudgeStreamFor_SkipsFallbackCalls(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	reset := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	for range latency.FailureThreshold {
		resp := &ProviderResponse{StatusCode: 200, Stream: streamOf("data: {}", reset)}
		callFor(lb, route, true, route.Registry, 0, new(bool)).withOwnModel(true).judgeStream(resp)
		for _, err := range resp.Stream {
			if err != nil {
				break
			}
		}
	}
	assert.False(t, routeEjected(lb, route, false), "a consumer fallback call is not a pool route's")
}

// hangingInvoker sends each call for real, with the call's context, to a
// provider that accepts it and never answers.
type hangingInvoker struct {
	recordingInvoker
	url string
}

func newHangingInvoker(t *testing.T) *hangingInvoker {
	t.Helper()
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	return &hangingInvoker{url: server.URL}
}

func (h *hangingInvoker) Invoke(ctx context.Context, bk *registrydomain.Registry, req *infracontext.RequestContext) (*ProviderResponse, error) {
	if _, err := h.recordingInvoker.Invoke(ctx, bk, req); err != nil {
		return nil, err
	}
	call, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, strings.NewReader(`{}`))
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 50 * time.Millisecond}).Do(call)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return nil, err
}

func (h *hangingInvoker) InvokeStream(ctx context.Context, bk *registrydomain.Registry, req *infracontext.RequestContext) (*ProviderResponse, error) {
	return h.Invoke(ctx, bk, req)
}

func TestInvokeWithFailover_NoResponseBeforeTheTimeout(t *testing.T) {
	for _, stream := range []bool{false, true} {
		gatewayID := ids.New[ids.GatewayKind]()
		only := llmRegistry(t, gatewayID, "only")
		s := newEjectedAfterSelection(t, []*registrydomain.Registry{only}, nil)
		s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: mustClaim(t, s)})
		s.fwd.invoker = newHangingInvoker(t)

		for range latency.FailureThreshold {
			dto := &forwardRequestDTO{request: &infracontext.RequestContext{Body: []byte(`{}`)}, response: &infracontext.ResponseContext{}}
			_, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, stream,
				routedBackend{lb: s.lb, route: s.chosen, excluded: map[routingdomain.RouteKey]struct{}{}})
			require.Error(t, err, "the provider never answers")
		}

		if stream {
			assert.True(t, s.lb.RouteEjected(s.chosen), "a stream sends its headers before its answer: no headers in time means the route is down")
		} else {
			assert.False(t, s.lb.RouteEjected(s.chosen), "a buffered call that reached the provider may just be a long generation")
		}
	}
}

// newClockedFailoverPool is a forwarder over a lowest-latency pool of the
// named members whose breaker runs on clock, routed to the first member.
func newClockedFailoverPool(t *testing.T, clock *testClock, names ...string) (*ejectedAfterSelection, map[string]*registrydomain.Registry) {
	t.Helper()
	gatewayID := ids.New[ids.GatewayKind]()
	regs := make(map[string]*registrydomain.Registry, len(names))
	pool := make([]*registrydomain.Registry, 0, len(names))
	members := make([]domainconsumer.LBPoolMember, 0, len(names))
	policies := domainconsumer.ModelPolicies{}
	for _, name := range names {
		reg := llmRegistry(t, gatewayID, name)
		regs[name] = reg
		pool = append(pool, reg)
		members = append(members, domainconsumer.LBPoolMember{RegistryID: reg.ID, Model: "gpt-4o"})
		policies[reg.ID] = domainconsumer.ModelPolicy{Default: "gpt-4o"}
	}
	return newClockedPoolOf(t, clock, pool, members, policies), regs
}

// newClockedPoolOf is newBreakerPool with a breaker that runs on clock.
func newClockedPoolOf(
	t *testing.T,
	clock *testClock,
	pool []*registrydomain.Registry,
	members []domainconsumer.LBPoolMember,
	policies domainconsumer.ModelPolicies,
) *ejectedAfterSelection {
	t.Helper()
	s := newBreakerPool(t, pool, members, policies, nil)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cacheClient := cachemocks.NewClient(t)
	cacheClient.EXPECT().RedisClient().Return(nil).Maybe()
	lb, err := loadbalancer.NewLoadBalancer(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, logger,
			loadbalancer.WithRouteBreaker(latency.NewBreaker(latency.WithBreakerClock(clock.Now)))),
		loadbalancer.Pool{ID: "clocked", Routes: s.lb.Routes(), Algorithm: algorithm.LowestLatency},
		logger, cacheClient,
	)
	require.NoError(t, err)
	t.Cleanup(lb.Close)
	s.lb = lb
	s.chosen = s.route(t, pool[0])
	return s
}

func TestInvokeWithFailover_FailoverGoesToAServingRouteBeforeAProbe(t *testing.T) {
	for _, waiting := range [][]string{{"recovering"}, {"recovering", "also-recovering"}} {
		clock := &testClock{now: time.Now()}
		names := append([]string{"failed", "healthy"}, waiting...)
		s, regs := newClockedFailoverPool(t, clock, names...)
		for _, name := range waiting {
			for range latency.FailureThreshold {
				s.lb.ReportResult(s.route(t, regs[name]), routingdomain.CallResult{Kind: routingdomain.CallFailure})
			}
		}
		clock.now = clock.now.Add(latency.Cooldown)
		invoker := &scriptedInvoker{respond: func(bk *registrydomain.Registry, _ int) *ProviderResponse {
			if bk.ID == regs["failed"].ID {
				return &ProviderResponse{StatusCode: 500, Body: []byte("boom")}
			}
			return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
		}}
		s.fwd.invoker = invoker
		dto := &forwardRequestDTO{request: &infracontext.RequestContext{Body: []byte(`{}`)}, response: &infracontext.ResponseContext{}}

		res, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, false,
			routedBackend{lb: s.lb, route: s.route(t, regs["failed"]), excluded: map[routingdomain.RouteKey]struct{}{}})

		require.NoError(t, err)
		assert.Equal(t, 200, res.StatusCode)
		assert.Equal(t, []ids.RegistryID{regs["failed"].ID, regs["healthy"].ID}, invoker.called(),
			"%d waiting: the failover goes to the serving route, not to a route waiting for its probe", len(waiting))
		for _, name := range waiting {
			_, admitted := s.lb.AdmitRoute(s.route(t, regs[name]), false)
			assert.True(t, admitted, "%s: its probe slot is left for a first routing decision", name)
		}
	}
}

func TestInvokeWithFailover_AnotherModelNeverTakesTheProbe(t *testing.T) {
	clock := &testClock{now: time.Now()}
	only := llmRegistry(t, ids.New[ids.GatewayKind](), "only")
	s := newClockedPoolOf(t, clock, []*registrydomain.Registry{only},
		[]domainconsumer.LBPoolMember{{RegistryID: only.ID, Models: []string{"gpt-4o", "o3"}}},
		domainconsumer.ModelPolicies{only.ID: {Allowed: []string{"gpt-4o", "o3"}, Default: "gpt-4o"}})
	require.Empty(t, s.chosen.Model)
	for range latency.FailureThreshold {
		s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	clock.now = clock.now.Add(latency.Cooldown)
	invoker := &scriptedInvoker{respond: func(*registrydomain.Registry, int) *ProviderResponse {
		return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
	}}
	s.fwd.invoker = invoker

	for range 3 {
		s.sendBody(t, `{"model":"o3"}`)
	}
	assert.Len(t, invoker.called(), 3, "with nothing else left, the o3 calls go to the route as a last resort")
	assert.True(t, s.lb.RouteEjected(s.chosen), "an o3 call's answer says nothing about gpt-4o: the route stays out")
	probe, admitted := s.lb.AdmitRoute(s.chosen, false)
	assert.True(t, admitted)
	assert.NotZero(t, probe, "the probe slot is still free for a gpt-4o call")
	s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallNeutral, Probe: probe})

	s.sendBody(t, `{"model":"gpt-4o"}`)
	assert.False(t, s.lb.RouteEjected(s.chosen), "a gpt-4o call takes the probe and readmits the route")
}

func TestBreakerCall_RouteKeyedByNoModelIgnoresRateLimits(t *testing.T) {
	lb, route := newBreakerTestPool(t)
	shared := route
	shared.Default = ""
	require.Empty(t, shared.KeyModel())

	limited := &ProviderResponse{StatusCode: 429, Headers: map[string][]string{"Retry-After": {"60"}}}
	for range latency.FailureThreshold {
		callFor(lb, shared, false, route.Registry, 0, new(bool)).report(limited, nil)
	}
	assert.False(t, routeEjected(lb, shared, false), "a per-model rate limit on a route shared by several models is not the route's")

	for range latency.FailureThreshold {
		callFor(lb, shared, false, route.Registry, 0, new(bool)).report(&ProviderResponse{StatusCode: 503}, nil)
	}
	assert.True(t, routeEjected(lb, shared, false), "an outage still counts")
}

func TestBreakerCall_FailuresSentBeforeReadmissionDoNotEjectAgain(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, _ := newClockedPool(t, clock, "member")
	member := routes["member"]
	hungSince := clock.now
	for range latency.FailureThreshold {
		lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	clock.now = clock.now.Add(latency.Cooldown)
	probe := callFor(lb, member, false, member.Registry, 0, new(bool))
	require.True(t, probe.admit(false))
	probe.sentAt = clock.now
	probe.report(&ProviderResponse{StatusCode: 200, Body: []byte(`{}`)}, nil)
	require.False(t, routeEjected(lb, member, false))

	clock.now = clock.now.Add(30 * time.Second)
	for range latency.FailureThreshold {
		late := callFor(lb, member, false, member.Registry, 0, new(bool))
		late.sentAt = hungSince
		late.report(&ProviderResponse{StatusCode: 503}, nil)
	}
	assert.False(t, routeEjected(lb, member, false), "calls sent before the readmission do not eject the route again")
}

func TestBreakerCall_AnotherModelIsRefusedWithoutTheProbe(t *testing.T) {
	clock := &testClock{now: time.Now()}
	lb, routes, _ := newClockedPool(t, clock, "member")
	member := routes["member"]
	for range latency.FailureThreshold {
		lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	clock.now = clock.now.Add(latency.Cooldown)

	other := callFor(lb, member, false, member.Registry, 0, new(bool)).withOwnModel(false)
	assert.False(t, other.admit(false), "a call for another model is refused while the route is out")
	assert.True(t, other.admit(true), "unless it is the last resort")
	assert.Zero(t, other.probe, "either way it never holds the probe")

	own := callFor(lb, member, false, member.Registry, 0, new(bool))
	require.True(t, own.admit(false))
	assert.NotZero(t, own.probe, "the probe slot is left for a call for the route's own model")
}

func TestInvokeWithFailover_CallSentBeforeAReadmissionDoesNotCount(t *testing.T) {
	clock := &testClock{now: time.Now().Add(-time.Hour)}
	s, regs := newClockedFailoverPool(t, clock, "member")
	member := s.route(t, regs["member"])
	calls := 0
	s.fwd.invoker = &scriptedInvoker{respond: func(*registrydomain.Registry, int) *ProviderResponse {
		calls++
		if calls == 1 {
			for range latency.FailureThreshold {
				s.lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallFailure})
			}
			clock.now = time.Now()
			probe, ok := s.lb.AdmitRoute(member, false)
			require.True(t, ok)
			s.lb.ReportResult(member, routingdomain.CallResult{Kind: routingdomain.CallSuccess, Probe: probe})
		}
		return &ProviderResponse{StatusCode: 503, Body: []byte("busy")}
	}}

	for range latency.FailureThreshold {
		s.sendBody(t, `{}`)
	}

	assert.Equal(t, latency.FailureThreshold, calls)
	assert.False(t, s.lb.RouteEjected(member),
		"the first call started before the route was ejected and readmitted, so only the two after it count")
}

func withFallback(s *ejectedAfterSelection, fallback *registrydomain.Registry, triggers ...domainconsumer.FallbackTrigger) {
	s.rc.Consumer.Fallback = &domainconsumer.Fallback{Enabled: true, Chain: registrydomain.Registries{fallback.ID}, Triggers: triggers}
	s.rc.FallbackBackends = []*registrydomain.Registry{fallback}
}

func TestInvokeWithFailover_TheFallbackChainComesBeforeAWaitingProbe(t *testing.T) {
	clock := &testClock{now: time.Now()}
	s, regs := newClockedFailoverPool(t, clock, "failed", "recovering")
	for range latency.FailureThreshold {
		s.lb.ReportResult(s.route(t, regs["recovering"]), routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	clock.now = clock.now.Add(latency.Cooldown)
	fallback := llmRegistry(t, regs["failed"].GatewayID, "fallback")
	withFallback(s, fallback, domainconsumer.TriggerHTTP5xx)
	invoker := &scriptedInvoker{respond: func(bk *registrydomain.Registry, _ int) *ProviderResponse {
		if bk.ID == regs["failed"].ID {
			return &ProviderResponse{StatusCode: 500, Body: []byte("boom")}
		}
		return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
	}}
	s.fwd.invoker = invoker
	dto := &forwardRequestDTO{request: &infracontext.RequestContext{Body: []byte(`{}`)}, response: &infracontext.ResponseContext{}}

	res, err := s.fwd.invokeWithFailover(context.Background(), s.rc, dto, false,
		routedBackend{lb: s.lb, route: s.route(t, regs["failed"]), excluded: map[routingdomain.RouteKey]struct{}{}})

	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []ids.RegistryID{regs["failed"].ID, fallback.ID}, invoker.called(),
		"with no serving pool route left, the consumer fallback comes before the route waiting for its probe")
	probe, admitted := s.lb.AdmitRoute(s.route(t, regs["recovering"]), false)
	assert.True(t, admitted)
	assert.NotZero(t, probe, "the probe slot is left for a first routing decision")
}

func TestInvokeWithFailover_ARouteTheBreakerRefusedOpensTheFallbackChain(t *testing.T) {
	clock := &testClock{now: time.Now()}
	only := llmRegistry(t, ids.New[ids.GatewayKind](), "only")
	s := newClockedPoolOf(t, clock, []*registrydomain.Registry{only},
		[]domainconsumer.LBPoolMember{{RegistryID: only.ID, Models: []string{"gpt-4o", "o3"}}},
		domainconsumer.ModelPolicies{only.ID: {Allowed: []string{"gpt-4o", "o3"}, Default: "gpt-4o"}})
	for range latency.FailureThreshold {
		s.lb.ReportResult(s.chosen, routingdomain.CallResult{Kind: routingdomain.CallFailure})
	}
	clock.now = clock.now.Add(latency.Cooldown)
	fallback := llmRegistry(t, only.GatewayID, "fallback")
	withFallback(s, fallback)
	invoker := &scriptedInvoker{respond: func(*registrydomain.Registry, int) *ProviderResponse {
		return &ProviderResponse{StatusCode: 200, Body: []byte("ok")}
	}}
	s.fwd.invoker = invoker

	s.sendBody(t, `{"model":"o3"}`)

	assert.Equal(t, []ids.RegistryID{fallback.ID}, invoker.called(),
		"an o3 call the breaker refused goes to the consumer fallback, not unprobed to the route it holds out")
	assert.True(t, s.lb.RouteEjected(s.chosen))
	probe, admitted := s.lb.AdmitRoute(s.chosen, false)
	assert.True(t, admitted)
	assert.NotZero(t, probe, "the probe slot is still free for a gpt-4o call")
}
