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

package proxy_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

type attemptReason struct {
	registry  *registrydomain.Registry
	fallback  bool
	selection string
	estimate  float64
	metric    string
	served    bool
}

func (s *latencySetup) forwarderWithRetries(invoker appproxy.ProviderInvoker, maxRetries int, opts ...appproxy.ForwarderOption) appproxy.Forwarder {
	cfg := &config.Config{}
	cfg.Provider.MaxRetries = maxRetries
	return appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(s.store)),
		s.cache, cache.NewTTLMapManager(time.Minute), invoker, nil, nil, approuting.NewResolver(), nil, nil, cfg, newTestLogger(), opts...,
	)
}

func (s *latencySetup) seed(reg *registrydomain.Registry, model string, ms float64) {
	s.store.Record(latency.Key{RegistryID: reg.ID, Model: model, Metric: latencydomain.MetricE2E, Window: latencydomain.DefaultWindow},
		ms, latencydomain.DefaultWindow)
}

func withoutExploration(rc *appconsumer.RoutableConsumer) *appconsumer.RoutableConsumer {
	settings := domainconsumer.DefaultLBLatency()
	settings.ExplorationPct = 0
	rc.Consumer.LBConfig.Latency = &settings
	return rc
}

func forwardTraced(t *testing.T, fwd appproxy.Forwarder, in appproxy.ForwardInput) (*appproxy.ForwardResult, []attemptReason) {
	t.Helper()
	return forwardTracedIn(t, context.Background(), fwd, in)
}

func forwardTracedIn(t *testing.T, ctx context.Context, fwd appproxy.Forwarder, in appproxy.ForwardInput) (*appproxy.ForwardResult, []attemptReason) {
	t.Helper()
	rt := trace.New("trace-selection", trace.Metadata{GatewayID: in.GatewayID.String()})
	res, err := fwd.Forward(trace.NewContext(ctx, rt), in)
	require.NoError(t, err)
	var out []attemptReason
	for _, span := range rt.Spans() {
		if span.Type != trace.SpanLLM {
			continue
		}
		attrs, ok := span.LLMAttrsCopy()
		require.True(t, ok)
		out = append(out, attemptReason{
			registry:  registryByID(in.Consumer, attrs.RegistryID),
			fallback:  attrs.Fallback,
			selection: attrs.Selection,
			estimate:  attrs.Estimate,
			metric:    attrs.EstimateMetric,
			served:    attrs.Served,
		})
	}
	return res, out
}

func registryByID(rc *appconsumer.RoutableConsumer, id string) *registrydomain.Registry {
	for _, reg := range append(append([]*registrydomain.Registry{}, rc.Registries...), rc.FallbackBackends...) {
		if reg.ID.String() == id {
			return reg
		}
	}
	return nil
}

func answers(byRegistry map[ids.RegistryID][]int) func(context.Context, *registrydomain.Registry, *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
	return func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
		status := 200
		if queue := byRegistry[reg.ID]; len(queue) > 0 {
			status = queue[0]
			byRegistry[reg.ID] = queue[1:]
		}
		return &appproxy.ProviderResponse{StatusCode: status, Body: []byte("{}"), SentModel: latencyModel}, nil
	}
}

func TestForward_LowestLatencyAttemptCarriesTheReasonAndEstimate(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	slow, fast := backendFor(gatewayID, "openai"), backendFor(gatewayID, "openai")
	setup.seed(slow, latencyModel, 900)
	setup.seed(fast, latencyModel, 120.04)
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, slow, fast))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(answers(nil)).Once()

	_, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.Len(t, got, 1)
	assert.Equal(t, fast, got[0].registry)
	assert.Equal(t, "fastest", got[0].selection)
	assert.True(t, got[0].served)
	assert.InDelta(t, 120.04, got[0].estimate, 0.001)
	assert.Equal(t, "e2e", got[0].metric)
}

func TestForward_LowestLatencyWarmupHasNoEstimate(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, backendFor(gatewayID, "openai"), backendFor(gatewayID, "openai")))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(answers(nil)).Once()

	_, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.Len(t, got, 1)
	assert.Equal(t, attemptReason{registry: got[0].registry, selection: "warmup", served: true}, got[0])
}

func TestForward_LowestLatencySameRouteRetryIsARetry(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	only := backendFor(gatewayID, "openai")
	setup.seed(only, latencyModel, 200)
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, only))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answers(map[ids.RegistryID][]int{only.ID: {503}})).Twice()

	res, got := forwardTraced(t, setup.forwarderWithRetries(invoker, 1), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	assert.Equal(t, 200, res.StatusCode)
	require.Len(t, got, 2)
	assert.Equal(t, attemptReason{registry: only, selection: "fastest", estimate: 200, metric: "e2e"}, got[0])
	assert.Equal(t, attemptReason{registry: only, selection: "retry", served: true}, got[1])
}

func TestForward_LowestLatencyFailoverKeepsTheStrategyReason(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	fast, slow := backendFor(gatewayID, "openai"), backendFor(gatewayID, "openai")
	setup.seed(fast, latencyModel, 100)
	setup.seed(slow, latencyModel, 400)
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, fast, slow))
	rc.Consumer.Fallback = enabledFallback()

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answers(map[ids.RegistryID][]int{fast.ID: {503}})).Twice()

	res, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []attemptReason{
		{registry: fast, selection: "fastest", estimate: 100, metric: "e2e"},
		{registry: slow, selection: "fastest", estimate: 400, metric: "e2e", served: true},
	}, got)
}

func TestForward_LowestLatencyConsumerFallbackHasNoSelection(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	member := backendFor(gatewayID, "openai")
	fallback := backendFor(gatewayID, "anthropic")
	setup.seed(member, latencyModel, 100)
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, member))
	rc.Consumer.Fallback = enabledFallback(fallback.ID)
	rc.FallbackBackends = []*registrydomain.Registry{fallback}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answers(map[ids.RegistryID][]int{member.ID: {503}})).Twice()

	res, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []attemptReason{
		{registry: member, selection: "fastest", estimate: 100, metric: "e2e"},
		{registry: fallback, fallback: true, served: true},
	}, got)
}

func TestForward_LowestLatencyLastResortAsTheFirstRoute(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	only := backendFor(gatewayID, "openai")
	setup.seed(only, latencyModel, 100)
	setup.markDown(t, only, time.Now())
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, only))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(answers(nil)).Once()

	_, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	assert.Equal(t, []attemptReason{{registry: only, selection: "last_resort", served: true}}, got)
}

func TestForward_LowestLatencyLastResortOnFailover(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	up, down := backendFor(gatewayID, "openai"), backendFor(gatewayID, "openai")
	setup.seed(up, latencyModel, 100)
	setup.markDown(t, down, time.Now())
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, up, down))
	rc.Consumer.Fallback = enabledFallback()

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answers(map[ids.RegistryID][]int{up.ID: {503}})).Twice()

	_, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	assert.Equal(t, []attemptReason{
		{registry: up, selection: "fastest", estimate: 100, metric: "e2e"},
		{registry: down, selection: "last_resort", served: true},
	}, got)
}

func TestForward_GroupRoutedAttemptsCarryTheirReason(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	withoutExploration(f.rc)
	setup.seed(f.west, groupModelWest, 300)
	setup.seed(f.central, groupModelCentral, 90)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answers(map[ids.RegistryID][]int{f.central.ID: {503}})).Twice()

	_, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest)})
	assert.Equal(t, []attemptReason{
		{registry: f.central, selection: "fastest", estimate: 90, metric: "e2e"},
		{registry: f.west, selection: "fastest", estimate: 300, metric: "e2e", served: true},
	}, got)
}

func TestForward_GroupLastResortIsALastResort(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	now := time.Now()
	setup.markDown(t, f.west, now.Add(-time.Second))
	setup.markDown(t, f.central, now.Add(-20*time.Second))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(answers(nil)).Once()

	_, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest)})
	assert.Equal(t, []attemptReason{{registry: f.central, selection: "last_resort", served: true}}, got)
}

func TestForward_OtherAlgorithmsCarryNoSelection(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	first, second := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := routableConsumerWith(gatewayID, first, second)
	rc.Consumer.LBConfig.Enabled = true
	rc.Consumer.Fallback = enabledFallback()

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answers(map[ids.RegistryID][]int{first.ID: {503, 503}, second.ID: {503}})).Times(4)

	_, got := forwardTraced(t, setup.forwarderWithRetries(invoker, 1), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.Len(t, got, 4)
	for _, attempt := range got {
		assert.False(t, attempt.served, "another algorithm's attempts stay as they were")
		assert.Empty(t, attempt.selection)
		assert.Zero(t, attempt.estimate)
		assert.Empty(t, attempt.metric)
	}
}

func TestForward_LowestLatencyNamedRoutesCarryNoSelectionOnRetry(t *testing.T) {
	for name, model := range map[string]string{"pinned": "@openai/" + latencyModel, "chained": latencyModel} {
		t.Run(name, func(t *testing.T) {
			setup := newLatencySetup(t)
			gatewayID := ids.New[ids.GatewayKind]()
			only := backendFor(gatewayID, "openai")
			setup.seed(only, latencyModel, 100)
			rc := withoutExploration(lowestLatencyConsumer(gatewayID, only))

			invoker := proxymocks.NewProviderInvoker(t)
			invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
				RunAndReturn(headerAnswers(map[ids.RegistryID][]int{only.ID: {503}})).Twice()

			res, got := forwardTraced(t, setup.forwarderWithRetries(invoker, 1), appproxy.ForwardInput{
				GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{Body: []byte(`{"model":"` + model + `"}`)},
			})
			assert.Equal(t, 200, res.StatusCode)
			assert.Equal(t, []attemptReason{{registry: only}, {registry: only, served: true}}, got,
				"a route the client named is no balancer choice, and neither is its retry")
			assert.Empty(t, http.Header(res.Headers).Values("X-Selected-Reason"))
			assert.Equal(t, "openai", http.Header(res.Headers).Get("X-Selected-Provider"))
		})
	}
}

func TestForward_PinnedRouteHeadersCanBeSwitchedOff(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, _, rc := singleMeasuredRoute(t, setup)
	settings := domainconsumer.DefaultLBLatency()
	settings.ExposeRouteHeader = false
	rc.Consumer.LBConfig.Latency = &settings

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(headerAnswers(nil)).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{Body: []byte(`{"model":"@openai/` + latencyModel + `"}`)},
	})
	require.NoError(t, err)
	h := http.Header(res.Headers)
	assert.Empty(t, h.Values("X-Selected-Provider"), "the switch covers every answer of the Application, pinned ones too")
	assert.Empty(t, h.Values("X-Selected-Model"))
	assert.Empty(t, h.Values("X-Selected-Reason"))
}

func TestForward_ManagedSkipTakesTheNextPicksReason(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	managed := managedBackendFor(gatewayID)
	own := backendFor(gatewayID, "anthropic")
	setup.seed(managed, latencyModel, 50)
	setup.seed(own, latencyModel, 300)
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, managed, own))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(answers(nil)).Once()

	fwd := setup.forwarderWithRetries(invoker, 0, appproxy.WithManagedLimit(managedLimitStub{"tenant-blocked": true}))
	_, got := forwardTracedIn(t, tenantContext("tenant-blocked"), fwd, appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	assert.Equal(t, []attemptReason{{registry: own, selection: "fastest", estimate: 300, metric: "e2e", served: true}}, got,
		"the attempt names the route it went to, not the blocked route picked before it")
}

func TestForward_ServedIsTheRelayedEarlierAttempt(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	withoutExploration(f.rc)
	setup.seed(f.west, groupModelWest, 100)
	setup.seed(f.central, groupModelCentral, 1000)
	down := &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}
	miss := &appproxy.ProviderResponse{
		StatusCode: 404,
		Body:       []byte(`{"error":{"message":"The model ` + groupModelCentral + ` does not exist","type":"invalid_request_error","code":"model_not_found"}}`),
	}
	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: down, f.central.ID: miss}))

	res, got := forwardTraced(t, setup.forwarder(invoker), appproxy.ForwardInput{GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest)})
	assert.Equal(t, 503, res.StatusCode)
	assert.Equal(t, []attemptReason{
		{registry: f.west, selection: "fastest", estimate: 100, metric: "e2e", served: true},
		{registry: f.central, selection: "fastest", estimate: 1000, metric: "e2e"},
	}, got, "the relayed earlier answer is the served one, not the last attempt")
}

func TestForward_NothingIsServedWhenNoAnswerCameBack(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, only, rc := singleMeasuredRoute(t, setup)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).Return(nil, timeoutErr{}).Once()

	rt := trace.New("trace-none", trace.Metadata{GatewayID: gatewayID.String()})
	res, err := setup.forwarder(invoker).Forward(trace.NewContext(context.Background(), rt), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.Error(t, err)
	assert.Nil(t, res)
	for _, span := range rt.Spans() {
		if attrs, ok := span.LLMAttrsCopy(); ok {
			assert.Equal(t, only.ID.String(), attrs.RegistryID)
			assert.False(t, attrs.Served, "the client got a gateway error, not this attempt's answer")
		}
	}
}

func TestForward_ManagedSkipIntoTheLastResort(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	managed := managedBackendFor(gatewayID)
	own := backendFor(gatewayID, "anthropic")
	setup.seed(managed, latencyModel, 50)
	setup.seed(own, latencyModel, 300)
	setup.markDown(t, own, time.Now())
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, managed, own))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(answers(nil)).Once()

	fwd := setup.forwarderWithRetries(invoker, 0, appproxy.WithManagedLimit(managedLimitStub{"tenant-blocked": true}))
	_, got := forwardTracedIn(t, tenantContext("tenant-blocked"), fwd, appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	assert.Equal(t, []attemptReason{{registry: own, selection: "last_resort", served: true}}, got,
		"skipping the blocked route lands on the route down longest, and the attempt says so")
}

func sentModels(t *testing.T, rt *trace.RequestTrace) []string {
	t.Helper()
	var out []string
	for _, span := range rt.Spans() {
		attrs, ok := span.LLMAttrsCopy()
		if !ok {
			continue
		}
		if !attrs.ReportsRouting {
			out = append(out, "(not reported)")
			continue
		}
		out = append(out, attrs.SentModel)
	}
	return out
}

func TestForward_LowestLatencyAttemptsReportTheModelTheySent(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	only := backendFor(gatewayID, "openai")
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, only))
	rc.Consumer.ModelPolicies[only.ID] = domainconsumer.ModelPolicy{Default: latencyModel, Allowed: []string{latencyModel, "gpt-4o-mini"}}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _ *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			model, err := adapter.ExtractModel(req.Body)
			require.NoError(t, err)
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte("{}"), SentModel: model}, nil
		}).Times(2)

	var got []string
	for _, model := range []string{"@openai/" + latencyModel, "@openai/gpt-4o-mini"} {
		rt := trace.New("trace-sent-"+model, trace.Metadata{GatewayID: gatewayID.String()})
		_, err := setup.forwarder(invoker).Forward(trace.NewContext(context.Background(), rt), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{Body: []byte(`{"model":"` + model + `"}`)},
		})
		require.NoError(t, err)
		got = append(got, sentModels(t, rt)...)
	}
	assert.Equal(t, []string{latencyModel, "gpt-4o-mini"}, got, "two pinned models on one registry are told apart by what they sent")
}

func TestForward_FailoverAttemptsEachReportTheirOwnModel(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	fast, slow := backendFor(gatewayID, "openai"), backendFor(gatewayID, "openai")
	setup.seed(fast, latencyModel, 100)
	setup.seed(slow, latencyModel, 400)
	rc := withoutExploration(lowestLatencyConsumer(gatewayID, fast, slow))
	rc.Consumer.Fallback = enabledFallback()

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == fast.ID {
				return &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down"), SentModel: "fast-model"}, nil
			}
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte("{}"), SentModel: "slow-model"}, nil
		}).Twice()

	rt := trace.New("trace-sent-failover", trace.Metadata{GatewayID: gatewayID.String()})
	_, err := setup.forwarder(invoker).Forward(trace.NewContext(context.Background(), rt), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.NoError(t, err)
	assert.Equal(t, []string{"fast-model", "slow-model"}, sentModels(t, rt))
}

func TestForward_OtherAlgorithmsDoNotReportTheModelTheySent(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	rc := routableConsumerWith(gatewayID, backendFor(gatewayID, "openai"))
	rc.Consumer.LBConfig.Enabled = true

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Body: []byte("{}"), SentModel: "gpt-4o"}, nil).Once()

	rt := trace.New("trace-sent-rr", trace.Metadata{GatewayID: gatewayID.String()})
	_, err := setup.forwarder(invoker).Forward(trace.NewContext(context.Background(), rt), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.NoError(t, err)
	assert.Equal(t, []string{"(not reported)"}, sentModels(t, rt))
}
