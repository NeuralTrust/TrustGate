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
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	latencydomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	cachemocks "github.com/NeuralTrust/TrustGate/pkg/infra/cache/mocks"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

const latencyModel = "gpt-4o"

type latencySetup struct {
	store *latency.Store
	mr    *miniredis.Miniredis
	cache *cachemocks.Client
}

func newLatencySetup(t *testing.T) *latencySetup {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	c := cachemocks.NewClient(t)
	c.EXPECT().Set(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	c.EXPECT().Get(mock.Anything, mock.Anything).Return("", errors.New("miss")).Maybe()
	c.EXPECT().RedisClient().Return(rdb).Maybe()
	return &latencySetup{store: latency.NewStore(), mr: mr, cache: c}
}

func (s *latencySetup) forwarder(invoker appproxy.ProviderInvoker) appproxy.Forwarder {
	return appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(s.store)),
		s.cache, cache.NewTTLMapManager(time.Minute), invoker, nil, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)
}

func (s *latencySetup) estimate(reg *registrydomain.Registry, metric latencydomain.Metric) (latency.Estimate, bool) {
	return s.store.Estimate(latency.Key{RegistryID: reg.ID, Model: latencyModel, Metric: metric, Window: latencydomain.DefaultWindow})
}

func (s *latencySetup) markDown(t *testing.T, reg *registrydomain.Registry, since time.Time) {
	t.Helper()
	status := fmt.Sprintf(`{"Healthy":false,"LastCheck":%q}`, since.UTC().Format(time.RFC3339Nano))
	require.NoError(t, s.mr.Set("lb:health:"+reg.ID.String(), status))
}

func lowestLatencyConsumer(gatewayID ids.GatewayID, registries ...*registrydomain.Registry) *appconsumer.RoutableConsumer {
	rc := routableConsumerWith(gatewayID, registries...)
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{Enabled: true, Algorithm: algorithm.LowestLatency}
	rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{}
	for _, reg := range registries {
		rc.Consumer.ModelPolicies[reg.ID] = domainconsumer.ModelPolicy{Default: latencyModel}
	}
	return rc
}

func TestForward_LowestLatencyRecordsBufferedCalls(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := lowestLatencyConsumer(gatewayID, bk)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(func(context.Context, *registrydomain.Registry, *infracontext.RequestContext) {
			time.Sleep(5 * time.Millisecond)
		}).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Body: []byte("ok"), SentModel: "client-named-model",
			Usage: &adapter.CanonicalUsage{OutputTokens: 10}}, nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	require.Equal(t, 200, res.StatusCode)

	est, ok := setup.estimate(bk, latencydomain.MetricE2E)
	require.True(t, ok, "the sample is kept under the route's model, whatever model was sent")
	assert.GreaterOrEqual(t, est.Value, 5.0)
	assert.Equal(t, 1, setup.store.Len(), "the model sent upstream never adds a key")
}

func TestForward_LowestLatencyDoesNotRecordFailures(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := lowestLatencyConsumer(gatewayID, bk)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down"), SentModel: latencyModel}, nil)

	_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Zero(t, setup.store.Len(), "a failed call is not a latency sample")
}

func TestForward_LowestLatencyPenalisesTimeouts(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := lowestLatencyConsumer(gatewayID, bk)
	key := latency.Key{RegistryID: bk.ID, Model: latencyModel, Metric: latencydomain.MetricE2E, Window: latencydomain.DefaultWindow}
	setup.store.Record(key, 100, latencydomain.DefaultWindow)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Return(nil, timeoutErr{}).Once()

	_, _ = setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
	})
	est, ok := setup.store.Estimate(key)
	require.True(t, ok)
	assert.InDelta(t, 150, est.Value, 1, "the timeout adds a penalty of twice the route's average")
}

func streamOf(chunks int, failAt int) func(yield func([]byte, error) bool) {
	return streamFailingWith(chunks, failAt, errors.New("upstream reset"))
}

func streamFailingWith(chunks int, failAt int, failure error) func(yield func([]byte, error) bool) {
	return func(yield func([]byte, error) bool) {
		for i := 0; i < chunks; i++ {
			if i == failAt {
				yield(nil, failure)
				return
			}
			if !yield([]byte("data: {}"), nil) {
				return
			}
		}
	}
}

func TestForward_LowestLatencyMeasuresStreamsAtTheirEnd(t *testing.T) {
	cases := []struct {
		name      string
		stream    func(yield func([]byte, error) bool)
		consume   int
		recorded  bool
		penalised bool
		inBand    string
	}{
		{name: "ended on an in-band upstream error", stream: streamOf(3, -1), consume: -1, inBand: "overloaded_error"},
		{name: "read to the end", stream: streamOf(3, -1), consume: -1, recorded: true},
		{name: "abandoned by the client", stream: streamOf(3, -1), consume: 1},
		{name: "failed midway", stream: streamOf(3, 1), consume: -1},
		{name: "stalled into a timeout midway", stream: streamFailingWith(3, 1, timeoutErr{}), consume: -1, penalised: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup := newLatencySetup(t)
			gatewayID := ids.New[ids.GatewayKind]()
			bk := backendFor(gatewayID, "openai")
			rc := lowestLatencyConsumer(gatewayID, bk)

			invoker := proxymocks.NewProviderInvoker(t)
			resp := &appproxy.ProviderResponse{StatusCode: 200, Stream: tc.stream, SentModel: latencyModel}
			if tc.inBand != "" {
				resp = appproxy.WithInBandUpstreamError(resp, tc.inBand)
			}
			invoker.EXPECT().InvokeStream(mock.Anything, mock.Anything, mock.Anything).Return(resp, nil).Once()

			res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
				GatewayID: gatewayID, Consumer: rc,
				Request: &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
			})
			require.NoError(t, err)
			require.NotNil(t, res.Stream)
			key := latency.Key{RegistryID: bk.ID, Model: latencyModel, Metric: latencydomain.MetricE2E, Window: latencydomain.DefaultWindow}
			if tc.penalised {
				setup.store.Record(key, 100, latencydomain.DefaultWindow)
			}
			before, _ := setup.estimate(bk, latencydomain.MetricE2E)

			read := 0
			for range res.Stream {
				read++
				if tc.consume >= 0 && read >= tc.consume {
					break
				}
			}
			after, ok := setup.estimate(bk, latencydomain.MetricE2E)
			switch {
			case tc.penalised:
				assert.Greater(t, after.Value, before.Value, "a mid-stream timeout penalises the route")
			default:
				assert.Equal(t, tc.recorded, ok)
			}
		})
	}
}

func TestForward_LowestLatencyTriesTheFallbackChainBeforeTheLastResort(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	pool := backendFor(gatewayID, "openai")
	fallback := backendFor(gatewayID, "anthropic")
	rc := lowestLatencyConsumer(gatewayID, pool)
	rc.Consumer.Fallback = enabledFallback(fallback.ID)
	rc.FallbackBackends = []*registrydomain.Registry{fallback}
	setup.markDown(t, pool, time.Now())

	var served []string
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) {
			served = append(served, reg.Provider())
		}).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Body: []byte("ok")}, nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []string{"anthropic"}, served, "the consumer fallback chain comes first")
}

func TestForward_LowestLatencyFailsOpenOnTheRouteDownLongest(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	recent := backendFor(gatewayID, "openai")
	oldest := backendFor(gatewayID, "anthropic")
	rc := lowestLatencyConsumer(gatewayID, recent, oldest)
	now := time.Now()
	setup.markDown(t, recent, now.Add(-time.Second))
	setup.markDown(t, oldest, now.Add(-20*time.Second))

	var served []string
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) {
			served = append(served, reg.Provider())
		}).
		Return(&appproxy.ProviderResponse{StatusCode: 503, Body: []byte("still down")}, nil).Once()
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) {
			served = append(served, reg.Provider())
		}).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Body: []byte("ok")}, nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode, "every route down is not a blanket refusal")
	assert.Equal(t, []string{"anthropic", "openai"}, served,
		"the route down longest goes first, then the next one, never the same one twice")
}
