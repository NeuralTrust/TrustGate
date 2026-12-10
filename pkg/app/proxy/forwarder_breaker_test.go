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
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
)

type breakerTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *breakerTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *breakerTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (s *latencySetup) forwarderWithBreakerClock(invoker appproxy.ProviderInvoker, clock *breakerTestClock) appproxy.Forwarder {
	return appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(),
			loadbalancer.WithLatencyStore(s.store),
			loadbalancer.WithRouteBreaker(latency.NewBreaker(latency.WithBreakerClock(clock.Now)))),
		s.cache, cache.NewTTLMapManager(time.Minute), invoker, nil, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)
}

func TestForward_BreakerReadmitsAGroupMemberAfterItsProbe(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	clock := &breakerTestClock{now: time.Now()}

	var westDown, centralDown atomic.Bool
	westDown.Store(true)
	var westCalls atomic.Int32
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == f.west.ID {
				westCalls.Add(1)
				if westDown.Load() {
					return &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}, nil
				}
			}
			if reg.ID == f.central.ID && centralDown.Load() {
				return &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}, nil
			}
			return okResponse(), nil
		})
	fwd := setup.forwarderWithBreakerClock(invoker, clock)
	send := func(n int) {
		for i := range n {
			res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
				GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
			})
			require.NoError(t, err, "request %d", i)
			require.Equal(t, 200, res.StatusCode, "request %d", i)
		}
	}

	for i := 0; westCalls.Load() < latency.FailureThreshold; i++ {
		require.Less(t, i, 200, "west is picked while it is in the group")
		send(1)
	}
	send(10)
	require.EqualValues(t, latency.FailureThreshold, westCalls.Load(), "west is ejected")
	westDown.Store(false)

	clock.Advance(latency.Cooldown)
	send(1)
	assert.EqualValues(t, latency.FailureThreshold+1, westCalls.Load(),
		"the first grouped request after the cooldown is sent to west as its probe")

	centralDown.Store(true)
	before := westCalls.Load()
	send(5)
	assert.Greater(t, westCalls.Load(), before,
		"the successful probe readmitted west to its group: it serves once the other member fails")
}

func TestForward_BreakerEjectsAFastFailingRouteWithoutFallbackTriggers(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	failing := backendFor(gatewayID, "openai")
	healthy := backendFor(gatewayID, "openai")
	rc := lowestLatencyConsumer(gatewayID, failing, healthy)
	require.Nil(t, rc.Consumer.Fallback, "no fallback triggers: a 500 is not a reason to fall back to the chain")

	var failingCalls atomic.Int32
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == failing.ID {
				failingCalls.Add(1)
				return &appproxy.ProviderResponse{StatusCode: 500, Body: []byte("boom"), SentModel: latencyModel}, nil
			}
			return okResponse(), nil
		})
	fwd := setup.forwarder(invoker)

	send := func(i int) {
		res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
		})
		require.NoError(t, err, "request %d", i)
		require.Equal(t, 200, res.StatusCode, "request %d is served by the healthy member", i)
	}
	for i := 0; failingCalls.Load() < latency.FailureThreshold; i++ {
		require.Less(t, i, 200, "the failing member is picked while it is in the pool")
		send(i)
	}
	for i := range 20 {
		send(i)
	}
	assert.EqualValues(t, latency.FailureThreshold, failingCalls.Load(),
		"the failing member takes exactly the failures that eject it, then no traffic")
}

func TestForward_BreakerEjectsAGroupMember(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()

	var westCalls atomic.Int32
	var log callLog
	record := log.record(f)
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			record(ctx, reg, req)
			if reg.ID == f.west.ID {
				westCalls.Add(1)
				return &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}, nil
			}
			return okResponse(), nil
		})
	fwd := setup.forwarder(invoker)

	send := func(i int) {
		res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
		})
		require.NoError(t, err, "request %d", i)
		require.Equal(t, 200, res.StatusCode, "request %d", i)
	}
	for i := 0; westCalls.Load() < latency.FailureThreshold; i++ {
		require.Less(t, i, 200, "west is picked while it is in the group")
		send(i)
	}
	for i := range 20 {
		send(i)
	}
	assert.EqualValues(t, latency.FailureThreshold, westCalls.Load(),
		"the failing group member leaves the group after the failures that eject it")
	assert.NotContains(t, log.registries(), "other", "ejection never sends the group outside it")
}

func TestForward_BreakerIgnoresClientErrors(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := lowestLatencyConsumer(gatewayID, bk)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 400, Body: []byte("bad request")}, nil)
	fwd := setup.forwarder(invoker)

	for i := range 2 * latency.FailureThreshold {
		res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
		})
		require.NoError(t, err, "request %d", i)
		require.Equal(t, 400, res.StatusCode, "request %d still reaches the route: a 400 never ejects it", i)
	}
}

func TestForward_BreakerJudgesStreamsAtTheirEnd(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	failing := backendFor(gatewayID, "openai")
	healthy := backendFor(gatewayID, "openai")
	rc := lowestLatencyConsumer(gatewayID, failing, healthy)

	var failingCalls atomic.Int32
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == failing.ID {
				failingCalls.Add(1)
				return &appproxy.ProviderResponse{StatusCode: 200, Stream: streamFailingWith(3, 1, connectionReset()), SentModel: latencyModel}, nil
			}
			return &appproxy.ProviderResponse{StatusCode: 200, Stream: streamOf(3, -1), SentModel: latencyModel}, nil
		})
	fwd := setup.forwarder(invoker)
	send := func(i int) {
		res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc,
			Request: &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
		})
		require.NoError(t, err, "request %d", i)
		require.NotNil(t, res.Stream, "request %d", i)
		for _, err := range res.Stream {
			if err != nil {
				break
			}
		}
	}

	for i := 0; failingCalls.Load() < latency.FailureThreshold; i++ {
		require.Less(t, i, 200, "the failing member is picked while it is in the pool")
		send(i)
	}
	for i := range 20 {
		send(i)
	}
	assert.EqualValues(t, latency.FailureThreshold, failingCalls.Load(),
		"streams that answer 200 and then fail count as failures and eject the route")
}

func connectionReset() error {
	return fmt.Errorf("sse scanner error: %w", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")})
}
