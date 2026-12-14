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
	"encoding/json"
	"fmt"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

func roundRobinConsumer(gatewayID ids.GatewayID, registries ...*registrydomain.Registry) *appconsumer.RoutableConsumer {
	rc := routableConsumerWith(gatewayID, registries...)
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{Enabled: true, Algorithm: algorithm.RoundRobin}
	return rc
}

func forwardServed(t *testing.T, fwd appproxy.Forwarder, gatewayID ids.GatewayID, rc *appconsumer.RoutableConsumer, calls int) []string {
	t.Helper()
	served := make([]string, 0, calls)
	for i := 0; i < calls; i++ {
		res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
		})
		require.NoError(t, err)
		require.Equal(t, 200, res.StatusCode)
		served = append(served, string(res.Body))
	}
	return served
}

func servingInvoker(t *testing.T) *proxymocks.ProviderInvoker {
	t.Helper()
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte(reg.Provider())}, nil
		})
	return invoker
}

func TestForward_RoundRobinSkipsARegistryInsideItsRetryInterval(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	down, up := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := roundRobinConsumer(gatewayID, down, up)
	setup.markDown(t, down, time.Now())

	served := forwardServed(t, setup.forwarder(servingInvoker(t)), gatewayID, rc, 4)
	assert.NotContains(t, served, "openai", "a registry marked down just now gets no traffic")
}

func TestForward_RoundRobinReadmitsARegistryAfterItsRetryInterval(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	recovered, up := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := roundRobinConsumer(gatewayID, recovered, up)
	setup.markDown(t, recovered, time.Now().Add(-time.Minute))

	fwd := setup.forwarder(servingInvoker(t))
	served := forwardServed(t, fwd, gatewayID, rc, 2)
	assert.Contains(t, served, "openai", "a registry down longer than its retry interval gets a probe")

	raw, err := setup.mr.Get("lb:health:" + recovered.ID.String())
	require.NoError(t, err)
	var status struct{ Healthy bool }
	require.NoError(t, json.Unmarshal([]byte(raw), &status))
	assert.True(t, status.Healthy, "the probe's success is written before its response returns")

	served = forwardServed(t, fwd, gatewayID, rc, 4)
	assert.Equal(t, 2, countOf(served, "openai"), "after the probe succeeds the registry takes its full share")
}

func TestForward_RoundRobinSendsOneProbeWhileItIsInFlight(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	hung, up := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := roundRobinConsumer(gatewayID, hung, up)
	setup.markDown(t, hung, time.Now().Add(-time.Minute))

	release := make(chan struct{})
	var hungCalls atomic.Int32
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == hung.ID {
				hungCalls.Add(1)
				select {
				case <-release:
				case <-time.After(5 * time.Second):
				}
			}
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte(reg.Provider())}, nil
		})
	fwd := setup.forwarder(invoker)

	probe := make(chan struct{})
	go func() {
		defer close(probe)
		for hungCalls.Load() == 0 {
			if _, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
				GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
			}); err != nil {
				return
			}
		}
	}()
	require.Eventually(t, func() bool { return hungCalls.Load() == 1 }, 2*time.Second, 5*time.Millisecond)

	served := forwardServed(t, fwd, gatewayID, rc, 6)
	assert.Equal(t, 6, countOf(served, "anthropic"), "while the probe hangs every other request skips the registry")
	assert.Equal(t, int32(1), hungCalls.Load())
	close(release)
	<-probe
}

func TestForward_AProbeThatEndsWithoutAReportFreesItsSlot(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	down, up := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := roundRobinConsumer(gatewayID, down, up)
	setup.markDown(t, down, time.Now().Add(-time.Minute))

	var downCalls atomic.Int32
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == down.ID {
				downCalls.Add(1)
				return nil, fmt.Errorf("vault unreachable: %w", registrydomain.ErrCredentialAcquisition)
			}
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte(reg.Provider())}, nil
		})
	fwd := setup.forwarder(invoker)

	for i := 0; i < 6; i++ {
		_, _ = fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
		})
	}
	assert.Equal(t, int32(3), downCalls.Load(),
		"a probe that ends with a gateway error and no health report releases its slot, so the next turn probes again")
	assert.Empty(t, probeKeysIn(setup), "no slot is left held")
}

func TestForward_ARefusedProbeFailsOpenWhenNothingElseIsLeft(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	only := backendFor(gatewayID, "openai")
	rc := roundRobinConsumer(gatewayID, only)
	downAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	setup.markDown(t, only, downAt)
	require.NoError(t, setup.mr.Set(fmt.Sprintf("lb:health:%s:probe:%d", only.ID.String(), downAt.UnixMilli()), "1"))

	served := forwardServed(t, setup.forwarder(servingInvoker(t)), gatewayID, rc, 2)
	assert.Equal(t, []string{"openai", "openai"}, served,
		"with its probe held elsewhere and no other registry, the pool still fails open on it")
}

func TestForward_ARefusedProbeFailsOpenPastABlockedManagedRegistry(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	byok, managed := backendFor(gatewayID, "anthropic"), managedBackendFor(gatewayID)
	rc := roundRobinConsumer(gatewayID, byok, managed)
	downAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	setup.markDown(t, byok, downAt)
	key := fmt.Sprintf("lb:health:%s:probe:%d", byok.ID.String(), downAt.UnixMilli())
	require.NoError(t, setup.mr.Set(key, "another-replica"))
	setup.mr.SetTTL(key, time.Minute)

	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger()),
		setup.cache, cache.NewTTLMapManager(time.Minute), servingInvoker(t), nil, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
		appproxy.WithManagedLimit(managedLimitStub{"tenant-over-limit": true}),
	)
	for i := 0; i < 2; i++ {
		res, err := fwd.Forward(tenantContext("tenant-over-limit"), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
		})
		require.NoError(t, err, "whichever registry the rotation offers first")
		assert.Equal(t, "anthropic", string(res.Body), "the refused registry is the one left to fail open on")
	}
}

func holdProbeElsewhere(t *testing.T, setup *latencySetup, reg *registrydomain.Registry) {
	t.Helper()
	downAt := time.Now().Add(-time.Minute).Truncate(time.Millisecond)
	setup.markDown(t, reg, downAt)
	key := fmt.Sprintf("lb:health:%s:probe:%d", reg.ID.String(), downAt.UnixMilli())
	require.NoError(t, setup.mr.Set(key, "another-replica"))
	setup.mr.SetTTL(key, time.Minute)
}

func TestForward_ARefusedProbeIsNotCountedAsAnAttempt(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	held, up := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := roundRobinConsumer(gatewayID, held, up)
	rc.Consumer.Fallback = &domainconsumer.Fallback{Enabled: true, Budget: domainconsumer.FallbackBudget{MaxAttempts: 1}}
	holdProbeElsewhere(t, setup, held)

	served := forwardServed(t, setup.forwarder(servingInvoker(t)), gatewayID, rc, 2)
	assert.Equal(t, []string{"anthropic", "anthropic"}, served,
		"a one-attempt budget is still spent on the healthy registry when the first pick is refused")
}

func TestForward_ARefusedProbeLetsTheConsumerFallbackServe(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	failing, held, outside := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic"), backendFor(gatewayID, "mistral")
	rc := roundRobinConsumer(gatewayID, failing, held)
	rc.Consumer.Fallback = &domainconsumer.Fallback{Enabled: true, Chain: registrydomain.Registries{outside.ID}}
	rc.FallbackBackends = []*registrydomain.Registry{outside}
	holdProbeElsewhere(t, setup, held)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == failing.ID {
				return &appproxy.ProviderResponse{StatusCode: 503, Body: []byte(`{"error":"unavailable"}`)}, nil
			}
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte(reg.Provider())}, nil
		})
	fwd := setup.forwarder(invoker)
	var served []string
	for i := 0; i < 2; i++ {
		res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
		require.NoError(t, err)
		served = append(served, string(res.Body))
	}
	assert.Contains(t, served, "mistral",
		"after a 503 its triggers do not fall back on, the refused registry still lets the consumer fallback serve")
}

func TestForward_AnAllDownRotatingPoolStillFailsOverAcrossItsRegistries(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	broken, recovered := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := roundRobinConsumer(gatewayID, broken, recovered)
	setup.markDown(t, broken, time.Now())
	setup.markDown(t, recovered, time.Now())

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == broken.ID {
				return &appproxy.ProviderResponse{StatusCode: 503, Body: []byte(`{"error":"unavailable"}`)}, nil
			}
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte(reg.Provider())}, nil
		})
	served := forwardServed(t, setup.forwarder(invoker), gatewayID, rc, 6)
	assert.Equal(t, 6, countOf(served, "anthropic"), "with every registry down the pool fails open across all of them, as before")
}

func TestForward_AProbeAnsweredWithAClientErrorReadmitsTheRegistry(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	down, up := backendFor(gatewayID, "openai"), backendFor(gatewayID, "anthropic")
	rc := roundRobinConsumer(gatewayID, down, up)
	setup.markDown(t, down, time.Now().Add(-time.Minute))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			if reg.ID == down.ID {
				return &appproxy.ProviderResponse{StatusCode: 400, Body: []byte(`{"error":"bad request"}`)}, nil
			}
			return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte(reg.Provider())}, nil
		})
	fwd := setup.forwarder(invoker)
	for i := 0; i < 2; i++ {
		_, _ = fwd.Forward(context.Background(), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	}

	raw, err := setup.mr.Get("lb:health:" + down.ID.String())
	require.NoError(t, err)
	var status struct{ Healthy bool }
	require.NoError(t, json.Unmarshal([]byte(raw), &status))
	assert.True(t, status.Healthy, "a provider that answers, even with a client error, is up")
}

func probeKeysIn(setup *latencySetup) []string {
	var keys []string
	for _, key := range setup.mr.Keys() {
		if strings.Contains(key, ":probe:") {
			keys = append(keys, key)
		}
	}
	return keys
}

func countOf(served []string, provider string) int {
	n := 0
	for _, s := range served {
		if s == provider {
			n++
		}
	}
	return n
}

func TestForward_AClientErrorBetweenFailuresDoesNotResetTheThreshold(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	flaky := backendFor(gatewayID, "openai")
	flaky.LLMTarget.HealthChecks = &registrydomain.HealthChecks{Passive: true, Threshold: 3, Interval: 60}
	rc := roundRobinConsumer(gatewayID, flaky)

	var status atomic.Int32
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(context.Context, *registrydomain.Registry, *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			return &appproxy.ProviderResponse{StatusCode: int(status.Load()), Body: []byte("{}")}, nil
		})
	fwd := setup.forwarder(invoker)

	for _, code := range []int32{500, 500, 400, 500} {
		status.Store(code)
		_, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
		})
		require.NoError(t, err)
	}

	down := func() bool {
		raw, err := setup.mr.Get("lb:health:" + flaky.ID.String())
		if err != nil {
			return false
		}
		var record struct{ Healthy bool }
		return json.Unmarshal([]byte(raw), &record) == nil && !record.Healthy
	}
	require.Eventually(t, down, 2*time.Second, 10*time.Millisecond,
		"500, 500, 400, 500 is three failures within the interval")
	time.Sleep(100 * time.Millisecond)
	assert.True(t, down(), "the 400's success report, applied later, does not undo the newer down mark")
}
