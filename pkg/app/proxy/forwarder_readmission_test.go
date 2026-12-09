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

	served := forwardServed(t, setup.forwarder(servingInvoker(t)), gatewayID, rc, 4)
	assert.Contains(t, served, "openai", "a registry down longer than its retry interval gets traffic again")

	require.Eventually(t, func() bool {
		raw, err := setup.mr.Get("lb:health:" + recovered.ID.String())
		if err != nil {
			return false
		}
		var status struct{ Healthy bool }
		return json.Unmarshal([]byte(raw), &status) == nil && status.Healthy
	}, 2*time.Second, 10*time.Millisecond, "the success clears the down record")
}
