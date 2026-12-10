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
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

func selectedHeaders() map[string][]string {
	return map[string][]string{
		"Content-Type":        {"application/json"},
		"X-Selected-Provider": {"openai"},
		"X-Selected-Model":    {latencyModel},
		"X-Upstream":          {"kept"},
	}
}

func headerAnswers(byRegistry map[ids.RegistryID][]int) func(context.Context, *registrydomain.Registry, *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
	answer := answers(byRegistry)
	return func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
		resp, err := answer(ctx, reg, req)
		resp.Headers = selectedHeaders()
		return resp, err
	}
}

func singleMeasuredRoute(t *testing.T, setup *latencySetup) (ids.GatewayID, *registrydomain.Registry, *appconsumer.RoutableConsumer) {
	t.Helper()
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	setup.seed(bk, latencyModel, 100)
	return gatewayID, bk, lowestLatencyConsumer(gatewayID, bk)
}

func TestForward_RouteHeaderIsOnByDefault(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, _, rc := singleMeasuredRoute(t, setup)
	require.Nil(t, rc.Consumer.LBConfig.Latency, "no latency block: the defaults apply")

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(headerAnswers(nil)).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.NoError(t, err)
	h := http.Header(res.Headers)
	assert.Equal(t, "fastest", h.Get("X-Selected-Reason"))
	assert.Equal(t, "openai", h.Get("X-Selected-Provider"))
	assert.Equal(t, latencyModel, h.Get("X-Selected-Model"))
	assert.Equal(t, "kept", h.Get("X-Upstream"))
}

func TestForward_RouteHeaderOnAStream(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, _, rc := singleMeasuredRoute(t, setup)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: 200, Stream: streamOf(3, -1), SentModel: latencyModel, Headers: selectedHeaders()}, nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{Body: []byte(`{"stream":true}`)},
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)
	assert.Equal(t, "fastest", http.Header(res.Headers).Get("X-Selected-Reason"), "the header is set before the stream is read")
	for range res.Stream {
	}
}

func TestForward_RouteHeaderOnANativeBedrockStream(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	west, central := awsBedrockRegistry(gatewayID), awsBedrockRegistry(gatewayID)
	central.LLMTarget.Auth.AWS.Region = "us-west-2"
	rc := routableConsumerWith(gatewayID, west, central)
	rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		west.ID:    {Allowed: []string{memberARNWest}},
		central.ID: {Allowed: []string{memberARNCentral}},
	}
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members: []domainconsumer.LBPoolMember{
			{RegistryID: west.ID, Model: memberARNWest, Group: groupLabel},
			{RegistryID: central.ID, Model: memberARNCentral, Group: groupLabel},
		},
	}
	setup.markDown(t, west, time.Now())

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{
			StatusCode: 200,
			Headers:    map[string][]string{"Content-Type": {"application/vnd.amazon.eventstream"}, "X-Selected-Provider": {"bedrock"}},
			Stream:     nativeFrameSeq([]byte("frame")),
			RawFrames:  true,
			StreamView: viewOf,
		}, nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: nativeForwardRequest("converse-stream", memberARNWest, `{"messages":[]}`),
	})
	require.NoError(t, err)
	require.NotNil(t, res.Stream)
	h := http.Header(res.Headers)
	assert.Equal(t, "warmup", h.Get("X-Selected-Reason"))
	assert.Equal(t, "bedrock", h.Get("X-Selected-Provider"))
	for range res.Stream {
	}
}

func TestForward_RouteHeaderNamesTheConsumerFallback(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, member, rc := singleMeasuredRoute(t, setup)
	fallback := backendFor(gatewayID, "anthropic")
	rc.Consumer.Fallback = enabledFallback(fallback.ID)
	rc.FallbackBackends = []*registrydomain.Registry{fallback}

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(headerAnswers(map[ids.RegistryID][]int{member.ID: {503}})).Twice()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, "fallback", http.Header(res.Headers).Get("X-Selected-Reason"))
}

func TestForward_RouteHeaderNamesTheRelayedAttempt(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, member, rc := singleMeasuredRoute(t, setup)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(headerAnswers(map[ids.RegistryID][]int{member.ID: {503, 503}})).Twice()

	res, err := setup.forwarderWithRetries(invoker, 1).Forward(context.Background(), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.NoError(t, err)
	assert.Equal(t, 503, res.StatusCode)
	assert.Equal(t, "retry", http.Header(res.Headers).Get("X-Selected-Reason"), "the relayed upstream error names the attempt that sent it")
}

func TestForward_RouteHeaderCanBeSwitchedOff(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, _, rc := singleMeasuredRoute(t, setup)
	settings := domainconsumer.DefaultLBLatency()
	settings.ExposeRouteHeader = false
	rc.Consumer.LBConfig.Latency = &settings

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(headerAnswers(nil)).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.NoError(t, err)
	h := http.Header(res.Headers)
	assert.Empty(t, h.Values("X-Selected-Reason"))
	assert.Empty(t, h.Values("X-Selected-Provider"))
	assert.Empty(t, h.Values("X-Selected-Model"))
	assert.Equal(t, "kept", h.Get("X-Upstream"), "only the route headers are removed")
	assert.Equal(t, "application/json", h.Get("Content-Type"))
}

func TestForward_RouteHeaderIsOnlyForLowestLatency(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	bk := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, bk)
	rc.Consumer.LBConfig.Enabled = true

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(headerAnswers(nil)).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{}})
	require.NoError(t, err)
	assert.Equal(t, selectedHeaders(), res.Headers, "another algorithm's headers are untouched")
}

func TestForward_RouteHeaderIsAbsentForAChainedModel(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID, _, rc := singleMeasuredRoute(t, setup)

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(headerAnswers(nil)).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{Body: []byte(`{"model":"` + latencyModel + `"}`)},
	})
	require.NoError(t, err)
	h := http.Header(res.Headers)
	assert.Empty(t, h.Values("X-Selected-Reason"), "a model named by the client walks the registries in order: no balancer reason")
	assert.Equal(t, "openai", h.Get("X-Selected-Provider"))
}

func TestForward_RouteHeaderNamesAnEarlierRelayedAttempt(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	withoutExploration(f.rc)
	setup.seed(f.west, groupModelWest, 100)
	setup.seed(f.central, groupModelCentral, 1000)
	down := &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down"), Headers: selectedHeaders()}
	miss := &appproxy.ProviderResponse{
		StatusCode: 404,
		Headers:    selectedHeaders(),
		Body:       []byte(`{"error":{"message":"The model ` + groupModelCentral + ` does not exist","type":"invalid_request_error","code":"model_not_found"}}`),
	}

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: down, f.central.ID: miss}))

	res, err := setup.forwarderWithRetries(invoker, 1).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	require.Equal(t, []string{"west", "west", "central"}, log.registries())
	assert.Equal(t, 503, res.StatusCode, "the earlier member's failure is the answer relayed")
	assert.Equal(t, "retry", http.Header(res.Headers).Get("X-Selected-Reason"),
		"the reason is the relayed attempt's, not the later member's")
}

func TestForward_RouteHeaderOnANativeBedrockConverse(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	west, central := awsBedrockRegistry(gatewayID), awsBedrockRegistry(gatewayID)
	central.LLMTarget.Auth.AWS.Region = "us-west-2"
	rc := routableConsumerWith(gatewayID, west, central)
	rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		west.ID:    {Allowed: []string{memberARNWest}},
		central.ID: {Allowed: []string{memberARNCentral}},
	}
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members: []domainconsumer.LBPoolMember{
			{RegistryID: west.ID, Model: memberARNWest, Group: groupLabel},
			{RegistryID: central.ID, Model: memberARNCentral, Group: groupLabel},
		},
	}
	setup.markDown(t, west, time.Now())

	answer := nativeOKResponse()
	answer.Headers["X-Selected-Provider"] = []string{"bedrock"}
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).Return(answer, nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: nativeForwardRequest("converse", memberARNWest, `{"messages":[]}`),
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "warmup", http.Header(res.Headers).Get("X-Selected-Reason"))
	assert.Equal(t, "bedrock", http.Header(res.Headers).Get("X-Selected-Provider"))
}
