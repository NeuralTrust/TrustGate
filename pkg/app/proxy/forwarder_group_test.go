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
	"sync"
	"testing"
	"time"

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
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
)

const (
	groupModelWest    = "model-west"
	groupModelCentral = "model-central"
	groupModelOther   = "model-other"
	groupLabel        = "family"
)

type groupFixture struct {
	gatewayID            ids.GatewayID
	west, central, other *registrydomain.Registry
	rc                   *appconsumer.RoutableConsumer
}

// newGroupFixture builds a lowest-latency pool with west and central in one
// group and other ungrouped. The other registry also allows the west model, so
// a request that kept the registry chain could land there.
func newGroupFixture() *groupFixture {
	gatewayID := ids.New[ids.GatewayKind]()
	f := &groupFixture{
		gatewayID: gatewayID,
		west:      backendFor(gatewayID, "openai"),
		central:   backendFor(gatewayID, "openai"),
		other:     backendFor(gatewayID, "openai"),
	}
	f.rc = routableConsumerWith(gatewayID, f.west, f.central, f.other)
	f.rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		f.west.ID:    {Allowed: []string{groupModelWest}},
		f.central.ID: {Allowed: []string{groupModelCentral}},
		f.other.ID:   {Allowed: []string{groupModelOther, groupModelWest}},
	}
	f.rc.Consumer.LBConfig = &domainconsumer.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members: []domainconsumer.LBPoolMember{
			{RegistryID: f.west.ID, Model: groupModelWest, Group: groupLabel},
			{RegistryID: f.central.ID, Model: groupModelCentral, Group: groupLabel},
			{RegistryID: f.other.ID, Model: groupModelOther},
		},
	}
	return f
}

func (f *groupFixture) name(reg *registrydomain.Registry) string {
	switch reg.ID {
	case f.west.ID:
		return "west"
	case f.central.ID:
		return "central"
	case f.other.ID:
		return "other"
	}
	return "unknown"
}

type servedCall struct {
	registry string
	upstream string
}

type callLog struct {
	mu    sync.Mutex
	calls []servedCall
}

func (l *callLog) record(f *groupFixture) func(context.Context, *registrydomain.Registry, *infracontext.RequestContext) {
	return func(_ context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.calls = append(l.calls, servedCall{registry: f.name(reg), upstream: req.UpstreamModel})
	}
}

func (l *callLog) registries() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.calls))
	for _, c := range l.calls {
		out = append(out, c.registry)
	}
	return out
}

func groupChatRequest(model string) *infracontext.RequestContext {
	return &infracontext.RequestContext{
		Body: []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"hi"}]}`),
	}
}

func okResponse() *appproxy.ProviderResponse {
	return &appproxy.ProviderResponse{StatusCode: 200, Body: []byte("ok")}
}

func TestForward_GroupedModelReachesTheOtherMember(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	setup.markDown(t, f.west, time.Now())

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []string{"central"}, log.registries(),
		"the group member on another registry serves the request although only west allows the model")
}

func TestForward_GroupedModelNeverLeavesTheGroup(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()

	var log callLog
	record := log.record(f)
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			record(ctx, reg, req)
			if reg.ID == f.west.ID {
				return &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}, nil
			}
			return okResponse(), nil
		})

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.NotContains(t, log.registries(), "other",
		"an ungrouped member that allows the model is not in the group, even when a member fails")
	assert.Contains(t, log.registries(), "central")
}

func TestForward_RequestsOutsideAGroupKeepTheirRouting(t *testing.T) {
	tests := []struct {
		name   string
		model  string
		mutate func(f *groupFixture)
		want   []string
	}{
		{name: "ungrouped member's model", model: groupModelOther, want: []string{"other"}},
		{
			name:  "groups ignored outside lowest-latency",
			model: groupModelWest,
			mutate: func(f *groupFixture) {
				f.rc.Consumer.LBConfig.Algorithm = algorithm.RoundRobin
			},
			want: []string{"west"},
		},
		{name: "qualified model is pinned", model: "@openai/" + groupModelOther, want: []string{"other"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setup := newLatencySetup(t)
			f := newGroupFixture()
			if tc.mutate != nil {
				tc.mutate(f)
			}
			var log callLog
			invoker := proxymocks.NewProviderInvoker(t)
			invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
				Run(log.record(f)).Return(okResponse(), nil).Once()

			_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
				GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(tc.model),
			})
			require.NoError(t, err)
			assert.Equal(t, tc.want, log.registries())
		})
	}
}

func answerBy(f *groupFixture, log *callLog, answers map[ids.RegistryID]*appproxy.ProviderResponse) func(context.Context, *registrydomain.Registry, *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
	record := log.record(f)
	return func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
		record(ctx, reg, req)
		if resp, ok := answers[reg.ID]; ok {
			return resp, nil
		}
		return okResponse(), nil
	}
}

func TestForward_GroupModelMissMovesToTheOtherMember(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	miss := &appproxy.ProviderResponse{
		StatusCode: 404,
		Body:       []byte(`{"error":{"message":"The model ` + groupModelWest + ` does not exist","type":"invalid_request_error","code":"model_not_found"}}`),
	}

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: miss}))

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode, "a member that does not serve its model does not fail the request")
	assert.Equal(t, []servedCall{
		{registry: "west", upstream: ""},
		{registry: "central", upstream: groupModelCentral},
	}, log.calls)
}

func TestForward_GroupNativeAccessDeniedMovesToTheOtherMember(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	west := awsBedrockRegistry(gatewayID)
	central := awsBedrockRegistry(gatewayID)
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
	denied := &appproxy.ProviderResponse{
		StatusCode: 403,
		Headers:    map[string][]string{"X-Amzn-Errortype": {"AccessDeniedException:http://internal.amazon.com/coral/com.amazon.bedrock/"}},
		Body:       []byte(`{"message":"You don't have access to the model with the specified model ID."}`),
	}

	var upstreams []string
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			upstreams = append(upstreams, req.UpstreamModel)
			if reg.ID == west.ID {
				return denied, nil
			}
			return nativeOKResponse(), nil
		})
	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, nil),
		newPermissiveCache(t), cache.NewTTLMapManager(time.Minute), invoker, nil, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: nativeForwardRequest("converse", memberARNWest, `{"messages":[]}`),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []string{"", memberARNCentral}, upstreams,
		"an account that cannot use one member's model is not the end of the group")
}

func TestForward_ExhaustedGroupFallsBackWithTheClientModel(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	fallback := backendFor(f.gatewayID, "anthropic")
	f.rc.Consumer.ModelPolicies[fallback.ID] = domainconsumer.ModelPolicy{Allowed: []string{groupModelWest}}
	f.rc.Consumer.Fallback = enabledFallback(fallback.ID)
	f.rc.FallbackBackends = []*registrydomain.Registry{fallback}
	down := &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: down, f.central.ID: down}))

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	require.Len(t, log.calls, 3)
	assert.ElementsMatch(t, []servedCall{
		{registry: "west", upstream: ""},
		{registry: "central", upstream: groupModelCentral},
	}, log.calls[:2], "every group member is tried first")
	assert.Equal(t, servedCall{registry: "unknown", upstream: ""}, log.calls[2],
		"the consumer fallback gets the model the client sent")
}

func TestForward_GroupLastResortStaysInTheGroup(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	now := time.Now()
	setup.markDown(t, f.west, now.Add(-time.Second))
	setup.markDown(t, f.central, now.Add(-20*time.Second))

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []servedCall{{registry: "central", upstream: groupModelCentral}}, log.calls,
		"with every member down the one down longest is tried, never a route outside the group")
}

func TestForward_ExhaustedGroupFallsBackToAnUngroupedPoolMember(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	f.rc.Consumer.Fallback = enabledFallback(f.other.ID)
	f.rc.FallbackBackends = []*registrydomain.Registry{f.other}
	down := &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: down, f.central.ID: down}))

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	require.Len(t, log.calls, 3)
	assert.Equal(t, servedCall{registry: "other", upstream: ""}, log.calls[2],
		"a pool member outside the group is still the consumer's fallback, with the client's model")
}

func TestForward_GroupIsOnlyUsedForChat(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	setup.markDown(t, f.west, time.Now())

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()

	req := &infracontext.RequestContext{
		Body:            []byte(`{"model":"` + groupModelWest + `","input":"hi"}`),
		ProxyCapability: "embeddings",
	}
	_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: req,
	})
	require.NoError(t, err)
	assert.Equal(t, []servedCall{{registry: "west", upstream: ""}}, log.calls,
		"an embeddings call keeps the registry chain and the client's model")
}

func TestForward_GroupNativeCallSkipsMembersThatAreNotBedrock(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	west := awsBedrockRegistry(gatewayID)
	openai := backendFor(gatewayID, "openai")
	rc := routableConsumerWith(gatewayID, west, openai)
	rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		west.ID:   {Allowed: []string{memberARNWest}},
		openai.ID: {Allowed: []string{groupModelCentral}},
	}
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members: []domainconsumer.LBPoolMember{
			{RegistryID: west.ID, Model: memberARNWest, Group: groupLabel},
			{RegistryID: openai.ID, Model: groupModelCentral, Group: groupLabel},
		},
	}
	setup.markDown(t, west, time.Now())

	var providersSeen []string
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, _ *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			providersSeen = append(providersSeen, reg.Provider())
			return nativeOKResponse(), nil
		})

	_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: nativeForwardRequest("converse", memberARNWest, `{"messages":[]}`),
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"bedrock"}, providersSeen,
		"a native call is never handed to a group member that is not Bedrock, even when it is the only healthy one")
}
