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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	catalogmocks "github.com/NeuralTrust/TrustGate/pkg/app/catalog/mocks"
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
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	factorymocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/factory/mocks"
	providermocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/mocks"
)

const (
	memberARNWest    = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/test-west"
	memberARNCentral = "arn:aws:bedrock:us-west-2:123456789012:application-inference-profile/test-central"
)

func TestForward_GroupRoutedAttemptSendsTheMemberModel(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	setup.markDown(t, f.west, time.Now())

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()

	req := groupChatRequest(groupModelWest)
	body := string(req.Body)
	_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: req,
	})
	require.NoError(t, err)
	require.Len(t, log.calls, 1)
	assert.Equal(t, servedCall{registry: "central", upstream: groupModelCentral}, log.calls[0])
	assert.Equal(t, body, string(req.Body), "the client's body is never rewritten")
}

func TestForward_UngroupedRequestSendsTheClientModel(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()

	_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelOther),
	})
	require.NoError(t, err)
	assert.Equal(t, []servedCall{{registry: "other", upstream: ""}}, log.calls)
}

func TestProviderInvoke_UpstreamModelOverridesTheSentBody(t *testing.T) {
	tests := []struct {
		name   string
		source string
		body   string
	}{
		{name: "same format", source: "", body: `{"model":"model-west","messages":[{"role":"user","content":"hi"}]}`},
		{
			name:   "translated",
			source: "anthropic",
			body:   `{"model":"model-west","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var sent []byte
			client := providermocks.NewClient(t)
			client.EXPECT().Completions(mock.Anything, mock.Anything, mock.Anything).
				RunAndReturn(func(_ context.Context, _ *providers.Config, body []byte) ([]byte, error) {
					sent = body
					return []byte(openaiResponseBody), nil
				}).Once()
			locator := factorymocks.NewProviderLocator(t)
			locator.EXPECT().Get("openai").Return(client, nil).Once()
			inv := appproxy.NewProviderInvoker(locator, adapter.NewRegistry(), newTestLogger())

			req := &infracontext.RequestContext{Body: []byte(tc.body), SourceFormat: tc.source, UpstreamModel: groupModelCentral}
			resp, err := inv.Invoke(context.Background(), apiKeyTarget("openai"), req)
			require.NoError(t, err)

			model, err := adapter.ExtractModel(sent)
			require.NoError(t, err)
			assert.Equal(t, groupModelCentral, model, "the upstream body names the group member's model")
			assert.Equal(t, groupModelCentral, resp.SentModel)
			assert.Equal(t, tc.body, string(req.Body), "the client's body is never rewritten")
		})
	}
}

func TestProviderInvoke_NativeBedrock_UpstreamModelRewritesThePath(t *testing.T) {
	inv, client := newNativeInvoker(t, func(providers.NativeBedrockRequest) (*providers.NativeBedrockResponse, error) {
		return &providers.NativeBedrockResponse{StatusCode: http.StatusOK, Body: []byte(`{}`)}, nil
	})
	req := nativeRequest("converse", "arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aapplication-inference-profile%2Ftest-west",
		memberARNWest, `{"messages":[]}`)
	req.UpstreamModel = memberARNCentral
	req.AllowedModels = []string{memberARNCentral}

	resp, err := inv.Invoke(context.Background(), apiKeyTarget("bedrock"), req)
	require.NoError(t, err)

	require.Len(t, client.calls, 1)
	call := client.calls[0]
	assert.Equal(t, "/model/"+memberARNCentral+"/converse", call.req.Path)
	assert.Equal(t, "/model/arn:aws:bedrock:us-west-2:123456789012:application-inference-profile%2Ftest-central/converse",
		call.req.RawPath, "the slash of the ARN stays escaped in the raw path")
	assert.Equal(t, memberARNCentral, call.cfg.Model)
	assert.Equal(t, memberARNCentral, resp.SentModel)
	assert.Equal(t, []string{memberARNCentral}, resp.Headers["X-Selected-Model"])
	assert.Equal(t, memberARNWest, req.BedrockNative.ModelID, "the client's model ID stays as received")
}

type resolvedPair struct {
	registry ids.RegistryID
	arn      string
}

func TestForward_GroupRoutedNativeCallResolvesTheMemberARN(t *testing.T) {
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

	var mu sync.Mutex
	var asked []resolvedPair
	models := catalogmocks.NewBedrockModelResolver(t)
	models.EXPECT().Resolve(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, arn string, _ time.Duration) (string, bool) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, resolvedPair{registry: reg.ID, arn: arn})
			return "", false
		}).Maybe()
	var looked []resolvedPair
	models.EXPECT().Lookup(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, arn string) (string, bool) {
			mu.Lock()
			defer mu.Unlock()
			if len(asked) == 0 {
				looked = append(looked, resolvedPair{registry: reg.ID, arn: arn})
			}
			return "", false
		}).Maybe()

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).Return(nativeOKResponse(), nil)
	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, nil),
		newPermissiveCache(t), cache.NewTTLMapManager(time.Minute), invoker, nil, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
		appproxy.WithForwarderBedrockModelResolver(models),
	)

	for range 10 {
		_, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: gatewayID, Consumer: rc, Request: nativeForwardRequest("converse", memberARNWest, `{"messages":[]}`),
		})
		require.NoError(t, err)
	}
	require.NotEmpty(t, asked)
	for _, pair := range asked {
		want := map[ids.RegistryID]string{west.ID: memberARNWest, central.ID: memberARNCentral}[pair.registry]
		assert.Equal(t, want, pair.arn, "an ARN is only ever resolved on the registry of its own region")
	}
	assert.Contains(t, looked, resolvedPair{registry: central.ID, arn: memberARNCentral},
		"the other member's ARN lookup starts before the first bounded wait, so the two waits overlap")
}

func TestForward_GroupPrefetchSkipsMembersOnTheClientRegistry(t *testing.T) {
	const memberARNWestTwo = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/test-west-two"
	gatewayID := ids.New[ids.GatewayKind]()
	west := awsBedrockRegistry(gatewayID)
	central := awsBedrockRegistry(gatewayID)
	central.LLMTarget.Auth.AWS.Region = "us-west-2"
	rc := routableConsumerWith(gatewayID, west, central)
	rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		west.ID:    {Allowed: []string{memberARNWest, memberARNWestTwo}},
		central.ID: {Allowed: []string{memberARNCentral}},
	}
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members: []domainconsumer.LBPoolMember{
			{RegistryID: west.ID, Model: memberARNWest, Group: groupLabel},
			{RegistryID: west.ID, Model: memberARNWestTwo, Group: groupLabel},
			{RegistryID: central.ID, Model: memberARNCentral, Group: groupLabel},
		},
	}

	var mu sync.Mutex
	resolving := false
	var prefetched []resolvedPair
	models := catalogmocks.NewBedrockModelResolver(t)
	models.EXPECT().Resolve(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(context.Context, *registrydomain.Registry, string, time.Duration) (string, bool) {
			mu.Lock()
			defer mu.Unlock()
			resolving = true
			return "", false
		}).Maybe()
	models.EXPECT().Lookup(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, reg *registrydomain.Registry, arn string) (string, bool) {
			mu.Lock()
			defer mu.Unlock()
			if !resolving {
				prefetched = append(prefetched, resolvedPair{registry: reg.ID, arn: arn})
			}
			return "", false
		}).Maybe()

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).Return(nativeOKResponse(), nil).Once()
	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, nil),
		newPermissiveCache(t), cache.NewTTLMapManager(time.Minute), invoker, nil, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
		appproxy.WithForwarderBedrockModelResolver(models),
	)

	_, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: nativeForwardRequest("converse", memberARNWest, `{"messages":[]}`),
	})
	require.NoError(t, err)
	assert.Equal(t, []resolvedPair{{registry: central.ID, arn: memberARNCentral}}, prefetched,
		"a member on the client's own registry is never prefetched, so it cannot take the client ARN's lookup slots")
}
