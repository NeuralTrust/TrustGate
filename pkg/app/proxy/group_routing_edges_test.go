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
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/bedrocknative"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	factorymocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/factory/mocks"
	providermocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

// modelRewriter stands for a pre_request plugin that changes the model, as a
// budget downgrade or an allowlist substitute does.
type modelRewriter struct{ to string }

func (m modelRewriter) RunStage(_ context.Context, in appplugins.StageInput) (*appplugins.StageOutcome, error) {
	if in.Stage == policy.StagePreRequest {
		in.Request.Body = adapter.OverrideModel(in.Request.Body, m.to)
	}
	return &appplugins.StageOutcome{}, nil
}

func TestForward_PluginModelRewriteWinsOverTheGroupMember(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	setup.markDown(t, f.west, time.Now())

	var log callLog
	var sentBody string
	record := log.record(f)
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			record(ctx, reg, req)
			sentBody = string(req.Body)
			return okResponse(), nil
		}).Once()
	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(setup.store)),
		setup.cache, cache.NewTTLMapManager(time.Minute), invoker, modelRewriter{to: "cheap-model"}, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)
	rc := f.rc
	rc.Policies = []*policy.Policy{{ID: ids.New[ids.PolicyKind](), Name: "p", Slug: "rewrite", Enabled: true, Priority: 1}}

	_, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	require.Len(t, log.calls, 1)
	assert.Equal(t, servedCall{registry: "west", upstream: ""}, log.calls[0],
		"a model a plugin chose keeps the route the plugins judged, never a group member")
	model, err := adapter.ExtractModel([]byte(sentBody))
	require.NoError(t, err)
	assert.Equal(t, "cheap-model", model)
}

func TestForward_PluginModelRewriteFailsOverOnTheRegistryChain(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	f.rc.Consumer.ModelPolicies[f.west.ID] = domainconsumer.ModelPolicy{Allowed: []string{groupModelWest, "cheap-model"}}
	f.rc.Consumer.ModelPolicies[f.other.ID] = domainconsumer.ModelPolicy{Allowed: []string{groupModelOther, groupModelWest, "cheap-model"}}
	down := &appproxy.ProviderResponse{StatusCode: 503, Body: []byte("down")}

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: down}))
	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(setup.store)),
		setup.cache, cache.NewTTLMapManager(time.Minute), invoker, modelRewriter{to: "cheap-model"}, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)
	rc := f.rc
	rc.Policies = []*policy.Policy{{ID: ids.New[ids.PolicyKind](), Name: "p", Slug: "rewrite", Enabled: true, Priority: 1}}

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []string{"west", "other"}, log.registries(),
		"after a plugin changed the model the request fails over on its registry chain, never to a group member")
}

func TestForward_ResponsesCallsAreGroupedOnlyWhenStateless(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		session   string
		generated bool
		want      servedCall
	}{
		{name: "store omitted is stored upstream", body: `{"model":"` + groupModelWest + `","input":"hi"}`,
			want: servedCall{registry: "west", upstream: ""}},
		{name: "store false", body: `{"model":"` + groupModelWest + `","input":"hi","store":false}`,
			want: servedCall{registry: "central", upstream: groupModelCentral}},
		{name: "conversation", body: `{"model":"` + groupModelWest + `","input":"hi","store":false,"conversation":"conv_1"}`,
			want: servedCall{registry: "west", upstream: ""}},
		{name: "gateway session", body: `{"model":"` + groupModelWest + `","input":"hi","store":false}`, session: "s-1",
			want: servedCall{registry: "west", upstream: ""}},
		{name: "session the gateway generated", body: `{"model":"` + groupModelWest + `","input":"hi","store":false}`, session: "s-1", generated: true,
			want: servedCall{registry: "central", upstream: groupModelCentral}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setup := newLatencySetup(t)
			f := newGroupFixture()
			setup.markDown(t, f.west, time.Now())

			var log callLog
			invoker := proxymocks.NewProviderInvoker(t)
			invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
				Run(log.record(f)).Return(okResponse(), nil).Once()

			req := &infracontext.RequestContext{
				Body:             []byte(tc.body),
				SourceFormat:     string(adapter.FormatOpenAIResponses),
				SessionID:        tc.session,
				SessionGenerated: tc.generated,
			}
			_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
				GatewayID: f.gatewayID, Consumer: f.rc, Request: req,
			})
			require.NoError(t, err)
			assert.Equal(t, []servedCall{tc.want}, log.calls)
		})
	}
}

func TestForward_StatefulResponsesCallKeepsTheRegistryChain(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	setup.markDown(t, f.west, time.Now())

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()

	req := &infracontext.RequestContext{
		Body:         []byte(`{"model":"` + groupModelWest + `","input":"next","previous_response_id":"resp_1"}`),
		SourceFormat: string(adapter.FormatOpenAIResponses),
	}
	_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: req,
	})
	require.NoError(t, err)
	assert.Equal(t, []servedCall{{registry: "west", upstream: ""}}, log.calls,
		"a turn that continues server-side state stays on the registry chain")
}

func TestForward_RefusesBeforePluginsWhenEveryGroupMemberIsBlockedManaged(t *testing.T) {
	gatewayID := ids.New[ids.GatewayKind]()
	west := managedBackendFor(gatewayID)
	central := managedBackendFor(gatewayID)
	own := backendFor(gatewayID, "anthropic")
	rc := routableConsumerWith(gatewayID, west, central, own)
	rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		west.ID:    {Allowed: []string{groupModelWest}},
		central.ID: {Allowed: []string{groupModelCentral}},
		own.ID:     {Allowed: []string{groupModelOther}},
	}
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members: []domainconsumer.LBPoolMember{
			{RegistryID: west.ID, Model: groupModelWest, Group: groupLabel},
			{RegistryID: central.ID, Model: groupModelCentral, Group: groupLabel},
			{RegistryID: own.ID, Model: groupModelOther},
		},
	}

	invoker := proxymocks.NewProviderInvoker(t)
	plugins := &stageCounter{}
	fwd := newManagedForwarderWithExecutor(t, invoker, plugins, managedLimitStub{"tenant-1": true})
	_, err := fwd.Forward(tenantContext("tenant-1"), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: groupChatRequest(groupModelWest),
	})
	assert.True(t, errors.Is(err, appproxy.ErrManagedLimitReached), "err = %v", err)
	assert.Zero(t, plugins.count("pre_request"),
		"an own registry outside the group cannot serve the request, so no plugin may run")
	invoker.AssertNotCalled(t, "Invoke", mock.Anything, mock.Anything, mock.Anything)
}

func TestProviderInvoke_UpstreamModelShapesTheRequestForItsProvider(t *testing.T) {
	var sent []byte
	client := providermocks.NewClient(t)
	client.EXPECT().Completions(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _ *providers.Config, body []byte) ([]byte, error) {
			sent = body
			return []byte(openaiResponseBody), nil
		}).Once()
	locator := factorymocks.NewProviderLocator(t)
	locator.EXPECT().Get("azure").Return(client, nil).Once()
	inv := appproxy.NewProviderInvoker(locator, adapter.NewRegistry(), newTestLogger())

	req := &infracontext.RequestContext{
		Body:          []byte(`{"model":"mistral-large","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`),
		UpstreamModel: "gpt-5",
	}
	_, err := inv.Invoke(context.Background(), apiKeyTarget("azure"), req)
	require.NoError(t, err)
	assert.Contains(t, string(sent), `"max_completion_tokens"`,
		"the token limit is shaped for the member's model, not the client's")
	assert.NotContains(t, string(sent), `"max_tokens"`)
}

func TestProviderInvoke_NativeBedrock_RefusesAMalformedMemberModel(t *testing.T) {
	inv, client := newNativeInvoker(t, func(providers.NativeBedrockRequest) (*providers.NativeBedrockResponse, error) {
		return &providers.NativeBedrockResponse{StatusCode: http.StatusOK, Body: []byte(`{}`)}, nil
	})
	req := nativeRequest("converse", "amazon.nova-lite-v1:0", "amazon.nova-lite-v1:0", `{"messages":[]}`)
	req.UpstreamModel = "member/../other?x=1"

	_, err := inv.Invoke(context.Background(), apiKeyTarget("bedrock"), req)
	require.ErrorIs(t, err, appproxy.ErrModelNotAllowed)
	assert.ErrorIs(t, err, bedrocknative.ErrInvalidModelID, "the cause stays inspectable")
	assert.Empty(t, client.calls, "a member model that is not a Bedrock model ID never reaches AWS")
}

// managedWestFixture is the group fixture with west on a managed registry.
func managedWestFixture() *groupFixture {
	gatewayID := ids.New[ids.GatewayKind]()
	f := &groupFixture{
		gatewayID: gatewayID,
		west:      managedBackendFor(gatewayID),
		central:   backendFor(gatewayID, "openai"),
		other:     backendFor(gatewayID, "openai"),
	}
	f.rc = routableConsumerWith(gatewayID, f.west, f.central, f.other)
	f.rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		f.west.ID:    {Allowed: []string{groupModelWest}},
		f.central.ID: {Allowed: []string{groupModelCentral}},
		f.other.ID:   {Allowed: []string{groupModelOther}},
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

func TestForward_BlockedManagedChainMovesToAnUnmanagedGroupMember(t *testing.T) {
	f := managedWestFixture()
	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(answerBy(f, &log, nil))
	plugins := &stageCounter{}
	fwd := newManagedForwarderWithExecutor(t, invoker, plugins, managedLimitStub{"tenant-1": true})

	res, err := fwd.Forward(tenantContext("tenant-1"), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, 1, plugins.count("pre_request"))
	assert.Equal(t, []servedCall{{registry: "central", upstream: groupModelCentral}}, log.calls,
		"the client model's only registry is managed and blocked, so an own group member serves it")
}

func TestForward_BlockedManagedChainIsRefusedWhenAPluginChangedTheModel(t *testing.T) {
	f := managedWestFixture()
	invoker := proxymocks.NewProviderInvoker(t)
	fwd := newManagedForwarderWithExecutor(t, invoker, modelRewriter{to: groupModelWest + "-mini"}, managedLimitStub{"tenant-1": true})

	_, err := fwd.Forward(tenantContext("tenant-1"), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	assert.True(t, errors.Is(err, appproxy.ErrManagedLimitReached), "err = %v", err)
	invoker.AssertNotCalled(t, "Invoke", mock.Anything, mock.Anything, mock.Anything)
}

func TestForward_GroupMemberRefusingItsModelMovesToTheOtherMember(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	var log callLog
	record := log.record(f)
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			record(ctx, reg, req)
			if reg.ID == f.west.ID {
				return nil, appproxy.ErrModelNotAllowed
			}
			return okResponse(), nil
		})

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, []string{"west", "central"}, log.registries())
}

func TestForward_GroupMemberRefusalKeepsAnEarlierFailureForTheFallback(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	fallback := backendFor(f.gatewayID, "anthropic")
	f.rc.Consumer.ModelPolicies[fallback.ID] = domainconsumer.ModelPolicy{Allowed: []string{groupModelWest}}
	f.rc.Consumer.Fallback = enabledFallback(fallback.ID)
	f.rc.FallbackBackends = []*registrydomain.Registry{fallback}

	var log callLog
	record := log.record(f)
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			record(ctx, reg, req)
			switch reg.ID {
			case f.west.ID:
				return &appproxy.ProviderResponse{StatusCode: http.StatusServiceUnavailable, Body: []byte("down")}, nil
			case f.central.ID:
				return nil, appproxy.ErrModelNotAllowed
			}
			return okResponse(), nil
		})

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, []string{"west", "central", "unknown"}, log.registries(),
		"the 503 still triggers the consumer fallback after the other member refused its model")
}

func groupModelMiss() *appproxy.ProviderResponse {
	return &appproxy.ProviderResponse{
		StatusCode: http.StatusNotFound,
		Body:       []byte(`{"error":{"message":"The model ` + groupModelCentral + ` does not exist","type":"invalid_request_error","code":"model_not_found"}}`),
	}
}

func TestForward_GroupModelMissKeepsAnEarlierFailure(t *testing.T) {
	down := &appproxy.ProviderResponse{StatusCode: http.StatusServiceUnavailable, Body: []byte("down")}

	t.Run("the 503 triggers the consumer fallback", func(t *testing.T) {
		setup := newLatencySetup(t)
		f := newGroupFixture()
		fallback := backendFor(f.gatewayID, "anthropic")
		f.rc.Consumer.ModelPolicies[fallback.ID] = domainconsumer.ModelPolicy{Allowed: []string{groupModelWest}}
		f.rc.Consumer.Fallback = enabledFallback(fallback.ID)
		f.rc.FallbackBackends = []*registrydomain.Registry{fallback}

		var log callLog
		invoker := proxymocks.NewProviderInvoker(t)
		invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
			answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: down, f.central.ID: groupModelMiss()}))

		res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
		})
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)
		assert.Equal(t, []string{"west", "central", "unknown"}, log.registries())
	})

	t.Run("without a fallback the 503 is relayed", func(t *testing.T) {
		setup := newLatencySetup(t)
		f := newGroupFixture()
		var log callLog
		invoker := proxymocks.NewProviderInvoker(t)
		invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
			answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.west.ID: down, f.central.ID: groupModelMiss()}))

		res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
			GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
		})
		require.NoError(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode,
			"the other member's model miss does not replace the real failure")
	})
}

// distinctMembersFixture is the group fixture with central on another provider
// and each member with its own pricing, so every field stamped per attempt
// tells the two members apart.
func distinctMembersFixture() *groupFixture {
	gatewayID := ids.New[ids.GatewayKind]()
	f := &groupFixture{
		gatewayID: gatewayID,
		west:      backendFor(gatewayID, "openai"),
		central:   backendFor(gatewayID, "anthropic"),
		other:     backendFor(gatewayID, "openai"),
	}
	f.west.LLMTarget.Pricing = &registrydomain.Pricing{Overrides: map[string]registrydomain.PriceOverride{groupModelWest: {Input: 1}}}
	f.central.LLMTarget.Pricing = &registrydomain.Pricing{Overrides: map[string]registrydomain.PriceOverride{groupModelCentral: {Input: 2}}}
	f.rc = routableConsumerWith(gatewayID, f.west, f.central, f.other)
	f.rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
		f.west.ID:    {Allowed: []string{groupModelWest}},
		f.central.ID: {Allowed: []string{groupModelCentral}},
		f.other.ID:   {Allowed: []string{groupModelOther}},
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

func TestForward_RelayedEarlierFailureNamesTheMemberThatSentIt(t *testing.T) {
	down := func() (*appproxy.ProviderResponse, error) {
		return &appproxy.ProviderResponse{StatusCode: http.StatusServiceUnavailable, Body: []byte("down"), SentModel: "west-sent"}, nil
	}
	westMiss := func() (*appproxy.ProviderResponse, error) {
		resp := groupModelMiss()
		resp.SentModel = "west-sent"
		return resp, nil
	}
	refused := func() (*appproxy.ProviderResponse, error) { return nil, appproxy.ErrModelNotAllowed }
	miss := func() (*appproxy.ProviderResponse, error) { return groupModelMiss(), nil }
	tests := []struct {
		name          string
		west, central func() (*appproxy.ProviderResponse, error)
		wantStatus    int
	}{
		{name: "503 then a model miss", west: down, central: miss, wantStatus: http.StatusServiceUnavailable},
		{name: "503 then a refused model", west: down, central: refused, wantStatus: http.StatusServiceUnavailable},
		{name: "model miss then a refused model", west: westMiss, central: refused, wantStatus: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setup := newLatencySetup(t)
			f := distinctMembersFixture()
			var log callLog
			record := log.record(f)
			invoker := proxymocks.NewProviderInvoker(t)
			invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
				func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
					record(ctx, reg, req)
					if reg.ID == f.west.ID {
						return tc.west()
					}
					return tc.central()
				})

			rt := trace.New("trace-relay", trace.Metadata{})
			req := groupChatRequest(groupModelWest)
			res, err := setup.forwarder(invoker).Forward(trace.NewContext(context.Background(), rt), appproxy.ForwardInput{
				GatewayID: f.gatewayID, Consumer: f.rc, Request: req,
			})
			require.NoError(t, err)
			require.Equal(t, []string{"west", "central"}, log.registries())
			assert.Equal(t, tc.wantStatus, res.StatusCode)

			assert.Equal(t, f.west.ID.String(), req.RegistryID,
				"the relayed answer is attributed to the member that sent it, not to the last one tried")
			assert.Equal(t, "openai", req.Provider)
			assert.Same(t, f.west.Pricing(), req.RegistryPricing)
			assert.Empty(t, req.UpstreamModel, "west was sent the client's own model")
			assert.Equal(t, "west-sent", req.SentModel)

			var relayed []string
			for _, span := range rt.Spans() {
				if attrs, ok := span.LLMAttrsCopy(); ok && attrs.Relayed {
					relayed = append(relayed, attrs.RegistryID)
				}
			}
			assert.Equal(t, []string{f.west.ID.String()}, relayed,
				"west's attempt is the one the trace marks as relayed")
		})
	}
}

func TestForward_RelayedPluginRejectionNamesTheMemberThatServed(t *testing.T) {
	setup := newLatencySetup(t)
	f := distinctMembersFixture()
	f.rc.Consumer.Fallback = &domainconsumer.Fallback{
		Enabled:  true,
		Triggers: []domainconsumer.FallbackTrigger{domainconsumer.TriggerPluginReject},
		Budget:   domainconsumer.FallbackBudget{MaxAttempts: 10},
	}
	f.rc.Policies = []*policy.Policy{{ID: ids.New[ids.PolicyKind](), Name: "guard", Slug: "guard", Enabled: true, Priority: 1}}
	guard := &stubPlugin{
		name:   "guard",
		stages: []policy.Stage{policy.StagePreResponse},
		err:    &appplugins.PluginError{StatusCode: http.StatusForbidden, Message: "blocked by policy"},
	}
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(guard))

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		answerBy(f, &log, map[ids.RegistryID]*appproxy.ProviderResponse{f.central.ID: groupModelMiss()}))

	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(setup.store)),
		setup.cache, cache.NewTTLMapManager(time.Minute), invoker, appplugins.NewExecutor(reg, newTestLogger()), nil,
		approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)
	rt := trace.New("trace-relay", trace.Metadata{})
	req := groupChatRequest(groupModelWest)
	res, err := fwd.Forward(trace.NewContext(context.Background(), rt), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: req,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"west", "central"}, log.registries())
	assert.Equal(t, http.StatusForbidden, res.StatusCode, "west's rejection is relayed, not central's miss")
	assert.Equal(t, f.west.ID.String(), req.RegistryID)
	assert.Equal(t, "openai", req.Provider)
	assert.Same(t, f.west.Pricing(), req.RegistryPricing)

	served, ok := rt.ServedLLMAttrs()
	require.True(t, ok)
	assert.Equal(t, f.west.ID.String(), served.RegistryID, "usage and events take west's attempt as the served one")
	assert.Equal(t, appproxy.OutcomeSuccess.String(), served.Outcome)
}

func TestForward_GroupLastResortNeverPicksARouteOutsideTheGroup(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	now := time.Now()
	setup.markDown(t, f.other, now.Add(-25*time.Second))
	setup.markDown(t, f.central, now.Add(-15*time.Second))
	setup.markDown(t, f.west, now.Add(-time.Second))

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()

	_, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, []servedCall{{registry: "central", upstream: groupModelCentral}}, log.calls,
		"the ungrouped pool member down longest is never the group's last resort")
}

func TestForward_DownGroupGoesToTheConsumerFallbackFirst(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	fallback := backendFor(f.gatewayID, "anthropic")
	f.rc.Consumer.ModelPolicies[fallback.ID] = domainconsumer.ModelPolicy{Allowed: []string{groupModelWest}}
	f.rc.Consumer.Fallback = enabledFallback(fallback.ID)
	f.rc.FallbackBackends = []*registrydomain.Registry{fallback}
	now := time.Now()
	setup.markDown(t, f.west, now.Add(-time.Second))
	setup.markDown(t, f.central, now.Add(-20*time.Second))

	var log callLog
	var legs []bool
	record := log.record(f)
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			record(ctx, reg, req)
			legs = append(legs, req.FallbackLeg)
			if reg.ID == fallback.ID {
				return &appproxy.ProviderResponse{StatusCode: http.StatusServiceUnavailable, Body: []byte("down")}, nil
			}
			return okResponse(), nil
		})

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, []servedCall{
		{registry: "unknown", upstream: ""},
		{registry: "central", upstream: groupModelCentral},
	}, log.calls, "with every member down the fallback is tried first, then the member down longest")
	assert.Equal(t, []bool{true, false}, legs, "the fallback attempt is a fallback leg, the member's is not")
}

// fallbackLegRecorder is a plugin stage that records whether pre_request ran
// on the consumer's fallback.
type fallbackLegRecorder struct{ legs []bool }

func (r *fallbackLegRecorder) RunStage(_ context.Context, in appplugins.StageInput) (*appplugins.StageOutcome, error) {
	if in.Stage == policy.StagePreRequest {
		r.legs = append(r.legs, in.Request.FallbackLeg)
	}
	return &appplugins.StageOutcome{}, nil
}

func TestForward_PreRequestKnowsItRunsOnTheConsumerFallback(t *testing.T) {
	setup := newLatencySetup(t)
	gatewayID := ids.New[ids.GatewayKind]()
	pooled := backendFor(gatewayID, "openai")
	fallback := backendFor(gatewayID, "anthropic")
	rc := lowestLatencyConsumer(gatewayID, pooled)
	rc.Consumer.Fallback = enabledFallback(fallback.ID)
	rc.FallbackBackends = []*registrydomain.Registry{fallback}
	setup.markDown(t, pooled, time.Now().Add(-time.Second))

	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).Return(okResponse(), nil).Once()
	plugins := &fallbackLegRecorder{}
	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(setup.store)),
		setup.cache, cache.NewTTLMapManager(time.Minute), invoker, plugins, nil, approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)

	_, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{},
	})
	require.NoError(t, err)
	assert.Equal(t, []bool{true}, plugins.legs,
		"the semantic cache keys a lookup made on the fallback apart from the pool's")
}

func TestForward_GroupMemberRefusalKeepsAnEarlierModelMissAnswer(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	var log callLog
	record := log.record(f)
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(ctx context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ProviderResponse, error) {
			record(ctx, reg, req)
			if reg.ID == f.west.ID {
				return groupModelMiss(), nil
			}
			return nil, appproxy.ErrModelNotAllowed
		})

	res, err := setup.forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err, "the provider's own answer is relayed, not the gateway's refusal")
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	assert.Equal(t, []string{"west", "central"}, log.registries())
}
