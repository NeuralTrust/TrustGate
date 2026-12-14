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

	catalogmocks "github.com/NeuralTrust/TrustGate/pkg/app/catalog/mocks"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
)

// unpricedBudget stands for a blocking budget at pre_request that has no
// price for one model: it leaves a guard refusing a group member that sends it.
type unpricedBudget struct {
	unpriced string
}

func (b unpricedBudget) RunStage(_ context.Context, in appplugins.StageInput) (*appplugins.StageOutcome, error) {
	if in.Stage == policy.StagePreRequest {
		in.Request.MemberPriceGuards.Add(func(_ context.Context, req *infracontext.RequestContext) error {
			if req.UpstreamModel != b.unpriced {
				return nil
			}
			return &appplugins.PluginError{StatusCode: http.StatusForbidden, Message: "model_unpriced", Body: []byte(`{"error":{"type":"model_unpriced"}}`)}
		})
	}
	return &appplugins.StageOutcome{}, nil
}

func TestForward_AGroupMemberABlockingBudgetCannotPriceIsSkipped(t *testing.T) {
	setup := newLatencySetup(t)
	f := newGroupFixture()
	now := time.Now()
	setup.markDown(t, f.west, now.Add(-time.Second))
	setup.markDown(t, f.central, now.Add(-20*time.Second))

	var log callLog
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
		Run(log.record(f)).Return(okResponse(), nil).Once()
	fwd := appproxy.NewForwarder(
		loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(setup.store)),
		setup.cache, cache.NewTTLMapManager(time.Minute), invoker, unpricedBudget{unpriced: groupModelCentral}, nil,
		approuting.NewResolver(), nil, nil, nil, newTestLogger(),
	)

	res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
		GatewayID: f.gatewayID, Consumer: f.rc, Request: groupChatRequest(groupModelWest),
	})
	require.NoError(t, err)
	assert.Equal(t, 200, res.StatusCode)
	assert.Equal(t, []servedCall{{registry: "west", upstream: ""}}, log.calls,
		"central would send a model the budget cannot price, so the request moves on to the next member")
}

// pricedBudget stands for a blocking budget at pre_request with a price table:
// it prices the model behind an opaque ARN when it is known, as the budgets do.
type pricedBudget struct {
	priced map[string]bool
}

func (b pricedBudget) RunStage(_ context.Context, in appplugins.StageInput) (*appplugins.StageOutcome, error) {
	if in.Stage == policy.StagePreRequest {
		in.Request.MemberPriceGuards.Add(func(_ context.Context, req *infracontext.RequestContext) error {
			if b.priced[req.ResolvedModel] || (req.ResolvedModel == "" && b.priced[req.UpstreamModel]) {
				return nil
			}
			return &appplugins.PluginError{StatusCode: http.StatusForbidden, Message: "model_unpriced"}
		})
	}
	return &appplugins.StageOutcome{}, nil
}

func TestForward_AChatCallPricesAGroupMembersARNByTheModelBehindIt(t *testing.T) {
	const behind = "anthropic.claude-priced"
	tests := []struct {
		name         string
		resolved     string
		wantResolved string
	}{
		{name: "the lookup knows the ARN", resolved: behind, wantResolved: behind},
		{name: "the lookup does not know it"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setup := newLatencySetup(t)
			gatewayID := ids.New[ids.GatewayKind]()
			plain := backendFor(gatewayID, "openai")
			arn := awsBedrockRegistry(gatewayID)
			rc := routableConsumerWith(gatewayID, plain, arn)
			rc.Consumer.ModelPolicies = domainconsumer.ModelPolicies{
				plain.ID: {Allowed: []string{groupModelWest}},
				arn.ID:   {Allowed: []string{memberARNCentral}},
			}
			rc.Consumer.LBConfig = &domainconsumer.LBConfig{
				Enabled:   true,
				Algorithm: algorithm.LowestLatency,
				Members: []domainconsumer.LBPoolMember{
					{RegistryID: plain.ID, Model: groupModelWest, Group: groupLabel},
					{RegistryID: arn.ID, Model: memberARNCentral, Group: groupLabel},
				},
			}
			setup.markDown(t, plain, time.Now())

			models := catalogmocks.NewBedrockModelResolver(t)
			models.EXPECT().Resolve(mock.Anything, mock.Anything, memberARNCentral, mock.Anything).
				Return(tc.resolved, tc.resolved != "").Maybe()
			var served []*infracontext.RequestContext
			var registries []ids.RegistryID
			invoker := proxymocks.NewProviderInvoker(t)
			invoker.EXPECT().Invoke(mock.Anything, mock.Anything, mock.Anything).
				Run(func(_ context.Context, reg *registrydomain.Registry, req *infracontext.RequestContext) {
					copied := *req
					served = append(served, &copied)
					registries = append(registries, reg.ID)
				}).Return(okResponse(), nil).Once()
			fwd := appproxy.NewForwarder(
				loadbalancer.NewBaseFactory(nil, nil, nil, nil, newTestLogger(), loadbalancer.WithLatencyStore(setup.store)),
				setup.cache, cache.NewTTLMapManager(time.Minute), invoker,
				pricedBudget{priced: map[string]bool{behind: true, groupModelWest: true}}, nil,
				approuting.NewResolver(), nil, nil, nil, newTestLogger(),
				appproxy.WithForwarderBedrockModelResolver(models),
			)

			res, err := fwd.Forward(context.Background(), appproxy.ForwardInput{
				GatewayID: gatewayID, Consumer: rc, Request: groupChatRequest(groupModelWest),
			})
			require.NoError(t, err)
			assert.Equal(t, 200, res.StatusCode)
			require.Len(t, served, 1)
			if tc.wantResolved == "" {
				assert.Equal(t, plain.ID, registries[0], "an ARN the budget cannot price is skipped")
				return
			}
			assert.Equal(t, arn.ID, registries[0], "the ARN member is priced by the model behind it")
			assert.Equal(t, memberARNCentral, served[0].UpstreamModel)
			assert.Equal(t, tc.wantResolved, served[0].ResolvedModel, "the attempt is charged at the price it was admitted at")
		})
	}
}
