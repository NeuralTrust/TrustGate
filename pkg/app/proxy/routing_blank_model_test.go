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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	factorymocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/factory/mocks"
	providermocks "github.com/NeuralTrust/TrustGate/pkg/infra/providers/mocks"
)

const blankModelRouteModel = "command-r7b-12-2024"

func blankModelInvoker(t *testing.T, provider string, sent *[]byte) appproxy.ProviderInvoker {
	t.Helper()
	client := providermocks.NewClient(t)
	client.EXPECT().Completions(mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _ *providers.Config, body []byte) ([]byte, error) {
			*sent = body
			return []byte(openaiResponseBody), nil
		}).Once()
	locator := factorymocks.NewProviderLocator(t)
	locator.EXPECT().Get(provider).Return(client, nil).Once()
	return appproxy.NewProviderInvoker(locator, adapter.NewRegistry(), newTestLogger())
}

func blankModelLowestLatencyConsumer(gatewayID ids.GatewayID, reg *registrydomain.Registry) *appconsumer.RoutableConsumer {
	rc := routableConsumerWith(gatewayID, reg)
	rc.Consumer.LBConfig = &domainconsumer.LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members:   []domainconsumer.LBPoolMember{{RegistryID: reg.ID, Model: blankModelRouteModel}},
	}
	return rc
}

func TestForward_BlankModelSendsTheRoutedModel(t *testing.T) {
	type routed struct {
		forward func(t *testing.T, invoker appproxy.ProviderInvoker, gatewayID ids.GatewayID, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ForwardResult, error)
		model   string
	}
	strategies := map[string]routed{
		"smart routing": {
			model: "model-low",
			forward: func(t *testing.T, invoker appproxy.ProviderInvoker, gatewayID ids.GatewayID, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ForwardResult, error) {
				rc := smartRoutedConsumer(gatewayID, reg, backendFor(gatewayID, "anthropic"))
				return newSmartRoutedForwarder(t, invoker, 0.1, 0).Forward(context.Background(), appproxy.ForwardInput{
					GatewayID: gatewayID, Consumer: rc, Request: req,
				})
			},
		},
		"lowest latency": {
			model: blankModelRouteModel,
			forward: func(t *testing.T, invoker appproxy.ProviderInvoker, gatewayID ids.GatewayID, reg *registrydomain.Registry, req *infracontext.RequestContext) (*appproxy.ForwardResult, error) {
				rc := blankModelLowestLatencyConsumer(gatewayID, reg)
				return newLatencySetup(t).forwarder(invoker).Forward(context.Background(), appproxy.ForwardInput{
					GatewayID: gatewayID, Consumer: rc, Request: req,
				})
			},
		},
	}
	bodies := map[string]string{
		"empty":   `{"model":"","messages":[{"role":"user","content":"hi"}]}`,
		"blank":   `{"model":"  ","messages":[{"role":"user","content":"hi"}]}`,
		"omitted": `{"messages":[{"role":"user","content":"hi"}]}`,
	}
	for strategyName, strategy := range strategies {
		for _, provider := range []string{providers.ProviderOpenAI, providers.ProviderOpenAICompatible} {
			for bodyName, body := range bodies {
				t.Run(strategyName+"/"+provider+"/"+bodyName, func(t *testing.T) {
					gatewayID := ids.New[ids.GatewayKind]()
					reg := backendFor(gatewayID, provider)
					var sent []byte
					invoker := blankModelInvoker(t, provider, &sent)

					res, err := strategy.forward(t, invoker, gatewayID, reg, &infracontext.RequestContext{
						Body: []byte(body), SourceFormat: string(adapter.FormatOpenAI), ProxyCapability: "chat",
					})
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, res.StatusCode)

					model, err := adapter.ExtractModel(sent)
					require.NoError(t, err)
					assert.Equal(t, strategy.model, model, "the upstream body names the model routing chose")
				})
			}
		}
	}
}
