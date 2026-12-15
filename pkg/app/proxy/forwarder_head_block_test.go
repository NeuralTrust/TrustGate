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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	proxymocks "github.com/NeuralTrust/TrustGate/pkg/app/proxy/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/trustguard"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

// outputBlockingGuard is a TrustGuard that allows every input and blocks every
// output, so a streamed answer is cut at its head.
func outputBlockingGuard(t *testing.T) *trustguard.Plugin {
	t.Helper()
	blockRaw, err := json.Marshal(trustguard.GuardResponse{Status: "block", TraceID: "trace-head", RequestID: "req-head"})
	require.NoError(t, err)
	allowRaw, err := json.Marshal(trustguard.GuardResponse{Status: "allow"})
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/token":
			_, _ = w.Write([]byte(`{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`))
		case "/v1/evaluate":
			var req struct {
				Direction string `json:"direction"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Direction == "output" {
				_, _ = w.Write(blockRaw)
				return
			}
			_, _ = w.Write(allowRaw)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return trustguard.New(adapter.NewRegistry(), srv.URL, 5*time.Second, "test-client", "test-secret", newTestLogger())
}

func TestForward_StreamBlockedAtItsHeadIsNotServed(t *testing.T) {
	plugin := outputBlockingGuard(t)
	gatewayID := ids.New[ids.GatewayKind]()
	rc := lowestLatencyConsumer(gatewayID, backendFor(gatewayID, "openai"))
	rc.Policies = []*policy.Policy{{
		ID: ids.New[ids.PolicyKind](), Name: "trustguard", Slug: trustguard.PluginName, Enabled: true, Priority: 1, Mode: policy.ModeEnforce,
		Settings: map[string]any{"collector_id": "11111111-1111-4111-8111-111111111111", "direction": "request_response"},
	}}
	reg := appplugins.NewRegistry()
	require.NoError(t, reg.Register(plugin))
	rc.PolicyPlan = appplugins.NewStagePlan(reg, rc.Policies, newTestLogger())

	lines := [][]byte{[]byte(`data: {"id":"c","choices":[{"index":0,"delta":{"content":"the secret"}}]}`), {}, []byte("data: [DONE]"), {}}
	invoker := proxymocks.NewProviderInvoker(t)
	invoker.EXPECT().InvokeStream(mock.Anything, mock.Anything, mock.Anything).
		Return(&appproxy.ProviderResponse{StatusCode: http.StatusOK, Stream: sseLinesStream(lines), Headers: selectedHeaders()}, nil).Once()

	rt := trace.New("trace-head-block", trace.Metadata{GatewayID: gatewayID.String()})
	res, err := forwarderWithPlugin(t, invoker, plugin, appproxy.WithStreamCodec(adapter.NewRegistry())).Forward(
		trace.NewContext(t.Context(), rt), appproxy.ForwardInput{GatewayID: gatewayID, Consumer: rc, Request: &infracontext.RequestContext{
			SourceFormat: "openai", ProxyCapability: "chat",
			Body: []byte(`{"model":"auto","stream":true,"messages":[{"role":"user","content":"hello"}]}`),
		}})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Equal(t, []string{appplugins.BlockDirectionOutput}, res.Headers[appplugins.BlockDirectionHeader], "the head was blocked")
	collectStream(t, res.Stream)

	assert.Empty(t, http.Header(res.Headers).Values("X-Selected-Reason"), "a blocked stream is the gateway's answer, not the route's")
	spans := 0
	for _, span := range rt.Spans() {
		if attrs, ok := span.LLMAttrsCopy(); ok {
			spans++
			assert.NotEmpty(t, attrs.Selection, "the balancer picked the route, and the attempt still records why")
			assert.False(t, attrs.Served, "the client got the block, none of this attempt's answer")
		}
	}
	assert.Equal(t, 1, spans)
}
