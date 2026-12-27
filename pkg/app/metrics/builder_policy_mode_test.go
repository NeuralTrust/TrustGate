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

package metrics

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func TestBuilder_PolicyChainCarriesThePolicyMode(t *testing.T) {
	rt := trace.New("trace-mode", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(pluginSpan("token_rate_limiter", &trace.PluginAttrs{
		Stage: "pre_request", Mode: "observe", Extras: map[string]any{"limit_exceeded": false},
	}, 200, time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan("trustguard", &trace.PluginAttrs{
		Stage: "pre_request", Mode: "observe", Decision: "observe",
	}, 200, time.Millisecond, ""))
	_ = rt.AddSpan(pluginSpan("rate_limiter", &trace.PluginAttrs{
		Stage: "pre_request", Mode: "enforce", Extras: map[string]any{"rate_limit_exceeded": false},
	}, 200, time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(10*time.Millisecond))

	require.Len(t, evt.PolicyChain, 3)
	assert.Equal(t, "observe", evt.PolicyChain[0].Mode, "an observe policy that found nothing still says it observes")
	assert.Empty(t, evt.PolicyChain[0].Decision)
	assert.Equal(t, "observe", evt.PolicyChain[1].Mode)
	assert.Equal(t, "observe", evt.PolicyChain[1].Decision)
	assert.Equal(t, "enforce", evt.PolicyChain[2].Mode)
}
