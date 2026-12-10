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

func TestBuilder_RelayedAttemptIsTheServedOne(t *testing.T) {
	rt := trace.New("trace-relayed", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-west", Provider: "openai", Outcome: "retryable", Attempt: 1, Relayed: true,
	}, 503, 10*time.Millisecond, ""))
	_ = rt.AddSpan(llmSpan("anthropic", &trace.LLMAttrs{
		RegistryID: "reg-central", Provider: "anthropic", Outcome: "terminal", Attempt: 2,
	}, 404, 5*time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 503}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(20*time.Millisecond))

	assert.Equal(t, "reg-west", evt.Request.RegistryID, "the event names the attempt whose answer was relayed")
	assert.Equal(t, "openai", evt.Request.Provider)
	assert.Equal(t, "retryable", evt.Status.Outcome)
	require.Len(t, evt.Attempts, 2, "every attempt is still listed")
}
