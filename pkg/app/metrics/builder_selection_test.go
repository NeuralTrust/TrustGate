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
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func TestBuilder_AttemptsCarryTheSelectionReason(t *testing.T) {
	rt := trace.New("trace-selection", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-west", Provider: "openai", Outcome: "retryable", Attempt: 1,
		Selection: "fastest", Estimate: 812.4449, EstimateMetric: "e2e",
	}, 503, 10*time.Millisecond, ""))
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-west", Provider: "openai", Outcome: "success", Attempt: 2, Selection: "retry", Served: true,
	}, 200, 5*time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(20*time.Millisecond))

	require.Len(t, evt.Attempts, 2)
	assert.Equal(t, "fastest", evt.Attempts[0].Selection)
	assert.Equal(t, 812.4, evt.Attempts[0].Estimate, "the estimate is kept to one decimal place")
	assert.Equal(t, "e2e", evt.Attempts[0].EstimateMetric)
	assert.Equal(t, "retry", evt.Attempts[1].Selection)
	assert.False(t, evt.Attempts[0].Served)
	assert.True(t, evt.Attempts[1].Served)
	assert.Zero(t, evt.Attempts[1].Estimate)
	assert.Empty(t, evt.Attempts[1].EstimateMetric)

	raw, err := json.Marshal(evt.Attempts)
	require.NoError(t, err)
	assert.JSONEq(t, `[
		{"registry_id":"reg-west","provider":"openai","attempt":1,"fallback":false,"pinned":false,"outcome":"retryable",
		 "status_code":503,"latency_ms":10,"selection":"fastest","estimate":812.4,"estimate_metric":"e2e"},
		{"registry_id":"reg-west","provider":"openai","attempt":2,"fallback":false,"pinned":false,"outcome":"success",
		 "status_code":200,"latency_ms":5,"selection":"retry","served":true}
	]`, string(raw))
}

func TestBuilder_AttemptsWithoutASelectionKeepTheirShape(t *testing.T) {
	rt := trace.New("trace-plain", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-1", Provider: "openai", Outcome: "success", Attempt: 1, RouteModel: "gpt-4o",
	}, 200, 7*time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}

	start := time.UnixMilli(1_000_000)
	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(20*time.Millisecond))

	raw, err := json.Marshal(evt.Attempts)
	require.NoError(t, err)
	assert.Equal(t,
		`[{"registry_id":"reg-1","provider":"openai","attempt":1,"fallback":false,"pinned":false,"route_model":"gpt-4o","outcome":"success","status_code":200,"latency_ms":7}]`,
		string(raw), "an attempt with no selection serialises exactly as before")
}

func TestRoundedEstimate(t *testing.T) {
	cases := []struct {
		name       string
		value      float64
		metric     string
		wantValue  float64
		wantMetric string
	}{
		{name: "kept to one decimal place", value: 812.4449, metric: "e2e", wantValue: 812.4, wantMetric: "e2e"},
		{name: "rounds half up", value: 0.05, metric: "tpot", wantValue: 0.1, wantMetric: "tpot"},
		{name: "a value that rounds to zero drops its metric", value: 0.04, metric: "tpot"},
		{name: "no estimate drops a stray metric", value: 0, metric: "e2e"},
		{name: "nothing stays nothing"},
		{name: "an hour is kept", value: float64(time.Hour / time.Millisecond), metric: "e2e", wantValue: 3_600_000, wantMetric: "e2e"},
		{name: "stacked timeout penalties beyond an hour are left out", value: 7_200_000, metric: "e2e"},
		{name: "infinity is left out", value: math.Inf(1), metric: "e2e"},
		{name: "not a number is left out", value: math.NaN(), metric: "e2e"},
		{name: "a negative value is left out", value: -5, metric: "e2e"},
		{name: "a minute per token is kept", value: 60_000, metric: "tpot", wantValue: 60_000, wantMetric: "tpot"},
		{name: "beyond a minute per token is left out", value: 60_001, metric: "tpot"},
		{name: "the per-token bound is not applied to e2e", value: 60_001, metric: "e2e", wantValue: 60_001, wantMetric: "e2e"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value, metric := roundedEstimate(tc.value, tc.metric)
			assert.Equal(t, tc.wantValue, value)
			assert.Equal(t, tc.wantMetric, metric)
		})
	}
}

func TestBuilder_AttemptsNameTheModelTheySentOnlyWhereThePoolReportsRouting(t *testing.T) {
	rt := trace.New("trace-sent", trace.Metadata{GatewayID: "gw-1"})
	_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-1", Provider: "openai", Outcome: "success", Attempt: 1, SentModel: "gpt-4o-mini", ReportsRouting: true, Served: true,
	}, 200, 5*time.Millisecond, ""))
	other := trace.New("trace-other", trace.Metadata{GatewayID: "gw-1"})
	_ = other.AddSpan(llmSpan("openai", &trace.LLMAttrs{
		RegistryID: "reg-1", Provider: "openai", Outcome: "success", Attempt: 1, SentModel: "gpt-4o-mini",
	}, 200, 5*time.Millisecond, ""))
	req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
	resp := &infracontext.ResponseContext{StatusCode: 200}
	start := time.UnixMilli(1_000_000)

	evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(20*time.Millisecond))
	require.Len(t, evt.Attempts, 1)
	assert.Equal(t, "gpt-4o-mini", evt.Attempts[0].SentModel)

	plain := newBuilder(appcatalog.Pricing{}).Build(context.Background(), other, req, resp, start, start.Add(20*time.Millisecond))
	raw, err := json.Marshal(plain.Attempts)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "sent_model", "a pool that does not report its routing keeps its attempts as they were")
}
