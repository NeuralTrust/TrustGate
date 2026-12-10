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

package proxy

import (
	"testing"

	"github.com/stretchr/testify/assert"

	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func lowestLatencyPool(expose bool) *consumerdomain.LBConfig {
	settings := consumerdomain.DefaultLBLatency()
	settings.ExposeRouteHeader = expose
	return &consumerdomain.LBConfig{Enabled: true, Algorithm: algorithm.LowestLatency, Latency: &settings}
}

func servedBy(reason routingdomain.SelectionReason) *forwardRequestDTO {
	return &forwardRequestDTO{request: &infracontext.RequestContext{}, selection: routingdomain.Selection{Reason: reason}}
}

func TestStampRouteHeaders(t *testing.T) {
	upstream := func() map[string][]string {
		return map[string][]string{"Content-Type": {"application/json"}, "X-Selected-Provider": {"openai"}, "X-Selected-Model": {"gpt-4o"}}
	}
	cases := []struct {
		name   string
		pool   *consumerdomain.LBConfig
		dto    *forwardRequestDTO
		result *ForwardResult
		want   map[string][]string
	}{
		{
			name: "a gateway-made answer gets no reason", pool: lowestLatencyPool(true), dto: servedBy(routingdomain.SelectionFastest),
			result: &ForwardResult{Headers: upstream(), ErrorCode: errcode.Code("plugin_blocked")},
			want:   upstream(),
		},
		{
			name: "a stream blocked at its head gets no reason", pool: lowestLatencyPool(true), dto: servedBy(routingdomain.SelectionFastest),
			result: &ForwardResult{Headers: upstream(), headBlocked: true},
			want:   upstream(),
		},
		{
			name: "an earlier spelling of the reason is replaced", pool: lowestLatencyPool(true), dto: servedBy(routingdomain.SelectionFastest),
			result: &ForwardResult{Headers: map[string][]string{"x-selected-reason": {"stale"}}},
			want:   map[string][]string{"X-Selected-Reason": {"fastest"}},
		},
		{
			name: "an answer with no headers gets the reason", pool: lowestLatencyPool(true), dto: servedBy(routingdomain.SelectionWarmup),
			result: &ForwardResult{},
			want:   map[string][]string{"X-Selected-Reason": {"warmup"}},
		},
		{
			name: "switched off removes every spelling", pool: lowestLatencyPool(false), dto: servedBy(routingdomain.SelectionFastest),
			result: &ForwardResult{Headers: map[string][]string{"x-selected-provider": {"openai"}, "X-SELECTED-MODEL": {"gpt-4o"}, "x-selected-reason": {"fastest"}, "Content-Type": {"application/json"}}},
			want:   map[string][]string{"Content-Type": {"application/json"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stampRouteHeaders(tc.result, tc.pool, tc.dto)
			assert.Equal(t, tc.want, tc.result.Headers)
		})
	}
}

func TestStampRouteHeadersNeverEditsTheAnswersMap(t *testing.T) {
	original := map[string][]string{"X-Selected-Provider": {"openai"}}
	result := &ForwardResult{Headers: original}
	stampRouteHeaders(result, lowestLatencyPool(true), servedBy(routingdomain.SelectionFastest))
	assert.Equal(t, map[string][]string{"X-Selected-Provider": {"openai"}}, original, "the map the answer came with is copied, not edited")

	original = map[string][]string{"X-Selected-Provider": {"openai"}}
	result = &ForwardResult{Headers: original}
	stampRouteHeaders(result, lowestLatencyPool(false), servedBy(routingdomain.SelectionFastest))
	assert.Equal(t, map[string][]string{"X-Selected-Provider": {"openai"}}, original)
	assert.Empty(t, result.Headers)
}

func TestWithoutHeadersKeepsAMapWithNothingToRemove(t *testing.T) {
	headers := map[string][]string{"Content-Type": {"application/json"}}
	got := withoutHeaders(headers, headerSelectedProvider, headerSelectedModel, headerSelectedReason)
	headers["X-Probe"] = []string{"same map"}
	assert.Equal(t, []string{"same map"}, got["X-Probe"], "with nothing to remove the answer's map is returned as is")
}

func TestWithoutHeadersMatchesNamesInAnyCase(t *testing.T) {
	got := withoutHeaders(map[string][]string{"X-Selected-Model": {"gpt-4o"}, "Date": {"now"}}, "x-selected-model")
	assert.Equal(t, map[string][]string{"Date": {"now"}}, got)
}

func TestMarkServed(t *testing.T) {
	cases := []struct {
		name   string
		pool   *consumerdomain.LBConfig
		result *ForwardResult
		want   bool
	}{
		{name: "an upstream answer on a lowest-latency pool", pool: lowestLatencyPool(true), result: &ForwardResult{StatusCode: 200}, want: true},
		{name: "switched-off headers do not hide it from analytics", pool: lowestLatencyPool(false), result: &ForwardResult{StatusCode: 502}, want: true},
		{name: "an answer the gateway made itself", pool: lowestLatencyPool(true), result: &ForwardResult{StatusCode: 403, ErrorCode: errcode.Code("plugin_blocked")}},
		{name: "a stream blocked at its head", pool: lowestLatencyPool(true), result: &ForwardResult{StatusCode: 200, headBlocked: true}},
		{name: "no answer", pool: lowestLatencyPool(true)},
		{name: "another algorithm", pool: &consumerdomain.LBConfig{Enabled: true, Algorithm: algorithm.RoundRobin}, result: &ForwardResult{StatusCode: 200}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			span := &trace.Span{Type: trace.SpanLLM, LLM: &trace.LLMAttrs{}}
			markServed(tc.result, tc.pool, &forwardRequestDTO{span: span})
			attrs, _ := span.LLMAttrsCopy()
			assert.Equal(t, tc.want, attrs.Served)
		})
	}
	assert.NotPanics(t, func() { markServed(&ForwardResult{}, lowestLatencyPool(true), &forwardRequestDTO{}) }, "a request without a trace has no span to mark")
}

func BenchmarkStampRouteHeaders(b *testing.B) {
	headers := map[string][]string{
		"Content-Type": {"application/json"}, "Date": {"Wed, 10 Dec 2026 09:00:00 GMT"},
		"Openai-Organization": {"org"}, "Openai-Processing-Ms": {"412"}, "Openai-Version": {"2020-10-01"},
		"X-Request-Id": {"req_1"}, "X-Ratelimit-Limit-Requests": {"10000"}, "X-Ratelimit-Remaining-Requests": {"9999"},
		"X-Ratelimit-Limit-Tokens": {"2000000"}, "X-Ratelimit-Remaining-Tokens": {"1999000"},
		"X-Selected-Provider": {"openai"}, "X-Selected-Model": {"gpt-4o"},
	}
	for _, bc := range []struct {
		name   string
		expose bool
	}{{"exposed", true}, {"switched-off", false}} {
		pool := lowestLatencyPool(bc.expose)
		dto := servedBy(routingdomain.SelectionFastest)
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				stampRouteHeaders(&ForwardResult{Headers: headers}, pool, dto)
			}
		})
	}
}
