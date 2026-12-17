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

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

func TestBuilder_AResponseCutMidStreamIsBlocked(t *testing.T) {
	streamed := func(decision string) *trace.PluginAttrs {
		return &trace.PluginAttrs{Stage: "pre_response", Decision: decision, Streamed: true}
	}
	tests := []struct {
		name        string
		policies    []*trace.PluginAttrs
		code        int
		wantOutcome string
		wantFlagged bool
	}{
		{name: "no policies", code: 200, wantOutcome: "success"},
		{name: "a clean stream", policies: []*trace.PluginAttrs{streamed("allowed")}, code: 200, wantOutcome: "success"},
		{name: "a policy cut it", policies: []*trace.PluginAttrs{streamed("block")}, code: 200, wantOutcome: "blocked", wantFlagged: true},
		{name: "one policy monitored and another cut", policies: []*trace.PluginAttrs{streamed("reported"), streamed("block")},
			code: 200, wantOutcome: "blocked", wantFlagged: true},
		{name: "a finding that cut nothing", policies: []*trace.PluginAttrs{streamed("reported")}, code: 200, wantOutcome: "success", wantFlagged: true},
		{name: "a mask", policies: []*trace.PluginAttrs{streamed("transformed")}, code: 200, wantOutcome: "success"},
		{name: "cut because it could not be inspected", policies: []*trace.PluginAttrs{streamed("failed_closed")}, code: 200, wantOutcome: "success"},
		{name: "cut because a rewrite could not be applied", policies: []*trace.PluginAttrs{streamed("rewrite_unapplied")}, code: 200, wantOutcome: "success"},
		{name: "released uninspected", policies: []*trace.PluginAttrs{streamed("failed_open")}, code: 200, wantOutcome: "success"},
		{name: "a block recorded after delivery", policies: []*trace.PluginAttrs{{Stage: "post_response", Decision: "block"}},
			code: 200, wantOutcome: "success", wantFlagged: true},
		{name: "a head refusal keeps the provider outcome beside its own code", policies: []*trace.PluginAttrs{streamed("block")},
			code: 403, wantOutcome: "success", wantFlagged: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := trace.New("trace-cut", trace.Metadata{GatewayID: "gw-1"})
			for _, attrs := range tt.policies {
				_ = rt.AddSpan(pluginSpan("trustguard", attrs, 200, time.Millisecond, ""))
			}
			_ = rt.AddSpan(llmSpan("openai", &trace.LLMAttrs{
				Provider: "openai", Model: "gpt-4o", Attempt: 1, Outcome: "success", Served: true,
			}, 200, 10*time.Millisecond, ""))
			req := &infracontext.RequestContext{GatewayID: "gw-1", Method: "POST", Path: "/v1/chat/completions"}
			resp := &infracontext.ResponseContext{StatusCode: tt.code, Streaming: true}

			start := time.UnixMilli(1_000_000)
			evt := newBuilder(appcatalog.Pricing{}).Build(context.Background(), rt, req, resp, start, start.Add(20*time.Millisecond))

			assert.Equal(t, tt.wantOutcome, evt.Status.Outcome)
			assert.Equal(t, tt.code, evt.Status.Code)
			assert.Equal(t, tt.wantFlagged, evt.IsFlagged)
			assert.Equal(t, "success", evt.Attempts[0].Outcome, "the provider attempt did answer")
		})
	}
}
