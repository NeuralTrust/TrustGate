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

package semanticcache

import (
	"context"
	"encoding/json"
	"testing"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	"github.com/NeuralTrust/TrustGate/pkg/domain/embedding"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/semantic"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const cachedChatCompletion = `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":200,"total_tokens":1200}}`

const cachedWithoutModel = `{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":200,"total_tokens":1200}}`

const (
	miniInput  = 0.00000015
	miniOutput = 0.0000006
	fullInput  = 0.0000025
	fullOutput = 0.00001
)

type catalogPricing map[string]appcatalog.Pricing

func (c catalogPricing) Resolve(_ context.Context, provider, slug string) appcatalog.Pricing {
	return c[provider+":"+slug]
}

func (catalogPricing) InvalidateCache() {}

func catalog() catalogPricing {
	return catalogPricing{
		"openai:gpt-4o-mini": {Found: true, InputPrice: miniInput, OutputPrice: miniOutput},
		"openai:gpt-4o":      {Found: true, InputPrice: fullInput, OutputPrice: fullOutput},
	}
}

func routedRequest() *infracontext.RequestContext {
	return &infracontext.RequestContext{Provider: "openai", RegistryID: "b1", RequestedModel: "auto", DefaultModel: "gpt-4o-mini", Body: openAIBody()}
}

func TestAvoidedUsdPricesTheCachedUsageAtTheRoute(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		body   string
		mutate func(*infracontext.RequestContext)
		want   float64
	}{
		{name: "model the cached body names", body: cachedChatCompletion, want: 1000*miniInput + 200*miniOutput},
		{
			name: "route default when the body names none", body: cachedWithoutModel,
			want: 1000*miniInput + 200*miniOutput,
		},
		{
			name: "model the client named before the route default", body: cachedWithoutModel,
			mutate: func(r *infracontext.RequestContext) { r.RequestedModel = "gpt-4o" },
			want:   1000*fullInput + 200*fullOutput,
		},
		{
			name: "registry discount", body: cachedChatCompletion,
			mutate: func(r *infracontext.RequestContext) { r.RegistryPricing = &domain.Pricing{Discount: 0.5} },
			want:   (1000*miniInput + 200*miniOutput) * 0.5,
		},
		{
			name: "registry override", body: cachedChatCompletion,
			mutate: func(r *infracontext.RequestContext) {
				r.RegistryPricing = &domain.Pricing{Overrides: map[string]domain.PriceOverride{"gpt-4o-mini": {Input: 0.000001, Output: 0.000002}}}
			},
			want: 1000*0.000001 + 200*0.000002,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := New(&fakeStore{}, nil, adapter.NewRegistry(), WithPricing(catalog()))
			req := routedRequest()
			if tc.mutate != nil {
				tc.mutate(req)
			}

			got := p.avoidedUsd(context.Background(), req, []byte(tc.body))

			require.NotNil(t, got)
			assert.InDelta(t, tc.want, *got, 1e-12)
		})
	}
}

func TestAvoidedUsdIsNilWhenTheHitCannotBePriced(t *testing.T) {
	t.Parallel()
	priced := New(&fakeStore{}, nil, adapter.NewRegistry(), WithPricing(catalog()))
	tests := []struct {
		name   string
		plugin *Plugin
		body   string
		mutate func(*infracontext.RequestContext)
	}{
		{name: "stream", plugin: priced, body: "data: {\"id\":\"x\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n"},
		{name: "no usage", plugin: priced, body: `{"id":"x","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"hi"}}]}`},
		{name: "not json", plugin: priced, body: `not json`},
		{name: "empty", plugin: priced, body: ``},
		{name: "unpriced model", plugin: priced, body: `{"model":"mystery","usage":{"prompt_tokens":10,"completion_tokens":2}}`, mutate: func(r *infracontext.RequestContext) { r.DefaultModel = "" }},
		{
			name: "client-named model is ignored when the body names one", plugin: priced,
			body:   `{"model":"mystery","usage":{"prompt_tokens":10,"completion_tokens":2}}`,
			mutate: func(r *infracontext.RequestContext) { r.DefaultModel = ""; r.RequestedModel = "gpt-4o" },
		},
		{name: "no route stamped", plugin: priced, body: cachedChatCompletion, mutate: func(r *infracontext.RequestContext) { r.Provider = "" }},
		{name: "no pricing wired", plugin: New(&fakeStore{}, nil, adapter.NewRegistry()), body: cachedChatCompletion},
		{name: "no adapters", plugin: New(&fakeStore{}, nil, nil, WithPricing(catalog())), body: cachedChatCompletion},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := routedRequest()
			if tc.mutate != nil {
				tc.mutate(req)
			}

			assert.Nil(t, tc.plugin.avoidedUsd(context.Background(), req, []byte(tc.body)))
		})
	}
}

func recordingInput(t *testing.T) (*trace.Span, *infracontext.ResponseContext, func() SemanticCacheData) {
	t.Helper()
	span := trace.New("", trace.Metadata{}).StartSpan(trace.SpanPlugin, PluginName)
	resp := &infracontext.ResponseContext{}
	read := func() SemanticCacheData {
		raw, err := json.Marshal(span.PluginAttrsCopy().Extras)
		require.NoError(t, err)
		var data SemanticCacheData
		require.NoError(t, json.Unmarshal(raw, &data))
		return data
	}
	return span, resp, read
}

func TestServedHitRecordsTheAvoidedCost(t *testing.T) {
	t.Parallel()
	store := &fakeStore{candidates: []semantic.Candidate{{Response: cachedChatCompletion, Similarity: 0.95}}}
	creator := &fakeCreator{emb: &embedding.Embedding{Value: []float64{0.1, 0.2}}}
	p := New(store, locatorWith(creator), adapter.NewRegistry(), WithPricing(catalog()))
	req := routedRequest()
	span, resp, read := recordingInput(t)
	in := newInput(policy.StagePreRequest, req, resp)
	in.Mode = policy.ModeEnforce
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	require.NoError(t, err)
	require.True(t, res.StopUpstream)

	data := read()
	assert.True(t, data.Served)
	assert.Equal(t, string(policy.ModeEnforce), data.PolicyMode)
	require.NotNil(t, data.AvoidedUsd)
	assert.InDelta(t, 1000*miniInput+200*miniOutput, *data.AvoidedUsd, 1e-12)
}

func TestObservedHitIsNotServed(t *testing.T) {
	t.Parallel()
	store := &fakeStore{candidates: []semantic.Candidate{{Response: cachedChatCompletion, Similarity: 0.95}}}
	creator := &fakeCreator{emb: &embedding.Embedding{Value: []float64{0.1, 0.2}}}
	p := New(store, locatorWith(creator), adapter.NewRegistry(), WithPricing(catalog()))
	req := routedRequest()
	span, resp, read := recordingInput(t)
	in := newInput(policy.StagePreRequest, req, resp)
	in.Mode = policy.ModeObserve
	in.Event = metrics.NewEventContext(span)

	res, err := p.Execute(context.Background(), in)
	require.NoError(t, err)
	require.False(t, res.StopUpstream)

	data := read()
	assert.True(t, data.CacheHit)
	assert.False(t, data.Served)
	assert.Nil(t, data.AvoidedUsd)
	assert.Equal(t, string(policy.ModeObserve), data.PolicyMode)
}

func TestMissRecordsThePolicyMode(t *testing.T) {
	t.Parallel()
	creator := &fakeCreator{emb: &embedding.Embedding{Value: []float64{0.1, 0.2}}}
	p := New(&fakeStore{}, locatorWith(creator), adapter.NewRegistry())
	req := &infracontext.RequestContext{Provider: "openai", RegistryID: "b1", Body: openAIBody()}
	span, resp, read := recordingInput(t)
	in := newInput(policy.StagePreRequest, req, resp)
	in.Mode = policy.ModeEnforce
	in.Event = metrics.NewEventContext(span)

	_, err := p.Execute(context.Background(), in)
	require.NoError(t, err)

	data := read()
	assert.False(t, data.CacheHit)
	assert.False(t, data.Served)
	assert.Equal(t, string(policy.ModeEnforce), data.PolicyMode)
}
