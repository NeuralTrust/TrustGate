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
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/embedding"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlugin_StoresUnderThePartitionTheLookupUsed(t *testing.T) {
	store := &fakeStore{}
	creator := &fakeCreator{emb: &embedding.Embedding{Value: []float64{0.1, 0.2}}}
	p := New(store, locatorWith(creator), adapter.NewRegistry())

	req := &infracontext.RequestContext{Provider: "openai", RegistryID: "b1", Body: openAIBody()}
	_, err := p.Execute(context.Background(), newInput(policy.StagePreRequest, req, &infracontext.ResponseContext{Metadata: map[string]any{}}))
	require.NoError(t, err)

	// Routing moved the call to another registry and provider after pre_request.
	req.RegistryID, req.Provider = "b2", "anthropic"
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"answer":"hi"}`)}
	_, err = p.Execute(context.Background(), newInput(policy.StagePostResponse, req, resp))
	require.NoError(t, err)

	require.Len(t, store.stored, 1)
	assert.Equal(t, "b1|c:c-1", store.stored[0].RuleID)
}

func TestPlugin_FallbackAnswerIsNotStoredUnderTheRoutedRegistry(t *testing.T) {
	store := &fakeStore{}
	creator := &fakeCreator{emb: &embedding.Embedding{Value: []float64{0.1, 0.2}}}
	p := New(store, locatorWith(creator), adapter.NewRegistry())

	req := &infracontext.RequestContext{Provider: "openai", RegistryID: "b1", Body: openAIBody()}
	_, err := p.Execute(context.Background(), newInput(policy.StagePreRequest, req, &infracontext.ResponseContext{Metadata: map[string]any{}}))
	require.NoError(t, err)

	req.RegistryID, req.FallbackLeg = "fallback", true
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"answer":"hi"}`)}
	_, err = p.Execute(context.Background(), newInput(policy.StagePostResponse, req, resp))
	require.NoError(t, err)

	require.Len(t, store.stored, 1)
	assert.Equal(t, "fallback|c:c-1", store.stored[0].RuleID,
		"an answer from the consumer's fallback never serves lookups on the routed registry")
}

func TestPlugin_AnswerAfterAFallbackLookupIsStoredUnderItsOwnRegistry(t *testing.T) {
	store := &fakeStore{}
	creator := &fakeCreator{emb: &embedding.Embedding{Value: []float64{0.1, 0.2}}}
	p := New(store, locatorWith(creator), adapter.NewRegistry())

	req := &infracontext.RequestContext{Provider: "anthropic", RegistryID: "fallback", FallbackLeg: true, Body: openAIBody()}
	_, err := p.Execute(context.Background(), newInput(policy.StagePreRequest, req, &infracontext.ResponseContext{Metadata: map[string]any{}}))
	require.NoError(t, err)

	req.RegistryID, req.Provider, req.FallbackLeg = "b1", "openai", false
	resp := &infracontext.ResponseContext{StatusCode: 200, Body: []byte(`{"answer":"hi"}`)}
	_, err = p.Execute(context.Background(), newInput(policy.StagePostResponse, req, resp))
	require.NoError(t, err)

	require.Len(t, store.stored, 1)
	assert.Equal(t, "b1|c:c-1", store.stored[0].RuleID,
		"a lookup on the consumer's fallback never pins where a pool route's answer is stored")
}
