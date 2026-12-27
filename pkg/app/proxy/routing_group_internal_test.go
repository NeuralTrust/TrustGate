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

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

func TestClientModelKept(t *testing.T) {
	body := []byte(`{"model":"model-west","messages":[]}`)
	noModel := []byte(`{"messages":[]}`)
	tests := []struct {
		name   string
		before []byte
		after  []byte
		want   bool
	}{
		{name: "body untouched", before: body, after: body, want: true},
		{name: "plugin reallocated an identical body", before: body, after: append([]byte(nil), body...), want: true},
		{name: "plugin reallocated an identical body without a model field", before: noModel, after: append([]byte(nil), noModel...), want: true},
		{name: "same model, rewritten body", before: body, after: []byte(`{"model":"model-west","messages":[],"x":1}`), want: true},
		{name: "model rewritten", before: body, after: []byte(`{"model":"model-cheap","messages":[]}`), want: false},
		{name: "model removed", before: body, after: []byte(`{"messages":[],"x":1}`), want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &infracontext.RequestContext{Body: tc.after}
			assert.Equal(t, tc.want, clientModelKept(req, tc.before, "model-west"))
		})
	}
}

func TestAttemptStamp_RestoresEveryPerAttemptField(t *testing.T) {
	west := &domain.Registry{ID: ids.New[ids.RegistryKind](), LLMTarget: &domain.LLMTarget{
		Provider: "openai", Pricing: &domain.Pricing{}, ModelLabels: map[string]string{"model-west": "West"},
	}}
	central := &domain.Registry{ID: ids.New[ids.RegistryKind](), LLMTarget: &domain.LLMTarget{
		Provider: "anthropic", ModelLabels: map[string]string{"model-central": "Central"},
	}}
	dto := &forwardRequestDTO{
		request:  &infracontext.RequestContext{},
		response: &infracontext.ResponseContext{},
	}
	f := &forwarder{}
	f.retarget(dto, west)
	dto.routeSource, dto.tierRouted = "pool", true
	dto.tier = routingdomain.TierChoice{Tier: 1, Tiers: 2, Reason: routingdomain.TierBySession}
	dto.request.AllowedModels, dto.request.DefaultModel = []string{"model-west"}, "model-west"
	dto.request.ResolvedModel, dto.request.SentModel, dto.request.FallbackLeg = "resolved-west", "sent-west", true
	want := *dto.request
	stamp := stampOf(dto)

	f.retarget(dto, central)
	dto.routeSource, dto.tierRouted, dto.tier = "chain", false, routingdomain.TierChoice{}
	dto.request.AllowedModels, dto.request.DefaultModel = []string{"model-central"}, "model-central"
	dto.request.UpstreamModel, dto.request.SentModel, dto.request.FallbackLeg = "model-central", "sent-central", false

	before := *dto.request
	attemptStamp{}.restore(dto)
	assert.Equal(t, before, *dto.request, "an empty stamp changes nothing")

	stamp.restore(dto)
	assert.Same(t, west, dto.backend)
	assert.Equal(t, "pool", dto.routeSource)
	assert.True(t, dto.tierRouted)
	assert.Equal(t, routingdomain.TierChoice{Tier: 1, Tiers: 2, Reason: routingdomain.TierBySession}, dto.tier)
	assert.Equal(t, west.ID.String(), dto.response.RegistryID)
	assert.Equal(t, want, *dto.request)
}

func TestRoutedBackend_GroupMember(t *testing.T) {
	tests := []struct {
		name         string
		group, route string
		want         bool
	}{
		{name: "request not group-routed, ungrouped route", want: false},
		{name: "request not group-routed, grouped route", route: "family", want: false},
		{name: "same group", group: "family", route: "family", want: true},
		{name: "other group", group: "family", route: "other", want: false},
		{name: "ungrouped route", group: "family", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rb := routedBackend{group: tc.group}
			assert.Equal(t, tc.want, rb.groupMember(routingdomain.Route{Group: tc.route}))
		})
	}
}
