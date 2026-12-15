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

package tokenratelimit

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/llmcost"
)

func TestResolveRates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	custom := map[string]llmcost.CustomPrice{"client-model": {Input: 1, Output: 1}}
	overlay := &llmcost.RegistryRates{Overrides: map[string]llmcost.CustomPrice{"member-model": {Input: 9, Output: 9}}}

	rates, ok, memberUnpriced := resolveRates(ctx, nil, custom, overlay, "openai", &infracontext.RequestContext{}, "client-model")
	require.True(t, ok)
	assert.False(t, memberUnpriced)
	assert.InDelta(t, 1.0, rates.Input, 1e-9, "a call sent with the client's model is priced on it")

	member := &infracontext.RequestContext{UpstreamModel: "member-model"}
	rates, ok, memberUnpriced = resolveRates(ctx, nil, custom, overlay, "openai", member, "client-model")
	require.True(t, ok)
	assert.False(t, memberUnpriced)
	assert.InDelta(t, 9.0, rates.Input, 1e-9,
		"the member's registry override wins over a custom price on the client's model")

	unpriced := &infracontext.RequestContext{UpstreamModel: "unknown-member"}
	rates, ok, memberUnpriced = resolveRates(ctx, nil, custom, overlay, "openai", unpriced, "client-model")
	require.True(t, ok)
	assert.InDelta(t, 1.0, rates.Input, 1e-9, "an unpriced member falls back to the client's names")
	assert.True(t, memberUnpriced, "the fallback is reported so the charge can be flagged")
}
