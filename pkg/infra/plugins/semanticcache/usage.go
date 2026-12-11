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

	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/llmcost"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// avoidedUsd prices the call a served hit stood in for: the usage the cached
// body reports, at the rates of the route routing stamped before the cache ran.
// The model the client named is only consulted when the cached body names
// none, since on a hit no upstream ever validates it and each unknown name
// would cost a catalog lookup.
func (p *Plugin) avoidedUsd(ctx context.Context, req *infracontext.RequestContext, body []byte) *float64 {
	usage, model := p.cachedUsage(req, body)
	if usage == nil {
		return nil
	}
	models := []string{model, req.ResolvedModel, req.DefaultModel}
	if model == "" {
		models = []string{req.ResolvedModel, req.RequestedModel, req.DefaultModel}
	}
	rates, found := llmcost.Resolve(ctx, p.pricing, nil, llmcost.RatesFromDomain(req.RegistryPricing), req.Provider, models...)
	if !found {
		return nil
	}
	promptUsd, completionUsd := rates.CostUSD(usage)
	avoided := promptUsd + completionUsd
	return &avoided
}

// cachedUsage reads the usage and model a cached response reports. The body is
// stored as the client received it, so the client's format is tried before the
// provider's.
func (p *Plugin) cachedUsage(req *infracontext.RequestContext, body []byte) (*adapter.CanonicalUsage, string) {
	if p.registry == nil || req == nil || len(body) == 0 {
		return nil, ""
	}
	formats := []adapter.Format{adapter.ClientFormat(req.SourceFormat)}
	if req.Provider != "" && adapter.Format(req.Provider) != formats[0] {
		formats = append(formats, adapter.Format(req.Provider))
	}
	for _, format := range formats {
		resp, err := p.registry.DecodeResponseFor(body, format)
		if err != nil || resp == nil || resp.Usage == nil {
			continue
		}
		if resp.Usage.InputTokens == 0 && resp.Usage.OutputTokens == 0 {
			continue
		}
		return resp.Usage, resp.Model
	}
	return nil, ""
}
