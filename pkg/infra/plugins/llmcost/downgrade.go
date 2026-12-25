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

package llmcost

import (
	"context"
	"strings"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/modelmatch"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

// DowngradeHeader flags a response whose model was downgraded, carrying the
// "original→target" transition as its value.
const DowngradeHeader = "X-NeuralTrust-Model-Downgraded"

const downgradeArrow = "→"

// ModelCatalog reports whether a provider's model catalog lists a model.
type ModelCatalog interface {
	Lists(ctx context.Context, providerCode, model string) appcatalog.Verdict
}

// LiveDeployments reports whether a registry's live listing names a deployment.
// known is false when the listing cannot be read.
type LiveDeployments interface {
	DeploymentListed(ctx context.Context, gatewayID, registryID, providerCode, deployment string) (listed, known bool)
}

// ResolveDowngrade validates a downgrade target against the request provider and
// the allowed models, returning the bare target model when it is usable.
func ResolveDowngrade(provider, target string, allowed []string) (string, bool) {
	intent, err := routingdomain.ParseModelRef(target)
	if err != nil {
		return "", false
	}
	if intent.PoolAlias != "" || intent.Model == "" || modelmatch.IsPattern(intent.Model) {
		return "", false
	}
	if intent.Provider != "" && !strings.EqualFold(intent.Provider, provider) {
		return "", false
	}
	if len(allowed) > 0 && !modelAllowed(intent.Model, allowed) {
		return "", false
	}
	return intent.Model, true
}

func modelAllowed(model string, allowed []string) bool {
	_, ok := modelmatch.MatchAny(model, allowed)
	return ok
}

// ApplyDowngrade rewrites the request body to target when the downgrade is
// valid, returning the new model, the rewritten body, and the downgrade header.
// Only a chat call is downgraded: the vectors, rankings, images or audio of
// another model are no stand-in for the ones the client asked for. The request
// stays on the provider routing chose, so a target that provider's catalog
// does not list is refused rather than sent where it cannot be served; a nil
// catalog, or one that cannot tell, does not refuse. Azure names deployments,
// so a live listing that does not contain the target verbatim is refused the
// same way; a listing that cannot be read does not refuse. A refused downgrade
// reports false, and the caller answers as if the policy rejected.
func ApplyDowngrade(
	ctx context.Context,
	catalog ModelCatalog,
	live LiveDeployments,
	req *infracontext.RequestContext,
	orig, target string,
) (string, []byte, map[string][]string, bool) {
	if req == nil || req.IsBedrockNative() {
		// The model of a native Bedrock call is in its path, which a rewritten body
		// cannot change: forwarding the original would charge the downgraded price
		// for the expensive model. The caller refuses instead.
		return "", nil, nil, false
	}
	if !adapter.IsChatRequest(req.ProxyCapability, adapter.Format(req.SourceFormat)) {
		return "", nil, nil, false
	}
	newModel, ok := ResolveDowngrade(req.Provider, target, req.AllowedModels)
	if !ok {
		return "", nil, nil, false
	}
	if catalog != nil && catalog.Lists(ctx, req.Provider, newModel) == appcatalog.VerdictAbsent {
		return "", nil, nil, false
	}
	if azureDeploymentAbsent(ctx, live, req, newModel) {
		return "", nil, nil, false
	}
	body := adapter.OverrideModel(req.Body, newModel)
	headers := map[string][]string{
		DowngradeHeader: {orig + downgradeArrow + newModel},
	}
	return newModel, body, headers, true
}

func azureDeploymentAbsent(ctx context.Context, live LiveDeployments, req *infracontext.RequestContext, model string) bool {
	if live == nil || req == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.Provider), "azure") {
		return false
	}
	listed, known := live.DeploymentListed(ctx, req.GatewayID, req.RegistryID, req.Provider, model)
	return known && !listed
}
