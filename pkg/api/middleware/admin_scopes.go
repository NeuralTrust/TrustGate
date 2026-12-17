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

package middleware

import (
	"strings"

	"github.com/gofiber/fiber/v2"
)

// AdminResource names a gateway-scoped collection for scope checks. Routes
// declare their resource when they are mounted rather than having it parsed out
// of the request path, so a new route cannot silently inherit a weaker scope.
type AdminResource string

const (
	ResourceGateways   AdminResource = "gateways"
	ResourceRegistries AdminResource = "registries"
	ResourcePolicies   AdminResource = "policies"
	ResourceConsumers  AdminResource = "consumers"
	ResourceAuths      AdminResource = "auths"
	// ResourceSecretStores is read-only: listing stores, their usages and
	// testing a secret all need secret_stores:read, and so does writing a
	// secret reference on any entity.
	ResourceSecretStores AdminResource = "secret_stores"
)

// ScopeSecretStoresRead is what a service credential needs to read secret
// stores and to write or retarget a secret reference.
const ScopeSecretStoresRead = string(ResourceSecretStores) + scopeReadSuffix

const (
	scopeReadSuffix  = ":read"
	scopeWriteSuffix = ":write"
)

// RequiredScope maps a resource and HTTP method to the scope a service
// credential must carry. Everything that is not a safe read is treated as a
// write, so a new mutating route defaults to the stricter scope. Secret
// stores are the exception: their one POST, testing a secret, reads.
func RequiredScope(resource AdminResource, method string) string {
	if resource == ResourceSecretStores {
		return ScopeSecretStoresRead
	}
	switch method {
	case fiber.MethodGet, fiber.MethodHead, fiber.MethodOptions:
		return string(resource) + scopeReadSuffix
	default:
		return string(resource) + scopeWriteSuffix
	}
}

// Scope families of the user-token catalog.
const (
	ScopeFamilyGateways = "gateways"
	ScopeFamilyLLMStore = "llm-store"
	ScopeFamilyMCP      = "mcp"
)

// ScopeMCPRead is the read scope of the MCP family.
const ScopeMCPRead = ScopeFamilyMCP + ":read"

// ScopeStoreSelf lets a user act on their own Store state, on /store/principal/* only.
const ScopeStoreSelf = "store:self"

// userScopeFamilies maps each admin resource to the catalog family a scoped
// user token needs. Resources that configure a gateway share gateways; the
// registries are the LLM store. A resource missing here is denied.
var userScopeFamilies = map[AdminResource]string{
	ResourceGateways:     ScopeFamilyGateways,
	ResourceConsumers:    ScopeFamilyGateways,
	ResourceAuths:        ScopeFamilyGateways,
	ResourcePolicies:     ScopeFamilyGateways,
	ResourceSecretStores: ScopeFamilyGateways,
	ResourceRegistries:   ScopeFamilyLLMStore,
}

// userScope is the scope a scoped user token needs on family for the method.
func userScope(family, method string) string {
	switch method {
	case fiber.MethodGet, fiber.MethodHead:
		return family + scopeReadSuffix
	default:
		return family + scopeWriteSuffix
	}
}

// grantsScope reports whether granted covers want: write implies read and
// admin implies both. It compares family and level without building strings.
func grantsScope(granted []string, want string) bool {
	family, level, ok := strings.Cut(want, ":")
	need := scopeRank(level)
	for _, g := range granted {
		if g == want {
			return true
		}
		if !ok || need == 0 {
			continue
		}
		if gf, gl, found := strings.Cut(g, ":"); found && gf == family && scopeRank(gl) >= need {
			return true
		}
	}
	return false
}

// scopeRank orders the catalog levels; 0 is a level the catalog does not know.
func scopeRank(level string) int {
	switch level {
	case "read":
		return 1
	case "write":
		return 2
	case "admin":
		return 3
	default:
		return 0
	}
}
