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
	"cmp"

	appsecretstore "github.com/NeuralTrust/TrustGate/pkg/app/secretstore"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/gofiber/fiber/v2"
)

// AdminIdentityKind distinguishes who is calling the admin API. Authorization
// rules differ per kind, so the decision is made once at authentication time
// instead of being re-derived from claim absence further down the stack.
type AdminIdentityKind string

const (
	// AdminIdentityHuman is a tenant-scoped console user. Its authorization is
	// the tenant that owns the gateway.
	AdminIdentityHuman AdminIdentityKind = "human"
	// AdminIdentityService is a machine-to-machine credential bound to a single
	// gateway and a fixed scope set.
	AdminIdentityService AdminIdentityKind = "service"
	// AdminIdentityPlatform is NeuralTrust itself, provisioning across tenants.
	AdminIdentityPlatform AdminIdentityKind = "platform"
)

// AdminIdentity is the authenticated caller of the admin API.
type AdminIdentity struct {
	Kind      AdminIdentityKind
	TenantID  string
	GatewayID string
	Subject   string
	Email     string
	Scopes    []string
	// Groups are the directory groups a user token carries; never set for other callers.
	Groups []string
	// UserScoped marks a user token that carries its own scope grants (the
	// ES256 token). Its scopes are enforced; console users are not scoped.
	UserScoped bool
	// ServiceToken identifies an ES256 service independently of its tenant or platform authority.
	ServiceToken bool
	// Issuer is the token's iss claim. It attributes the call to the service
	// that minted the token and is never used for authorization.
	Issuer string
}

// IsService reports whether the caller is a machine-to-machine credential.
func (i AdminIdentity) IsService() bool {
	return i.Kind == AdminIdentityService
}

// IsMachine reports whether the caller is a service credential of either kind.
func (i AdminIdentity) IsMachine() bool {
	return i.IsService() || i.ServiceToken
}

// IsRestrictedMachine reports whether the caller is a service credential other
// than a tenant service token.
func (i AdminIdentity) IsRestrictedMachine() bool {
	return i.IsMachine() && !i.IsTenantServiceToken()
}

func (i AdminIdentity) auditKind() string {
	if !i.ServiceToken {
		return string(i.Kind)
	}
	if i.Kind == AdminIdentityPlatform {
		return "platform_service"
	}
	return "tenant_service"
}

// HasScope reports whether the identity carries the given scope. Non-service
// identities are user-driven and already authorized by the console, so they are
// not scope-restricted here; scoped user tokens are checked with AllowsScope.
func (i AdminIdentity) HasScope(scope string) bool {
	if !i.IsService() {
		return true
	}
	for _, granted := range i.Scopes {
		if granted == scope {
			return true
		}
	}
	return false
}

// AllowsScope reports whether a scoped user token grants the scope, where admin
// implies write and write implies read.
func (i AdminIdentity) AllowsScope(scope string) bool {
	return i.UserScoped && grantsScope(i.Scopes, scope)
}

// IsUserToken reports whether the caller is a person signed in with a user token.
func (i AdminIdentity) IsUserToken() bool {
	return i.UserScoped && !i.ServiceToken
}

// IsTenantServiceToken reports whether the caller is a tenant ES256 service token, which carries user scopes.
func (i AdminIdentity) IsTenantServiceToken() bool {
	return i.UserScoped && i.ServiceToken
}

// HoldsStoreSelf reports whether a user token holds store:self.
func (i AdminIdentity) HoldsStoreSelf() bool {
	return i.IsUserToken() && i.AllowsScope(ScopeStoreSelf)
}

// StoreAdminIdentity publishes the identity for downstream middleware and
// handlers. The legacy tenant/user locals stay populated so existing handlers
// keep working unchanged.
func StoreAdminIdentity(c *fiber.Ctx, identity AdminIdentity) {
	c.Locals(string(infracontext.AdminIdentityContextKey), identity)
	if identity.TenantID != "" {
		c.Locals(string(infracontext.TenantIDContextKey), identity.TenantID)
	}
	if identity.Subject != "" {
		c.Locals(string(infracontext.UserIDContextKey), identity.Subject)
	}
	if identity.Email != "" {
		c.Locals(string(infracontext.UserEmailContextKey), identity.Email)
	}
	c.SetUserContext(appsecretstore.WithCaller(c.UserContext(), SecretRefCaller(c, identity)))
}

// SecretRefCaller is what the secret reference validator knows about the
// caller of a write: whether it may reference a store (service credentials
// need secret_stores:read), the allow_unverified_secret_refs opt-in, and who
// it is for the audit. Every entity write reads it from the request context.
func SecretRefCaller(c *fiber.Ctx, identity AdminIdentity) appsecretstore.Caller {
	mayReference := identity.HasScope(ScopeSecretStoresRead)
	if identity.UserScoped {
		// Secret stores are configured under the gateways family.
		mayReference = identity.AllowsScope(ScopeFamilyGateways + scopeReadSuffix)
	}
	return appsecretstore.Caller{
		MayReference:    mayReference,
		AllowUnverified: c.QueryBool("allow_unverified_secret_refs"),
		Actor:           cmp.Or(identity.Email, identity.Subject),
	}
}

// AdminIdentityFromContext returns the identity stamped by the admin auth
// middleware. The zero value with an empty kind means the route was reached
// without admin authentication.
func AdminIdentityFromContext(c *fiber.Ctx) AdminIdentity {
	if identity, ok := c.Locals(string(infracontext.AdminIdentityContextKey)).(AdminIdentity); ok {
		return identity
	}
	return AdminIdentity{}
}
