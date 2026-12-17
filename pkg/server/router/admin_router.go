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

package router

import (
	apihandler "github.com/NeuralTrust/TrustGate/pkg/api/handler/http"
	authhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/auth"
	cataloghttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/catalog"
	configsynchttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/configsync"
	consumerhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/consumer"
	gatewayhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/gateway"
	keygrouphttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/keygroup"
	oauthclienthttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/oauthclient"
	playgroundhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/playground"
	policyhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/policy"
	registryhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/registry"
	secretstorehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/secretstore"
	storehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store"
	tenanthttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/tenant"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/gofiber/fiber/v2"
	fiberSwagger "github.com/gofiber/swagger"
)

const (
	// HealthPath is the canonical liveness probe (/healthz).
	HealthPath = "/healthz"
	// HealthPathAlias is registered for load balancers that probe /health
	// (e.g. platform ALB defaults). Same handler as HealthPath.
	HealthPathAlias = "/health"
	ReadyPath       = "/readyz"
	VersionPath     = "/__/version"
	DocsPath        = "/docs/*"
	// OpenAPIPath serves the OpenAPI 3 document. Swagger UI publishes Swagger
	// 2.0, which OpenAPI 3 consumers cannot parse.
	OpenAPIPath  = "/docs/openapi.json"
	GatewaysPath = "/v1/gateways"
	// TenantsPath carries admin operations that span every gateway of a tenant.
	TenantsPath           = "/v1/tenants"
	ProvidersCatalog      = "/v1/providers-catalog"
	ModelsCatalogPath     = "/v1/models-catalog"
	PoliciesCatalogPath   = "/v1/policies-catalog"
	MCPServersCatalogPath = "/v1/mcp-servers-catalog"
	PlaygroundTracePath   = "/v1/playground/traces/:trace_id"
	ConfigSyncConnPath    = "/v1/config-sync/connections"
)

// AdminRouterDeps groups every handler mounted by the admin plane.
// Adding a new aggregate only adds a field here, not a positional
// argument to NewAdminRouter.
type AdminRouterDeps struct {
	MiddlewareTransport *middleware.Transport
	OpsMetrics          *middleware.OpsMetricsMiddleware
	AdminAuth           *middleware.AdminAuthMiddleware
	AdminAuthz          *middleware.AdminAuthzMiddleware
	HealthHandler       *apihandler.HealthHandler
	VersionHandler      *apihandler.VersionHandler

	CreateGateway *gatewayhttp.CreateGatewayHandler
	GetGateway    *gatewayhttp.GetGatewayHandler
	ListGateway   *gatewayhttp.ListGatewayHandler
	UpdateGateway *gatewayhttp.UpdateGatewayHandler
	DeleteGateway *gatewayhttp.DeleteGatewayHandler

	RestampTenantEntitlements *tenanthttp.RestampEntitlementsHandler

	CreateRegistry         *registryhttp.CreateRegistryHandler
	GetRegistry            *registryhttp.GetRegistryHandler
	ListRegistry           *registryhttp.ListRegistryHandler
	UpdateRegistry         *registryhttp.UpdateRegistryHandler
	DeleteRegistry         *registryhttp.DeleteRegistryHandler
	TestRegistryConnection *registryhttp.TestConnectionHandler
	ValidateOpenAPI        *registryhttp.ValidateOpenAPIHandler
	PreviewAgentCard       *registryhttp.PreviewAgentCardHandler
	AgentCard              *registryhttp.AgentCardHandler
	ListRegistryTools      *registryhttp.ListRegistryToolsHandler
	// RegistrySharedAccount serves the upstream account an MCP instance holds
	// on behalf of every caller. Absent on planes without the connect service.
	RegistrySharedAccount *registryhttp.SharedAccountHandler
	// RegistryUserHeaders serves the per-user header values of an MCP
	// instance: roster, reset, bulk import and per-person links.
	RegistryUserHeaders *registryhttp.UserHeadersHandler
	// SecretStores serves the secret stores of a gateway; nil where the
	// plane has no connection store.
	SecretStores *secretstorehttp.ListHandler
	// SecretStoreTest tests a secret against the admin's own stores; nil
	// where SecretStores is.
	SecretStoreTest *secretstorehttp.TestHandler

	CreatePolicy         *policyhttp.CreatePolicyHandler
	GetPolicy            *policyhttp.GetPolicyHandler
	ListPolicy           *policyhttp.ListPolicyHandler
	UpdatePolicy         *policyhttp.UpdatePolicyHandler
	DeletePolicy         *policyhttp.DeletePolicyHandler
	GlobalPolicy         *policyhttp.GlobalPolicyHandler
	MCPWidePolicy        *policyhttp.MCPWidePolicyHandler
	DuplicatePolicy      *policyhttp.DuplicatePolicyHandler
	TestPolicyConnection *policyhttp.TestConnectionHandler

	CreateConsumer          *consumerhttp.CreateConsumerHandler
	GetConsumer             *consumerhttp.GetConsumerHandler
	ListConsumer            *consumerhttp.ListConsumerHandler
	UpdateConsumer          *consumerhttp.UpdateConsumerHandler
	UpdateConsumerLabelSets *consumerhttp.UpdateConsumerLabelSetsHandler
	DeleteConsumer          *consumerhttp.DeleteConsumerHandler
	ConsumerAssociation     *consumerhttp.AssociationHandler
	CreateAuth              *authhttp.CreateAuthHandler
	GetAuth                 *authhttp.GetAuthHandler
	ListAuth                *authhttp.ListAuthHandler
	UpdateAuth              *authhttp.UpdateAuthHandler
	RotateAuth              *authhttp.RotateAuthHandler
	UpdateAuthBudget        *authhttp.UpdateAuthBudgetHandler
	UpdateAuthOwnerGroups   *authhttp.UpdateAuthOwnerGroupsHandler
	UpdateSubjectGroups     *authhttp.UpdateSubjectGroupsHandler
	DeleteSubjectSessions   *authhttp.DeleteSubjectSessionsHandler
	DeleteAuth              *authhttp.DeleteAuthHandler

	ListProvidersCatalog  *cataloghttp.ListProvidersHandler
	ListModelsCatalog     *cataloghttp.ListModelsHandler
	ListPoliciesCatalog   *cataloghttp.ListPolicyCatalogHandler
	ListMCPServersCatalog *cataloghttp.ListMCPServersHandler

	GetTrace *playgroundhttp.GetTraceHandler

	ListConfigSyncConnections *configsynchttp.ListConnectionsHandler
	RevokeConfigSyncTokens    *configsynchttp.RevokeTokensHandler

	// StoreRequests serves the MCP Store install-approval queue. Present only on
	// the full plane; nil-guarded when absent.
	StoreRequests *storehttp.RequestsHandler
	// StoreGrants serves the MCP Store access grants (the Access page's grant
	// read/write). Present only on the full plane.
	StoreGrants *storehttp.GrantsHandler
	// StorePolicies serves the per-principal Store access levels (Access page
	// All / Selected / None). Present only on the full plane.
	StorePolicies *storehttp.PoliciesHandler
	// StoreEveryone serves the Store access every group passes on (Access page
	// Everyone). Present only on the full plane.
	StoreEveryone *storehttp.EveryoneHandler
	// StoreAgentAccess serves which A2A agents each principal may call from
	// the Employee portal (Access page Agents). Present only on the full plane.
	StoreAgentAccess *storehttp.AgentAccessHandler
	// StorePrincipal serves the Portal's admin preview of one user's Store state.
	StorePrincipal *storehttp.PrincipalHandler
	// StoreLLMAvailability says whether the gateway's data planes serve the LLM Store.
	StoreLLMAvailability *storehttp.LLMAvailabilityHandler
	// StoreMaterialize puts a self-service catalog server on the shelf on an
	// admin's request (POST registries/from-catalog). Present only on the full
	// plane; nil-guarded when absent.
	StoreMaterialize *storehttp.MaterializeHandler
	StoreLLMKey      *storehttp.LLMKeyHandler
	// KeyGroupBudgets serves the budgets of directory groups' keys. Present
	// only on the full plane.
	KeyGroupBudgets *keygrouphttp.BudgetHandler
	// OAuthClients serves the confidential OAuth clients of a gateway (the one
	// Microsoft 365 Copilot signs people in to the Store with). Present only on
	// the full plane.
	OAuthClients *oauthclienthttp.Handler
}

type adminRouter struct {
	deps AdminRouterDeps
}

func NewAdminRouter(deps AdminRouterDeps) ServerRouter {
	return &adminRouter{deps: deps}
}

func (r *adminRouter) BuildRoutes(app *fiber.App) error {
	if r.deps.OpsMetrics != nil {
		app.Use(r.deps.OpsMetrics.Middleware())
	}
	installMiddlewares(app, r.deps.MiddlewareTransport)

	app.Get(HealthPath, r.deps.HealthHandler.Liveness)
	app.Get(HealthPathAlias, r.deps.HealthHandler.Liveness)
	app.Get(ReadyPath, r.deps.HealthHandler.Readiness)
	app.Get(VersionPath, r.deps.VersionHandler.Handle)

	// Interactive API docs (Swagger UI + spec) served from the generated
	// `docs` package. Public on purpose so the contract is browsable without
	// an admin token; the documented endpoints stay behind AdminAuth below.
	// The OpenAPI 3 route is registered first so the Swagger UI wildcard does
	// not swallow it.
	app.Get(OpenAPIPath, apihandler.NewOpenAPIHandler().Handle)
	app.Get(DocsPath, fiberSwagger.HandlerDefault)

	if r.deps.RestampTenantEntitlements != nil {
		tenants := app.Group(TenantsPath, r.deps.AdminAuth.Middleware(), r.deps.AdminAuthz.DenyUserScoped())
		tenants.Put("/:tenant_id/entitlements", r.deps.RestampTenantEntitlements.Handle)
	}

	gw := app.Group(GatewaysPath, r.deps.AdminAuth.Middleware())

	// Every gateway-scoped route passes through an authorization guard before
	// its handler: the handlers below trust :gateway_id, so ownership has to be
	// settled here rather than per aggregate.
	collection := r.deps.AdminAuthz.RequireGatewayCollectionAccess()
	// Writes that act on another person are never granted by a user token's scopes.
	denyUserScoped := r.deps.AdminAuthz.DenyUserScoped()
	// Console writes on another person's behalf: a user token is refused, a
	// tenant service token passes and its family scope is checked by the route.
	denyUserToken := r.deps.AdminAuthz.DenyUserToken()
	interactiveOrService := r.deps.AdminAuthz.RequireInteractiveOrTenantService()
	gw.Post("", collection, r.deps.CreateGateway.Handle)
	gw.Get("", collection, r.deps.ListGateway.Handle)
	gw.Get("/:id", collection, r.deps.GetGateway.Handle)
	gw.Put("/:id", collection, r.deps.UpdateGateway.Handle)
	gw.Delete("/:id", collection, r.deps.DeleteGateway.Handle)

	registries := gw.Group("/:gateway_id/registries", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourceRegistries))
	registries.Post("", r.deps.CreateRegistry.Handle)
	registries.Post("/test-connection", r.deps.TestRegistryConnection.Handle)
	registries.Post("/validate-openapi", r.deps.ValidateOpenAPI.Handle)
	registries.Post("/preview-agent-card", r.deps.PreviewAgentCard.Handle)
	if r.deps.StoreMaterialize != nil {
		registries.Post("/from-catalog", r.deps.StoreMaterialize.Handle)
	}
	registries.Get("", r.deps.ListRegistry.Handle)
	registries.Get("/:id", r.deps.GetRegistry.Handle)
	registries.Get("/:id/tools", r.deps.ListRegistryTools.Handle)
	if r.deps.RegistrySharedAccount != nil {
		registries.Get("/:id/shared-account", r.deps.RegistrySharedAccount.Get)
		registries.Post("/:id/shared-account/connect-link", r.deps.RegistrySharedAccount.ConnectLink)
		registries.Delete("/:id/shared-account", r.deps.RegistrySharedAccount.Disconnect)
	}
	if r.deps.RegistryUserHeaders != nil {
		registries.Get("/:id/user-headers", r.deps.RegistryUserHeaders.List)
		// Writing, resetting or linking other people's values is the console's.
		registries.Put("/:id/user-headers/values", denyUserScoped, r.deps.RegistryUserHeaders.Import)
		registries.Delete("/:id/user-headers/values", denyUserScoped, r.deps.RegistryUserHeaders.Reset)
		registries.Post("/:id/user-headers/links", denyUserScoped, r.deps.RegistryUserHeaders.Link)
	}
	registries.Post("/:id/agent-card/refresh", r.deps.AgentCard.Refresh)
	registries.Post("/:id/agent-card/approve", r.deps.AgentCard.Approve)
	registries.Put("/:id", r.deps.UpdateRegistry.Handle)
	registries.Delete("/:id", r.deps.DeleteRegistry.Handle)

	if r.deps.SecretStores != nil {
		// Every route here only reads, testing a secret included; a write route needs its own guard.
		stores := gw.Group("/:gateway_id/secret-stores", r.deps.AdminAuthz.RequireReadAccess(middleware.ResourceSecretStores))
		stores.Get("", r.deps.SecretStores.Handle)
		stores.Get("/:name/usages", r.deps.SecretStores.Usages)
		if r.deps.SecretStoreTest != nil {
			stores.Post("/:name/test", r.deps.SecretStoreTest.Handle)
		}
	}

	policies := gw.Group("/:gateway_id/policies", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourcePolicies))
	policies.Post("", r.deps.CreatePolicy.Handle)
	policies.Post("/test-connection", r.deps.TestPolicyConnection.Handle)
	policies.Get("", r.deps.ListPolicy.Handle)
	policies.Get("/:id", r.deps.GetPolicy.Handle)
	policies.Put("/:id", r.deps.UpdatePolicy.Handle)
	policies.Delete("/:id", r.deps.DeletePolicy.Handle)
	policies.Post("/:id/global", r.deps.GlobalPolicy.SetGlobal)
	policies.Delete("/:id/global", r.deps.GlobalPolicy.UnsetGlobal)
	policies.Post("/:id/mcp-wide", r.deps.MCPWidePolicy.SetMCPWide)
	policies.Delete("/:id/mcp-wide", r.deps.MCPWidePolicy.UnsetMCPWide)
	policies.Post("/:id/duplicate", r.deps.DuplicatePolicy.Handle)

	consumers := gw.Group("/:gateway_id/consumers", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourceConsumers))
	consumers.Post("", r.deps.CreateConsumer.Handle)
	consumers.Get("", r.deps.ListConsumer.Handle)
	consumers.Get("/:id", r.deps.GetConsumer.Handle)
	consumers.Put("/:id", r.deps.UpdateConsumer.Handle)
	consumers.Put("/:id/label-sets", r.deps.UpdateConsumerLabelSets.Handle)
	consumers.Delete("/:id", r.deps.DeleteConsumer.Handle)
	consumers.Post("/:id/registries/:registry_id", r.deps.ConsumerAssociation.AttachRegistry)
	consumers.Delete("/:id/registries/:registry_id", r.deps.ConsumerAssociation.DetachRegistry)
	// A user token links keys on application consumers only; the associator refuses personal ones.
	consumers.Post("/:id/auths/:auth_id", r.deps.ConsumerAssociation.AttachAuth)
	consumers.Delete("/:id/auths/:auth_id", r.deps.ConsumerAssociation.DetachAuth)
	consumers.Post("/:id/policies/:policy_id", r.deps.ConsumerAssociation.AttachPolicy)
	consumers.Delete("/:id/policies/:policy_id", r.deps.ConsumerAssociation.DetachPolicy)

	// MCP Store administration: access grants and the install-approval queue.
	// Curating the Store is a registry-admin concern, so it reuses the
	// registries access guard. Registered only when wired (full plane).
	if r.deps.StoreRequests != nil || r.deps.StoreGrants != nil || r.deps.StorePolicies != nil || r.deps.StoreEveryone != nil || r.deps.StoreAgentAccess != nil || r.deps.StorePrincipal != nil || r.deps.StoreLLMKey != nil || r.deps.StoreLLMAvailability != nil {
		store := gw.Group("/:gateway_id/store", r.deps.AdminAuthz.RequireStoreGatewayAccess())
		interactive := r.deps.AdminAuthz.RequireInteractiveIdentity()
		mcpStore := r.deps.AdminAuthz.RequireStoreScope(middleware.ScopeFamilyMCP)
		llmStore := r.deps.AdminAuthz.RequireStoreScope(middleware.ScopeFamilyLLMStore)
		mcpSelf := r.deps.AdminAuthz.RequireStoreSelfScope(middleware.ScopeFamilyMCP)
		llmSelf := r.deps.AdminAuthz.RequireStoreSelfScope(middleware.ScopeFamilyLLMStore)
		if r.deps.StoreRequests != nil {
			store.Get("/requests", mcpStore, r.deps.StoreRequests.List)
			store.Get("/requests/history", mcpStore, r.deps.StoreRequests.History)
			store.Post("/requests/approve", mcpStore, r.deps.StoreRequests.Approve)
			store.Post("/requests/deny", mcpStore, r.deps.StoreRequests.Deny)
		}
		if r.deps.StoreGrants != nil {
			store.Get("/grants", mcpStore, r.deps.StoreGrants.List)
			store.Put("/grants", mcpStore, r.deps.StoreGrants.Set)
		}
		if r.deps.StorePolicies != nil {
			store.Get("/access-policies", mcpStore, r.deps.StorePolicies.List)
			store.Put("/access-policies", mcpStore, r.deps.StorePolicies.Set)
		}
		if r.deps.StoreEveryone != nil {
			store.Get("/everyone", mcpStore, r.deps.StoreEveryone.Get)
			store.Put("/everyone", mcpStore, r.deps.StoreEveryone.Set)
		}
		if r.deps.StoreAgentAccess != nil {
			store.Get("/agent-access", mcpStore, r.deps.StoreAgentAccess.List)
			store.Put("/agent-access", mcpStore, r.deps.StoreAgentAccess.Set)
		}
		if r.deps.StorePrincipal != nil {
			store.Get("/principal", mcpSelf, r.deps.StorePrincipal.Get)
			// A user token acts as its own sub with its stored groups; the handler enforces both.
			denyServiceToken := r.deps.AdminAuthz.DenyScopedServiceToken()
			store.Post("/principal/installs", denyServiceToken, mcpSelf, r.deps.StorePrincipal.Install)
			store.Post("/principal/connect-link", denyServiceToken, mcpSelf, r.deps.StorePrincipal.ConnectLink)
			store.Post("/principal/configure-link", denyServiceToken, mcpSelf, r.deps.StorePrincipal.ConfigureLink)
			store.Delete("/principal/connections/:registry_id", interactive, mcpSelf, r.deps.StorePrincipal.Disconnect)
			store.Get("/principal/user-headers", interactive, mcpSelf, r.deps.StorePrincipal.UserHeaders)
			store.Put("/principal/user-headers/:registry_id", interactive, mcpSelf, r.deps.StorePrincipal.SaveUserHeaders)
			store.Delete("/principal/user-headers/:registry_id", interactive, mcpSelf, r.deps.StorePrincipal.RemoveUserHeaders)
		}
		if r.deps.StoreLLMAvailability != nil {
			store.Get("/llm-availability", llmStore, r.deps.StoreLLMAvailability.Get)
		}
		if r.deps.StoreLLMKey != nil {
			// store:self covers the caller's own keys only.
			store.Get("/principal/llm-key", interactive, llmSelf, r.deps.StoreLLMKey.Get)
			store.Post("/principal/llm-key", interactive, llmSelf, r.deps.StoreLLMKey.Create)
			store.Post("/principal/llm-key/rotate", interactive, llmSelf, r.deps.StoreLLMKey.Rotate)
			store.Delete("/principal/llm-key", interactive, llmSelf, r.deps.StoreLLMKey.Revoke)
			// Every key the caller holds, their personal key and their group
			// keys, each addressed by id.
			store.Get("/principal/llm-keys", interactive, llmSelf, r.deps.StoreLLMKey.List)
			store.Post("/principal/llm-keys/:auth_id/rotate", interactive, llmSelf, r.deps.StoreLLMKey.RotateKey)
			store.Delete("/principal/llm-keys/:auth_id", interactive, llmSelf, r.deps.StoreLLMKey.RevokeKey)
			// An admin issuing a user's key for them: a person in the console, never a machine.
			store.Post("/users/:user_id/llm-key", denyUserToken, interactiveOrService, llmStore, r.deps.StoreLLMKey.CreateForUser)
		}
	}

	// Group budgets hold group keys, so gateway access is on auths. The console
	// writes them as a person or with its platform token; a service credential
	// may read them and never write.
	if r.deps.KeyGroupBudgets != nil {
		keyGroups := gw.Group("/:gateway_id/key-groups", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourceAuths))
		keyGroups.Get("/budgets", r.deps.KeyGroupBudgets.List)
		keyGroups.Put("/:group_id/budget", denyUserToken, interactiveOrService, r.deps.KeyGroupBudgets.Set)
		keyGroups.Delete("/:group_id/budget", denyUserToken, interactiveOrService, r.deps.KeyGroupBudgets.Delete)
	}

	// An OAuth client is a credential that signs people in to the gateway, so
	// gateway access is on auths. Registering, rotating and revoking one is a
	// person's act, recorded under their name: a service credential may list
	// the clients and never issue or revoke a secret.
	if r.deps.OAuthClients != nil {
		clients := gw.Group("/:gateway_id/oauth-clients", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourceAuths))
		clients.Get("", r.deps.OAuthClients.List)
		clients.Post("", denyUserToken, interactiveOrService, r.deps.OAuthClients.Create)
		clients.Post("/:client_id/rotate-secret", denyUserToken, interactiveOrService, r.deps.OAuthClients.RotateSecret)
		clients.Delete("/:client_id", denyUserToken, interactiveOrService, r.deps.OAuthClients.Delete)
	}

	auths := gw.Group("/:gateway_id/auths", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourceAuths))
	auths.Post("", r.deps.CreateAuth.Handle)
	auths.Get("", r.deps.ListAuth.Handle)
	auths.Get("/:id", r.deps.GetAuth.Handle)
	auths.Put("/:id", r.deps.UpdateAuth.Handle)
	auths.Post("/:id/rotate", r.deps.RotateAuth.Handle)
	// Budgets apply to personal keys only, which belong to other people.
	auths.Put("/:id/budget", denyUserToken, r.deps.UpdateAuthBudget.Handle)
	// A service credential with auths:write must not write groups onto someone
	// else's session. Every caller of these two routes is a console JWT
	// (a person, or the platform token the functional tests mint).
	directoryGroups := interactiveOrService
	if r.deps.UpdateAuthOwnerGroups != nil {
		auths.Put("/:id/groups", denyUserToken, directoryGroups, r.deps.UpdateAuthOwnerGroups.Handle)
	}
	auths.Delete("/:id", r.deps.DeleteAuth.Handle)
	// One /subjects group. Gateway access is on the group. Both routes refuse
	// a service credential: a groups push and offboarding present a console JWT.
	if r.deps.UpdateSubjectGroups != nil || r.deps.DeleteSubjectSessions != nil {
		subjects := gw.Group("/:gateway_id/subjects", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourceAuths))
		if r.deps.UpdateSubjectGroups != nil {
			subjects.Put("/:user_id/groups", denyUserToken, directoryGroups, r.deps.UpdateSubjectGroups.Handle)
		}
		if r.deps.DeleteSubjectSessions != nil {
			subjects.Delete("/:user_id/sessions", denyUserToken, interactiveOrService, r.deps.DeleteSubjectSessions.Handle)
		}
	}

	// A service credential is refused on the revocation write, even when it is
	// bound to this gateway: revoking a gateway's tokens is a console action.
	if r.deps.RevokeConfigSyncTokens != nil {
		configSync := gw.Group("/:gateway_id/config-sync", r.deps.AdminAuthz.RequireGatewayAccess(middleware.ResourceGateways))
		configSync.Post("/revocations", r.deps.AdminAuthz.RequireInteractiveIdentity(), r.deps.RevokeConfigSyncTokens.Handle)
	}

	// Routes that carry no gateway scope are console-only: a machine credential
	// is bound to one gateway and has no business reading platform-wide data.
	interactive := r.deps.AdminAuthz.RequireInteractiveIdentity()
	app.Get(ProvidersCatalog, r.deps.AdminAuth.Middleware(), interactiveOrService, r.deps.AdminAuthz.RequireUserScope(middleware.ScopeFamilyLLMStore), r.deps.ListProvidersCatalog.Handle)
	app.Get(ModelsCatalogPath, r.deps.AdminAuth.Middleware(), interactiveOrService, r.deps.AdminAuthz.RequireUserScope(middleware.ScopeFamilyLLMStore), r.deps.AdminAuthz.RequireCatalogRegistryAccess(), r.deps.ListModelsCatalog.Handle)
	app.Get(PoliciesCatalogPath, r.deps.AdminAuth.Middleware(), interactive, r.deps.AdminAuthz.RequireUserScope(middleware.ScopeFamilyGateways), r.deps.ListPoliciesCatalog.Handle)
	app.Get(MCPServersCatalogPath, r.deps.AdminAuth.Middleware(), interactiveOrService, r.deps.AdminAuthz.RequireUserScope(middleware.ScopeFamilyMCP), r.deps.ListMCPServersCatalog.Handle)

	app.Get(PlaygroundTracePath, r.deps.AdminAuth.Middleware(), interactive, r.deps.AdminAuthz.RequireUserScope(middleware.ScopeFamilyGateways), r.deps.GetTrace.Handle)

	app.Get(ConfigSyncConnPath, r.deps.AdminAuth.Middleware(), interactive,
		r.deps.AdminAuthz.RequireUserScope(middleware.ScopeFamilyGateways), r.deps.AdminAuthz.RequireConfigSyncScopeAccess(), r.deps.ListConfigSyncConnections.Handle)

	return nil
}

func installMiddlewares(app *fiber.App, transport *middleware.Transport) {
	for _, h := range transport.GetMiddlewares() {
		app.Use(h)
	}
}
