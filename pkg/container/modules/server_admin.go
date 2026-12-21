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

package modules

import (
	"log/slog"

	secretstorehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/secretstore"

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
	storehttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/store"
	tenanthttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/tenant"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appconfigsyncrevocation "github.com/NeuralTrust/TrustGate/pkg/app/configsyncrevocation"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	configsyncconnrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/configsyncconn"
	"github.com/NeuralTrust/TrustGate/pkg/server"
	"github.com/NeuralTrust/TrustGate/pkg/server/router"
	"go.uber.org/dig"
)

type adminMiddlewares struct {
	dig.In
	RequestID       *middleware.RequestIDMiddleware
	PanicRecover    *middleware.PanicRecoverMiddleware
	AccessLog       *middleware.AccessLogMiddleware
	CORS            *middleware.CORSMiddleware
	SecurityHeaders *middleware.SecurityHeadersMiddleware
}

func adminTransport(m adminMiddlewares) *middleware.Transport {
	return middleware.NewTransport(
		m.RequestID,
		m.SecurityHeaders,
		m.CORS,
		m.PanicRecover,
		m.AccessLog,
	)
}

type adminRouterParams struct {
	dig.In
	Cfg            *config.Config
	Transport      *middleware.Transport `name:"admin"`
	OpsMetrics     *o11y.Provider
	AdminAuth      *middleware.AdminAuthMiddleware
	AdminAuthz     *middleware.AdminAuthzMiddleware
	HealthHandler  *apihandler.HealthHandler
	VersionHandler *apihandler.VersionHandler

	CreateGateway             *gatewayhttp.CreateGatewayHandler
	GetGateway                *gatewayhttp.GetGatewayHandler
	ListGateway               *gatewayhttp.ListGatewayHandler
	UpdateGateway             *gatewayhttp.UpdateGatewayHandler
	RestampTenantEntitlements *tenanthttp.RestampEntitlementsHandler
	DeleteGateway             *gatewayhttp.DeleteGatewayHandler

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
	// RegistrySharedAccount is absent on planes without the connect service.
	RegistrySharedAccount *registryhttp.SharedAccountHandler `optional:"true"`
	// RegistryUserHeaders is absent on planes without the connect service.
	RegistryUserHeaders *registryhttp.UserHeadersHandler `optional:"true"`
	SecretStores        *secretstorehttp.ListHandler     `optional:"true"`
	SecretStoreTest     *secretstorehttp.TestHandler     `optional:"true"`

	CreatePolicy    *policyhttp.CreatePolicyHandler
	GetPolicy       *policyhttp.GetPolicyHandler
	ListPolicy      *policyhttp.ListPolicyHandler
	UpdatePolicy    *policyhttp.UpdatePolicyHandler
	DeletePolicy    *policyhttp.DeletePolicyHandler
	GlobalPolicy    *policyhttp.GlobalPolicyHandler
	MCPWidePolicy   *policyhttp.MCPWidePolicyHandler
	DuplicatePolicy *policyhttp.DuplicatePolicyHandler
	TestPolicy      *policyhttp.TestConnectionHandler

	CreateConsumer          *consumerhttp.CreateConsumerHandler
	GetConsumer             *consumerhttp.GetConsumerHandler
	ListConsumer            *consumerhttp.ListConsumerHandler
	UpdateConsumer          *consumerhttp.UpdateConsumerHandler
	UpdateConsumerLabelSets *consumerhttp.UpdateConsumerLabelSetsHandler
	DeleteConsumer          *consumerhttp.DeleteConsumerHandler
	ConsumerAssociation     *consumerhttp.AssociationHandler

	CreateAuth *authhttp.CreateAuthHandler
	GetAuth    *authhttp.GetAuthHandler
	ListAuth   *authhttp.ListAuthHandler
	UpdateAuth *authhttp.UpdateAuthHandler
	RotateAuth *authhttp.RotateAuthHandler
	DeleteAuth *authhttp.DeleteAuthHandler

	UpdateAuthBudget      *authhttp.UpdateAuthBudgetHandler
	UpdateAuthOwnerGroups *authhttp.UpdateAuthOwnerGroupsHandler
	UpdateSubjectGroups   *authhttp.UpdateSubjectGroupsHandler
	DeleteSubjectSessions *authhttp.DeleteSubjectSessionsHandler

	ListProvidersCatalog  *cataloghttp.ListProvidersHandler
	ListModelsCatalog     *cataloghttp.ListModelsHandler
	ListPoliciesCatalog   *cataloghttp.ListPolicyCatalogHandler
	ListMCPServersCatalog *cataloghttp.ListMCPServersHandler

	GetTrace *playgroundhttp.GetTraceHandler

	ListConfigSyncConnections *configsynchttp.ListConnectionsHandler
	RevokeConfigSyncTokens    *configsynchttp.RevokeTokensHandler

	StoreRequests  *storehttp.RequestsHandler
	StoreGrants    *storehttp.GrantsHandler
	StorePolicies  *storehttp.PoliciesHandler
	StoreEveryone  *storehttp.EveryoneHandler
	StoreAgents    *storehttp.AgentAccessHandler
	StorePrincipal *storehttp.PrincipalHandler
	StoreLLMAvail  *storehttp.LLMAvailabilityHandler
	// StoreMaterialize is the catalog materialiser (registries/from-catalog).
	StoreMaterialize *storehttp.MaterializeHandler
	StoreLLMKey      *storehttp.LLMKeyHandler
	KeyGroupBudgets  *keygrouphttp.BudgetHandler `optional:"true"`
	OAuthClients     *oauthclienthttp.Handler    `optional:"true"`
}

type adminServerParams struct {
	dig.In
	Cfg    *config.Config
	Logger *slog.Logger
	Router router.ServerRouter `name:"admin"`
}

func ServerAdmin(c *container.Container) error {
	if err := c.Provide(adminTransport, dig.Name("admin")); err != nil {
		return err
	}
	if err := c.Provide(func(repo *configsyncconnrepo.Repository) *configsynchttp.ListConnectionsHandler {
		return configsynchttp.NewListConnectionsHandler(repo)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(gateways gatewaydomain.Repository, repo *configsyncconnrepo.Repository) *storehttp.LLMAvailabilityHandler {
		return storehttp.NewLLMAvailabilityHandler(appstore.NewLLMAvailabilityService(gateways, repo, nil))
	}); err != nil {
		return err
	}
	if err := c.Provide(func(revoker appconfigsyncrevocation.Revoker) *configsynchttp.RevokeTokensHandler {
		return configsynchttp.NewRevokeTokensHandler(revoker)
	}); err != nil {
		return err
	}
	if err := c.Provide(
		func(p adminRouterParams) router.ServerRouter {
			return router.NewAdminRouter(router.AdminRouterDeps{
				MiddlewareTransport:       p.Transport,
				OpsMetrics:                middleware.NewOpsMetricsMiddleware(p.OpsMetrics, o11y.PlaneAdmin, middleware.WithSpanClientIP(p.Cfg.ClientIP)),
				AdminAuth:                 p.AdminAuth,
				AdminAuthz:                p.AdminAuthz,
				HealthHandler:             p.HealthHandler,
				VersionHandler:            p.VersionHandler,
				CreateGateway:             p.CreateGateway,
				GetGateway:                p.GetGateway,
				ListGateway:               p.ListGateway,
				UpdateGateway:             p.UpdateGateway,
				RestampTenantEntitlements: p.RestampTenantEntitlements,
				DeleteGateway:             p.DeleteGateway,
				CreateRegistry:            p.CreateRegistry,
				GetRegistry:               p.GetRegistry,
				ListRegistry:              p.ListRegistry,
				UpdateRegistry:            p.UpdateRegistry,
				DeleteRegistry:            p.DeleteRegistry,
				TestRegistryConnection:    p.TestRegistryConnection,
				ValidateOpenAPI:           p.ValidateOpenAPI,
				PreviewAgentCard:          p.PreviewAgentCard,
				AgentCard:                 p.AgentCard,
				ListRegistryTools:         p.ListRegistryTools,
				RegistrySharedAccount:     p.RegistrySharedAccount,
				RegistryUserHeaders:       p.RegistryUserHeaders,
				SecretStores:              p.SecretStores,
				SecretStoreTest:           p.SecretStoreTest,
				CreatePolicy:              p.CreatePolicy,
				GetPolicy:                 p.GetPolicy,
				ListPolicy:                p.ListPolicy,
				UpdatePolicy:              p.UpdatePolicy,
				DeletePolicy:              p.DeletePolicy,
				GlobalPolicy:              p.GlobalPolicy,
				MCPWidePolicy:             p.MCPWidePolicy,
				DuplicatePolicy:           p.DuplicatePolicy,
				TestPolicyConnection:      p.TestPolicy,
				CreateConsumer:            p.CreateConsumer,
				GetConsumer:               p.GetConsumer,
				ListConsumer:              p.ListConsumer,
				UpdateConsumer:            p.UpdateConsumer,
				UpdateConsumerLabelSets:   p.UpdateConsumerLabelSets,
				DeleteConsumer:            p.DeleteConsumer,
				ConsumerAssociation:       p.ConsumerAssociation,
				CreateAuth:                p.CreateAuth,
				GetAuth:                   p.GetAuth,
				ListAuth:                  p.ListAuth,
				UpdateAuth:                p.UpdateAuth,
				RotateAuth:                p.RotateAuth,
				UpdateAuthBudget:          p.UpdateAuthBudget,
				UpdateAuthOwnerGroups:     p.UpdateAuthOwnerGroups,
				UpdateSubjectGroups:       p.UpdateSubjectGroups,
				DeleteSubjectSessions:     p.DeleteSubjectSessions,
				DeleteAuth:                p.DeleteAuth,

				ListProvidersCatalog:  p.ListProvidersCatalog,
				ListModelsCatalog:     p.ListModelsCatalog,
				ListPoliciesCatalog:   p.ListPoliciesCatalog,
				ListMCPServersCatalog: p.ListMCPServersCatalog,

				GetTrace: p.GetTrace,

				ListConfigSyncConnections: p.ListConfigSyncConnections,
				RevokeConfigSyncTokens:    p.RevokeConfigSyncTokens,
				StoreRequests:             p.StoreRequests,
				StoreGrants:               p.StoreGrants,
				StorePolicies:             p.StorePolicies,
				StoreEveryone:             p.StoreEveryone,
				StoreAgentAccess:          p.StoreAgents,
				StorePrincipal:            p.StorePrincipal,
				StoreLLMAvailability:      p.StoreLLMAvail,
				StoreMaterialize:          p.StoreMaterialize,
				StoreLLMKey:               p.StoreLLMKey,
				KeyGroupBudgets:           p.KeyGroupBudgets,
				OAuthClients:              p.OAuthClients,
			})
		},
		dig.Name("admin"),
	); err != nil {
		return err
	}
	return c.Provide(
		func(p adminServerParams) server.Server {
			// The management API binds where SERVER_ADMIN_HOST says (every
			// interface when unset) and serves HTTPS itself when given a
			// certificate, so a deployment without a TLS-terminating proxy in
			// front of it does not send admin tokens in the clear.
			return server.NewHTTPServer("admin", p.Cfg.Server.AdminAddr(), p.Cfg.Server, p.Logger,
				[]router.ServerRouter{p.Router},
				server.WithTLS(p.Cfg.Server.AdminTLSCertFile, p.Cfg.Server.AdminTLSKeyFile))
		},
		dig.Name("admin"),
	)
}
