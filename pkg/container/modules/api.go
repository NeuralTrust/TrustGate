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
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	apppolicy "github.com/NeuralTrust/TrustGate/pkg/app/policy"
	appsecretstore "github.com/NeuralTrust/TrustGate/pkg/app/secretstore"

	apihandler "github.com/NeuralTrust/TrustGate/pkg/api/handler/http"
	diagnosticshttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/diagnostics"
	mcphttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/mcp"
	oauthhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/oauth"
	playgroundhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/playground"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	"github.com/NeuralTrust/TrustGate/pkg/api/resolver"
	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appsnapshot "github.com/NeuralTrust/TrustGate/pkg/app/configsnapshot"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/app/identity/sts"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	appusage "github.com/NeuralTrust/TrustGate/pkg/app/usage"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/introspection"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/mtls"
	oidcauth "github.com/NeuralTrust/TrustGate/pkg/infra/auth/oidc"
	authsession "github.com/NeuralTrust/TrustGate/pkg/infra/auth/session"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/usertoken"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	playgroundstore "github.com/NeuralTrust/TrustGate/pkg/infra/metrics/playground"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	infraoauth "github.com/NeuralTrust/TrustGate/pkg/infra/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/infra/ratelimit"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/adapters"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"go.opentelemetry.io/otel"
	"go.uber.org/dig"
)

type oauthSnapshotParams struct {
	dig.In
	Store configsync.ConfigStore[*readmodel.Snapshot] `optional:"true"`
}

// oauthClientParams carries the lookup of the confidential OAuth clients admins
// register per gateway: Postgres on the full plane, the config snapshot on a
// data plane with no database. Without one, every such client is refused.
type oauthClientParams struct {
	dig.In
	Clients oauthclientdomain.Finder `optional:"true"`
}

type healthParams struct {
	dig.In
	Store                  configsync.ConfigStore[*readmodel.Snapshot] `optional:"true"`
	Status                 *configsync.SnapshotStatus                  `optional:"true"`
	AdminSnapshotReadiness adminSnapshotReadiness                      `optional:"true"`
	AdminUsageReadiness    adminUsageReadiness                         `optional:"true"`
	Enforcement            *appusage.Enforcement                       `optional:"true"`
	Cfg                    *config.Config
	Logger                 *slog.Logger
	// Provider is only a dependency: it guarantees the SDK has installed the
	// global MeterProvider before the snapshot gauges are registered.
	Provider *o11y.Provider
}

type adminSnapshotReadiness func(context.Context) error

func adminReadiness(plane string) container.Module {
	return func(c *container.Container) error {
		if plane != PlaneAdmin && plane != PlaneRun {
			return nil
		}
		if err := c.Provide(func(d *appsnapshot.Dispatcher) adminSnapshotReadiness {
			return d.Readiness
		}); err != nil {
			return err
		}
		return c.Provide(provideAdminUsageReadiness)
	}
}

type playgroundVerifierParams struct {
	dig.In
	Cfg *config.Config
	// Store is only bound on DB-less data planes, where the snapshot carries
	// the playground verification keys published by the control plane.
	Store configsync.ConfigStore[*readmodel.Snapshot] `optional:"true"`
}

// diagnosticsVerifier builds the verifier every data-plane diagnostics probe
// authenticates with: RS256 against the control plane's issuer keys, or HS256
// against the local SERVER_SECRET_KEY on installs that share it. On DB-less
// data planes the config-sync snapshot is a second, live key source, so the
// control plane can introduce or rotate keys without the customer touching any
// config.
func diagnosticsVerifier(p playgroundVerifierParams) (jwt.ProxyTokenVerifier, error) {
	static, err := jwt.StaticPlaygroundKeys(p.Cfg.Playground.TokenPublicKeys)
	if err != nil {
		return nil, err
	}
	var snapshotKeys jwt.PlaygroundKeySource
	if p.Store != nil {
		snapshotKeys = adapters.NewPlaygroundKeySource(p.Store)
	}
	return jwt.NewDiagnosticsVerifier(&p.Cfg.Server, jwt.CombinePlaygroundKeys(static, snapshotKeys)), nil
}

const snapshotMeterScope = "trustgate/configsync"

func snapshotReport(status *configsync.SnapshotStatus) func() apihandler.SnapshotReport {
	return func() apihandler.SnapshotReport {
		info := status.Info()
		report := apihandler.SnapshotReport{State: string(info.State)}
		if age, ok := status.Age(); ok {
			appliedAt := info.AppliedAt.UTC()
			seconds := int64(age.Seconds())
			report.AppliedAt = &appliedAt
			report.AgeSeconds = &seconds
		}
		return report
	}
}

// servingPlane is the plane the binary was started as. It has its own type so
// that dig never hands it to a constructor asking for a request's o11y.Plane.
type servingPlane o11y.Plane

func servingPlaneModule(plane string) container.Module {
	return func(c *container.Container) error {
		p := servingPlaneOf(plane)
		return c.Provide(func() servingPlane { return p })
	}
}

// servingPlaneOf names the plane the process serves. Any other first argument
// starts the proxy, so it is recorded as the proxy instead of failing the boot.
func servingPlaneOf(plane string) servingPlane {
	switch plane {
	case PlaneAdmin:
		return servingPlane(o11y.PlaneAdmin)
	case PlaneMCP:
		return servingPlane(o11y.PlaneMCP)
	case PlaneAgent:
		return servingPlane(o11y.PlaneAgent)
	case PlaneWorker:
		return servingPlane(o11y.PlaneWorker)
	case PlaneRun:
		return servingPlane(o11y.PlaneRun)
	}
	return servingPlane(o11y.PlaneProxy)
}

type sdkParams struct {
	dig.In
	Cfg    *config.Config
	Logger *slog.Logger
	Plane  servingPlane
}

func provideSDK(p sdkParams) (*o11y.SDK, error) {
	return o11y.NewSDK(p.Cfg, p.Logger, o11y.Plane(p.Plane))
}

func API(c *container.Container) error {
	if err := c.Provide(provideSDK); err != nil {
		return err
	}
	if err := c.Provide(o11y.NewProvider); err != nil {
		return err
	}
	if err := c.Provide(func(p healthParams) (*apihandler.HealthHandler, error) {
		var checks []apihandler.ReadinessCheck
		if p.Store != nil {
			checks = append(checks, apihandler.ReadinessCheck{Name: "snapshot", Ping: configsync.ReadinessCheck(p.Store)})
			if p.Enforcement != nil {
				checks = append(checks, apihandler.ReadinessCheck{Name: "usage_list", Ping: dataPlaneUsageReadiness(p.Store, p.Enforcement, p.Cfg, p.Logger)})
			}
		}
		if p.AdminSnapshotReadiness != nil {
			checks = append(checks, apihandler.ReadinessCheck{Name: "compiled_snapshot", Ping: p.AdminSnapshotReadiness})
		}
		if p.AdminUsageReadiness != nil {
			checks = append(checks, apihandler.ReadinessCheck{Name: "usage_list", Ping: p.AdminUsageReadiness})
		}
		h := apihandler.NewHealthHandler(checks...)
		if p.Status != nil {
			if err := configsync.RegisterSnapshotGauges(otel.Meter(snapshotMeterScope), p.Status); err != nil {
				return nil, err
			}
			h.WithSnapshotReport(snapshotReport(p.Status))
		}
		return h, nil
	}); err != nil {
		return err
	}
	if err := c.Provide(apihandler.NewVersionHandler); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewRequestIDMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewPanicRecoverMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewAccessLogMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewCORSMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewSecurityHeadersMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewTraceIDMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewMetricsMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewHybridGatewayGuardMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewMCPMetricsMiddleware); err != nil {
		return err
	}
	if err := c.Provide(func(store *playgroundstore.Store) *playgroundhttp.GetTraceHandler {
		return playgroundhttp.NewGetTraceHandler(store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config) jwt.Manager {
		return jwt.NewJwtManager(&cfg.Server)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config) (jwt.ServiceVerifier, error) {
		return jwt.NewServiceVerifier(cfg.AdminM2M)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(
		logger *slog.Logger,
		manager jwt.Manager,
		verifier jwt.ServiceVerifier,
		cfg *config.Config,
	) (*middleware.AdminAuthMiddleware, error) {
		mw := middleware.NewAdminAuthMiddleware(logger, manager, verifier, cfg.AdminM2M.PlatformClaimRequired)
		if !cfg.UserToken.Enabled() {
			return mw, nil
		}
		tokenCfg := usertoken.Config{
			Issuer:     cfg.UserToken.Issuer,
			Audience:   cfg.UserToken.Audience,
			JWKSURL:    cfg.UserToken.JWKSURL,
			HTTPClient: &http.Client{Timeout: cfg.UserToken.JWKSTimeout},
		}
		userVerifier, err := usertoken.New(tokenCfg)
		if err != nil {
			return nil, fmt.Errorf("user token verifier: %w", err)
		}
		return mw.WithUserTokens(userVerifier).WithServiceTokens(userVerifier.Service()), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewAdminAuthzMiddleware); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewSessionMiddleware); err != nil {
		return err
	}
	if err := c.Provide(func(signer sts.TokenSigner) (appauth.SessionTokenVerifier, error) {
		return authsession.NewVerifier(signer)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(
		apiKeys appauth.APIKeyFinder,
		credentials appauth.CredentialFinder,
		paths appconsumer.PathResolver,
		verifier appauth.JWTVerifier,
		sessionVerifier appauth.SessionTokenVerifier,
		cfg *config.Config,
	) middleware.IdentityResolver {
		return middleware.NewChainIdentityResolver(
			apiKeys,
			credentials,
			paths,
			oidcauth.NewOAuth2TokenValidator(verifier, nil),
			introspection.NewValidator(nil),
			mtls.NewValidator(),
			mtls.NewXFCCExtractor(),
			sessionVerifier,
			cfg.Server.TrustXFCCFrom,
			cfg.Server.MCPDefaultIdP.Issuer != "",
		)
	}); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewMCPAuthMiddleware); err != nil {
		return err
	}
	if err := c.Provide(oidcauth.NewVerifier); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config, finder appgateway.Finder) resolver.GatewayResolver {
		return resolver.NewGatewayResolver(finder, cfg.Server.GatewayBaseDomain)
	}); err != nil {
		return err
	}
	if err := c.Provide(func() *resolver.APIKeyIdentityResolver {
		return resolver.NewAPIKeyIdentityResolver(utcNow)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(p playgroundVerifierParams) (*resolver.PlaygroundIdentityResolver, error) {
		static, err := jwt.StaticPlaygroundKeys(p.Cfg.Playground.TokenPublicKeys)
		if err != nil {
			return nil, err
		}
		// On DB-less data planes the config-sync snapshot is a second, live key
		// source, so the control plane can introduce or rotate keys without the
		// customer touching any config.
		var snapshotKeys jwt.PlaygroundKeySource
		if p.Store != nil {
			snapshotKeys = adapters.NewPlaygroundKeySource(p.Store)
		}
		verifier := jwt.NewPlaygroundVerifier(&p.Cfg.Server, jwt.CombinePlaygroundKeys(static, snapshotKeys))
		return resolver.NewPlaygroundIdentityResolver(verifier), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(func(p playgroundVerifierParams, tester appregistry.ConnectionTester) (*diagnosticshttp.TestConnectionHandler, error) {
		verifier, err := diagnosticsVerifier(p)
		if err != nil {
			return nil, err
		}
		return diagnosticshttp.NewTestConnectionHandler(verifier, tester), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(func(p playgroundVerifierParams, tester apppolicy.ConnectionTester) (*diagnosticshttp.TestPolicyConnectionHandler, error) {
		verifier, err := diagnosticsVerifier(p)
		if err != nil {
			return nil, err
		}
		return diagnosticshttp.NewTestPolicyConnectionHandler(verifier, tester), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(func(p playgroundVerifierParams, tester appsecretstore.Tester) (*diagnosticshttp.TestSecretHandler, error) {
		verifier, err := diagnosticsVerifier(p)
		if err != nil {
			return nil, err
		}
		return diagnosticshttp.NewTestSecretHandler(verifier, tester), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(func(
		p playgroundVerifierParams,
		finder appregistry.RuntimeFinder,
		catalog appcatalog.Service,
		availability appcatalog.RegistryAvailability,
	) (*diagnosticshttp.ListRegistryModelsHandler, error) {
		verifier, err := diagnosticsVerifier(p)
		if err != nil {
			return nil, err
		}
		return diagnosticshttp.NewListRegistryModelsHandler(verifier, finder, catalog, availability), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(resolver.NewOAuth2IdentityResolver); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config) *resolver.MTLSIdentityResolver {
		return resolver.NewMTLSIdentityResolver(mtls.NewValidator(), mtls.NewXFCCExtractor(), cfg.Server.TrustXFCCFrom)
	}); err != nil {
		return err
	}
	if err := c.Provide(resolver.NewIdentityResolver); err != nil {
		return err
	}
	if err := c.Provide(func(
		identityResolver resolver.IdentityResolver,
		dataFinder appconsumer.DataFinder,
		gatewayResolver resolver.GatewayResolver,
		storeKeys appconsumer.StoreKeyResolver,
		logger *slog.Logger,
	) *middleware.AuthMiddleware {
		return middleware.NewAuthMiddleware(identityResolver, dataFinder, gatewayResolver, storeKeys, logger, utcNow)
	}); err != nil {
		return err
	}
	if err := c.Provide(middleware.NewOAuthChallengeMiddleware); err != nil {
		return err
	}
	if err := c.Provide(func(credentials appauth.CredentialFinder, paths appconsumer.PathResolver, store appoauth.FlowStore) appoauth.MetadataService {
		return appoauth.NewMetadataService(credentials, paths, nil, store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cc cache.Client, cfg *config.Config) *infraoauth.Store {
		store := infraoauth.NewStore(cc.RedisClient())
		store.SetDefaultIDPSessionMaxAge(cfg.Server.MCPDefaultIdP.SessionMaxAge)
		store.SetRegistrationQuota(cfg.RegistrationQuota)
		return store
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store *infraoauth.Store) appoauth.FlowStore { return store }); err != nil {
		return err
	}
	if err := c.Provide(func(store *infraoauth.Store) appoauth.SessionGroups { return store }); err != nil {
		return err
	}
	if err := c.Provide(func(store *infraoauth.Store) appoauth.SubjectSessions { return store }); err != nil {
		return err
	}
	if err := c.Provide(func() appoauth.UserInfoClient {
		return infraoauth.NewUserInfoClient(nil)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(p oauthSnapshotParams) appoauth.SnapshotRevocations {
		// A process with no snapshot store reports no snapshot marker. The
		// Redis marker remains the one that process consults.
		return adapters.NewSessionRevocations(p.Store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(
		credentials appauth.CredentialFinder,
		paths appconsumer.PathResolver,
		store appoauth.FlowStore,
		connect appoauth.ConnectService,
		signer sts.TokenSigner,
		userinfo appoauth.UserInfoClient,
		verifier appauth.JWTVerifier,
		revocations appoauth.SnapshotRevocations,
		clients oauthClientParams,
		cfg *config.Config,
	) appoauth.AuthProxy {
		// The platform token minted by the built-in default IdP is verified
		// against MCP_DEFAULT_IDP_JWKS_URL / issuer / audience before its
		// claims are trusted, and the sessions it brokers are bounded by
		// MCP_DEFAULT_IDP_SESSION_MAX_AGE when it is set. The snapshot marker
		// is the one a data plane that does not share this process's Redis reads.
		return appoauth.NewAuthProxy(credentials, paths, nil, store, connect, signer, userinfo,
			appoauth.WithIdPTokenVerifier(verifier),
			appoauth.WithDefaultIdPSessionMaxAge(cfg.Server.MCPDefaultIdP.SessionMaxAge),
			appoauth.WithSnapshotRevocations(revocations),
			appoauth.WithConfidentialClients(clients.Clients),
		)
	}); err != nil {
		return err
	}
	if err := c.Provide(oauthhttp.NewProtectedResourceHandler); err != nil {
		return err
	}
	if err := c.Provide(oauthhttp.NewAuthorizationServerHandler); err != nil {
		return err
	}
	if err := c.Provide(provideRegisterHandler); err != nil {
		return err
	}
	if err := c.Provide(func(proxy appoauth.AuthProxy, finder appgateway.Finder, store appoauth.FlowStore, clients oauthClientParams, cfg *config.Config) *oauthhttp.AuthorizeHandler {
		gateways := resolver.NewGatewayResolver(finder, cfg.Server.MCPBaseDomain, cfg.Server.MCPExtraBaseDomains...)
		names := appoauth.NewClientNameLookup(store, clients.Clients)
		return oauthhttp.NewAuthorizeHandler(proxy, gateways, names, oauthhttp.FlowCookies{AllowInsecure: cfg.Server.OAuthInsecureCookies})
	}); err != nil {
		return err
	}
	if err := c.Provide(func(proxy appoauth.AuthProxy, cfg *config.Config) *oauthhttp.CallbackHandler {
		return oauthhttp.NewCallbackHandler(proxy, oauthhttp.FlowCookies{AllowInsecure: cfg.Server.OAuthInsecureCookies})
	}); err != nil {
		return err
	}
	if err := c.Provide(func(proxy appoauth.AuthProxy, finder appgateway.Finder, cfg *config.Config) *oauthhttp.TokenHandler {
		gateways := resolver.NewGatewayResolver(finder, cfg.Server.MCPBaseDomain, cfg.Server.MCPExtraBaseDomains...)
		return oauthhttp.NewTokenHandler(proxy, gateways)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(
		connect appoauth.ConnectService,
		handoff appoauth.ConnectHandoff,
		catalog appcatalog.MCPServerCatalog,
		cfg *config.Config,
	) *oauthhttp.ConnectHandler {
		return oauthhttp.NewConnectHandler(connect, handoff, catalog, cfg.Server.MCPOAuthPublicBaseURL,
			oauthhttp.FlowCookies{AllowInsecure: cfg.Server.OAuthInsecureCookies})
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config) *oauthhttp.ClientMetadataHandler {
		return oauthhttp.NewClientMetadataHandler(cfg.Server.MCPOAuthPublicBaseURL,
			infraoauth.RegisteredClientName(cfg.Server.MCPOAuthClientName))
	}); err != nil {
		return err
	}
	if err := c.Provide(provideEndUserConnectionsHandler); err != nil {
		return err
	}
	if err := c.Provide(provideWhoAmIHandler); err != nil {
		return err
	}
	if err := c.Provide(func(configure appoauth.ConfigureService) *oauthhttp.ConfigureHandler {
		return oauthhttp.NewConfigureHandler(configure)
	}); err != nil {
		return err
	}
	if err := c.Provide(provideModelRequestHandler); err != nil {
		return err
	}
	if err := c.Provide(providePersonalKeyHandler); err != nil {
		return err
	}
	if err := c.Provide(oauthhttp.NewJWKSHandler); err != nil {
		return err
	}
	return nil
}

// provideWhoAmIHandler serves the MCP plane's /whoami. It needs the proxy
// plane's base domain because the LLM consumer it reports lives over there,
// on a host this plane never sees in a request of its own.
//
// On a host that names no gateway — the fixed entry point a client can start
// from with nothing but its key — the key says which gateway it belongs to,
// and those lookups are counted per source like the connect pages'.
func provideWhoAmIHandler(
	finder appgateway.Finder,
	cfg *config.Config,
	consumers appconsumer.APIKeyConsumers,
	apiKeys appauth.APIKeyFinder,
	limiter appoauth.ConnectAttemptLimiter,
) *mcphttp.WhoAmIHandler {
	gateways := resolver.NewSubdomainGatewayResolver(
		finder, cfg.Server.MCPBaseDomain, cfg.Server.MCPExtraBaseDomains...,
	)
	resolveSource := connectSourceResolver(cfg)
	opts := []mcphttp.WhoAmIOption{
		mcphttp.WithWhoAmIGatewayFromKey(apiKeys, finder, cfg.Server.MCPBaseDomain, limiter, resolveSource),
		mcphttp.WithWhoAmIAgentDomain(cfg.Server.AgentBaseDomain),
	}
	if !cfg.Server.ServeHybridGateways {
		opts = append(opts, mcphttp.WithWhoAmIRefuseHybrid())
	}
	return mcphttp.NewWhoAmIHandler(gateways, consumers, cfg.Server.GatewayBaseDomain, opts...)
}

func provideRegisterHandler(
	metadata appoauth.MetadataService,
	cfg *config.Config,
	limiter appoauth.ConnectAttemptLimiter,
) *oauthhttp.RegisterHandler {
	resolveSource := connectSourceResolver(cfg)
	return oauthhttp.NewRegisterHandler(metadata, oauthhttp.WithRegistrationLimit(limiter, resolveSource))
}

func provideEndUserConnectionsHandler(
	finder appgateway.Finder,
	cfg *config.Config,
	connections appoauth.EndUserConnectionsService,
	limiter appoauth.ConnectAttemptLimiter,
) *oauthhttp.EndUserConnectionsHandler {
	gateways := resolver.NewSubdomainGatewayResolver(finder, cfg.Server.MCPBaseDomain, cfg.Server.MCPExtraBaseDomains...)
	resolveSource := connectSourceResolver(cfg)
	return oauthhttp.NewEndUserConnectionsHandler(gateways, connections, limiter, resolveSource)
}

func connectSourceResolver(cfg *config.Config) func(peer, forwardedFor string) string {
	return ratelimit.NewConnectSourceResolver(cfg.MCPConnectRateLimit.TrustedProxyCIDRs, cfg.ClientIP)
}

func utcNow() time.Time {
	return time.Now().UTC()
}

type personalKeyHandlerParams struct {
	dig.In
	Pages  appoauth.PersonalKeyPages `optional:"true"`
	Finder appgateway.Finder
	Cfg    *config.Config
}

type modelRequestHandlerParams struct {
	dig.In
	Pages appoauth.ModelRequestPages `optional:"true"`
}

// provideModelRequestHandler serves the MCP Store's model request page where
// the console takes requests; nil leaves the page unrouted.
func provideModelRequestHandler(p modelRequestHandlerParams) *oauthhttp.ModelRequestHandler {
	if p.Pages == nil {
		return nil
	}
	return oauthhttp.NewModelRequestHandler(p.Pages)
}

// providePersonalKeyHandler serves the MCP Store's personal key page where
// the plane can issue keys; nil leaves the page unrouted.
func providePersonalKeyHandler(p personalKeyHandlerParams) *oauthhttp.PersonalKeyHandler {
	if p.Pages == nil {
		return nil
	}
	gateways := resolver.NewGatewayResolver(p.Finder, p.Cfg.Server.MCPBaseDomain, p.Cfg.Server.MCPExtraBaseDomains...)
	return oauthhttp.NewPersonalKeyHandler(p.Pages, gateways, oauthhttp.FlowCookies{AllowInsecure: p.Cfg.Server.OAuthInsecureCookies})
}
