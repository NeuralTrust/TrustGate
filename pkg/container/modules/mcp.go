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
	appsecretref "github.com/NeuralTrust/TrustGate/pkg/app/secretref"
	"log/slog"
	"time"

	mcphttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/mcp"
	registryhttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/registry"
	appa2a "github.com/NeuralTrust/TrustGate/pkg/app/a2a"
	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/app/identity/sts"
	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	"github.com/NeuralTrust/TrustGate/pkg/app/mcpoauth"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	appopenapi "github.com/NeuralTrust/TrustGate/pkg/app/openapi"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	appregistry "github.com/NeuralTrust/TrustGate/pkg/app/registry"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/console"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	infrasts "github.com/NeuralTrust/TrustGate/pkg/infra/identity/sts"
	"github.com/NeuralTrust/TrustGate/pkg/infra/jsrun"
	mcpclient "github.com/NeuralTrust/TrustGate/pkg/infra/mcp/client"
	mcpopenapi "github.com/NeuralTrust/TrustGate/pkg/infra/mcp/openapi"
	infraoauth "github.com/NeuralTrust/TrustGate/pkg/infra/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/infra/ratelimit"
	vaultrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/vault"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"go.uber.org/dig"
)

func MCP(c *container.Container) error {
	if err := c.Provide(mcpclient.New); err != nil {
		return err
	}
	if err := c.Provide(func(client *mcpclient.Client, logger *slog.Logger, compiler appopenapi.Compiler) appmcp.Dialer {
		remote := mcpclient.NewCachedDialer(client, logger)
		return mcpopenapi.NewDialer(remote, compiler)
	}); err != nil {
		return err
	}
	if err := c.Provide(func() sts.IdPTokenClient {
		return infrasts.NewTokenClient(nil)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(signer sts.TokenSigner, credentials appauth.CredentialFinder, idp sts.IdPTokenClient) sts.Exchanger {
		return sts.NewExchanger(signer, credentials, idp)
	}); err != nil {
		return err
	}
	if err := c.Provide(func() appoauth.ProviderClient {
		return infraoauth.NewProviderClient(nil)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cc cache.Client) *infraoauth.ConnectStore {
		return infraoauth.NewConnectStore(cc.RedisClient())
	}); err != nil {
		return err
	}
	if err := c.Provide(func(s *infraoauth.ConnectStore) appoauth.ConnectStore { return s }); err != nil {
		return err
	}
	if err := c.Provide(func(s *infraoauth.ConnectStore) appoauth.ClientStore { return s }); err != nil {
		return err
	}
	if err := c.Provide(provideCatalogReapply); err != nil {
		return err
	}
	if err := c.Provide(func(clients appoauth.ClientStore, cfg *config.Config) appoauth.UpstreamRegistrar {
		return infraoauth.NewUpstreamRegistrar(clients, nil, infraoauth.WithClientName(cfg.Server.MCPOAuthClientName))
	}); err != nil {
		return err
	}
	if err := c.Provide(func(connect appoauth.ConnectService) (appstore.CredentialRevoker, error) {
		src, ok := connect.(infraoauth.RevocationAuthSource)
		if !ok {
			return nil, fmt.Errorf("mcp: connect service does not resolve revocation auth")
		}
		return infraoauth.NewTokenRevoker(src, nil), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(provideConnectAttemptLimiter); err != nil {
		return err
	}
	if err := c.Provide(appoauth.NewConnectAuditor); err != nil {
		return err
	}
	if err := c.Provide(provideConnectHandoff); err != nil {
		return err
	}
	if err := c.Provide(provideConnectService); err != nil {
		return err
	}
	if err := c.Provide(provideConfigureService); err != nil {
		return err
	}
	if err := c.Provide(providePersonalKeyPages); err != nil {
		return err
	}
	if err := c.Provide(provideModelAccessConsole); err != nil {
		return err
	}
	if err := c.Provide(provideModelRequestPages); err != nil {
		return err
	}
	if err := c.Provide(provideEndUserConnectionsService); err != nil {
		return err
	}
	if err := c.Provide(func(
		exchanger sts.Exchanger,
		vault vaultdomain.Repository,
		connect appoauth.ConnectService,
		provider appoauth.ProviderClient,
		logger *slog.Logger,
	) appmcp.CredentialResolver {
		return appmcp.NewCredentialResolver(exchanger, vault, connect, provider, logger)
	}); err != nil {
		return err
	}
	if err := c.Provide(provideComposer); err != nil {
		return err
	}
	if err := c.Provide(func(registries appregistry.RuntimeFinder, dialer appmcp.Dialer) appmcp.Introspector {
		return appmcp.NewIntrospector(registries, dialer)
	}); err != nil {
		return err
	}
	if err := c.Provide(registryhttp.NewListRegistryToolsHandler); err != nil {
		return err
	}
	if err := c.Provide(provideRegistrySharedAccounts); err != nil {
		return err
	}
	if err := c.Provide(registryhttp.NewSharedAccountHandler); err != nil {
		return err
	}
	if err := c.Provide(provideRegistryUserHeaders); err != nil {
		return err
	}
	if err := c.Provide(registryhttp.NewUserHeadersHandler); err != nil {
		return err
	}
	if err := c.Provide(appmcp.NewPluginRunner); err != nil {
		return err
	}
	if err := c.Provide(func(connect appoauth.ConnectService) appmcp.ConnectionGateway {
		return connect
	}); err != nil {
		return err
	}
	if err := c.Provide(appmcp.NewConnectionTool); err != nil {
		return err
	}
	if err := c.Provide(provideRPCGateway); err != nil {
		return err
	}
	return c.Provide(provideMCPHandler)
}

// mcpHandlerParams wires the MCP HTTP handler. Installs is optional: when present
// the notification stream also watches the caller's Store installations, so a
// self-service install pushes tools/list_changed like connecting an account does.
type mcpHandlerParams struct {
	dig.In

	Config *config.Config

	Gateway   *mcphttp.RPCGateway
	Vault     vaultdomain.Repository
	Installs  installationdomain.Repository `optional:"true"`
	Consumers appconsumer.DataFinder        `optional:"true"`
}

func provideMCPHandler(p mcpHandlerParams) *mcphttp.Handler {
	// The watcher fingerprints the Store surface with the same scoper the
	// dispatcher applies to tools/list, so an admin revoking a grant pushes
	// tools/list_changed to the affected user's clients.
	surface := appmcp.NewSurfaceWatcher(p.Vault, p.Installs, appmcp.WithSurfaceScoper(p.Gateway.StoreScoper()))
	return mcphttp.NewHandler(p.Gateway, surface, mcphttp.WithConsumerFinder(p.Consumers), mcphttp.WithClientIPResolver(requestmeta.NewIPResolver(p.Config.ClientIP.Mode, p.Config.ClientIP.TrustedProxyCIDRs)))
}

// composerParams wires the MCP composer. Installs is optional: present on the
// full plane (Postgres) and the DB-less data plane (gRPC channel), absent on a
// SEARCH-only plane. When present it powers the per-user URL-variable resolver so
// catalog servers whose URL carries placeholders (Snowflake, ServiceNow, …) dial
// each principal's own upstream.
type composerParams struct {
	dig.In

	Dialer   appmcp.Dialer
	Creds    appmcp.CredentialResolver
	Manager  *cache.TTLMapManager
	Logger   *slog.Logger
	Installs installationdomain.Repository `optional:"true"`
	Vault    vaultdomain.Repository        `optional:"true"`
}

func provideComposer(p composerParams) appmcp.Composer {
	var opts []appmcp.ComposerOption
	if p.Installs != nil {
		opts = append(opts, appmcp.WithURLValues(appmcp.NewURLValueResolver(p.Installs, p.Vault)))
	}
	return appmcp.NewComposer(p.Dialer, p.Creds, p.Manager.GetTTLMap(cache.MCPToolsTTLName), p.Logger, opts...)
}

type connectServiceParams struct {
	dig.In

	Store      appoauth.ConnectStore
	Vault      vaultdomain.Repository
	Consumers  appconsumer.DataFinder
	Provider   appoauth.ProviderClient
	Registrar  appoauth.UpstreamRegistrar
	Auditor    appoauth.ConnectAuditor
	Shared     mcpoauth.Provider
	Userinfo   appoauth.UserInfoClient
	Catalog    appcatalog.MCPServerCatalog `optional:"true"`
	Registries registrydomain.Repository   `optional:"true"`
	// Present where installs are: a templated server's OAuth server is then
	// discovered at the URL the principal dials, filled in from their install.
	Installs installationdomain.Repository `optional:"true"`
	Handoff  appoauth.ConnectHandoff
	// Clients names the app a connect link was minted from.
	Clients appoauth.FlowStore `optional:"true"`
	// Ensurer persists a safe catalog correction; the viewer applies it to this
	// connect without waiting for the next config snapshot.
	Ensurer appstore.RegistryEnsurer `optional:"true"`
	Reapply *appstore.CatalogReapply `optional:"true"`
}

type connectHandoffParams struct {
	dig.In

	Store appoauth.ConnectStore
	// Gateways and Config decide which hosts of a ticket's gateway a
	// connection may be started from; without them only the callback origin.
	Gateways appgateway.Finder `optional:"true"`
	Config   *config.Config    `optional:"true"`
}

type rpcGatewayParams struct {
	dig.In

	Composer    appmcp.Composer
	Plugins     *appmcp.PluginRunner
	Limiter     ratelimitapp.Checker
	Connections appmcp.ConnectionTool
	Shared      mcpoauth.Provider
	Catalog     appcatalog.MCPServerCatalog `optional:"true"`
	// Install path — present on the full/control plane only. When any is absent
	// the Store offers SEARCH but not INSTALL (e.g. the Redis data plane, which
	// has no installation store yet).
	Registries registrydomain.Repository     `optional:"true"`
	Installs   installationdomain.Repository `optional:"true"`
	// Grants is the Store access model (who may use which catalog server or
	// instance). The full plane reads Postgres, the data plane the snapshot.
	// Absent, nothing is granted under Selected access (fail closed).
	Grants storeaccessdomain.Reader `optional:"true"`
	// Policies are the per-principal access levels the Store mode is resolved
	// from live (own → groups → gateway default). Absent, the legacy token claim
	// / gateway default rule applies.
	Policies storeaccessdomain.PolicyReader `optional:"true"`
	// Ensurer materialises the shared registry on a self-service install. The
	// full plane provides the direct (Creator-backed) implementation; the data
	// plane provides the gRPC-client one. Absent on SEARCH-only planes, where a
	// self-service install downgrades to a pending request.
	Ensurer appstore.RegistryEnsurer `optional:"true"`
	// Reapply corrects a stale catalog instance on install. Absent, install
	// keeps the stored row.
	Reapply *appstore.CatalogReapply `optional:"true"`
	// Configure mints the hosted-form link where a user enters a server's per-user
	// URL variables. Nil on planes without the installation/vault stores; then the
	// install tool reports the needed variables but offers no link.
	Configure appoauth.ConfigureService `optional:"true"`
	// Connect mints the OAuth connect link the install returns for a server that
	// needs the user's own account (the install's second step).
	Connect appoauth.ConnectService `optional:"true"`
	// PersonalKeys mints the link to the personal key page. Nil where no key
	// can be issued; the Store then offers no personal key tool.
	PersonalKeys appoauth.PersonalKeyPages `optional:"true"`
	// Auths and StoreModels answer the Store's models tool: the caller's
	// personal key, and the models its links reach as /store/v1/models lists
	// them. Either absent, the Store offers no models tool.
	Auths       authdomain.Repository `optional:"true"`
	StoreModels appproxy.StoreModels  `optional:"true"`
	// ModelAccess and ModelRequests answer the Store's request tool: the
	// console the request is checked with and filed in, and the page the
	// person writes their reason on. Either absent, the tool stays dark.
	ModelAccess   appoauth.ModelAccessConsole `optional:"true"`
	ModelRequests appoauth.ModelRequestPages  `optional:"true"`
	// Vault, Revoker and Logger release a per-user OAuth credential when
	// uninstall removes the last installation that uses it. Absent, uninstall
	// only removes the installation row. Logger also reports the Store reads
	// that search answers around, such as unreadable custom servers.
	Vault   vaultdomain.Repository     `optional:"true"`
	Revoker appstore.CredentialRevoker `optional:"true"`
	Logger  *slog.Logger               `optional:"true"`
	Cfg     *config.Config
	// Snapshot is how this pod's registry list was loaded. On the data plane a
	// last-known-good or stale list must not be bridged from the catalog.
	Snapshot *configsync.SnapshotStatus `optional:"true"`
	// SecretRefs resolves the secret references of the Store's shelf
	// registries, which the scoper reads outside the gateway's runtime data.
	SecretRefs appsecretref.Materializer `optional:"true"`
	// Forwarder and AgentAccess let the Store call the A2A agents published
	// to people. Either absent, the Store offers no agent tools.
	Forwarder   *appa2a.Forwarder                   `optional:"true"`
	AgentAccess storeaccessdomain.AgentAccessReader `optional:"true"`
}

// storeModelsAdapter answers the Store's models tool with the proxy's own
// /store/v1/models listing, so the two never disagree.
type storeModelsAdapter struct {
	models appproxy.StoreModels
}

func (a storeModelsAdapter) StoreModels(ctx context.Context, links []appconsumer.StoreLink, data *appconsumer.Data) ([]appmcp.StoreModel, error) {
	listed, err := a.models.List(ctx, appproxy.StoreModelsInput{Links: links, Data: data})
	if err != nil || listed == nil {
		return nil, err
	}
	out := make([]appmcp.StoreModel, 0, len(listed.Data))
	for _, card := range listed.Data {
		out = append(out, appmcp.StoreModel{ID: card.ID, Provider: card.OwnedBy})
	}
	return out, nil
}

func provideRPCGateway(p rpcGatewayParams) (*mcphttp.RPCGateway, error) {
	catalog := p.Catalog
	if catalog == nil {
		loaded, err := appcatalog.NewMCPServerCatalog(p.Shared)
		if err != nil {
			return nil, err
		}
		catalog = loaded
	}

	var installer appstore.Installer
	if p.Registries != nil && p.Installs != nil {
		made, err := appstore.NewInstaller(catalog, p.Registries, p.Installs, p.Grants, p.Ensurer,
			catalogInstallOptions(p.Vault, p.Revoker, p.Logger, p.Reapply)...)
		if err != nil {
			return nil, err
		}
		installer = made
	}

	var registries appstore.RegistryLister
	if p.Registries != nil {
		registries = p.Registries
	}
	var grants storeaccessdomain.Reader
	if p.Grants != nil {
		grants = p.Grants
	}
	var configure appmcp.ConfigureGateway
	if p.Configure != nil {
		configure = p.Configure
	}
	var connect appmcp.ServerConnectGateway
	if p.Connect != nil {
		connect = p.Connect
	}
	modes := appstore.NewModeResolver(p.Policies)
	storeOpts := []appmcp.StoreToolOption{appmcp.WithStoreToolModes(modes), appmcp.WithStoreToolLogger(p.Logger)}
	if p.PersonalKeys != nil {
		storeOpts = append(storeOpts, appmcp.WithStoreToolPersonalKeys(p.PersonalKeys, p.Cfg.Server.GatewayBaseDomain))
	}
	if p.Auths != nil && p.StoreModels != nil {
		storeOpts = append(storeOpts, appmcp.WithStoreToolModels(p.Auths, storeModelsAdapter{models: p.StoreModels}, p.Cfg.Server.GatewayBaseDomain))
	}
	if p.ModelAccess != nil && p.ModelRequests != nil {
		storeOpts = append(storeOpts, appmcp.WithStoreToolModelRequests(p.ModelAccess, p.ModelRequests))
	}
	store, err := appmcp.NewStoreToolWithInstaller(catalog, installer, registries, grants, configure, connect, storeOpts...)
	if err != nil {
		return nil, err
	}
	gateway := mcphttp.NewRPCGatewayWithMetaTools(p.Composer, p.Plugins, p.Limiter, p.Connections, store)

	// The inventory meta-tool reads the composed surface, and the catalog fills
	// in what a server that is not serving yet would offer. The Store tool
	// answers the other half — the servers this principal may add and has not —
	// off the same grants and mode its own search reads.
	inventory, err := appmcp.NewInventoryTool(p.Composer, catalog, appmcp.WithInventoryStoreOffer(storeOfferReader(store)))
	if err != nil {
		return nil, err
	}
	gateway = gateway.WithInventoryTool(inventory)

	// Code Mode programs answer inside the tools/call response, so they stop
	// with the margin under the write deadline agent calls keep. The engine is
	// compiled once per process; compile it now, off the request path, so the
	// first program does not wait for it.
	programLimits := jsrun.Limits{}
	if deadline := p.Cfg.Server.WriteTimeout * 3 / 4; deadline > 0 && deadline < jsrun.DefaultLimits.Timeout {
		programLimits.Timeout = deadline
	}
	gateway = gateway.WithPrograms(jsrun.New(programLimits, 0))
	go jsrun.Warm()

	if p.Forwarder != nil && p.AgentAccess != nil {
		// An agent call answers inside the tools/call response, so it gives up
		// with the same margin under the server's write deadline the
		// notification stream keeps.
		agents, err := appmcp.NewAgentTools(p.Forwarder, p.AgentAccess, p.Cfg.Server.WriteTimeout*3/4)
		if err != nil {
			return nil, err
		}
		gateway = gateway.WithAgentTools(agents)
	}

	if p.Installs != nil && p.Registries != nil {
		scoperOpts := []appstore.ScoperOption{
			appstore.WithScoperModes(modes),
			appstore.WithScoperCatalog(catalog),
		}
		if p.SecretRefs != nil {
			scoperOpts = append(scoperOpts, appstore.WithScoperSecretRefs(p.SecretRefs))
		}
		if p.Snapshot != nil {
			status := p.Snapshot
			scoperOpts = append(scoperOpts, appstore.WithScoperSnapshot(func(maxAge time.Duration) bool {
				return snapshotStandInAllowed(status, maxAge)
			}))
		}
		scoper, err := appstore.NewScoper(p.Installs, p.Registries, grants, scoperOpts...)
		if err != nil {
			return nil, err
		}
		gateway = gateway.WithStoreScoper(scoper)
	}
	return gateway, nil
}

// snapshotStandInAllowed reports whether a missing registry may be served from
// the catalog. A nil status is not a snapshot plane. Last-known-good is not,
// and neither is a live snapshot whose last successful converge is older than
// the stand-in window: the database may already hold the registry, including
// one an administrator turned off. Age is the wrong clock here. It counts from
// the apply, and a not-modified converge of an already-live snapshot does not
// reset it, so a quiet gateway would stop bridging a first install.
func snapshotStandInAllowed(status *configsync.SnapshotStatus, maxAge time.Duration) bool {
	if status == nil {
		return true
	}
	if status.Info().State != configsync.SnapshotLive {
		return false
	}
	return status.ConvergedWithin(maxAge)
}

// configureServiceParams wires the MCP-Store per-user configure flow. Every dep
// is optional so the provider degrades to nil on a plane that lacks the
// installation or vault stores (e.g. a SEARCH-only proxy); the install tool then
// simply offers no configure link.
type configureServiceParams struct {
	dig.In

	Store     appoauth.ConnectStore         `optional:"true"`
	Consumers appconsumer.DataFinder        `optional:"true"`
	Vault     vaultdomain.Repository        `optional:"true"`
	Reapply   *appstore.CatalogReapply      `optional:"true"`
	Installs  installationdomain.Repository `optional:"true"`
	Catalog   appcatalog.MCPServerCatalog   `optional:"true"`
	Shared    mcpoauth.Provider
	// Registries, Ensurer and Gateways let a configure-before-install submission
	// run through the same governed installer the install tool uses (shelf,
	// approval, group gates, self-service materialisation). Without Registries the
	// form can only update an existing installation, never create one.
	Registries registrydomain.Repository      `optional:"true"`
	Grants     storeaccessdomain.Reader       `optional:"true"`
	Policies   storeaccessdomain.PolicyReader `optional:"true"`
	Ensurer    appstore.RegistryEnsurer       `optional:"true"`
	Gateways   gatewaydomain.Repository       `optional:"true"`
	Revoker    appstore.CredentialRevoker     `optional:"true"`
	Logger     *slog.Logger                   `optional:"true"`
	Config     *config.Config
}

func provideConfigureService(p configureServiceParams) (appoauth.ConfigureService, error) {
	if p.Store == nil || p.Consumers == nil || p.Vault == nil || p.Installs == nil {
		return nil, nil
	}
	catalog := p.Catalog
	if catalog == nil {
		loaded, err := appcatalog.NewMCPServerCatalog(p.Shared)
		if err != nil {
			return nil, err
		}
		catalog = loaded
	}
	var opts []appoauth.ConfigureOption
	if p.Registries != nil {
		installer, err := appstore.NewInstaller(catalog, p.Registries, p.Installs, p.Grants, p.Ensurer,
			catalogInstallOptions(p.Vault, p.Revoker, p.Logger, p.Reapply)...)
		if err != nil {
			return nil, err
		}
		opts = append(opts, appoauth.WithConfigureInstaller(installer))
	}
	if p.Gateways != nil {
		// The form-driven first install runs the same live mode decision as the
		// install tool: the principal's policy, else the gateway default.
		gateways := p.Gateways
		modes := appstore.NewModeResolver(p.Policies)
		opts = append(opts, appoauth.WithConfigureOpenMode(func(
			ctx context.Context,
			gatewayID ids.GatewayID,
			principalSub string,
			groups []string,
		) bool {
			gw, err := gateways.FindByID(ctx, gatewayID)
			if err != nil || gw == nil {
				return false // unknown gateway: fail closed to curated
			}
			// Resolved for the requester the ticket names. Reading the caller from
			// the context instead would find nobody on a browser request and answer
			// with the gateway default, ignoring the principal's own Store policy.
			return appstore.ResolveMode(appgateway.WithGateway(ctx, gw), modes, appstore.ModeQuery{
				GatewayID: gatewayID,
				Subject:   principalSub,
				Groups:    groups,
				Fallback:  appstore.EffectiveStoreMode(appgateway.WithGateway(ctx, gw)),
			}) == gatewaydomain.StoreModeOpen
		}))
	}
	return appoauth.NewConfigureService(p.Store, p.Consumers, catalog, p.Installs, p.Vault, opts...), nil
}

func provideConnectHandoff(p connectHandoffParams) appoauth.ConnectHandoff {
	if p.Gateways == nil || p.Config == nil {
		return appoauth.NewConnectHandoff(p.Store, nil)
	}
	domains := append([]string{p.Config.Server.MCPBaseDomain}, p.Config.Server.MCPExtraBaseDomains...)
	return appoauth.NewConnectHandoff(p.Store, p.Gateways, domains...)
}

type catalogReapplyParams struct {
	dig.In

	Catalog  appcatalog.MCPServerCatalog `optional:"true"`
	Shared   mcpoauth.Provider
	Saver    appstore.CatalogTargetSaver   `optional:"true"`
	Vault    vaultdomain.Repository        `optional:"true"`
	DCR      *infraoauth.ConnectStore      `optional:"true"`
	Installs installationdomain.Repository `optional:"true"`
	Logger   *slog.Logger                  `optional:"true"`
}

func provideCatalogReapply(p catalogReapplyParams) (*appstore.CatalogReapply, error) {
	catalog := p.Catalog
	if catalog == nil {
		loaded, err := appcatalog.NewMCPServerCatalog(p.Shared)
		if err != nil {
			return nil, err
		}
		catalog = loaded
	}
	var dcr appstore.DynamicClientChecker
	if p.DCR != nil {
		dcr = p.DCR
	}
	return appstore.NewCatalogReapply(catalog, p.Saver, p.Vault, dcr, p.Installs, p.Logger)
}

func catalogInstallOptions(
	vault vaultdomain.Repository,
	revoker appstore.CredentialRevoker,
	logger *slog.Logger,
	reapply *appstore.CatalogReapply,
) []appstore.InstallerOption {
	opts := []appstore.InstallerOption{appstore.WithUninstallCredentials(vault, revoker, logger)}
	if reapply != nil {
		opts = append(opts, appstore.WithCatalogInstanceRefresh(reapply))
	}
	return opts
}

func provideConnectService(p connectServiceParams) (appoauth.ConnectService, error) {
	catalog := p.Catalog
	if catalog == nil {
		loaded, err := appcatalog.NewMCPServerCatalog(p.Shared)
		if err != nil {
			return nil, err
		}
		catalog = loaded
	}
	var registries appoauth.RegistryLister
	if p.Registries != nil {
		registries = p.Registries
	}
	var opts []appoauth.ConnectOption
	if p.Installs != nil {
		opts = append(opts, appoauth.WithConnectURLValues(appmcp.NewURLValueResolver(p.Installs, p.Vault)))
	}
	opts = append(opts, appoauth.WithConnectHandoff(p.Handoff))
	if p.Clients != nil {
		opts = append(opts, appoauth.WithConnectClients(p.Clients))
	}
	if p.Reapply != nil {
		opts = append(opts, appoauth.WithCatalogInstanceRefresh(p.Ensurer, p.Reapply))
	}
	return appoauth.NewConnectService(
		p.Store,
		p.Vault,
		p.Consumers,
		p.Provider,
		p.Registrar,
		p.Auditor,
		p.Shared,
		p.Userinfo,
		catalog,
		registries,
		opts...,
	), nil
}

func provideConnectAttemptLimiter(
	cfg *config.Config,
	cc cache.Client,
	_ vaultdomain.Encrypter,
) appoauth.ConnectAttemptLimiter {
	if !cfg.MCPConnectRateLimit.Enabled {
		return appoauth.NewNoopConnectAttemptLimiter()
	}
	return ratelimit.NewConnectAttemptLimiter(
		cc.RedisClient(),
		cfg.Server.SecretKey,
		cfg.MCPConnectRateLimit,
	)
}

// MCPVaultPostgres provides the control-plane vault: Postgres for what this
// plane writes, with the shared Redis vault behind it for reads. In a deployed
// topology the connect flow runs on the DB-less MCP data plane, which writes
// per-user upstream credentials to Redis (MCPVaultRedis) — without the fallback
// every control-plane read reports those people as never connected, which is
// what the Portal showed for an account linked from an MCP client.
func MCPVaultPostgres(c *container.Container) error {
	return c.Provide(func(
		conn *database.Connection,
		cc cache.Client,
		cipher vaultdomain.Encrypter,
	) vaultdomain.Repository {
		postgres := vaultrepo.NewRepository(conn, cipher)
		rc := cc.RedisClient()
		if rc == nil {
			return postgres
		}
		return vaultrepo.NewFallbackRepository(postgres, vaultrepo.NewRedisRepository(rc, cipher))
	})
}

func MCPVaultRedis(c *container.Container) error {
	return c.Provide(func(cc cache.Client, cipher vaultdomain.Encrypter, logger *slog.Logger) vaultdomain.Repository {
		vaultrepo.WarnIfVolatile(context.Background(), cc.RedisClient(), logger)
		return vaultrepo.NewRedisRepository(cc.RedisClient(), cipher)
	})
}

// provideRegistryUserHeaders serves an admin's view of the per-user header
// values people hold for an instance.
func provideRegistryUserHeaders(
	registries appregistry.Finder,
	vault vaultdomain.Repository,
	connect appoauth.ConnectService,
	logger *slog.Logger,
) appregistry.UserHeaderAdmin {
	return appregistry.NewUserHeaderAdmin(registries, vault, connect, logger)
}

// provideRegistrySharedAccounts serves the account an MCP instance holds for
// every caller. It is the connect service the runtime already uses, minting the
// ticket for the instance instead of for whoever is calling.
func provideRegistrySharedAccounts(
	registries appregistry.Finder,
	vault vaultdomain.Repository,
	connect appoauth.ConnectService,
) appregistry.SharedAccountService {
	return appregistry.NewSharedAccountService(registries, vault, connect)
}

func provideEndUserConnectionsService(
	apiKeys appauth.APIKeyFinder,
	consumers appconsumer.DataFinder,
	connect appoauth.ConnectService,
	limiter appoauth.ConnectAttemptLimiter,
) appoauth.EndUserConnectionsService {
	return appoauth.NewEndUserConnectionsService(apiKeys, consumers, connect, limiter)
}

// storeOfferReader exposes the Store tool's view of what a principal may
// install, when the wired tool offers one. A StoreTool built without it leaves
// the inventory reporting the surface alone.
func storeOfferReader(store appmcp.StoreTool) appmcp.StoreOfferReader {
	reader, ok := store.(appmcp.StoreOfferReader)
	if !ok {
		return nil
	}
	return reader
}

type personalKeyPagesParams struct {
	dig.In
	Cache   cache.Client
	Proxy   appoauth.AuthProxy
	Issuer  appauth.PersonalKeyIssuer `optional:"true"`
	Limiter appoauth.ConnectAttemptLimiter
	Logger  *slog.Logger
}

// providePersonalKeyPages lights up the MCP Store's personal key page where a
// key can be issued: the control plane's own issuer, or the config-sync
// client on a data plane with no database. Nil leaves the page and the Store
// tool that links to it dark.
func providePersonalKeyPages(p personalKeyPagesParams) (appoauth.PersonalKeyPages, error) {
	if p.Issuer == nil {
		return nil, nil
	}
	signIn, ok := p.Proxy.(appoauth.BrowserSignIn)
	if !ok {
		return nil, nil
	}
	return appoauth.NewPersonalKeyPages(infraoauth.NewPersonalKeyPageStore(p.Cache.RedisClient()), signIn, p.Issuer, p.Limiter, p.Logger)
}

// provideModelAccessConsole is the console a request for a provider's models
// is checked with and filed in, when CONSOLE_MODEL_REQUESTS_URL is set. Nil
// leaves the Store's request tool dark; users then ask from the Portal.
func provideModelAccessConsole(cfg *config.Config) (appoauth.ModelAccessConsole, error) {
	endpoint := cfg.Server.ConsoleModelRequestsURL
	if endpoint == "" {
		return nil, nil
	}
	client, err := console.NewModelAccessRequests(endpoint, cfg.Server.SecretKey, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", commonerrors.ErrInvalidConfig, err)
	}
	return client, nil
}

type modelRequestPagesParams struct {
	dig.In
	Cache   cache.Client
	Console appoauth.ModelAccessConsole `optional:"true"`
}

// provideModelRequestPages lights up the page a person files a request for a
// provider's models from, where the console takes them. Nil leaves the page
// and the Store tool that links to it dark.
func provideModelRequestPages(p modelRequestPagesParams) (appoauth.ModelRequestPages, error) {
	if p.Console == nil {
		return nil, nil
	}
	return appoauth.NewModelRequestPages(infraoauth.NewModelRequestStore(p.Cache.RedisClient()), p.Console)
}
