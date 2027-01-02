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
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appsnapshot "github.com/NeuralTrust/TrustGate/pkg/app/configsnapshot"
	"github.com/NeuralTrust/TrustGate/pkg/app/configsyncport"
	appconfigsyncrevocation "github.com/NeuralTrust/TrustGate/pkg/app/configsyncrevocation"
	"github.com/NeuralTrust/TrustGate/pkg/app/mcpoauth"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	appusage "github.com/NeuralTrust/TrustGate/pkg/app/usage"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	configsyncrevocation "github.com/NeuralTrust/TrustGate/pkg/domain/configsyncrevocation"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	ratelimitdomain "github.com/NeuralTrust/TrustGate/pkg/domain/ratelimit"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	sessionrevocation "github.com/NeuralTrust/TrustGate/pkg/domain/sessionrevocation"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/auth/jwt"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache/subscriber"
	infrasnapshot "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	configsyncgrpc "github.com/NeuralTrust/TrustGate/pkg/infra/configsync/grpc"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	lkgrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/configsnapshotlkg"
	configsyncconnrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/configsyncconn"
	configsyncrevocationrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/configsyncrevocation"
	outboxrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/outbox"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"go.opentelemetry.io/otel"
	"go.uber.org/dig"
)

type compilerReaders struct {
	dig.In
	Gateways   gatewaydomain.Repository
	Consumers  consumerdomain.Repository
	Registries registrydomain.Repository
	Policies   policydomain.Repository
	Auths      authdomain.Repository
	Catalog    catalogdomain.Repository
	// Grants and Policies put the MCP Store access grants and per-principal
	// levels into every snapshot.
	Grants        storeaccessdomain.Repository
	StorePolicies storeaccessdomain.PolicyRepository
	StoreEveryone storeaccessdomain.EveryoneRepository
	StoreAgents   storeaccessdomain.AgentAccessRepository
	// TenantCaps puts each tenant's plan caps into the snapshots that carry its
	// gateways.
	TenantCaps ratelimitdomain.TenantCapsRepository
	// SessionRevocations puts default-IdP revocations into each gateway's snapshot.
	SessionRevocations sessionrevocation.Store
	// KeyGroupBudgets puts the group budgets into each gateway's snapshot.
	KeyGroupBudgets keygroupdomain.Repository
	// OAuthClients puts the confidential OAuth clients into each gateway's
	// snapshot.
	OAuthClients oauthclientdomain.Repository
}

// ControlConfigSync registers the control-plane half of the gRPC-based config
// sync: the snapshot compiler over the live repositories, the atomic holder the
// gRPC server serves from, the protobuf codec, the connection hub that fans
// version notices out to connected data planes, the ConfigSync gRPC service and
// its TLS/auth-guarded server, the debounced dispatcher that compiles snapshots
// and drains the change-marker outbox, and the version-bump signaler the admin
// write use cases call. The dispatcher and gRPC server are started in the
// control/run run funcs; nothing here resolves on the data plane graph.
func ControlConfigSync(c *container.Container) error {
	if err := c.Provide(func(r compilerReaders, shared mcpoauth.Provider, conn *database.Connection, cfg *config.Config, logger *slog.Logger) (*appsnapshot.Compiler, error) {
		keys, err := playgroundSnapshotKeys(cfg)
		if err != nil {
			return nil, err
		}
		return appsnapshot.NewCompiler(
			r.Gateways, r.Consumers, r.Registries, r.Policies, r.Auths, r.Catalog, logger,
			appsnapshot.WithStoreGrants(r.Grants),
			appsnapshot.WithStorePolicies(r.StorePolicies),
			appsnapshot.WithStoreEveryone(r.StoreEveryone),
			appsnapshot.WithStoreAgentAccess(r.StoreAgents),
			appsnapshot.WithKeyGroupBudgets(r.KeyGroupBudgets),
			appsnapshot.WithOAuthClients(r.OAuthClients),
			appsnapshot.WithPlaygroundTokenKeys(keys),
			appsnapshot.WithTenantCaps(r.TenantCaps),
			appsnapshot.WithSessionRevocations(r.SessionRevocations, cfg.Server.MCPDefaultIdP.SessionMaxAge),
			appsnapshot.WithSharedOAuth(shared),
			appsnapshot.WithUsageEnforcement(cfg.Usage.Enabled),
			appsnapshot.WithConsistentReads(conn),
		), nil
	}); err != nil {
		return err
	}
	if err := c.Provide(appsnapshot.NewHolder); err != nil {
		return err
	}
	if err := c.Provide(newSnapshotSealingKeyring); err != nil {
		return err
	}
	if err := c.Provide(newSnapshotCodecOptions); err != nil {
		return err
	}
	if err := c.Provide(func(opts []infrasnapshot.CodecOption) infrasnapshot.Codec {
		return infrasnapshot.NewCodec(opts...)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(codec infrasnapshot.Codec) configsync.SnapshotCodec[*readmodel.Snapshot] {
		return codec
	}); err != nil {
		return err
	}
	if err := c.Provide(func(r *outboxrepo.Repository) configsyncport.OutboxRepository {
		return r
	}); err != nil {
		return err
	}
	if err := c.Provide(configsyncconnrepo.NewRepository); err != nil {
		return err
	}
	if err := c.Provide(func(r *configsyncconnrepo.Repository) configsyncgrpc.ConnectionStore {
		return r
	}); err != nil {
		return err
	}
	if err := provideSecretStoresAdmin(c); err != nil {
		return err
	}
	if err := c.Provide(func(logger *slog.Logger, store configsyncgrpc.ConnectionStore) *configsyncgrpc.Hub {
		return configsyncgrpc.NewHub(logger, store)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(hub *configsyncgrpc.Hub) configsyncport.VersionBroadcaster {
		return hub
	}); err != nil {
		return err
	}
	if err := c.Provide(func(hub *configsyncgrpc.Hub, holder *appsnapshot.Holder, cfg *config.Config, usage appusage.Reader, gateways gatewaydomain.Repository, logger *slog.Logger, revocations configsyncgrpc.RevocationChecker, auth *configsyncgrpc.AuthInterceptor, sealing *crypto.SealingKeyring, codec infrasnapshot.Codec) *configsyncgrpc.Service {
		opts := []configsyncgrpc.ServiceOption{configsyncgrpc.WithLegacyTokenReports(auth)}
		if cfg.Usage.Enabled {
			opts = append(opts, configsyncgrpc.WithUsage(usage, gateways))
		}
		if sealing != nil {
			opts = append(opts, configsyncgrpc.WithSealing(sealing, codec))
		}
		return configsyncgrpc.NewService(hub, holder, logger, revocations, opts...)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(svc *configsyncgrpc.Service) snapshotpb.ConfigSyncServer {
		return svc
	}); err != nil {
		return err
	}
	if err := c.Provide(func(repo installationdomain.Repository, ensurer appstore.RegistryEnsurer, gateways gatewaydomain.Repository, logger *slog.Logger) snapshotpb.StoreInstallationsServer {
		return configsyncgrpc.NewInstallationsService(repo, ensurer, gateways, logger)
	}); err != nil {
		return err
	}
	// The MCP Store's personal key page runs on the data plane and writes the
	// key here. The service checks the gateway against the caller's scope.
	if err := c.Provide(func(issuer appauth.PersonalKeyIssuer, gateways gatewaydomain.Repository, logger *slog.Logger) snapshotpb.PersonalKeysServer {
		return configsyncgrpc.NewPersonalKeysService(issuer, gateways, logger)
	}); err != nil {
		return err
	}
	if err := c.Provide(configsyncgrpc.NewAuthInterceptor); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config, svc snapshotpb.ConfigSyncServer, installations snapshotpb.StoreInstallationsServer, personalKeys snapshotpb.PersonalKeysServer, auth *configsyncgrpc.AuthInterceptor, logger *slog.Logger) (*configsyncgrpc.Server, error) {
		if cfg.IsDeployed() && (cfg.ConfigSync.GRPCTLSCertPath == "" || cfg.ConfigSync.GRPCTLSKeyPath == "") {
			return nil, fmt.Errorf("%w: CONFIG_SYNC_GRPC_TLS_CERT and CONFIG_SYNC_GRPC_TLS_KEY are required on the control plane in deployed environments", commonerrors.ErrInvalidConfig)
		}
		return configsyncgrpc.NewServer(cfg.ConfigSync, svc, installations, auth, logger,
			configsyncgrpc.RegisterPersonalKeys(personalKeys))
	}); err != nil {
		return err
	}
	if err := c.Provide(configsyncrevocationrepo.NewRepository); err != nil {
		return err
	}
	if err := c.Provide(func(r *configsyncrevocationrepo.Repository) configsyncrevocation.Store {
		return r
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsyncrevocation.Store) appconfigsyncrevocation.Revoker {
		return appconfigsyncrevocation.NewRevoker(store, time.Now)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config, logger *slog.Logger) appconfigsyncrevocation.Gate {
		mode := appconfigsyncrevocation.Mode(cfg.ConfigSync.RevocationMode())
		if mode == appconfigsyncrevocation.ModeEnforce && !cfg.ConfigSync.AcceptsSignedTokens() {
			logger.Warn("config-sync token revocation is enforced but the control plane only accepts the shared token, which is never revoked",
				slog.String("component", "configsync-revocation"),
				slog.String("auth_mode", cfg.ConfigSync.AuthMode))
		}
		return appconfigsyncrevocation.NewGate(mode, logger)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(g appconfigsyncrevocation.Gate) configsyncgrpc.TokenAdmitter {
		return g
	}); err != nil {
		return err
	}
	if err := c.Provide(func(g appconfigsyncrevocation.Gate) configsyncgrpc.RevocationChecker {
		return g
	}); err != nil {
		return err
	}
	if err := c.Provide(func(hub *configsyncgrpc.Hub) appconfigsyncrevocation.StreamCloser {
		return hub
	}); err != nil {
		return err
	}
	if err := c.Provide(func(store configsyncrevocation.Store, gate appconfigsyncrevocation.Gate, closer appconfigsyncrevocation.StreamCloser, cfg *config.Config, logger *slog.Logger) appconfigsyncrevocation.Refresher {
		return appconfigsyncrevocation.NewRefresher(store, gate, closer, cfg.ConfigSync.RevocationRefreshInterval(), logger)
	}); err != nil {
		return err
	}
	if err := c.Provide(lkgrepo.NewRepository); err != nil {
		return err
	}
	if err := c.Provide(func(
		compiler *appsnapshot.Compiler,
		codec configsync.SnapshotCodec[*readmodel.Snapshot],
		snapshotCodec infrasnapshot.Codec,
		holder *appsnapshot.Holder,
		broadcaster configsyncport.VersionBroadcaster,
		outbox configsyncport.OutboxRepository,
		logger *slog.Logger,
		cfg *config.Config,
		store *lkgrepo.Repository,
		// The encrypter is resolved first: in prod it provisions the shared
		// SERVER_SECRET_KEY into cfg, which the LKG key falls back to.
		_ vaultdomain.Encrypter,
		// The SDK installs the global MeterProvider the gauges register on.
		_ *o11y.SDK,
	) (*appsnapshot.Dispatcher, error) {
		var opts []appsnapshot.DispatcherOption
		if cfg.ConfigSync.AdminLKGEnabled {
			key, _ := cfg.Server.StoredSecretsKeys()
			sealer, err := infrasnapshot.NewLKGSealer(key)
			if err != nil {
				// Without a usable secret the feature cannot encrypt; the admin
				// keeps today's behaviour rather than failing to boot.
				logger.Warn("admin last-good snapshot disabled: no usable SERVER_SECRET_KEY",
					slog.String("component", "configsnapshot"), slog.String("error", err.Error()))
			} else {
				opts = append(opts, appsnapshot.WithLKG(store, sealer, appsnapshot.LKGConfig{MaxAge: cfg.ConfigSync.AdminLKGMaxAge, PersistInterval: cfg.ConfigSync.AdminLKGPersistInterval}))
			}
		}
		if cfg.ConfigSync.IncrementalCompile {
			opts = append(opts, appsnapshot.WithIncrementalCompile(snapshotCodec.Fragments(), compiler))
		}
		d := appsnapshot.NewDispatcher(compiler, codec, holder, broadcaster, outbox, logger, appsnapshot.DispatcherConfig{
			Debounce:  cfg.ConfigSync.RecompileDebounce,
			Backstop:  cfg.ConfigSync.RecompileBackstop,
			Retention: cfg.ConfigSync.OutboxRetention,
			MaxRows:   int(cfg.ConfigSync.OutboxMaxRows),
			GapExpiry: cfg.ConfigSync.OutboxGapExpiry,
		}, opts...)
		if err := appsnapshot.RegisterAdminSnapshotGauges(otel.Meter("trustgate/configsync"), d); err != nil {
			return nil, err
		}
		return d, nil
	}); err != nil {
		return err
	}
	if err := c.Provide(func(d *appsnapshot.Dispatcher) *appsnapshot.SnapshotVersionPublisher {
		return appsnapshot.NewSnapshotVersionPublisher(d)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(p *appsnapshot.SnapshotVersionPublisher, publisher cache.EventPublisher, logger *slog.Logger) configsyncport.SnapshotSignaler {
		return infrasnapshot.NewDistributedSignaler(p, publisher, logger)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(d *appsnapshot.Dispatcher) subscriber.SnapshotSignaler {
		return d
	}); err != nil {
		return err
	}
	return c.Provide(subscriber.NewSnapshotDirtyEventSubscriber)
}

// playgroundSnapshotKeys turns the configured playground verification keys into
// the snapshot entries every compiled snapshot carries, with PEMs normalized so
// data planes parse them as-is. Parsing here fails boot on a malformed key
// rather than shipping a key no data plane can use.
func playgroundSnapshotKeys(cfg *config.Config) ([]readmodel.VerificationKey, error) {
	entries := cfg.Playground.TokenPublicKeys
	if len(entries) == 0 {
		return nil, nil
	}
	if _, err := jwt.StaticPlaygroundKeys(entries); err != nil {
		return nil, err
	}
	keys := make([]readmodel.VerificationKey, 0, len(entries))
	for _, entry := range entries {
		keys = append(keys, readmodel.VerificationKey{
			KID: entry.KID,
			PEM: jwt.NormalizeVerificationPEM(entry.PEM),
		})
	}
	return keys, nil
}

type snapshotCodecParams struct {
	dig.In
	Sealing *crypto.SealingKeyring
	Plugins appplugins.Registry `optional:"true"`
	Logger  *slog.Logger
}

// newSnapshotCodecOptions seals snapshot credentials with the sealing keyring
// when one is configured, and opens them again where the control plane reads
// its own snapshots. The full compile and the fragment encoder share these
// options, so both produce the same bytes.
func newSnapshotCodecOptions(p snapshotCodecParams) ([]infrasnapshot.CodecOption, error) {
	if p.Sealing == nil {
		return nil, nil
	}
	if p.Plugins == nil {
		return nil, errors.New("config sync: sealing snapshot credentials needs the plugin registry to find policy credentials")
	}
	return []infrasnapshot.CodecOption{
		infrasnapshot.WithCredentialKeyring(p.Sealing),
		infrasnapshot.WithPolicyCredentialPaths(policyCredentialPaths(p.Plugins, p.Logger)),
	}, nil
}

// policyCredentialPaths returns the credential paths of a policy's plugin. A
// slug the registry does not know has none, so its settings stay in clear: it
// is logged once per slug, since only a policy of a removed plugin gets there
// and data planes do not run it either.
func policyCredentialPaths(plugins appplugins.Registry, logger *slog.Logger) func(slug string) []string {
	var logged sync.Map
	return func(slug string) []string {
		paths, known := appplugins.PluginCredentialPaths(plugins, slug)
		if !known {
			if _, seen := logged.LoadOrStore(slug, struct{}{}); !seen {
				logger.Warn("config sync: policy of an unknown plugin keeps its settings unsealed",
					slog.String("component", "configsnapshot"),
					slog.String("plugin", slug))
			}
		}
		return paths
	}
}

// newSnapshotSealingKeyring builds the keyring that seals snapshot credentials,
// or nil when CONFIG_SYNC_SEALING_KEY is unset and snapshots stay in clear.
func newSnapshotSealingKeyring(cfg *config.Config) (*crypto.SealingKeyring, error) {
	current, previous, err := cfg.ConfigSync.SealingKeys()
	if err != nil || current == nil {
		return nil, err
	}
	var opts []crypto.SealingKeyringOption
	if previous != nil {
		opts = append(opts, crypto.WithPreviousKEK(crypto.SealingKEK{ID: previous.ID, Material: previous.Material}))
	}
	keyring, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: current.ID, Material: current.Material}, opts...)
	if err != nil {
		return nil, fmt.Errorf("config sync sealing keyring: %w", err)
	}
	return keyring, nil
}
