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
	"encoding/base64"
	"fmt"
	"log/slog"

	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appstore "github.com/NeuralTrust/TrustGate/pkg/app/store"
	appusage "github.com/NeuralTrust/TrustGate/pkg/app/usage"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	"github.com/NeuralTrust/TrustGate/pkg/domain/dataplane"
	installationdomain "github.com/NeuralTrust/TrustGate/pkg/domain/installation"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infrasnapshot "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot"
	configsyncgrpc "github.com/NeuralTrust/TrustGate/pkg/infra/configsync/grpc"
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsync/sealingkeys"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"github.com/NeuralTrust/TrustGate/pkg/version"
)

// ConfigSyncData wires the data-plane half of the config sync: the atomic snapshot store the read
// ports resolve from, the protobuf codec, the AES-256-GCM crypto guarding the encrypted
// last-known-good, the gRPC client that dials the control plane and serves as both the snapshot
// fetcher and the change-notice stream transport, the LKG store, and the convergence worker.
func ConfigSyncData(c *container.Container) error {
	if err := provideDataPlaneUsage(c); err != nil {
		return err
	}
	if err := c.Provide(func() configsync.ConfigStore[*readmodel.Snapshot] {
		return configsync.NewMemoryStore[*readmodel.Snapshot]()
	}); err != nil {
		return err
	}
	if err := c.Provide(newDataPlaneSealingKeys); err != nil {
		return err
	}
	if err := c.Provide(newDataPlaneSnapshotCodec); err != nil {
		return err
	}
	if err := c.Provide(func() *configsync.SnapshotStatus {
		return configsync.NewSnapshotStatus(nil)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config) (configsync.Crypto, error) {
		key, err := base64.StdEncoding.DecodeString(cfg.ConfigSync.LKGKey)
		if err != nil {
			return nil, fmt.Errorf("decode config-sync lkg key: %w", err)
		}
		return configsync.NewAESGCMCrypto(key)
	}); err != nil {
		return err
	}
	if err := c.Provide(func(cfg *config.Config, enforcement *appusage.Enforcement, stores *SecretStores, keys *sealingkeys.Keys, logger *slog.Logger) (*configsyncgrpc.Client, error) {
		client, err := configsyncgrpc.NewClient(cfg.ConfigSync, logger)
		if err != nil {
			return nil, err
		}
		client.SetSealingKeys(keys)
		client.SetUsageSink(enforcement)
		client.SetHeartbeat(dataplane.Heartbeat{
			Version:            version.Version,
			Region:             cfg.ConfigSync.Region,
			DeploymentType:     cfg.ConfigSync.DeploymentType,
			TrustGuardBaseURL:  dataplane.ReportableURL(cfg.TrustGuard.BaseURL),
			TrustGuardClientID: cfg.TrustGuard.ClientID,
		})
		if stores != nil && stores.Cache != nil {
			client.SetSecretStoreReporter(stores.Cache.Statuses)
			client.SetSecretRefReporter(stores.Materializer.Health)
		}
		return client, nil
	}); err != nil {
		return err
	}
	if err := c.Provide(func(client *configsyncgrpc.Client) configsync.ConfigFetcher {
		return client
	}); err != nil {
		return err
	}
	if err := c.Provide(func(client *configsyncgrpc.Client) configsync.StreamTransport {
		return client
	}); err != nil {
		return err
	}
	// The DB-less data plane persists MCP Store installs through the control
	// plane over the same egress-only connection. Providing this installation
	// repository lights up the Store install/uninstall meta-tools and the
	// per-principal scoper (see provideRPCGateway), which stay dark without it.
	if err := c.Provide(func(client *configsyncgrpc.Client) installationdomain.Repository {
		return configsyncgrpc.NewInstallationsClient(client.ClientConn())
	}); err != nil {
		return err
	}
	// The same channel materialises the shared registry on a self-service
	// install: the data plane cannot write registries, so it forwards to the
	// control plane and the new registry syncs back through the snapshot. This
	// gRPC-client ensurer is the data-plane implementation of the port the Store
	// module serves directly on the full plane.
	if err := c.Provide(func(client *configsyncgrpc.Client) appstore.RegistryEnsurer {
		return configsyncgrpc.NewInstallationsClient(client.ClientConn())
	}); err != nil {
		return err
	}
	// The MCP Store's personal key page writes the key through the control
	// plane too: this plane cannot write auths.
	if err := c.Provide(func(client *configsyncgrpc.Client) appauth.PersonalKeyIssuer {
		return configsyncgrpc.NewPersonalKeysClient(client.ClientConn())
	}); err != nil {
		return err
	}
	if err := c.Provide(func(crypto configsync.Crypto, codec configsync.SnapshotCodec[*readmodel.Snapshot], cfg *config.Config) *configsync.LKGStore[*readmodel.Snapshot] {
		return configsync.NewLKGStore(crypto, codec, cfg.ConfigSync.LKGPath)
	}); err != nil {
		return err
	}
	return c.Provide(func(
		fetcher configsync.ConfigFetcher,
		store configsync.ConfigStore[*readmodel.Snapshot],
		transport configsync.StreamTransport,
		lkg *configsync.LKGStore[*readmodel.Snapshot],
		codec configsync.SnapshotCodec[*readmodel.Snapshot],
		cacheManager *cache.TTLMapManager,
		logger *slog.Logger,
		cfg *config.Config,
		status *configsync.SnapshotStatus,
		stores *SecretStores,
	) *configsync.Worker[*readmodel.Snapshot] {
		return configsync.NewWorker(fetcher, store, transport, lkg, codec, logger, configsync.WorkerConfig{
			PollInterval: cfg.ConfigSync.PollInterval,
			MinBackoff:   cfg.ConfigSync.GRPCMinBackoff,
			MaxBackoff:   cfg.ConfigSync.GRPCMaxBackoff,
		}, configsync.WithStatus[*readmodel.Snapshot](status), configsync.WithOnApplied[*readmodel.Snapshot](func(context.Context) {
			cacheManager.ClearAllTTLMaps()
			stores.Prewarm()
			logger.Debug("config-sync applied new snapshot; cleared derived caches",
				slog.String("component", "configsync"))
		}))
	})
}

// newDataPlaneSnapshotCodec decodes pulled snapshots and opens their sealed
// credentials, policy credentials included, with the keys the plane holds.
func newDataPlaneSnapshotCodec(keys *sealingkeys.Keys, plugins appplugins.Registry, logger *slog.Logger) configsync.SnapshotCodec[*readmodel.Snapshot] {
	return infrasnapshot.NewCodec(
		infrasnapshot.WithCredentialOpener(keys),
		infrasnapshot.WithPolicyCredentialPaths(policyCredentialPaths(plugins, logger)),
	)
}

// newDataPlaneSealingKeys loads the sealing keys persisted next to the
// last-known-good snapshot, before the worker restores it. Keys that cannot be
// read back are dropped and fetched again from the control plane. The
// key-encryption key belongs to the control plane only: a data plane that has
// it configured is warned about, since it would open every gateway's
// credentials if the pod were compromised.
func newDataPlaneSealingKeys(crypto configsync.Crypto, cfg *config.Config, logger *slog.Logger) (*sealingkeys.Keys, error) {
	if cfg.ConfigSync.SealingKey != "" || cfg.ConfigSync.SealingKeyPrevious != "" {
		logger.Warn("config-sync: CONFIG_SYNC_SEALING_KEY is set on a data plane; keep it in the control plane secret only",
			slog.String("component", "configsync"))
	}
	return sealingkeys.LoadKeys(crypto, cfg.ConfigSync.LKGPath, logger)
}
