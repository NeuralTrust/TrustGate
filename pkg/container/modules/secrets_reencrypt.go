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
	"log/slog"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/app/storedsecrets"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/database"
	authrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/auth"
	registryrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/registry"
	vaultrepo "github.com/NeuralTrust/TrustGate/pkg/infra/repository/vault"
	"go.uber.org/dig"
)

const secretsReencryptInterval = 15 * time.Minute

// SecretsReencryptionParams is what re-encrypting stored credentials needs.
type SecretsReencryptionParams struct {
	dig.In
	Ctx        context.Context
	Config     *config.Config
	Logger     *slog.Logger
	Conn       *database.Connection
	Cache      cache.Client
	Cipher     *crypto.Cipher
	Registries *registryrepo.Repository
	Auths      *authrepo.Repository
}

// StartSecretsReencryption moves stored credentials onto STORED_SECRETS_KEY in
// the background: at boot, then on an interval, since a replica still on the
// previous configuration may write under the old key after the first pass. It
// does nothing while STORED_SECRETS_KEY is unset. The returned stop cancels the
// running pass and waits for it; call it before the database pool closes.
func StartSecretsReencryption(p SecretsReencryptionParams) (stop func()) {
	if p.Config.Server.StoredSecretsKey == "" {
		return func() {}
	}
	return runEvery(p.Ctx, secretsReencryptInterval, newSecretsReencryptor(p).Run)
}

func newSecretsReencryptor(p SecretsReencryptionParams) *storedsecrets.Reencryptor {
	vault := vaultrepo.NewRepository(p.Conn, p.Cipher)
	stores := []storedsecrets.Store{
		{Name: "registries", Reencrypt: func(ctx context.Context) (int, int, error) {
			return p.Registries.ReencryptCredentials(ctx, p.Cipher)
		}},
		{Name: "auths", Reencrypt: p.Auths.ReencryptCredentials},
		{Name: "vault", Reencrypt: func(ctx context.Context) (int, int, error) {
			return vault.ReencryptCredentials(ctx, p.Cipher)
		}},
	}
	if rc := p.Cache.RedisClient(); rc != nil {
		shared := vaultrepo.NewRedisRepository(rc, p.Cipher)
		stores = append(stores, storedsecrets.Store{Name: "vault_redis", Reencrypt: func(ctx context.Context) (int, int, error) {
			return shared.ReencryptCredentials(ctx, p.Cipher)
		}})
	}
	return storedsecrets.NewReencryptor(p.Logger, stores...)
}

func runEvery(ctx context.Context, interval time.Duration, run func(context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			run(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
