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
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	"github.com/NeuralTrust/TrustGate/pkg/container"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/stretchr/testify/require"
)

func storedSecretsCrypto(t *testing.T, server config.ServerConfig) (vaultdomain.Encrypter, *crypto.FieldSealer) {
	t.Helper()
	c, err := container.New(
		container.WithModule(provideFieldSealer),
		container.WithModule(provideStoredSecretsCipher),
		container.WithModule(func(c *container.Container) error {
			if err := c.Provide(func() *config.Config { return &config.Config{Server: server} }); err != nil {
				return err
			}
			if err := c.Provide(func() cache.Client { return nil }); err != nil {
				return err
			}
			return c.Provide(func() *slog.Logger { return slog.New(slog.DiscardHandler) })
		}),
	)
	require.NoError(t, err)
	var (
		cipher vaultdomain.Encrypter
		sealer *crypto.FieldSealer
	)
	require.NoError(t, c.Invoke(func(e vaultdomain.Encrypter, s *crypto.FieldSealer) { cipher, sealer = e, s }))
	return cipher, sealer
}

func TestStoredSecretsKeyRotation(t *testing.T) {
	t.Parallel()
	const aad = "field|row"
	signing, newSigning := strings.Repeat("s", 32), strings.Repeat("n", 32)
	encryption := strings.Repeat("e", 32)

	steps := []struct {
		name     string
		server   config.ServerConfig
		writesAs string
	}{
		{"today", config.ServerConfig{SecretKey: signing}, signing},
		{"every replica reads the new key", config.ServerConfig{SecretKey: signing, StoredSecretsReadKeys: []string{encryption}}, signing},
		{"the new key writes", config.ServerConfig{SecretKey: signing, StoredSecretsKey: encryption}, encryption},
		{"the signing key is replaced", config.ServerConfig{SecretKey: newSigning, StoredSecretsKey: encryption, StoredSecretsReadKeys: []string{signing}}, encryption},
	}

	ciphers := make([]vaultdomain.Encrypter, len(steps))
	sealers := make([]*crypto.FieldSealer, len(steps))
	encrypted, sealed := make([]string, len(steps)), make([]string, len(steps))
	for i, s := range steps {
		ciphers[i], sealers[i] = storedSecretsCrypto(t, s.server)
		var err error
		encrypted[i], err = ciphers[i].Encrypt("token")
		require.NoError(t, err)
		sealed[i], err = sealers[i].Seal(aad, "token")
		require.NoError(t, err)

		alone, err := crypto.NewCipher(s.writesAs)
		require.NoError(t, err)
		_, err = alone.Decrypt(encrypted[i])
		require.NoError(t, err, "%q encrypted with another key", s.name)
		aloneSealer, err := crypto.NewFieldSealer(s.writesAs, crypto.RegistrySecretsPurpose)
		require.NoError(t, err)
		require.Equal(t, aloneSealer.KeyID(), sealers[i].KeyID(), s.name)
	}

	for reader := range steps {
		// During a rolling deploy replicas of one step run next to the next one's.
		for writer := 0; writer <= min(reader+1, len(steps)-1); writer++ {
			got, err := ciphers[reader].Decrypt(encrypted[writer])
			require.NoError(t, err, "%q cannot decrypt what %q wrote", steps[reader].name, steps[writer].name)
			require.Equal(t, "token", got)
			got, err = sealers[reader].Open(aad, sealed[writer])
			require.NoError(t, err, "%q cannot open what %q wrote", steps[reader].name, steps[writer].name)
			require.Equal(t, "token", got)
		}
	}
}
