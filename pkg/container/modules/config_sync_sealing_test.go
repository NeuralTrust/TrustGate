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
	"bytes"
	"encoding/base64"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/NeuralTrust/TrustGate/pkg/config"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infrasnapshot "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot"
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsync/sealingkeys"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
)

const policySentinel = "POLICY-CREDENTIAL-SENTINEL"

func policySnapshot() readmodel.Data {
	gw := gatewaydomain.Gateway{ID: ids.New[ids.GatewayKind](), Slug: "gw", Status: "active"}
	return readmodel.Data{
		Gateways: []gatewaydomain.Gateway{gw},
		Policies: []policydomain.Policy{{
			ID: ids.New[ids.PolicyKind](), GatewayID: gw.ID, Name: "cache", Slug: "semantic_cache", Enabled: true,
			Settings: map[string]any{"embedding": map[string]any{"provider": "openai", "model": "m", "api_key": policySentinel}},
		}},
	}
}

func testSealingKeyring(t *testing.T) *crypto.SealingKeyring {
	t.Helper()
	k, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: "k1", Material: bytes.Repeat([]byte{1}, 32)})
	require.NoError(t, err)
	return k
}

func discardModulesLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestNewSnapshotCodecOptions(t *testing.T) {
	opts, err := newSnapshotCodecOptions(snapshotCodecParams{Logger: discardModulesLogger()})
	require.NoError(t, err)
	require.Nil(t, opts, "no keyring leaves credentials in clear")

	_, err = newSnapshotCodecOptions(snapshotCodecParams{Sealing: testSealingKeyring(t), Logger: discardModulesLogger()})
	require.Error(t, err, "sealing without the plugin registry would leave policy credentials in clear")
}

func TestSnapshotCodecsSealAndOpenPolicyCredentialsWithTheRealPluginRegistry(t *testing.T) {
	plugins := newTestPluginRegistry(t)
	keyring := testSealingKeyring(t)
	opts, err := newSnapshotCodecOptions(snapshotCodecParams{Sealing: keyring, Plugins: plugins, Logger: discardModulesLogger()})
	require.NoError(t, err)
	controlPlane := infrasnapshot.NewCodec(opts...)

	data := policySnapshot()
	raw, err := controlPlane.Encode(readmodel.Build(data))
	require.NoError(t, err)
	require.NotContains(t, string(raw), policySentinel, "the policy credential left the control plane in clear")
	fragments := controlPlane.Fragments()
	require.NoError(t, fragments.Put(data.Gateways[0], data))

	keys, err := sealingkeys.LoadKeys(nil, "", discardModulesLogger())
	require.NoError(t, err)
	gatewayKeys, err := keyring.GatewayKeys(data.Gateways[0].ID.String())
	require.NoError(t, err)
	require.NoError(t, keys.Replace(gatewayKeys...))
	decoded, err := newDataPlaneSnapshotCodec(keys, plugins, discardModulesLogger()).Decode(raw)
	require.NoError(t, err)
	settings := decoded.Data().Policies[0].Settings["embedding"].(map[string]any)
	require.Equal(t, policySentinel, settings["api_key"], "the data plane did not open the policy credential")
}

func TestPolicyCredentialPathsLogsAnUnknownPluginOnce(t *testing.T) {
	var logs bytes.Buffer
	paths := policyCredentialPaths(newTestPluginRegistry(t), slog.New(slog.NewTextHandler(&logs, nil)))
	require.Equal(t, []string{"embedding.api_key"}, paths("semantic_cache"))
	for range 3 {
		require.Empty(t, paths("removed_plugin"))
	}
	require.Equal(t, 1, strings.Count(logs.String(), "plugin=removed_plugin"))
}

func TestNewSnapshotSealingKeyringRejectsABadKeyID(t *testing.T) {
	cfg := &config.Config{}
	cfg.ConfigSync.SealingKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	cfg.ConfigSync.SealingKeyID = "k:1"
	_, err := newSnapshotSealingKeyring(cfg)
	require.ErrorIs(t, err, crypto.ErrInvalidSealingKey)

	cfg.ConfigSync.SealingKeyID = "2026-12"
	keyring, err := newSnapshotSealingKeyring(cfg)
	require.NoError(t, err)
	require.NotNil(t, keyring)
}
