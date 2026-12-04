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

package adapters_test

import (
	"context"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/adapters"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuthClientFinderServesTheSnapshot(t *testing.T) {
	t.Parallel()
	gw := ids.New[ids.GatewayKind]()
	client, secret, err := oauthclientdomain.NewClient(gw, "Copilot", oauthclientdomain.KindM365Copilot, "", time.Now())
	require.NoError(t, err)
	store := configsync.NewMemoryStore[*readmodel.Snapshot]()
	store.Swap(&configsync.Versioned[*readmodel.Snapshot]{Version: "v1", Snapshot: readmodel.Build(readmodel.Data{
		OAuthClients: []oauthclientdomain.Client{*client},
	})})
	finder := adapters.NewOAuthClientFinder(store)

	got, err := finder.FindByClientID(context.Background(), client.ClientID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, gw, got.GatewayID)
	assert.True(t, got.VerifySecret(secret))
	got.RedirectURIs[0] = "https://evil.example/cb"
	again, _ := finder.FindByClientID(context.Background(), client.ClientID)
	assert.Equal(t, oauthclientdomain.KindM365Copilot.RedirectURIs(), again.RedirectURIs, "the snapshot's client must not be mutable through the result")

	for _, id := range []string{"agwc-unknown", "agw-dynamic", ""} {
		none, err := finder.FindByClientID(context.Background(), id)
		require.NoError(t, err)
		assert.Nil(t, none, id)
	}
	none, err := adapters.NewOAuthClientFinder(emptyStore()).FindByClientID(context.Background(), client.ClientID)
	require.NoError(t, err)
	assert.Nil(t, none, "an unloaded snapshot holds no client")
}
