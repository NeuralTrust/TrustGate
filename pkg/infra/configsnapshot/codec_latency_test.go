// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package configsnapshot_test

import (
	"testing"

	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodecRoundTripsLatencySettings(t *testing.T) {
	gw, id := ids.New[ids.GatewayKind](), ids.New[ids.RegistryKind]()
	settings := &consumerdomain.LBLatency{
		Metric:            latency.MetricTTFB,
		WindowSeconds:     30,
		TolerancePct:      0,
		ExplorationPct:    0,
		PreferCheaper:     true,
		ExposeRouteHeader: false,
	}
	c := consumerdomain.Consumer{ID: ids.New[ids.ConsumerKind](), GatewayID: gw, RegistryIDs: []ids.RegistryID{id},
		ModelPolicies: consumerdomain.ModelPolicies{id: {Allowed: []string{"m"}}},
		LBConfig: &consumerdomain.LBConfig{Enabled: true, Algorithm: algorithm.LowestLatency,
			Members: []consumerdomain.LBPoolMember{{RegistryID: id, Model: "m"}}, Latency: settings}}
	codec := configsnapshot.NewCodec()
	data := readmodel.Data{Gateways: []gatewaydomain.Gateway{{ID: gw, Slug: "gateway", Entitlements: gatewaydomain.DefaultEntitlements()}},
		Consumers: []consumerdomain.Consumer{c}, Registries: []registrydomain.Registry{{ID: id, GatewayID: gw}}}
	raw, err := codec.Encode(readmodel.Build(data))
	require.NoError(t, err)
	snapshot, err := codec.Decode(raw)
	require.NoError(t, err)
	got, ok := snapshot.ConsumerByID(c.ID)
	require.True(t, ok)
	require.NotNil(t, got.LBConfig.Latency)
	assert.Equal(t, *settings, *got.LBConfig.Latency)
}
