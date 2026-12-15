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

package response_test

import (
	"encoding/json"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/consumer/response"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/stretchr/testify/require"
)

func TestFromConsumer_PoolMemberGroup(t *testing.T) {
	t.Parallel()
	grouped := ids.New[ids.RegistryKind]()
	ungrouped := ids.New[ids.RegistryKind]()
	c := domain.Rehydrate(domain.RehydrateParams{
		ID: ids.New[ids.ConsumerKind](), GatewayID: ids.New[ids.GatewayKind](), Name: "grouped", Type: domain.TypeLLM,
		LBConfig: &domain.LBConfig{Enabled: true, Algorithm: algorithm.LowestLatency, Members: []domain.LBPoolMember{
			{RegistryID: grouped, Model: "model-a", Group: "family"},
			{RegistryID: ungrouped, Model: "model-b"},
		}},
	})
	raw, err := json.Marshal(response.FromConsumer(c))
	require.NoError(t, err)
	var got struct {
		LBConfig struct {
			Members []json.RawMessage `json:"members"`
		} `json:"lb_config"`
	}
	require.NoError(t, json.Unmarshal(raw, &got))
	require.Len(t, got.LBConfig.Members, 2)
	require.JSONEq(t, `{"registry_id":"`+grouped.String()+`","model":"model-a","group":"family"}`, string(got.LBConfig.Members[0]))
	require.NotContains(t, string(got.LBConfig.Members[1]), "group")
}
