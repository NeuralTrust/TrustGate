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

package request

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
)

func TestLBConfigRequest_ToDomainCarriesGroup(t *testing.T) {
	t.Parallel()
	var req LBConfigRequest
	body := `{"enabled":true,"algorithm":"lowest-latency","members":[
		{"registry_id":"0193f5a4-8f3a-7c2b-9d4e-1a2b3c4d5e6f","model":"model-a","group":"family"},
		{"registry_id":"0193f5a4-8f3a-7c2b-9d4e-1a2b3c4d5e70","model":"model-b"}]}`
	require.NoError(t, json.Unmarshal([]byte(body), &req))
	got, err := req.ToDomain()
	require.NoError(t, err)
	require.Len(t, got.Members, 2)
	assert.Equal(t, "family", got.Members[0].Group)
	assert.Empty(t, got.Members[1].Group)
}

// The OpenAPI bound on group is a literal in a struct tag, so it is held to
// the domain's limit here.
func TestLBPoolMemberRequest_GroupMaxLengthMatchesTheDomain(t *testing.T) {
	t.Parallel()
	field, ok := reflect.TypeOf(LBPoolMemberRequest{}).FieldByName("Group")
	require.True(t, ok)
	assert.Equal(t, strconv.Itoa(domain.MaxLBGroupLength), field.Tag.Get("maxLength"))
}
