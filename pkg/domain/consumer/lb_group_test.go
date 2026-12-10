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

package consumer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	groupProfileWest    = "arn:aws:bedrock:eu-west-1:123456789012:application-inference-profile/test-west"
	groupProfileCentral = "arn:aws:bedrock:eu-central-1:123456789012:application-inference-profile/test-central"
	groupProfileOther   = "arn:aws:bedrock:eu-west-1:123456789012:application-inference-profile/test-other"
)

type groupFixture struct {
	west, central ids.RegistryID
	policies      ModelPolicies
}

func newGroupFixture() groupFixture {
	west := ids.New[ids.RegistryKind]()
	central := ids.New[ids.RegistryKind]()
	return groupFixture{
		west:    west,
		central: central,
		policies: ModelPolicies{
			west:    {Allowed: []string{groupProfileWest, groupProfileOther}},
			central: {Allowed: []string{groupProfileCentral}},
		},
	}
}

func (f groupFixture) pool(algo string, members ...LBPoolMember) *LBConfig {
	return &LBConfig{Enabled: true, Algorithm: algo, Members: members}
}

func TestLBConfig_ValidateGroups(t *testing.T) {
	t.Parallel()
	f := newGroupFixture()
	tests := []struct {
		name    string
		config  *LBConfig
		wantErr string
	}{
		{
			name: "two regions in one group",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
				LBPoolMember{RegistryID: f.central, Model: groupProfileCentral, Group: "sonnet"},
			),
		},
		{
			name: "grouped and ungrouped members together",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
				LBPoolMember{RegistryID: f.west, Model: groupProfileOther},
				LBPoolMember{RegistryID: f.central, Model: groupProfileCentral, Group: "sonnet"},
			),
		},
		{
			name: "single-member group is accepted",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "solo"},
			),
		},
		{
			name: "group on another algorithm",
			config: f.pool(algorithm.RoundRobin,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
				LBPoolMember{RegistryID: f.central, Model: groupProfileCentral, Group: "sonnet"},
			),
			wantErr: "members[0].group is only valid for the lowest-latency algorithm",
		},
		{
			name: "group without a model",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Group: "sonnet"},
			),
			wantErr: "members[0].group requires members[0].model",
		},
		{
			name: "group with spaces",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "claude sonnet"},
			),
			wantErr: `members[0].group must be at most`,
		},
		{
			name: "group starting with a dash",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "-sonnet"},
			),
			wantErr: "members[0].group",
		},
		{
			name: "group too long",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: strings.Repeat("g", MaxLBGroupLength+1)},
			),
			wantErr: "members[0].group",
		},
		{
			name: "grouped model also on an ungrouped member",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest},
				LBPoolMember{RegistryID: f.central, Model: groupProfileWest, Group: "sonnet"},
			),
			wantErr: `members[0] is pinned to "` + groupProfileWest + `", which members[1] puts in group "sonnet"; join that group`,
		},
		{
			name: "ungrouped member listed after the grouped one",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.central, Model: groupProfileWest, Group: "sonnet"},
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest},
			),
			wantErr: `members[1] is pinned to "` + groupProfileWest + `", which members[0] puts in group "sonnet"; join that group`,
		},
		{
			name: "model in two groups",
			config: f.pool(algorithm.LowestLatency,
				LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "a"},
				LBPoolMember{RegistryID: f.central, Model: groupProfileWest, Group: "b"},
			),
			wantErr: `members[1].model "` + groupProfileWest + `" is already in group "a"`,
		},
	}
	f.policies[f.central] = ModelPolicy{Allowed: []string{groupProfileCentral, groupProfileWest}}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.config.Validate(f.policies)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidLBConfig)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestLBConfig_InvalidGroupLabelIsNotEchoed(t *testing.T) {
	t.Parallel()
	f := newGroupFixture()
	label := strings.Repeat("x ", MaxLBGroupLength)
	err := f.pool(algorithm.LowestLatency, LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: label}).Validate(f.policies)
	require.ErrorIs(t, err, ErrInvalidLBConfig)
	assert.NotContains(t, err.Error(), label)
}

func TestLBConfig_ValidateGroupsSkipsDisabledPool(t *testing.T) {
	t.Parallel()
	f := newGroupFixture()
	config := f.pool(algorithm.RoundRobin, LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"})
	config.Enabled = false
	require.NoError(t, config.Validate(f.policies))
}

func TestLBConfig_GroupedRegistries(t *testing.T) {
	t.Parallel()
	f := newGroupFixture()
	openAI := ids.New[ids.RegistryKind]()
	config := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
		LBPoolMember{RegistryID: f.west, Model: groupProfileOther, Group: "other"},
		LBPoolMember{RegistryID: f.central, Model: groupProfileCentral},
		LBPoolMember{RegistryID: openAI, Model: "gpt-4o", Group: "gpt"},
	)
	assert.Equal(t, []ids.RegistryID{f.west, openAI}, config.GroupedRegistries())

	config.Enabled = false
	assert.Empty(t, config.GroupedRegistries())
}

func TestLBConfig_GroupOf(t *testing.T) {
	t.Parallel()
	f := newGroupFixture()
	config := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: " " + groupProfileWest + " ", Group: "sonnet"},
		LBPoolMember{RegistryID: f.central, Model: groupProfileCentral, Group: "sonnet"},
		LBPoolMember{RegistryID: f.central, Model: groupProfileOther},
	)
	assert.Equal(t, "sonnet", config.GroupOf(groupProfileWest), "the pinned model is trimmed")
	assert.Equal(t, "sonnet", config.GroupOf(groupProfileCentral))
	assert.Empty(t, config.GroupOf(groupProfileOther), "an ungrouped member")
	assert.Empty(t, config.GroupOf(""))
	assert.Empty(t, (*LBConfig)(nil).GroupOf(groupProfileWest))
}

func TestLBConfig_ValidateGroupBedrockModels(t *testing.T) {
	t.Parallel()
	f := newGroupFixture()
	openAI := ids.New[ids.RegistryKind]()
	isBedrock := func(id ids.RegistryID) bool { return id != openAI }

	valid := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
		LBPoolMember{RegistryID: f.central, Model: "anthropic.claude-sonnet-4-5-v1:0", Group: "sonnet"},
		LBPoolMember{RegistryID: openAI, Model: "deployment with spaces", Group: "gpt"},
		LBPoolMember{RegistryID: f.west, Model: "not grouped/with slash"},
	)
	require.NoError(t, valid.ValidateGroupBedrockModels(isBedrock),
		"only grouped members of Bedrock registries are held to Bedrock model IDs")

	invalid := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
		LBPoolMember{RegistryID: f.central, Model: "claude sonnet", Group: "sonnet"},
	)
	err := invalid.ValidateGroupBedrockModels(isBedrock)
	require.ErrorIs(t, err, ErrInvalidLBConfig)
	assert.Contains(t, err.Error(), "members[1].model")
}

func TestLBConfig_ValidateGroupRegions(t *testing.T) {
	t.Parallel()
	f := newGroupFixture()
	regions := map[ids.RegistryID]string{f.west: "eu-west-1", f.central: "eu-central-1"}
	regionOf := func(id ids.RegistryID) (string, bool) {
		region, ok := regions[id]
		return region, ok
	}

	matching := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
		LBPoolMember{RegistryID: f.central, Model: groupProfileCentral, Group: "sonnet"},
	)
	require.NoError(t, matching.ValidateGroupRegions(regionOf))

	swapped := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: groupProfileWest, Group: "sonnet"},
		LBPoolMember{RegistryID: f.west, Model: groupProfileCentral, Group: "sonnet"},
	)
	err := swapped.ValidateGroupRegions(regionOf)
	require.ErrorIs(t, err, ErrInvalidLBConfig)
	assert.Contains(t, err.Error(), "members[1].model is a Bedrock ARN in region eu-central-1")

	ungrouped := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: groupProfileCentral},
	)
	require.NoError(t, ungrouped.ValidateGroupRegions(regionOf), "ungrouped members keep today's behaviour")

	unknownRegion := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: ids.New[ids.RegistryKind](), Model: groupProfileCentral, Group: "sonnet"},
	)
	require.NoError(t, unknownRegion.ValidateGroupRegions(regionOf), "a registry without a region is not judged")

	shortModel := f.pool(algorithm.LowestLatency,
		LBPoolMember{RegistryID: f.west, Model: "anthropic.claude-sonnet", Group: "sonnet"},
	)
	require.NoError(t, shortModel.ValidateGroupRegions(regionOf), "only ARNs carry a region")

	var nilConfig *LBConfig
	require.NoError(t, nilConfig.ValidateGroupRegions(regionOf))
}

func TestLBPoolMember_GroupJSONRoundTrip(t *testing.T) {
	t.Parallel()
	registryID := ids.New[ids.RegistryKind]()
	in := LBConfig{
		Enabled:   true,
		Algorithm: algorithm.LowestLatency,
		Members:   []LBPoolMember{{RegistryID: registryID, Model: groupProfileWest, Group: "sonnet"}},
	}
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"group":"sonnet"`)

	var out LBConfig
	require.NoError(t, json.Unmarshal(raw, &out))
	assert.Equal(t, in, out)

	ungrouped, err := json.Marshal(LBPoolMember{RegistryID: registryID, Model: groupProfileWest})
	require.NoError(t, err)
	assert.NotContains(t, string(ungrouped), "group", "an ungrouped member keeps its stored shape")
}
