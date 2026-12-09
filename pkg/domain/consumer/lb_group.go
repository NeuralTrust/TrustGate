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
	"fmt"
	"regexp"

	"github.com/NeuralTrust/TrustGate/pkg/domain/bedrocknative"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
)

// MaxLBGroupLength bounds the label of an equivalence group.
const MaxLBGroupLength = 64

var lbGroupPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// validateGroups checks the equivalence groups of the pool. Members that share
// a group are interchangeable: the same underlying model, for example on
// different registries or regions. A group is only meaningful to the
// lowest-latency algorithm, needs a pinned model on every member, and every
// member pinned to a grouped model belongs to that one group, so that each
// grouped model names a single, unambiguous set of members.
func (l *LBConfig) validateGroups(name string) error {
	groupOf := make(map[string]string, len(l.Members))
	groupedAt := make(map[string]int, len(l.Members))
	for i, member := range l.Members {
		if member.Group == "" {
			continue
		}
		if name != algorithm.LowestLatency {
			return fmt.Errorf("%w: members[%d].group is only valid for the lowest-latency algorithm",
				ErrInvalidLBConfig, i)
		}
		if len(member.Group) > MaxLBGroupLength || !lbGroupPattern.MatchString(member.Group) {
			return fmt.Errorf(
				"%w: members[%d].group %q must be at most %d letters, digits, '.', '-' or '_', starting with a letter or digit",
				ErrInvalidLBConfig, i, member.Group, MaxLBGroupLength)
		}
		model := member.RouteModel()
		if model == "" {
			return fmt.Errorf("%w: members[%d].group requires members[%d].model", ErrInvalidLBConfig, i, i)
		}
		if other, seen := groupOf[model]; seen && other != member.Group {
			return fmt.Errorf("%w: members[%d].model %q is already in group %q; a model belongs to at most one group",
				ErrInvalidLBConfig, i, model, other)
		}
		if _, seen := groupOf[model]; !seen {
			groupedAt[model] = i
		}
		groupOf[model] = member.Group
	}
	for i, member := range l.Members {
		if member.Group != "" {
			continue
		}
		model := member.RouteModel()
		if group, grouped := groupOf[model]; grouped {
			return fmt.Errorf("%w: members[%d] is pinned to %q, which members[%d] puts in group %q; join that group",
				ErrInvalidLBConfig, i, model, groupedAt[model], group)
		}
	}
	return nil
}

// GroupOf is the equivalence group of the members pinned to model, or "" when
// model is not grouped. validateGroups guarantees a model is in at most one
// group, so the first grouped member that names it answers.
func (l *LBConfig) GroupOf(model string) string {
	if l == nil || model == "" {
		return ""
	}
	for _, member := range l.Members {
		if member.Group != "" && member.RouteModel() == model {
			return member.Group
		}
	}
	return ""
}

type groupedARNMember struct {
	index  int
	member LBPoolMember
	arn    bedrocknative.BedrockARN
}

func (l *LBConfig) groupedARNMembers() []groupedARNMember {
	if l == nil || !l.Enabled {
		return nil
	}
	var out []groupedARNMember
	for i, member := range l.Members {
		if member.Group == "" {
			continue
		}
		arn, ok := bedrocknative.ParseBedrockARN(member.RouteModel())
		if !ok {
			continue
		}
		out = append(out, groupedARNMember{index: i, member: member, arn: arn})
	}
	return out
}

// GroupedRegistries lists the registries of the grouped members of an enabled
// pool, the members ValidateGroupRegions and ValidateGroupBedrockModels check.
func (l *LBConfig) GroupedRegistries() []ids.RegistryID {
	if l == nil || !l.Enabled {
		return nil
	}
	var out []ids.RegistryID
	seen := make(map[ids.RegistryID]struct{})
	for _, member := range l.Members {
		if member.Group == "" {
			continue
		}
		if _, dup := seen[member.RegistryID]; dup {
			continue
		}
		seen[member.RegistryID] = struct{}{}
		out = append(out, member.RegistryID)
	}
	return out
}

// ValidateGroupBedrockModels rejects a grouped member of a Bedrock registry
// whose model is not a Bedrock model identifier. Group routing sends that model
// in the upstream path in place of the client's, so it is checked as the path
// a client sends is. isBedrock reports whether a registry is a Bedrock one.
func (l *LBConfig) ValidateGroupBedrockModels(isBedrock func(ids.RegistryID) bool) error {
	if l == nil || !l.Enabled {
		return nil
	}
	for i, member := range l.Members {
		if member.Group == "" || !isBedrock(member.RegistryID) {
			continue
		}
		if err := bedrocknative.ValidateModelID(member.RouteModel()); err != nil {
			return fmt.Errorf("%w: members[%d].model: %w", ErrInvalidLBConfig, i, err)
		}
	}
	return nil
}

// ValidateGroupRegions rejects a grouped member whose model is a Bedrock ARN of
// a region other than its registry's, since a registry calls Bedrock in its own
// region. It judges the registries as they are when the pool is written; a
// later change of a registry's region is not checked here. regionOf returns a
// registry's AWS region, or false when the registry has none to compare.
func (l *LBConfig) ValidateGroupRegions(regionOf func(ids.RegistryID) (string, bool)) error {
	for _, g := range l.groupedARNMembers() {
		region, ok := regionOf(g.member.RegistryID)
		if !ok || region == "" || region == g.arn.Region {
			continue
		}
		return fmt.Errorf("%w: members[%d].model is a Bedrock ARN in region %s, but registry %s calls region %s",
			ErrInvalidLBConfig, g.index, g.arn.Region, g.member.RegistryID, region)
	}
	return nil
}
