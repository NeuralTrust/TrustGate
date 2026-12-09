//go:build functional

package functional_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	groupEastProfileARN = "arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/test-east"
	groupWestProfileARN = "arn:aws:bedrock:us-west-2:123456789012:application-inference-profile/test-west"
)

type groupPoolFixture struct {
	gatewayID string
	eastID    string
	westID    string
}

func newGroupPoolFixture(t *testing.T) groupPoolFixture {
	t.Helper()
	f := groupPoolFixture{gatewayID: CreateGateway(t, map[string]any{"slug": uniqueName("grp-gw")})}
	f.eastID = CreateRegistry(t, f.gatewayID, bedrockNativeRegistryPayload(uniqueName("grp-east")))
	west := bedrockNativeRegistryPayload(uniqueName("grp-west"))
	west["auth"].(map[string]any)["aws"].(map[string]any)["region"] = "us-west-2"
	f.westID = CreateRegistry(t, f.gatewayID, west)
	return f
}

func (f groupPoolFixture) consumerPayload(lb map[string]any) map[string]any {
	return map[string]any{
		"name": uniqueName("grp-cons"),
		"registries": []map[string]any{
			{"id": f.eastID, "model_policies": map[string]any{"allowed": []string{groupEastProfileARN, groupWestProfileARN}}},
			{"id": f.westID, "model_policies": map[string]any{"allowed": []string{groupWestProfileARN}}},
		},
		"lb_config": lb,
	}
}

func (f groupPoolFixture) lb(algorithm string, members ...map[string]any) map[string]any {
	return map[string]any{"enabled": true, "algorithm": algorithm, "members": members}
}

func groupMember(registryID, model, group string) map[string]any {
	member := map[string]any{"registry_id": registryID, "model": model}
	if group != "" {
		member["group"] = group
	}
	return member
}

func consumerMembers(t *testing.T, gatewayID, consumerID string) []any {
	t.Helper()
	lb, ok := getConsumer(t, gatewayID, consumerID)["lb_config"].(map[string]any)
	require.True(t, ok, "consumer has no lb_config")
	members, ok := lb["members"].([]any)
	require.True(t, ok, "lb_config has no members: %v", lb)
	return members
}

func TestConsumerLBGroups_RoundTrip(t *testing.T) {
	defer Track(t, "LBGroups")()

	f := newGroupPoolFixture(t)
	consumerID := CreateConsumer(t, f.gatewayID, f.consumerPayload(f.lb("lowest-latency",
		groupMember(f.eastID, groupEastProfileARN, "sonnet"),
		groupMember(f.westID, groupWestProfileARN, "sonnet"),
	)))

	members := consumerMembers(t, f.gatewayID, consumerID)
	require.Len(t, members, 2)
	for i, raw := range members {
		member, ok := raw.(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "sonnet", member["group"], "members[%d]", i)
	}

	UpdateConsumer(t, f.gatewayID, consumerID, map[string]any{"lb_config": f.lb("lowest-latency",
		groupMember(f.eastID, groupEastProfileARN, ""),
		groupMember(f.westID, groupWestProfileARN, ""),
	)})
	for i, raw := range consumerMembers(t, f.gatewayID, consumerID) {
		member, ok := raw.(map[string]any)
		require.True(t, ok)
		assert.NotContains(t, member, "group", "members[%d]: an update without groups clears them", i)
	}
}

func TestConsumerLBGroups_RejectsInvalidGroups(t *testing.T) {
	defer Track(t, "LBGroups")()

	f := newGroupPoolFixture(t)
	url := fmt.Sprintf("%s/v1/gateways/%s/consumers", AdminURL, f.gatewayID)
	tests := []struct {
		name   string
		lb     map[string]any
		reason string
	}{
		{name: "group on round robin", lb: f.lb("round-robin",
			groupMember(f.eastID, groupEastProfileARN, "sonnet"),
			groupMember(f.westID, groupWestProfileARN, "sonnet"),
		), reason: "only valid for the lowest-latency algorithm"},
		{name: "group without a model", lb: f.lb("lowest-latency",
			map[string]any{"registry_id": f.eastID, "group": "sonnet"},
		), reason: "requires members[0].model"},
		{name: "malformed group", lb: f.lb("lowest-latency",
			groupMember(f.eastID, groupEastProfileARN, "claude sonnet"),
		), reason: "must be at most"},
		{name: "grouped model also on an ungrouped member", lb: f.lb("lowest-latency",
			groupMember(f.eastID, groupWestProfileARN, ""),
			groupMember(f.westID, groupWestProfileARN, "sonnet"),
		), reason: "join that group"},
		{name: "model in two groups", lb: f.lb("lowest-latency",
			groupMember(f.eastID, groupWestProfileARN, "a"),
			groupMember(f.westID, groupWestProfileARN, "b"),
		), reason: "a model belongs to at most one group"},
		{name: "ARN of another region than its registry", lb: f.lb("lowest-latency",
			groupMember(f.eastID, groupEastProfileARN, "sonnet"),
			groupMember(f.eastID, groupWestProfileARN, "sonnet"),
		), reason: "is a Bedrock ARN in region"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, body := sendRequest(t, http.MethodPost, url, nil, f.consumerPayload(tc.lb))
			require.Equal(t, http.StatusUnprocessableEntity, status, "body=%v", body)
			assert.Equal(t, "validation_failed", body["error"])
			assert.Contains(t, body["message"], tc.reason)
		})
	}
}
