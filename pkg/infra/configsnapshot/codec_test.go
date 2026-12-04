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

package configsnapshot_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
	"github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestCodecRoundTrip(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "informational-v1"}))
	require.NoError(t, err)

	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	assert.Equal(t, "informational-v1", snap.Data().Version)

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
	assert.Equal(t, codec.Version(raw), codec.Version(reraw))
}

func TestEncodeDeterministic(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()

	raw1, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1"}))
	require.NoError(t, err)
	raw2, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1"}))
	require.NoError(t, err)

	assert.True(t, bytes.Equal(raw1, raw2), "identical logical config must yield identical bytes")
	assert.Equal(t, codec.Version(raw1), codec.Version(raw2))
}

func TestVersionContentAddressed(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1"}))
	require.NoError(t, err)

	version := codec.Version(raw)
	decoded, err := hex.DecodeString(version)
	require.NoError(t, err)
	assert.Len(t, decoded, 32, "version is a hex SHA-256")

	rawChanged, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v2"}))
	require.NoError(t, err)
	assert.NotEqual(t, version, codec.Version(rawChanged), "a change yields a new version")
}

func TestVersionPartsMatchesVersionOfConcatenation(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	cases := [][][]byte{
		nil,
		{[]byte("whole")},
		{[]byte("tenant"), []byte("catalog")},
		{{}, []byte("catalog")},
		{[]byte("a"), {}, []byte("bc")},
	}
	for _, parts := range cases {
		assert.Equal(t, codec.Version(bytes.Join(parts, nil)), codec.VersionParts(parts...), "parts %q", parts)
	}
}

func TestEmptySnapshotRoundTrip(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{}))
	require.NoError(t, err)

	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	assert.Empty(t, snap.Data().Version)

	version := codec.Version(raw)
	assert.NotEmpty(t, version)
	raw2, err := codec.Encode(readmodel.Build(readmodel.Data{}))
	require.NoError(t, err)
	assert.Equal(t, version, codec.Version(raw2))
}

func TestDecodeToleratesUnknownFields(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1"}))
	require.NoError(t, err)

	tampered := protowire.AppendTag(raw, 999, protowire.VarintType)
	tampered = protowire.AppendVarint(tampered, 42)

	snap, err := codec.Decode(tampered)
	require.NoError(t, err)
	assert.Equal(t, "v1", snap.Data().Version)
}

func TestEncodeNilSnapshot(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	_, err := codec.Encode(nil)
	assert.Error(t, err)
}

func TestDecodeInvalidBytes(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	_, err := codec.Decode([]byte{0xff, 0xff, 0xff, 0xff})
	assert.Error(t, err)
}

func TestDecodeDefaultsEmptyEntitlementsToFree(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()

	gw := gatewaydomain.Gateway{ID: ids.New[ids.GatewayKind](), Slug: "acme"}
	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Gateways: []gatewaydomain.Gateway{gw}}))
	require.NoError(t, err)

	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	require.Len(t, snap.Data().Gateways, 1)
	assert.Equal(t, gatewaydomain.TierFree, snap.Data().Gateways[0].Entitlements.Tier)
}

func TestCodecRoundTripsStoreGrants(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	gw := ids.New[ids.GatewayKind]()
	reg := ids.New[ids.RegistryKind]()
	code, err := storeaccessdomain.New(gw, "github", ids.RegistryID{}, []string{"eng"}, nil)
	require.NoError(t, err)
	inst, err := storeaccessdomain.New(gw, "snowflake", reg, nil, []string{"ana"})
	require.NoError(t, err)

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1", StoreGrants: []storeaccessdomain.Grant{*code, *inst}}))
	require.NoError(t, err)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)

	got := snap.StoreGrantsByGateway(gw)
	require.Len(t, got, 2)
	assert.Equal(t, "github", got[0].CatalogCode)
	assert.True(t, got[0].RegistryID.IsNil(), "code-level grant stays code-level")
	assert.Equal(t, []string{"eng"}, got[0].Groups)
	assert.Equal(t, reg, got[1].RegistryID)
	assert.Equal(t, []string{"ana"}, got[1].Users)
	assert.Empty(t, snap.StoreGrantsByGateway(ids.New[ids.GatewayKind]()))
}

func TestCodecRoundTripsPolicyMCPScope(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	gw := ids.New[ids.GatewayKind]()
	snowflake := ids.New[ids.RegistryKind]()
	jira := ids.New[ids.RegistryKind]()

	newPolicy := func(name string, scope *policydomain.MCPScope) policydomain.Policy {
		p, err := policydomain.NewPolicy(gw, name, "trustguard", true, 0, false, nil, nil, "", policydomain.ModeEnforce, scope)
		require.NoError(t, err)
		return *p
	}
	full := &policydomain.MCPScope{
		RegistryIDs:  []ids.RegistryID{jira},
		Tools:        []policydomain.MCPToolRef{{RegistryID: snowflake, Tool: "run_query"}},
		Groups:       []string{"Finanzas"},
		ExceptGroups: []string{"Contractors"},
	}
	unscoped := newPolicy("unscoped", nil)
	pruned := newPolicy("pruned", &policydomain.MCPScope{})
	scoped := newPolicy("scoped", full)

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1", Policies: []policydomain.Policy{unscoped, pruned, scoped}}))
	require.NoError(t, err)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)

	got := snap.Data().Policies
	require.Len(t, got, 3)
	assert.Nil(t, got[0].MCPScope, "nil scope stays nil so the policy keeps applying consumer-wide")
	require.NotNil(t, got[1].MCPScope, "an empty scope must survive as {} rather than collapse to nil")
	assert.True(t, got[1].MCPScope.IsEmpty())
	require.NotNil(t, got[2].MCPScope)
	assert.Equal(t, full, got[2].MCPScope)

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
}

func TestCodecRoundTripsPolicyMCPWide(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	gw := ids.New[ids.GatewayKind]()
	newPolicy := func(name string, mcpWide bool) policydomain.Policy {
		p, err := policydomain.NewPolicy(gw, name, "tool_allowlist", true, 0, false, nil, nil, "", policydomain.ModeEnforce, nil)
		require.NoError(t, err)
		p.SetMCPWide(mcpWide)
		return *p
	}
	plain := newPolicy("plain", false)
	wide := newPolicy("wide", true)

	plainRaw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1", Policies: []policydomain.Policy{plain}}))
	require.NoError(t, err)
	assert.False(t, bytes.Contains(plainRaw, []byte(`"mcp_wide"`)), "a policy that is not MCP-wide must encode as it did before the field existed")

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "v1", Policies: []policydomain.Policy{plain, wide}}))
	require.NoError(t, err)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)

	got := snap.Data().Policies
	require.Len(t, got, 2)
	assert.False(t, got[0].MCPWide)
	assert.True(t, got[1].MCPWide)
	assert.False(t, got[1].Global)

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
}

const (
	goldenApplicationConsumerJSON = `{"id":"0199a000-0000-7000-8000-000000000002","gateway_id":"0199a000-0000-7000-8000-000000000001","name":"chat","type":"LLM","slug":"chat0001","active":true,"registry_ids":["0199a000-0000-7000-8000-000000000004"],"auth_ids":["0199a000-0000-7000-8000-000000000003"],"identity":{},"auth_binding":{},"created_at":"2026-10-01T12:00:00Z","updated_at":"2026-10-01T12:00:00Z"}`
	goldenApplicationAuthJSON     = `{"id":"0199a000-0000-7000-8000-000000000003","gateway_id":"0199a000-0000-7000-8000-000000000001","name":"app-key","type":"api_key","enabled":true,"config":{},"created_at":"2026-10-01T12:00:00Z","updated_at":"2026-10-01T12:00:00Z"}`
	goldenApplicationVersion      = "7464076d2dbe1b1ea7a7a5fe86558d30e7801eae2a3ea640b61ec12412d647ee"
)

func applicationFixture() (consumerdomain.Consumer, authdomain.Auth) {
	at := time.Date(2026, time.October, 1, 12, 0, 0, 0, time.UTC)
	gatewayID := ids.From[ids.GatewayKind](uuid.MustParse("0199a000-0000-7000-8000-000000000001"))
	authID := ids.From[ids.AuthKind](uuid.MustParse("0199a000-0000-7000-8000-000000000003"))
	consumer := consumerdomain.Consumer{
		ID: ids.From[ids.ConsumerKind](uuid.MustParse("0199a000-0000-7000-8000-000000000002")), GatewayID: gatewayID,
		Name: "chat", Type: consumerdomain.TypeLLM, Slug: "chat0001", Active: true, AuthIDs: []ids.AuthID{authID},
		RegistryIDs: []ids.RegistryID{ids.From[ids.RegistryKind](uuid.MustParse("0199a000-0000-7000-8000-000000000004"))},
		CreatedAt:   at, UpdatedAt: at,
	}
	auth := authdomain.Auth{
		ID: authID, GatewayID: gatewayID, Name: "app-key", Type: authdomain.TypeAPIKey, Enabled: true,
		KeyHash: "golden-hash", CreatedAt: at, UpdatedAt: at,
	}
	return consumer, auth
}

func encodeConsumerAndAuth(t *testing.T, consumer consumerdomain.Consumer, auth authdomain.Auth) (raw []byte, consumerJSON, authJSON string) {
	t.Helper()
	raw, err := configsnapshot.NewCodec().Encode(readmodel.Build(readmodel.Data{
		Version: "golden", Consumers: []consumerdomain.Consumer{consumer}, Auths: []authdomain.Auth{auth},
	}))
	require.NoError(t, err)
	var msg snapshotpb.Snapshot
	require.NoError(t, proto.Unmarshal(raw, &msg))
	require.Len(t, msg.GetConsumers(), 1)
	require.Len(t, msg.GetAuths(), 1)
	return raw, string(msg.GetConsumers()[0].GetJson()), string(msg.GetAuths()[0].GetJson())
}

func TestCodecEncodesApplicationEntitiesAsBefore(t *testing.T) {
	t.Parallel()
	consumer, auth := applicationFixture()
	raw, consumerJSON, authJSON := encodeConsumerAndAuth(t, consumer, auth)
	assert.Equal(t, goldenApplicationConsumerJSON, consumerJSON)
	assert.Equal(t, goldenApplicationAuthJSON, authJSON)
	assert.Equal(t, goldenApplicationVersion, configsnapshot.NewCodec().Version(raw))
}

func TestCodecEncodesApplicationConsumerWithoutAuthLinksAsBefore(t *testing.T) {
	t.Parallel()
	for _, links := range []map[ids.AuthID]consumerdomain.AuthLink{nil, {}} {
		consumer, auth := applicationFixture()
		consumer.AuthLinks = links
		raw, consumerJSON, _ := encodeConsumerAndAuth(t, consumer, auth)
		assert.Equal(t, goldenApplicationConsumerJSON, consumerJSON)
		assert.Equal(t, goldenApplicationVersion, configsnapshot.NewCodec().Version(raw))
	}
}

func TestCodecRoundTripsPersonalAuthLinks(t *testing.T) {
	t.Parallel()
	consumer, auth := applicationFixture()
	consumer.Audience = consumerdomain.AudiencePersonal
	consumer.AuthLinks = map[ids.AuthID]consumerdomain.AuthLink{auth.ID: {
		Level: consumerdomain.GrantLevelGroup, Priority: 2, GrantedAt: time.Date(2026, time.October, 1, 9, 0, 0, 0, time.UTC),
	}}
	raw, consumerJSON, _ := encodeConsumerAndAuth(t, consumer, auth)
	assert.Contains(t, consumerJSON, `"auth_links":{"0199a000-0000-7000-8000-000000000003":{"level":"group","priority":2,"granted_at":"2026-10-01T09:00:00Z"}}`)

	codec := configsnapshot.NewCodec()
	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	decoded := snap.Data().Consumers
	require.Len(t, decoded, 1)
	assert.True(t, decoded[0].IsPersonal())
	assert.Equal(t, consumer.AuthLinks, decoded[0].AuthLinks)
	assert.Contains(t, decoded[0].AuthIDs, auth.ID)
	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
}

func TestCodecRoundTripsPersonalConsumerAndOwnedAuth(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	consumer, auth := applicationFixture()
	consumer.Audience = consumerdomain.AudiencePersonal
	auth.OwnerID = "alice"

	raw, consumerJSON, authJSON := encodeConsumerAndAuth(t, consumer, auth)
	assert.Contains(t, consumerJSON, `"audience":"personal"`)
	assert.Contains(t, authJSON, `"owner_id":"alice"`)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	gotConsumer, ok := snap.ConsumerByID(consumer.ID)
	require.True(t, ok)
	assert.True(t, gotConsumer.IsPersonal())
	gotAuth, ok := snap.AuthByAPIKeyHash(auth.KeyHash)
	require.True(t, ok)
	assert.Equal(t, "alice", gotAuth.OwnerID)

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
}

func TestCodecRoundTripsOwnedAuthBudget(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	consumer, auth := applicationFixture()
	consumer.Audience = consumerdomain.AudiencePersonal
	auth.OwnerID = "alice"
	auth.Budget = &authdomain.KeyBudget{Max: 12.5, Unit: authdomain.BudgetUnitDollars, TimeWindow: authdomain.BudgetWindowCalendarDay}

	raw, _, authJSON := encodeConsumerAndAuth(t, consumer, auth)
	assert.Contains(t, authJSON, `"owner_id":"alice","budget":{"max":12.5,"unit":"dollars","time_window":"calendar_day"}`)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	gotAuth, ok := snap.AuthByAPIKeyHash(auth.KeyHash)
	require.True(t, ok)
	assert.Equal(t, auth.Budget, gotAuth.Budget)
	gotAuth, ok = snap.AuthByOwnerAndGroup(auth.GatewayID, "alice", "")
	require.True(t, ok)
	assert.Equal(t, auth.Budget, gotAuth.Budget)

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
}

func TestCodecRoundTripsGroupKey(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	consumer, auth := applicationFixture()
	consumer.Audience = consumerdomain.AudiencePersonal
	auth.OwnerID = "alice"
	auth.GroupID = "g-eng"
	auth.GroupName = "engineering"

	raw, _, authJSON := encodeConsumerAndAuth(t, consumer, auth)
	assert.Contains(t, authJSON, `"group_id":"g-eng","group_name":"engineering"`)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	gotAuth, ok := snap.AuthByOwnerAndGroup(auth.GatewayID, "alice", "g-eng")
	require.True(t, ok)
	assert.Equal(t, "engineering", gotAuth.GroupName)
	_, ok = snap.AuthByOwnerAndGroup(auth.GatewayID, "alice", "")
	assert.False(t, ok, "a group key is not its owner's personal key")

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
}

func TestCodecRoundTripsStoreEveryone(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	gw := ids.New[ids.GatewayKind]()
	reg := ids.New[ids.RegistryKind]()
	everyone, err := storeaccessdomain.NewEveryone(gw, "curated",
		[]storeaccessdomain.EveryoneGrant{{CatalogCode: "github"}, {CatalogCode: "snowflake", RegistryID: reg}},
		[]string{"Contractors"})
	require.NoError(t, err)

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "everyone", StoreEveryone: []storeaccessdomain.Everyone{*everyone}}))
	require.NoError(t, err)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)

	got := snap.StoreEveryoneByGateway(gw)
	require.NotNil(t, got)
	assert.Equal(t, "curated", got.Mode)
	require.Len(t, got.Grants, 2)
	assert.True(t, got.Grants[0].RegistryID.IsNil(), "code-level grant stays code-level")
	assert.Equal(t, reg, got.Grants[1].RegistryID)
	assert.Equal(t, []string{"Contractors"}, got.ExcludedGroups)
	assert.Nil(t, snap.StoreEveryoneByGateway(ids.New[ids.GatewayKind]()))

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")

	empty, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "everyone"}))
	require.NoError(t, err)
	without, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "everyone", StoreEveryone: nil}))
	require.NoError(t, err)
	assert.True(t, bytes.Equal(empty, without), "no Everyone keeps the snapshot bytes unchanged")
}

func TestCodecRoundTripsStoreAgentAccess(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	gw := ids.New[ids.GatewayKind]()
	agent := ids.New[ids.RegistryKind]()
	group, err := storeaccessdomain.NewAgentAccess(gw, storeaccessdomain.PrincipalGroup, "eng", "selected", []ids.RegistryID{agent})
	require.NoError(t, err)
	everyone, err := storeaccessdomain.NewAgentAccess(gw, storeaccessdomain.PrincipalAll, "", "none", nil)
	require.NoError(t, err)

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "agents", StoreAgentAccess: []storeaccessdomain.AgentAccess{*everyone, *group}}))
	require.NoError(t, err)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)

	got := snap.StoreAgentAccessByGateway(gw)
	require.Len(t, got, 2)
	assert.Equal(t, storeaccessdomain.PrincipalAll, got[0].PrincipalType)
	assert.Empty(t, got[0].PrincipalID)
	assert.Equal(t, "none", got[0].Mode)
	assert.Equal(t, "eng", got[1].PrincipalID)
	assert.Equal(t, []ids.RegistryID{agent}, got[1].RegistryIDs)
	assert.Empty(t, snap.StoreAgentAccessByGateway(ids.New[ids.GatewayKind]()))

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")

	empty, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "agents"}))
	require.NoError(t, err)
	without, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "agents", StoreAgentAccess: nil}))
	require.NoError(t, err)
	assert.True(t, bytes.Equal(empty, without), "no agent access keeps the snapshot bytes unchanged")
}

func TestCodecRoundTripsKeyGroupBudgets(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	gw := ids.From[ids.GatewayKind](uuid.MustParse("0199a000-0000-7000-8000-000000000001"))
	monthly, member := 100.5, 20.0
	at := time.Date(2026, time.October, 1, 12, 0, 0, 0, time.UTC)
	budget := keygroupdomain.Budget{
		GatewayID: gw, GroupID: "g-eng", MonthlyLimitUSD: &monthly, MemberMonthlyLimitUSD: &member,
		MemberOverrides: map[string]float64{"alice": 50}, Action: keygroupdomain.ActionBlock, CreatedAt: at, UpdatedAt: at,
	}

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "budgets", KeyGroupBudgets: []keygroupdomain.Budget{budget}}))
	require.NoError(t, err)
	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	got := snap.KeyGroupBudgetsByGateway(gw)
	require.Len(t, got, 1)
	assert.Equal(t, budget, *got[0])
	assert.Empty(t, snap.KeyGroupBudgetsByGateway(ids.New[ids.GatewayKind]()))

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")
}

func TestCodecRoundTripsOAuthClients(t *testing.T) {
	t.Parallel()
	codec := configsnapshot.NewCodec()
	gw := ids.From[ids.GatewayKind](uuid.MustParse("0199a000-0000-7000-8000-000000000002"))
	at := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	client, secret, err := oauthclientdomain.NewClient(gw, "Copilot – Contoso", oauthclientdomain.KindM365Copilot, "admin@example.com", at)
	require.NoError(t, err)

	raw, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "clients", OAuthClients: []oauthclientdomain.Client{*client}}))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), secret, "only the digest rides the snapshot")
	snap, err := codec.Decode(raw)
	require.NoError(t, err)
	got := snap.OAuthClient(client.ClientID)
	require.NotNil(t, got)
	assert.Equal(t, *client, *got)
	assert.True(t, got.VerifySecret(secret))
	assert.Nil(t, snap.OAuthClient("agwc-unknown"))

	reraw, err := codec.Encode(snap)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(raw, reraw), "decode then re-encode must be byte-identical")

	empty, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "clients"}))
	require.NoError(t, err)
	without, err := codec.Encode(readmodel.Build(readmodel.Data{Version: "clients", OAuthClients: nil}))
	require.NoError(t, err)
	assert.True(t, bytes.Equal(empty, without), "no clients keeps the snapshot bytes unchanged")
}

// A plane that predates group keys decodes the auth JSON of one as a personal
// key's, unknown fields ignored: the snapshot stays readable while the fleet
// rolls.
func TestGroupKeyJSONDecodesOnAnOlderPlane(t *testing.T) {
	t.Parallel()
	_, auth := applicationFixture()
	auth.OwnerID = "alice"
	auth.GroupID = "g-eng"
	auth.GroupName = "engineering"
	blob, err := json.Marshal(&auth)
	require.NoError(t, err)

	var older struct {
		ID      ids.AuthID `json:"id"`
		OwnerID string     `json:"owner_id"`
	}
	require.NoError(t, json.Unmarshal(blob, &older))
	assert.Equal(t, auth.ID, older.ID)
	assert.Equal(t, "alice", older.OwnerID)
}
