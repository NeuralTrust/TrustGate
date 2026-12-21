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

package configsnapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	ratelimitdomain "github.com/NeuralTrust/TrustGate/pkg/domain/ratelimit"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	configsync "github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/sync"
	"google.golang.org/protobuf/proto"
)

// Codec encodes and decodes the snapshot proto. The zero value neither seals
// nor opens credentials.
type Codec struct {
	sealing sealing
}

var snapshotDecodeOptions = jsonv2.JoinOptions(
	json.FormatDurationAsNano(true),
	jsonv2.MatchCaseInsensitiveNames(true),
	json.MatchCaseSensitiveDelimiter(true),
)

var _ configsync.SnapshotCodec[*readmodel.Snapshot] = Codec{}

// NewCodec returns a codec configured by opts.
func NewCodec(opts ...CodecOption) Codec { return Codec{sealing: newSealing(opts)} }

func (c Codec) Encode(snapshot *readmodel.Snapshot) ([]byte, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("configsnapshot: encode nil snapshot")
	}
	msg, err := toProto(snapshot.Data(), c.sealing)
	if err != nil {
		return nil, err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("configsnapshot: marshal snapshot: %w", err)
	}
	return raw, nil
}

func (c Codec) Decode(raw []byte) (*readmodel.Snapshot, error) {
	var msg snapshotpb.Snapshot
	if err := unmarshalSnapshot(raw, &msg); err != nil {
		return nil, err
	}
	data, err := fromProto(&msg)
	if err != nil {
		return nil, err
	}
	if msg.GetCredentialsSealed() {
		if data, err = c.sealing.open(data); err != nil {
			return nil, err
		}
	}
	return readmodel.Build(data), nil
}

// CredentialsSealed reports whether raw may hold sealed credentials. It checks
// the sealed prefix only, so a literal value that starts with it also
// counts, and callers use it to keep such bytes from builds that cannot open them.
func (Codec) CredentialsSealed(raw []byte) bool {
	return bytes.Contains(raw, []byte(crypto.SnapshotSealPrefix))
}

func unmarshalSnapshot(raw []byte, msg *snapshotpb.Snapshot) error {
	if err := proto.Unmarshal(raw, msg); err != nil {
		return fmt.Errorf("configsnapshot: unmarshal snapshot: %w", err)
	}
	return nil
}

func (Codec) Version(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// VersionParts returns the Version of the concatenation of parts without
// building it.
func (Codec) VersionParts(parts ...[]byte) string {
	h := sha256.New()
	for _, part := range parts {
		h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func toProto(data readmodel.Data, seal sealing) (*snapshotpb.Snapshot, error) {
	data, sealed, err := seal.seal(data)
	if err != nil {
		return nil, err
	}
	msg := &snapshotpb.Snapshot{Version: data.Version, CredentialsSealed: sealed}
	owners := registryOwners(data.Registries)
	consumers := admitConsumers(data.Consumers, admissionEncode, func(i int) error {
		return validateConsumerSmartRouting(&data.Consumers[i], owners)
	})

	if msg.Gateways, err = encodeJSON(data.Gateways, "gateway", func(_ int, blob []byte) *snapshotpb.Gateway { return &snapshotpb.Gateway{Json: blob} }); err != nil {
		return nil, err
	}
	if msg.Consumers, err = encodeJSON(consumers, "consumer", func(_ int, blob []byte) *snapshotpb.Consumer { return &snapshotpb.Consumer{Json: blob} }); err != nil {
		return nil, err
	}
	if msg.Registries, err = encodeJSON(data.Registries, "registry", func(_ int, blob []byte) *snapshotpb.Registry { return &snapshotpb.Registry{Json: blob} }); err != nil {
		return nil, err
	}
	if msg.Policies, err = encodeJSON(data.Policies, "policy", func(_ int, blob []byte) *snapshotpb.Policy { return &snapshotpb.Policy{Json: blob} }); err != nil {
		return nil, err
	}
	if msg.Auths, err = encodeJSON(data.Auths, "auth", func(i int, blob []byte) *snapshotpb.Auth {
		return &snapshotpb.Auth{Json: blob, KeyHash: data.Auths[i].KeyHash}
	}); err != nil {
		return nil, err
	}
	if msg.Providers, err = encodeJSON(data.Providers, "provider", func(_ int, blob []byte) *snapshotpb.Provider { return &snapshotpb.Provider{Json: blob} }); err != nil {
		return nil, err
	}

	for i := range data.CatalogModels {
		blob, err := json.Marshal(&data.CatalogModels[i].Model)
		if err != nil {
			return nil, fmt.Errorf("configsnapshot: marshal catalog model: %w", err)
		}
		msg.CatalogModels = append(msg.CatalogModels, &snapshotpb.CatalogModel{
			Json:         blob,
			ProviderCode: data.CatalogModels[i].ProviderCode,
		})
	}

	if msg.StoreGrants, err = encodeJSON(data.StoreGrants, "store grant", func(_ int, blob []byte) *snapshotpb.StoreGrant { return &snapshotpb.StoreGrant{Json: blob} }); err != nil {
		return nil, err
	}
	if msg.StorePolicies, err = encodeJSON(data.StorePolicies, "store policy", func(_ int, blob []byte) *snapshotpb.StorePolicy { return &snapshotpb.StorePolicy{Json: blob} }); err != nil {
		return nil, err
	}
	if msg.StoreEveryone, err = encodeJSON(data.StoreEveryone, "store everyone", func(_ int, blob []byte) *snapshotpb.StoreEveryone { return &snapshotpb.StoreEveryone{Json: blob} }); err != nil {
		return nil, err
	}
	if msg.StoreAgentAccess, err = encodeJSON(data.StoreAgentAccess, "store agent access", func(_ int, blob []byte) *snapshotpb.StoreAgentAccess { return &snapshotpb.StoreAgentAccess{Json: blob} }); err != nil {
		return nil, err
	}
	for i := range data.PlaygroundTokenKeys {
		msg.PlaygroundTokenKeys = append(msg.PlaygroundTokenKeys, &snapshotpb.VerificationKey{
			Kid: data.PlaygroundTokenKeys[i].KID,
			Pem: data.PlaygroundTokenKeys[i].PEM,
		})
	}

	msg.UsageEnforcement = data.UsageEnforcement

	msg.TenantCaps = make([]*snapshotpb.TenantCaps, 0, len(data.TenantCaps))
	for i := range data.TenantCaps {
		c := &data.TenantCaps[i]
		msg.TenantCaps = append(msg.TenantCaps, &snapshotpb.TenantCaps{
			TenantId:      c.TenantID,
			Tier:          c.Tier,
			BurstPerMin:   int32(c.BurstPerMin),   // #nosec G115 -- validated to ratelimit.MaxCap (int32) where the plan is stamped
			QuotaPerMonth: int32(c.QuotaPerMonth), // #nosec G115 -- validated to ratelimit.MaxCap (int32) where the plan is stamped
			MaxInstances:  int32(c.MaxInstances),  // #nosec G115 -- validated to ratelimit.MaxCap (int32) where the plan is stamped
		})
	}

	if msg.KeyGroupBudgets, err = encodeJSON(data.KeyGroupBudgets, "key group budget", func(_ int, blob []byte) *snapshotpb.KeyGroupBudget {
		return &snapshotpb.KeyGroupBudget{Json: blob}
	}); err != nil {
		return nil, err
	}
	if msg.OauthClients, err = encodeJSON(data.OAuthClients, "oauth client", func(_ int, blob []byte) *snapshotpb.OAuthClient {
		return &snapshotpb.OAuthClient{Json: blob}
	}); err != nil {
		return nil, err
	}

	msg.SessionRevocations = make([]*snapshotpb.SessionRevocation, 0, len(data.SessionRevocations))
	for i := range data.SessionRevocations {
		rev := data.SessionRevocations[i]
		msg.SessionRevocations = append(msg.SessionRevocations, &snapshotpb.SessionRevocation{
			GatewayId: rev.GatewayID,
			Org:       rev.Org,
			Subject:   rev.Subject,
			RevokedAt: rev.RevokedAt.UTC().Format(time.RFC3339Nano),
		})
	}

	return msg, nil
}

func encodeJSON[T any, P any](items []T, entity string, wrap func(int, []byte) P) ([]P, error) {
	out := make([]P, 0, len(items))
	for i := range items {
		blob, err := json.Marshal(&items[i])
		if err != nil {
			return nil, fmt.Errorf("configsnapshot: marshal %s: %w", entity, err)
		}
		out = append(out, wrap(i, blob))
	}
	return out, nil
}

func fromProto(msg *snapshotpb.Snapshot) (readmodel.Data, error) {
	data := readmodel.Data{Version: msg.GetVersion()}

	var err error
	if data.Gateways, err = decodeJSON[*snapshotpb.Gateway, gatewaydomain.Gateway](msg.GetGateways(), "gateway", func(m *snapshotpb.Gateway) []byte { return m.GetJson() }, func(_ *snapshotpb.Gateway, g *gatewaydomain.Gateway) {
		if strings.TrimSpace(g.Entitlements.Tier) == "" {
			g.Entitlements = gatewaydomain.DefaultEntitlements()
		}
	}); err != nil {
		return readmodel.Data{}, err
	}
	if data.Consumers, err = decodeJSON[*snapshotpb.Consumer, consumerdomain.Consumer](msg.GetConsumers(), "consumer", func(m *snapshotpb.Consumer) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	if data.Registries, err = decodeJSON[*snapshotpb.Registry, registrydomain.Registry](msg.GetRegistries(), "registry", func(m *snapshotpb.Registry) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	owners := registryOwners(data.Registries)
	data.Consumers = admitConsumers(data.Consumers, admissionDecode, func(i int) error {
		return validateConsumerSmartRoutingJSON(msg.GetConsumers()[i].GetJson(), &data.Consumers[i], owners)
	})
	if data.Policies, err = decodeJSON[*snapshotpb.Policy, policydomain.Policy](msg.GetPolicies(), "policy", func(m *snapshotpb.Policy) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	if data.Auths, err = decodeJSON[*snapshotpb.Auth, authdomain.Auth](msg.GetAuths(), "auth", func(m *snapshotpb.Auth) []byte { return m.GetJson() }, func(m *snapshotpb.Auth, a *authdomain.Auth) {
		// A snapshot published before the types were unified carries the
		// deprecated type; canonicalizing on read keeps a mixed-version fleet
		// from resolving the same auth differently per reader.
		a.Type = authdomain.NormalizeType(a.Type)
		a.KeyHash = m.GetKeyHash()
	}); err != nil {
		return readmodel.Data{}, err
	}
	if data.Providers, err = decodeJSON[*snapshotpb.Provider, catalogdomain.Provider](msg.GetProviders(), "provider", func(m *snapshotpb.Provider) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}

	for _, m := range msg.GetCatalogModels() {
		var model catalogdomain.Model
		if err := unmarshalSnapshotJSON(m.GetJson(), &model); err != nil {
			return readmodel.Data{}, fmt.Errorf("configsnapshot: unmarshal catalog model: %w", err)
		}
		data.CatalogModels = append(data.CatalogModels, readmodel.CatalogModel{
			ProviderCode: m.GetProviderCode(),
			Model:        model,
		})
	}

	if data.StoreGrants, err = decodeJSON[*snapshotpb.StoreGrant, storeaccessdomain.Grant](msg.GetStoreGrants(), "store grant", func(m *snapshotpb.StoreGrant) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	if data.StorePolicies, err = decodeJSON[*snapshotpb.StorePolicy, storeaccessdomain.Policy](msg.GetStorePolicies(), "store policy", func(m *snapshotpb.StorePolicy) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	if data.StoreEveryone, err = decodeJSON[*snapshotpb.StoreEveryone, storeaccessdomain.Everyone](msg.GetStoreEveryone(), "store everyone", func(m *snapshotpb.StoreEveryone) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	if data.StoreAgentAccess, err = decodeJSON[*snapshotpb.StoreAgentAccess, storeaccessdomain.AgentAccess](msg.GetStoreAgentAccess(), "store agent access", func(m *snapshotpb.StoreAgentAccess) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	for _, m := range msg.GetPlaygroundTokenKeys() {
		data.PlaygroundTokenKeys = append(data.PlaygroundTokenKeys, readmodel.VerificationKey{
			KID: m.GetKid(),
			PEM: m.GetPem(),
		})
	}

	data.UsageEnforcement = msg.GetUsageEnforcement()

	data.TenantCaps = make([]ratelimitdomain.TenantCaps, 0, len(msg.GetTenantCaps()))
	for _, c := range msg.GetTenantCaps() {
		if c.GetTenantId() == "" {
			continue
		}
		data.TenantCaps = append(data.TenantCaps, ratelimitdomain.TenantCaps{
			TenantID:      c.GetTenantId(),
			Tier:          c.GetTier(),
			BurstPerMin:   int(c.GetBurstPerMin()),
			QuotaPerMonth: int(c.GetQuotaPerMonth()),
			MaxInstances:  int(c.GetMaxInstances()),
		})
	}

	if data.KeyGroupBudgets, err = decodeJSON[*snapshotpb.KeyGroupBudget, keygroupdomain.Budget](msg.GetKeyGroupBudgets(), "key group budget", func(m *snapshotpb.KeyGroupBudget) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}
	if data.OAuthClients, err = decodeJSON[*snapshotpb.OAuthClient, oauthclientdomain.Client](msg.GetOauthClients(), "oauth client", func(m *snapshotpb.OAuthClient) []byte { return m.GetJson() }, nil); err != nil {
		return readmodel.Data{}, err
	}

	data.SessionRevocations = make([]readmodel.SessionRevocation, 0, len(msg.GetSessionRevocations()))
	for _, rev := range msg.GetSessionRevocations() {
		at, err := time.Parse(time.RFC3339Nano, rev.GetRevokedAt())
		if err != nil {
			return readmodel.Data{}, fmt.Errorf("configsnapshot: decode session revocation: %w", err)
		}
		data.SessionRevocations = append(data.SessionRevocations, readmodel.SessionRevocation{
			GatewayID: rev.GetGatewayId(),
			Org:       rev.GetOrg(),
			Subject:   rev.GetSubject(),
			RevokedAt: at,
		})
	}

	return data, nil
}

func decodeJSON[M any, T any](messages []M, entity string, raw func(M) []byte, adjust func(M, *T)) ([]T, error) {
	out := make([]T, len(messages))
	for i, message := range messages {
		if err := unmarshalSnapshotJSON(raw(message), &out[i]); err != nil {
			return nil, fmt.Errorf("configsnapshot: unmarshal %s: %w", entity, err)
		}
		if adjust != nil {
			adjust(message, &out[i])
		}
	}
	return out, nil
}

func unmarshalSnapshotJSON[T any](raw []byte, value *T) error {
	if err := jsonv2.Unmarshal(raw, value, snapshotDecodeOptions); err != nil {
		var zero T
		*value = zero
		return json.Unmarshal(raw, value)
	}
	return nil
}
