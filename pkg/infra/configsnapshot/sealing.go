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
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/NeuralTrust/TrustGate/pkg/app/secretref"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
)

// ErrSealedCredentialUnavailable reports a snapshot whose sealed credentials
// cannot be opened: no opener, an unknown key, or a value that fails to
// authenticate. The whole snapshot is refused, so the data plane keeps the
// configuration it has.
var ErrSealedCredentialUnavailable = errors.New("configsnapshot: sealed credentials cannot be opened")

// CredentialSealer seals one credential of a gateway's entity. ownPlane
// tells whether the gateway is served by its own data plane, whose values are
// sealed under a root the shared data planes never hold.
type CredentialSealer interface {
	Seal(gatewayID string, ownPlane bool, plaintext string) (string, error)
}

// CredentialOpener opens one sealed credential of a gateway's entity and
// returns any other value unchanged. *crypto.SealingKeyring and
// *crypto.SealingKeySet satisfy it.
type CredentialOpener interface {
	Open(gatewayID, value string) (string, error)
}

// CredentialKeyring seals credentials and opens them again: the control
// plane needs both, to read back the snapshots it persisted.
// *crypto.SealingKeyring satisfies it.
type CredentialKeyring interface {
	CredentialSealer
	CredentialOpener
}

// CodecOption configures a Codec.
type CodecOption func(*sealing)

// WithCredentialKeyring seals every credential of the gateway entities a
// snapshot carries, marks the snapshot credentials_sealed, and opens them
// again on decode. A nil keyring leaves credentials in clear.
func WithCredentialKeyring(k CredentialKeyring) CodecOption {
	return func(c *sealing) {
		if k == nil {
			return
		}
		c.sealer, c.opener = k, k
	}
}

// WithCredentialOpener opens the credentials of a snapshot marked
// credentials_sealed when it is decoded.
func WithCredentialOpener(o CredentialOpener) CodecOption {
	return func(c *sealing) {
		if o != nil {
			c.opener = o
		}
	}
}

// WithPolicyCredentialPaths names the settings paths of a policy's plugin
// that hold credentials, so they are sealed and opened like every other
// credential.
func WithPolicyCredentialPaths(paths func(slug string) []string) CodecOption {
	return func(c *sealing) { c.policyPaths = paths }
}

type sealing struct {
	sealer      CredentialSealer
	opener      CredentialOpener
	policyPaths func(slug string) []string
}

func newSealing(opts []CodecOption) sealing {
	var s sealing
	for _, opt := range opts {
		if opt != nil {
			opt(&s)
		}
	}
	return s
}

func (s sealing) paths(slug string) []string {
	if s.policyPaths == nil {
		return nil
	}
	return s.policyPaths(slug)
}

// credentialFor returns the function applied to every credential of one
// gateway's entities.
type credentialFor func(gatewayID string) secretref.CredentialFunc

// sealFor seals with the key of the gateway's class and records in sealed
// whether any value was sealed: the snapshot is marked credentials_sealed
// exactly when it holds a sealed value. A gateway the data does not carry is
// treated as served by its own data plane, so shared roots never open it.
func (s sealing) sealFor(data readmodel.Data, sealed *bool) credentialFor {
	ownPlane := make(map[string]bool, len(data.Gateways))
	for i := range data.Gateways {
		ownPlane[data.Gateways[i].ID.String()] = data.Gateways[i].ServedByOwnDataPlane()
	}
	return func(gatewayID string) secretref.CredentialFunc {
		own, known := ownPlane[gatewayID]
		if !known {
			own = true
		}
		return func(value string) (string, error) {
			out, err := s.sealer.Seal(gatewayID, own, value)
			if err != nil {
				return "", fmt.Errorf("configsnapshot: seal credential: %w", err)
			}
			if out != "" {
				*sealed = true
			}
			return out, nil
		}
	}
}

func (s sealing) openFor(gatewayID string) secretref.CredentialFunc {
	return func(value string) (string, error) {
		if !crypto.IsSnapshotSealed(value) {
			return value, nil
		}
		plain, err := s.opener.Open(gatewayID, value)
		if err != nil {
			return "", fmt.Errorf("%w: gateway %s: %w", ErrSealedCredentialUnavailable, gatewayID, err)
		}
		return plain, nil
	}
}

// seal returns data with every credential sealed and whether any was.
func (s sealing) seal(data readmodel.Data) (readmodel.Data, bool, error) {
	if s.sealer == nil {
		return data, false, nil
	}
	sealed := false
	out, err := s.mapData(data, s.sealFor(data, &sealed))
	if err != nil {
		return readmodel.Data{}, false, err
	}
	return out, sealed, nil
}

func (s sealing) open(data readmodel.Data) (readmodel.Data, error) {
	if s.opener == nil {
		return readmodel.Data{}, fmt.Errorf("%w: no sealing keys", ErrSealedCredentialUnavailable)
	}
	return s.mapData(data, s.openFor)
}

// credentialEntity is one snapshot entity that holds credentials. mapData and
// Unseal both walk credentialEntities, so an entity added there is sealed,
// opened and unsealed alike.
type credentialEntity struct {
	mapData func(s sealing, data *readmodel.Data, fn credentialFor) error
	unseal  func(s sealing, msg *snapshotpb.Snapshot, fn credentialFor) error
}

var credentialEntities = []credentialEntity{
	entity(func(d *readmodel.Data) *[]gatewaydomain.Gateway { return &d.Gateways },
		(*snapshotpb.Snapshot).GetGateways, (*snapshotpb.Gateway).GetJson, func(m *snapshotpb.Gateway, b []byte) { m.Json = b }, "gateway",
		func(_ sealing, g *gatewaydomain.Gateway, fn credentialFor) (*gatewaydomain.Gateway, error) {
			return secretref.MapGatewayCredentials(g, fn(g.ID.String()))
		}),
	entity(func(d *readmodel.Data) *[]consumerdomain.Consumer { return &d.Consumers },
		(*snapshotpb.Snapshot).GetConsumers, (*snapshotpb.Consumer).GetJson, func(m *snapshotpb.Consumer, b []byte) { m.Json = b }, "consumer",
		func(_ sealing, c *consumerdomain.Consumer, fn credentialFor) (*consumerdomain.Consumer, error) {
			return secretref.MapConsumerCredentials(c, fn(c.GatewayID.String()))
		}),
	entity(func(d *readmodel.Data) *[]registrydomain.Registry { return &d.Registries },
		(*snapshotpb.Snapshot).GetRegistries, (*snapshotpb.Registry).GetJson, func(m *snapshotpb.Registry, b []byte) { m.Json = b }, "registry",
		func(_ sealing, r *registrydomain.Registry, fn credentialFor) (*registrydomain.Registry, error) {
			return secretref.MapRegistryCredentials(r, fn(r.GatewayID.String()))
		}),
	entity(func(d *readmodel.Data) *[]policydomain.Policy { return &d.Policies },
		(*snapshotpb.Snapshot).GetPolicies, (*snapshotpb.Policy).GetJson, func(m *snapshotpb.Policy, b []byte) { m.Json = b }, "policy",
		func(s sealing, p *policydomain.Policy, fn credentialFor) (*policydomain.Policy, error) {
			return secretref.MapPolicyCredentials(p, s.paths(p.Slug), fn(p.GatewayID.String()))
		}),
	entity(func(d *readmodel.Data) *[]authdomain.Auth { return &d.Auths },
		(*snapshotpb.Snapshot).GetAuths, (*snapshotpb.Auth).GetJson, func(m *snapshotpb.Auth, b []byte) { m.Json = b }, "auth",
		func(_ sealing, a *authdomain.Auth, fn credentialFor) (*authdomain.Auth, error) {
			return secretref.MapAuthCredentials(a, fn(a.GatewayID.String()))
		}),
}

func entity[T any, M any](
	items func(*readmodel.Data) *[]T,
	messages func(*snapshotpb.Snapshot) []M,
	get func(M) []byte,
	set func(M, []byte),
	name string,
	apply func(sealing, *T, credentialFor) (*T, error),
) credentialEntity {
	return credentialEntity{
		mapData: func(s sealing, data *readmodel.Data, fn credentialFor) error {
			slot := items(data)
			mapped, err := mapEach(*slot, func(v *T) (*T, error) { return apply(s, v, fn) })
			if err != nil {
				return err
			}
			*slot = mapped
			return nil
		},
		unseal: func(s sealing, msg *snapshotpb.Snapshot, fn credentialFor) error {
			return unsealBlobs(messages(msg), name, get, set, func(v *T) (*T, error) { return apply(s, v, fn) })
		},
	}
}

func (s sealing) mapData(data readmodel.Data, fn credentialFor) (readmodel.Data, error) {
	for _, e := range credentialEntities {
		if err := e.mapData(s, &data, fn); err != nil {
			return readmodel.Data{}, err
		}
	}
	return data, nil
}

// mapEach applies apply to every item and returns the items, copied only when
// apply changed one, so a snapshot without credentials allocates nothing.
func mapEach[T any](items []T, apply func(*T) (*T, error)) ([]T, error) {
	out := items
	cloned := false
	for i := range items {
		mapped, err := apply(&items[i])
		if err != nil {
			return nil, err
		}
		if mapped == &items[i] {
			continue
		}
		if !cloned {
			out = slices.Clone(items)
			cloned = true
		}
		out[i] = *mapped
	}
	return out, nil
}

// Unseal returns raw with every sealed credential opened and
// credentials_sealed cleared: the snapshot a data plane that does not open
// sealed credentials is served. Only the entities that hold a sealed value are
// re-encoded; a snapshot that is not sealed is returned as it is.
func (c Codec) Unseal(raw []byte) ([]byte, error) {
	var msg snapshotpb.Snapshot
	if err := unmarshalSnapshot(raw, &msg); err != nil {
		return nil, err
	}
	if !msg.GetCredentialsSealed() {
		return raw, nil
	}
	if c.sealing.opener == nil {
		return nil, fmt.Errorf("%w: no sealing keys", ErrSealedCredentialUnavailable)
	}
	for _, e := range credentialEntities {
		if err := e.unseal(c.sealing, &msg, c.sealing.openFor); err != nil {
			return nil, err
		}
	}
	msg.CredentialsSealed = false
	return marshalDeterministic(&msg)
}

func unsealBlobs[M any, T any](messages []M, entity string, get func(M) []byte, set func(M, []byte), open func(*T) (*T, error)) error {
	prefix := []byte(crypto.SnapshotSealPrefix)
	for _, m := range messages {
		blob := get(m)
		if !bytes.Contains(blob, prefix) {
			continue
		}
		var value T
		if err := unmarshalSnapshotJSON(blob, &value); err != nil {
			return fmt.Errorf("configsnapshot: unmarshal %s: %w", entity, err)
		}
		opened, err := open(&value)
		if err != nil {
			return err
		}
		if opened == &value {
			continue
		}
		out, err := json.Marshal(opened)
		if err != nil {
			return fmt.Errorf("configsnapshot: marshal %s: %w", entity, err)
		}
		set(m, out)
	}
	return nil
}
