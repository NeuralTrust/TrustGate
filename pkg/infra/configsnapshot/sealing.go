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

// CredentialSealer seals one credential of a gateway's entity.
// *crypto.SealingKeyring satisfies it.
type CredentialSealer interface {
	Seal(gatewayID, plaintext string) (string, error)
}

// CredentialOpener opens one sealed credential of a gateway's entity and
// returns any other value unchanged. *crypto.SealingKeyring and
// *crypto.SealingKeySet satisfy it.
type CredentialOpener interface {
	Open(gatewayID, value string) (string, error)
}

// CodecOption configures a Codec or a Fragments encoder.
type CodecOption func(*sealing)

// WithCredentialSealer seals every credential of the gateway entities a
// snapshot carries and marks the snapshot credentials_sealed.
func WithCredentialSealer(s CredentialSealer) CodecOption {
	return func(c *sealing) { c.sealer = s }
}

// WithCredentialOpener opens the credentials of a snapshot marked
// credentials_sealed when it is decoded.
func WithCredentialOpener(o CredentialOpener) CodecOption {
	return func(c *sealing) { c.opener = o }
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
		opt(&s)
	}
	return s
}

func (s sealing) paths(slug string) []string {
	if s.policyPaths == nil {
		return nil
	}
	return s.policyPaths(slug)
}

func (s sealing) sealFor(gatewayID string) secretref.CredentialFunc {
	return func(value string) (string, error) {
		sealed, err := s.sealer.Seal(gatewayID, value)
		if err != nil {
			return "", fmt.Errorf("configsnapshot: seal credential: %w", err)
		}
		return sealed, nil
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

func (s sealing) seal(data readmodel.Data) (readmodel.Data, error) {
	if s.sealer == nil {
		return data, nil
	}
	return s.mapData(data, s.sealFor)
}

func (s sealing) open(data readmodel.Data) (readmodel.Data, error) {
	if s.opener == nil {
		return readmodel.Data{}, fmt.Errorf("%w: no sealing keys", ErrSealedCredentialUnavailable)
	}
	return s.mapData(data, s.openFor)
}

func (s sealing) mapData(data readmodel.Data, fn func(gatewayID string) secretref.CredentialFunc) (readmodel.Data, error) {
	var err error
	if data.Gateways, err = mapEach(data.Gateways, func(g *gatewaydomain.Gateway) (*gatewaydomain.Gateway, error) {
		return secretref.MapGatewayCredentials(g, fn(g.ID.String()))
	}); err != nil {
		return readmodel.Data{}, err
	}
	if data.Consumers, err = mapEach(data.Consumers, func(c *consumerdomain.Consumer) (*consumerdomain.Consumer, error) {
		return secretref.MapConsumerCredentials(c, fn(c.GatewayID.String()))
	}); err != nil {
		return readmodel.Data{}, err
	}
	if data.Registries, err = mapEach(data.Registries, func(r *registrydomain.Registry) (*registrydomain.Registry, error) {
		return secretref.MapRegistryCredentials(r, fn(r.GatewayID.String()))
	}); err != nil {
		return readmodel.Data{}, err
	}
	if data.Policies, err = mapEach(data.Policies, func(p *policydomain.Policy) (*policydomain.Policy, error) {
		return secretref.MapPolicyCredentials(p, s.paths(p.Slug), fn(p.GatewayID.String()))
	}); err != nil {
		return readmodel.Data{}, err
	}
	if data.Auths, err = mapEach(data.Auths, func(a *authdomain.Auth) (*authdomain.Auth, error) {
		return secretref.MapAuthCredentials(a, fn(a.GatewayID.String()))
	}); err != nil {
		return readmodel.Data{}, err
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
	open := c.sealing.openFor
	if err := unsealBlobs(msg.GetGateways(), "gateway", (*snapshotpb.Gateway).GetJson, func(m *snapshotpb.Gateway, b []byte) { m.Json = b },
		func(g *gatewaydomain.Gateway) (*gatewaydomain.Gateway, error) {
			return secretref.MapGatewayCredentials(g, open(g.ID.String()))
		}); err != nil {
		return nil, err
	}
	if err := unsealBlobs(msg.GetConsumers(), "consumer", (*snapshotpb.Consumer).GetJson, func(m *snapshotpb.Consumer, b []byte) { m.Json = b },
		func(v *consumerdomain.Consumer) (*consumerdomain.Consumer, error) {
			return secretref.MapConsumerCredentials(v, open(v.GatewayID.String()))
		}); err != nil {
		return nil, err
	}
	if err := unsealBlobs(msg.GetRegistries(), "registry", (*snapshotpb.Registry).GetJson, func(m *snapshotpb.Registry, b []byte) { m.Json = b },
		func(r *registrydomain.Registry) (*registrydomain.Registry, error) {
			return secretref.MapRegistryCredentials(r, open(r.GatewayID.String()))
		}); err != nil {
		return nil, err
	}
	if err := unsealBlobs(msg.GetPolicies(), "policy", (*snapshotpb.Policy).GetJson, func(m *snapshotpb.Policy, b []byte) { m.Json = b },
		func(p *policydomain.Policy) (*policydomain.Policy, error) {
			return secretref.MapPolicyCredentials(p, c.sealing.paths(p.Slug), open(p.GatewayID.String()))
		}); err != nil {
		return nil, err
	}
	if err := unsealBlobs(msg.GetAuths(), "auth", (*snapshotpb.Auth).GetJson, func(m *snapshotpb.Auth, b []byte) { m.Json = b },
		func(a *authdomain.Auth) (*authdomain.Auth, error) {
			return secretref.MapAuthCredentials(a, open(a.GatewayID.String()))
		}); err != nil {
		return nil, err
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
