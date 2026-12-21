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
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	appsnapshot "github.com/NeuralTrust/TrustGate/pkg/app/configsnapshot"
	"github.com/NeuralTrust/TrustGate/pkg/app/configsyncport"
	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
	snapshotpb "github.com/NeuralTrust/TrustGate/pkg/infra/configsnapshot/proto"
	"github.com/NeuralTrust/TrustGate/pkg/infra/crypto"
	"github.com/NeuralTrust/TrustGate/pkg/runtimeconfig/snapshot/readmodel"
	"google.golang.org/protobuf/proto"
)

const sealedSentinel = "SENTINEL-CREDENTIAL-"

func testKeyring(t *testing.T, id string) *crypto.SealingKeyring {
	t.Helper()
	material := bytes.Repeat([]byte{id[0]}, 32)
	k, err := crypto.NewSealingKeyring(crypto.SealingKEK{ID: id, Material: material})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func policyPaths(string) []string { return []string{"embedding.api_key"} }

func sealingCodec(k *crypto.SealingKeyring) Codec {
	return NewCodec(WithCredentialKeyring(k), WithPolicyCredentialPaths(policyPaths))
}

func credentialedGateway(t *testing.T, name string) (gatewaydomain.Gateway, readmodel.Data) {
	t.Helper()
	gw := gatewaydomain.Gateway{
		ID: ids.New[ids.GatewayKind](), Slug: name, Status: "active", CreatedAt: fixedTime, UpdatedAt: fixedTime,
		Telemetry: &telemetry.Telemetry{Exporters: []telemetry.ExporterConfig{{
			Name: "otlp", Type: "otlp", Settings: map[string]any{"headers": map[string]any{"Authorization": sealedSentinel + name + "-exporter"}},
		}}},
	}
	data := readmodel.Data{
		Gateways: []gatewaydomain.Gateway{gw},
		Registries: []registrydomain.Registry{{
			ID: ids.New[ids.RegistryKind](), GatewayID: gw.ID, Name: name + "-llm",
			LLMTarget: &registrydomain.LLMTarget{Auth: &registrydomain.TargetAuth{
				APIKey: &registrydomain.APIKeyAuth{APIKey: sealedSentinel + name + "-api-key"},
				OAuth:  &registrydomain.TargetOAuthConfig{TokenURL: "https://idp/token", ClientSecret: sealedSentinel + name + "-oauth"},
			}},
		}},
		Consumers: []consumerdomain.Consumer{{
			ID: ids.New[ids.ConsumerKind](), GatewayID: gw.ID, Name: name + "-c", Slug: name + "-c", Active: true,
			CreatedAt: fixedTime, UpdatedAt: fixedTime,
			LBConfig: &consumerdomain.LBConfig{EmbeddingConfig: &registrydomain.EmbeddingConfig{
				Provider: "openai", Auth: &registrydomain.APIKeyAuth{APIKey: sealedSentinel + name + "-embedding"},
			}},
		}},
		Policies: []policydomain.Policy{{
			ID: ids.New[ids.PolicyKind](), GatewayID: gw.ID, Name: "p", Slug: "semantic_cache", Enabled: true,
			Settings: map[string]any{"embedding": map[string]any{"api_key": sealedSentinel + name + "-policy", "model": "m"}},
		}},
		Auths: []authdomain.Auth{{
			ID: ids.New[ids.AuthKind](), GatewayID: gw.ID, Name: "a", Enabled: true,
			Config: authdomain.Config{OAuth2: &authdomain.OAuth2Config{TokenURL: "https://idp/token", ClientID: "c", ClientSecret: sealedSentinel + name + "-auth"}},
		}},
	}
	return gw, data
}

func mergeData(parts ...readmodel.Data) readmodel.Data {
	var out readmodel.Data
	for _, p := range parts {
		out.Gateways = append(out.Gateways, p.Gateways...)
		out.Registries = append(out.Registries, p.Registries...)
		out.Consumers = append(out.Consumers, p.Consumers...)
		out.Policies = append(out.Policies, p.Policies...)
		out.Auths = append(out.Auths, p.Auths...)
	}
	return out
}

func sealedFlag(t *testing.T, raw []byte) bool {
	t.Helper()
	var msg snapshotpb.Snapshot
	if err := proto.Unmarshal(raw, &msg); err != nil {
		t.Fatal(err)
	}
	return msg.GetCredentialsSealed()
}

func TestCodecSealsEveryCredential(t *testing.T) {
	t.Parallel()
	_, a := credentialedGateway(t, "a")
	_, b := credentialedGateway(t, "b")
	data := mergeData(a, b)
	plain, err := NewCodec().Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(plain), sealedSentinel); got != 12 {
		t.Fatalf("fixture holds %d credentials, want 12", got)
	}

	sealed, err := sealingCodec(testKeyring(t, "k1")).Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(sealedSentinel)) {
		t.Fatal("a credential is left in clear in the sealed snapshot")
	}
	if got := bytes.Count(sealed, []byte(crypto.SnapshotSealPrefix)); got != 12 {
		t.Fatalf("%d sealed values, want 12", got)
	}
	if !sealedFlag(t, sealed) {
		t.Fatal("sealed snapshot is not marked credentials_sealed")
	}
	if sealedFlag(t, plain) {
		t.Fatal("snapshot without a sealer is marked credentials_sealed")
	}
}

func TestCodecFlagsSealedExactlyWhenAValueIsSealed(t *testing.T) {
	t.Parallel()
	gw, _ := credentialedGateway(t, "bare")
	gw.Telemetry = nil
	raw, err := sealingCodec(testKeyring(t, "k1")).Encode(readmodel.Build(readmodel.Data{Gateways: []gatewaydomain.Gateway{gw}}))
	if err != nil {
		t.Fatal(err)
	}
	if sealedFlag(t, raw) {
		t.Fatal("a snapshot without credentials is marked credentials_sealed")
	}
	if _, err := NewCodec().Decode(raw); err != nil {
		t.Fatalf("decode without an opener: %v", err)
	}
}

func TestCodecSealsCredentialsOfAMissingGatewayUnderTheOwnPlaneRoot(t *testing.T) {
	t.Parallel()
	_, data := credentialedGateway(t, "orphan")
	data.Gateways = nil
	k := testKeyring(t, "k1")
	raw, err := sealingCodec(k).Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(sealedSentinel)) {
		t.Fatal("a credential of a gateway the snapshot does not carry is in clear")
	}
	if !sealedFlag(t, raw) {
		t.Fatal("a snapshot with sealed values is not marked credentials_sealed")
	}
	roots, err := crypto.NewSealingKeySet(k.RootKeys()...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCodec(WithCredentialOpener(roots), WithPolicyCredentialPaths(policyPaths)).Decode(raw); !errors.Is(err, ErrSealedCredentialUnavailable) {
		t.Fatalf("hosted roots opened a gateway they cannot place: err = %v", err)
	}
}

func TestCodecHostedRootsOpenOnlyHostedGateways(t *testing.T) {
	t.Parallel()
	hostedGW, hosted := credentialedGateway(t, "hosted")
	ownGW, own := credentialedGateway(t, "own")
	own.Gateways[0].Entitlements = gatewaydomain.Entitlements{DataPlane: gatewaydomain.DataPlaneHybrid}
	if !own.Gateways[0].ServedByOwnDataPlane() || hostedGW.ServedByOwnDataPlane() {
		t.Fatal("test gateways do not have the expected data plane")
	}
	k := testKeyring(t, "k1")
	roots, err := crypto.NewSealingKeySet(k.RootKeys()...)
	if err != nil {
		t.Fatal(err)
	}
	rootCodec := NewCodec(WithCredentialOpener(roots), WithPolicyCredentialPaths(policyPaths))
	hostedRaw, err := sealingCodec(k).Encode(readmodel.Build(hosted))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootCodec.Decode(hostedRaw); err != nil {
		t.Fatalf("hosted roots cannot open a hosted gateway: %v", err)
	}
	ownRaw, err := sealingCodec(k).Encode(readmodel.Build(own))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootCodec.Decode(ownRaw); !errors.Is(err, ErrSealedCredentialUnavailable) {
		t.Fatalf("hosted roots opened a gateway served by its own data plane: err = %v", err)
	}
	ownKeys, err := k.GatewayKeys(ownGW.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	ownSet, err := crypto.NewSealingKeySet(ownKeys...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCodec(WithCredentialOpener(ownSet), WithPolicyCredentialPaths(policyPaths)).Decode(ownRaw); err != nil {
		t.Fatalf("the gateway's own keys cannot open its snapshot: %v", err)
	}
}

func TestUnsealLeavesNoSealedValueInAnyEntity(t *testing.T) {
	t.Parallel()
	_, data := credentialedGateway(t, "every-slot")
	codec := sealingCodec(testKeyring(t, "k1"))
	sealed, err := codec.Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(sealed), crypto.SnapshotSealPrefix); got != 6 {
		t.Fatalf("sealed %d credentials, want every one of the 6 slots", got)
	}
	clear, err := codec.Unseal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(clear, []byte(crypto.SnapshotSealPrefix)) {
		t.Fatal("an entity kept a sealed value after Unseal")
	}
	if got := strings.Count(string(clear), sealedSentinel); got != 6 {
		t.Fatalf("unsealed %d credentials, want 6", got)
	}
}

func TestCodecSealingIsDeterministic(t *testing.T) {
	t.Parallel()
	_, a := credentialedGateway(t, "a")
	first, err := sealingCodec(testKeyring(t, "k1")).Encode(readmodel.Build(a))
	if err != nil {
		t.Fatal(err)
	}
	second, err := sealingCodec(testKeyring(t, "k1")).Encode(readmodel.Build(a))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("the same configuration sealed to different bytes")
	}
}

func TestCodecDecodeOpensSealedCredentials(t *testing.T) {
	t.Parallel()
	_, a := credentialedGateway(t, "a")
	_, b := credentialedGateway(t, "b")
	data := mergeData(a, b)
	codec := sealingCodec(testKeyring(t, "k1"))
	sealed, err := codec.Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := codec.Decode(sealed)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := NewCodec().Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	plainDecoded, err := NewCodec().Decode(plain)
	if err != nil {
		t.Fatal(err)
	}
	want, err := NewCodec().Encode(plainDecoded)
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewCodec().Encode(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("decoded sealed snapshot differs from the decoded unsealed one")
	}
}

func TestCodecDecodeRefusesWhatItCannotOpen(t *testing.T) {
	t.Parallel()
	gwA, a := credentialedGateway(t, "a")
	_, b := credentialedGateway(t, "b")
	keyring := testKeyring(t, "k1")
	both, err := sealingCodec(keyring).Encode(readmodel.Build(mergeData(a, b)))
	if err != nil {
		t.Fatal(err)
	}
	onlyA, err := sealingCodec(keyring).Encode(readmodel.Build(a))
	if err != nil {
		t.Fatal(err)
	}
	keysA, err := keyring.GatewayKeys(gwA.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	setA, err := crypto.NewSealingKeySet(keysA...)
	if err != nil {
		t.Fatal(err)
	}
	withA := NewCodec(WithCredentialOpener(setA), WithPolicyCredentialPaths(policyPaths))

	cases := []struct {
		name  string
		codec Codec
		raw   []byte
	}{
		{"no opener", NewCodec(), onlyA},
		{"another key id", sealingCodec(testKeyring(t, "k2")), onlyA},
		{"another gateway's values", withA, both},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tc.codec.Decode(tc.raw); !errors.Is(err, ErrSealedCredentialUnavailable) {
				t.Fatalf("err = %v, want ErrSealedCredentialUnavailable", err)
			}
		})
	}
	if _, err := withA.Decode(onlyA); err != nil {
		t.Fatalf("gateway key does not open its own snapshot: %v", err)
	}
}

func TestCodecDecodeKeepsLiteralValuesOfAnUnsealedSnapshot(t *testing.T) {
	t.Parallel()
	_, a := credentialedGateway(t, "a")
	a.Registries[0].LLMTarget.Auth.APIKey.APIKey = crypto.SnapshotSealPrefix + "k1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	plain, err := NewCodec().Encode(readmodel.Build(a))
	if err != nil {
		t.Fatal(err)
	}
	for _, codec := range []Codec{NewCodec(), sealingCodec(testKeyring(t, "k1"))} {
		decoded, err := codec.Decode(plain)
		if err != nil {
			t.Fatalf("an unsealed snapshot must decode: %v", err)
		}
		if got := decoded.Data().Registries[0].LLMTarget.Auth.APIKey.APIKey; got != a.Registries[0].LLMTarget.Auth.APIKey.APIKey {
			t.Fatalf("literal credential changed to %q", got)
		}
	}
}

func TestCodecUnsealMatchesAnUnsealedCompile(t *testing.T) {
	t.Parallel()
	_, a := credentialedGateway(t, "a")
	_, b := credentialedGateway(t, "b")
	data := mergeData(a, b)
	codec := sealingCodec(testKeyring(t, "k1"))
	sealed, err := codec.Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	clear, err := codec.Unseal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	want, err := NewCodec().Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clear, want) {
		t.Fatal("unsealed snapshot differs from a compile without sealing")
	}
	if _, err := NewCodec().Unseal(sealed); !errors.Is(err, ErrSealedCredentialUnavailable) {
		t.Fatalf("unseal without keys: err = %v", err)
	}
	same, err := NewCodec().Unseal(want)
	if err != nil || !bytes.Equal(same, want) {
		t.Fatalf("an unsealed snapshot must come back as it is (err %v)", err)
	}
}

func credentialWorld(w *world) {
	for i := range w.in.gateways {
		g := &w.in.gateways[i]
		if g.Telemetry == nil {
			g.Telemetry = &telemetry.Telemetry{Exporters: []telemetry.ExporterConfig{{
				Name: "otlp", Type: "otlp", Settings: map[string]any{"headers": map[string]any{"Authorization": sealedSentinel + g.ID.String()}},
			}}}
		}
	}
	for _, data := range w.in.data {
		if data == nil {
			continue
		}
		for i := range data.Registries {
			r := &data.Registries[i]
			if r.LLMTarget == nil {
				r.LLMTarget = &registrydomain.LLMTarget{Auth: &registrydomain.TargetAuth{APIKey: &registrydomain.APIKeyAuth{APIKey: sealedSentinel + r.ID.String()}}}
			}
		}
		for i := range data.Consumers {
			c := &data.Consumers[i]
			if c.LBConfig == nil {
				c.LBConfig = &consumerdomain.LBConfig{EmbeddingConfig: &registrydomain.EmbeddingConfig{
					Provider: "openai", Auth: &registrydomain.APIKeyAuth{APIKey: sealedSentinel + c.ID.String()},
				}}
			}
		}
		for i := range data.Policies {
			p := &data.Policies[i]
			if p.Settings == nil {
				p.Settings = map[string]any{"embedding": map[string]any{"api_key": sealedSentinel + p.ID.String()}}
			}
		}
		for i := range data.Auths {
			a := &data.Auths[i]
			if a.Config.OAuth2 == nil {
				a.Config.OAuth2 = &authdomain.OAuth2Config{TokenURL: "https://idp/token", ClientSecret: sealedSentinel + a.ID.String()}
			}
		}
	}
}

func assertSealedIdentical(t *testing.T, label string, in compileInput, got appsnapshot.Assembled, codec Codec) {
	t.Helper()
	want, err := legacyCompileWith(in, func(d readmodel.Data) ([]byte, error) { return codec.Encode(readmodel.Build(d)) })
	if err != nil {
		t.Fatalf("%s: full compile: %v", label, err)
	}
	if !bytes.Equal(got.Catalog, want.catalog) {
		t.Fatalf("%s: catalog part differs", label)
	}
	if !bytes.Equal(got.Global, want.global) {
		t.Fatalf("%s: global tenant part differs (%d vs %d bytes)", label, len(got.Global), len(want.global))
	}
	if len(got.Scoped) != len(want.scoped) {
		t.Fatalf("%s: %d scopes, want %d", label, len(got.Scoped), len(want.scoped))
	}
	for scope, raw := range want.scoped {
		if !bytes.Equal(got.Scoped[scope], raw) {
			t.Fatalf("%s: scope %s differs", label, scope)
		}
	}
	for _, part := range append([][]byte{got.Global}, slices.Collect(maps.Values(got.Scoped))...) {
		if bytes.Contains(part, []byte(sealedSentinel)) {
			t.Fatalf("%s: a credential is left in clear", label)
		}
	}
	plain, err := legacyCompile(in)
	if err != nil {
		t.Fatalf("%s: legacy compile: %v", label, err)
	}
	clear, err := codec.Unseal(got.Global)
	if err != nil {
		t.Fatalf("%s: unseal: %v", label, err)
	}
	if !bytes.Equal(clear, plain.global) {
		t.Fatalf("%s: unsealed global differs from a compile without sealing", label)
	}
	for scope, raw := range got.Scoped {
		clear, err := codec.Unseal(raw)
		if err != nil {
			t.Fatalf("%s: unseal scope %s: %v", label, scope, err)
		}
		if !bytes.Equal(clear, plain.scoped[scope]) {
			t.Fatalf("%s: unsealed scope %s differs from a compile without sealing", label, scope)
		}
	}
}

func assertHostedFragmentsShared(t *testing.T, label string, in compileInput, global configsyncport.Manifest, scoped map[string]configsyncport.Manifest) {
	t.Helper()
	inGlobal := map[[32]byte]bool{}
	for _, ref := range global.Fragments {
		inGlobal[ref.Digest] = true
	}
	for _, g := range in.gateways {
		if g.ServedByOwnDataPlane() || in.data[g.ID] == nil {
			continue
		}
		own := 0
		for _, ref := range scoped[g.ID.String()].Fragments {
			if !inGlobal[ref.Digest] {
				own++
			}
		}
		if own > 1 {
			t.Fatalf("%s: hosted gateway %s has %d fragments the global manifest does not share", label, g.ID, own)
		}
	}
}

func TestFragmentsSealedIdentityMutationSequence(t *testing.T) {
	t.Parallel()
	keyring := testKeyring(t, "k1")
	codec := sealingCodec(keyring)
	roots, err := crypto.NewSealingKeySet(keyring.RootKeys()...)
	if err != nil {
		t.Fatal(err)
	}
	sharedPlane := NewCodec(WithCredentialOpener(roots), WithPolicyCredentialPaths(policyPaths))
	openedSealedGlobal := false
	for _, seed := range identitySeeds(t, 10) {
		w := newWorld(seed)
		if allSkipped(w.in) {
			continue
		}
		credentialWorld(w)
		f := codec.Fragments()
		w.rebuild(t, f)
		for i := 0; i < 20; i++ {
			got, err := f.Assemble(w.shared())
			if err != nil {
				t.Fatalf("seed %d step %d: assemble: %v", seed, i, err)
			}
			label := fmt.Sprintf("seed %d step %d", seed, i)
			assertSealedIdentical(t, label, w.in, got, codec)
			assertHostedFragmentsShared(t, label, w.in, got.Layered.Global, got.Layered.Scoped)
			if _, err := sharedPlane.Decode(append(append([]byte(nil), got.Catalog...), got.Global...)); err != nil {
				t.Fatalf("%s: a shared plane holding only the hosted roots cannot decode the global snapshot: %v", label, err)
			}
			openedSealedGlobal = openedSealedGlobal || bytes.Contains(got.Global, []byte(crypto.SnapshotSealPrefix))
			touched, catalog := w.step()
			if allSkipped(w.in) {
				break
			}
			credentialWorld(w)
			w.apply(t, f, touched, catalog)
		}
	}
	if !openedSealedGlobal {
		t.Fatal("no step produced a sealed global snapshot, so the hosted-roots decode proved nothing")
	}
}

func TestCodecCredentialsSealedTellsSealedFromClearBytes(t *testing.T) {
	t.Parallel()
	_, data := credentialedGateway(t, "rollback")
	sealed, err := sealingCodec(testKeyring(t, "k1")).Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	clear, err := NewCodec(WithPolicyCredentialPaths(policyPaths)).Encode(readmodel.Build(data))
	if err != nil {
		t.Fatal(err)
	}
	if !(Codec{}).CredentialsSealed(sealed) {
		t.Fatal("sealed bytes reported as clear: an image rollback would serve them as credentials")
	}
	if (Codec{}).CredentialsSealed(clear) {
		t.Fatal("clear bytes reported as sealed")
	}
}
