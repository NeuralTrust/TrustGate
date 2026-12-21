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

package secretref

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/telemetry"
)

const sentinel = "SENTINEL-"

type recorder struct {
	seen map[string]int
	err  error
}

func newRecorder() *recorder { return &recorder{seen: map[string]int{}} }

func (r *recorder) fn(value string) (string, error) {
	if r.err != nil {
		return "", r.err
	}
	r.seen[value]++
	return "mapped(" + strings.TrimPrefix(value, sentinel) + ")", nil
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func sentinels(doc string) []string {
	var out []string
	for rest := doc; ; {
		i := strings.Index(rest, sentinel)
		if i < 0 {
			return out
		}
		rest = rest[i:]
		end := strings.IndexAny(rest, `"\`)
		if end < 0 {
			end = len(rest)
		}
		out = append(out, rest[:end])
		rest = rest[end:]
	}
}

// everyCredential is everyLocation with a distinct plain credential in place
// of each reference.
func everyCredential(t *testing.T) *registry.Registry {
	t.Helper()
	doc := strings.ReplaceAll(mustJSON(t, everyLocation()), "secret://vault/ai/", sentinel)
	var r registry.Registry
	if err := json.Unmarshal([]byte(doc), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func assertEachSeenOnce(t *testing.T, before string, rec *recorder) {
	t.Helper()
	want := sentinels(before)
	if len(want) == 0 {
		t.Fatal("fixture holds no credential")
	}
	for _, s := range want {
		if rec.seen[s] != 1 {
			t.Errorf("credential %q mapped %d times, want 1", s, rec.seen[s])
		}
	}
	mapped := 0
	for v := range rec.seen {
		if strings.HasPrefix(v, sentinel) {
			mapped++
		}
	}
	if mapped != len(want) {
		t.Errorf("mapped %d credentials, fixture holds %d", mapped, len(want))
	}
}

func TestMapRegistryCredentialsMapsEveryCredentialOnce(t *testing.T) {
	t.Parallel()
	in := everyCredential(t)
	in.LLMTarget.ProviderOptions[headersKey].(map[string]any)["X-Count"] = 3
	before := mustJSON(t, in)
	rec := newRecorder()

	out, err := MapRegistryCredentials(in, rec.fn)
	if err != nil {
		t.Fatal(err)
	}

	assertEachSeenOnce(t, before, rec)
	if left := sentinels(mustJSON(t, out)); len(left) != 0 {
		t.Errorf("credentials left unmapped: %v", left)
	}
	if got := mustJSON(t, in); got != before {
		t.Error("input registry was modified")
	}
	if got := out.LLMTarget.ProviderOptions[headersKey].(map[string]any)["X-Count"]; got != 3 {
		t.Errorf("non-string header = %v, want it kept", got)
	}
	if out.LLMTarget.ProviderOptions["base_url"] != "https://api.example" {
		t.Error("non-credential provider option changed")
	}
}

func TestMapRegistryCredentialsStringHeaderMap(t *testing.T) {
	t.Parallel()
	in := &registry.Registry{LLMTarget: &registry.LLMTarget{ProviderOptions: map[string]any{
		headersKey: map[string]string{"X-A": sentinel + "a"},
	}}}
	out, err := MapRegistryCredentials(in, newRecorder().fn)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.LLMTarget.ProviderOptions[headersKey].(map[string]string)["X-A"]; got != "mapped(a)" {
		t.Errorf("header = %q", got)
	}
	if in.LLMTarget.ProviderOptions[headersKey].(map[string]string)["X-A"] != sentinel+"a" {
		t.Error("input header map was modified")
	}
}

func TestMapRegistryCredentialsLeavesReferencesAndEmptyValues(t *testing.T) {
	t.Parallel()
	in := everyLocation()
	in.LLMTarget.Auth.APIKey.HeaderValue = "Bearer " + refStr("embedded")
	in.MCPTarget.Auth.ClientSecret = ""
	delete(in.LLMTarget.ProviderOptions[headersKey].(map[string]any), "X-Plain")
	delete(in.MCPTarget.Headers, "X-Literal")
	delete(in.A2ATarget.Headers, "X-Plain")
	rec := newRecorder()

	out, err := MapRegistryCredentials(in, rec.fn)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.seen) != 0 {
		t.Errorf("mapped %v; references, embedded references and empty values must stay", rec.seen)
	}
	if out != in {
		t.Error("a registry with nothing to map must be returned as is")
	}
}

func TestMapRegistryCredentialsPropagatesErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	rec := newRecorder()
	rec.err = boom
	if _, err := MapRegistryCredentials(everyCredential(t), rec.fn); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want %v", err, boom)
	}
}

func TestRegistryHasRefDoesNotAllocate(t *testing.T) {
	r := everyCredential(t)
	if allocs := testing.AllocsPerRun(100, func() { _ = registryHasRef(r) }); allocs != 0 {
		t.Errorf("registryHasRef allocates %v times per call", allocs)
	}
}

func TestMapAuthCredentials(t *testing.T) {
	t.Parallel()
	in := &auth.Auth{Config: auth.Config{OAuth2: &auth.OAuth2Config{
		TokenURL: "https://idp/token", ClientID: "id", ClientSecret: sentinel + "cs", ExchangeClientSecret: sentinel + "ex",
	}}}
	before := mustJSON(t, in)
	rec := newRecorder()

	out, err := MapAuthCredentials(in, rec.fn)
	if err != nil {
		t.Fatal(err)
	}
	assertEachSeenOnce(t, before, rec)
	if left := sentinels(mustJSON(t, out)); len(left) != 0 {
		t.Errorf("credentials left unmapped: %v", left)
	}
	if mustJSON(t, in) != before {
		t.Error("input auth was modified")
	}

	withRef := &auth.Auth{Config: auth.Config{OAuth2: &auth.OAuth2Config{ClientSecret: refStr("a#cs")}}}
	if got, _ := MapAuthCredentials(withRef, rec.fn); got != withRef {
		t.Error("an auth holding only a reference must be returned as is")
	}
	if got, _ := MapAuthCredentials(&auth.Auth{}, rec.fn); got == nil {
		t.Error("an auth without oauth2 must be returned as is")
	}
}

func TestMapConsumerCredentials(t *testing.T) {
	t.Parallel()
	in := &consumer.Consumer{LBConfig: &consumer.LBConfig{EmbeddingConfig: &registry.EmbeddingConfig{
		Provider: "openai",
		Auth:     &registry.APIKeyAuth{APIKey: sentinel + "k", HeaderName: "X-K", HeaderValue: sentinel + "h", ParamName: "key", ParamValue: sentinel + "p"},
	}}}
	before := mustJSON(t, in)
	rec := newRecorder()

	out, err := MapConsumerCredentials(in, rec.fn)
	if err != nil {
		t.Fatal(err)
	}
	assertEachSeenOnce(t, before, rec)
	if left := sentinels(mustJSON(t, out)); len(left) != 0 {
		t.Errorf("credentials left unmapped: %v", left)
	}
	if mustJSON(t, in) != before {
		t.Error("input consumer was modified")
	}
	if got, _ := MapConsumerCredentials(&consumer.Consumer{}, rec.fn); got == nil {
		t.Error("a consumer without embedding must be returned as is")
	}
}

func TestConsumerRefsKeepsToDeclaredLocations(t *testing.T) {
	t.Parallel()
	refs := ConsumerRefs(&consumer.Consumer{LBConfig: &consumer.LBConfig{EmbeddingConfig: &registry.EmbeddingConfig{
		Provider: "openai", Auth: &registry.APIKeyAuth{ParamValue: refStr("e#p")},
	}}})
	if len(refs.Uses) != 0 || len(refs.Embedded) != 0 {
		t.Errorf("param_value is not a declared location, got uses %v", refs.Uses)
	}
}

func TestMapGatewayCredentials(t *testing.T) {
	t.Parallel()
	in := &gateway.Gateway{Telemetry: &telemetry.Telemetry{Exporters: []telemetry.ExporterConfig{
		{Name: "otel", Type: "otlp", Settings: map[string]any{
			"endpoint": "collector:4317",
			"Headers":  map[string]any{"A": sentinel + "a", "B": refStr("g#h"), "N": 7},
		}},
		{Name: "pg", Type: "postgres", Settings: map[string]any{"DSN": sentinel + "dsn"}},
		{Name: "plain", Type: "otlp", Settings: map[string]any{"headers": map[string]string{"C": sentinel + "c"}}},
		{Name: "none", Type: "otlp", Settings: map[string]any{"endpoint": "x"}},
	}}}
	before := mustJSON(t, in)
	rec := newRecorder()

	out, err := MapGatewayCredentials(in, rec.fn)
	if err != nil {
		t.Fatal(err)
	}
	assertEachSeenOnce(t, before, rec)
	if left := sentinels(mustJSON(t, out)); len(left) != 0 {
		t.Errorf("credentials left unmapped: %v", left)
	}
	if mustJSON(t, in) != before {
		t.Error("input gateway was modified")
	}
	headers := out.Telemetry.Exporters[0].Settings["Headers"].(map[string]any)
	if headers["B"] != refStr("g#h") || headers["N"] != 7 {
		t.Errorf("reference or non-string header changed: %v", headers)
	}
	if got, _ := MapGatewayCredentials(&gateway.Gateway{}, rec.fn); got == nil {
		t.Error("a gateway without telemetry must be returned as is")
	}
}

func TestMapPolicyCredentials(t *testing.T) {
	t.Parallel()
	in := &policy.Policy{Slug: "p", Settings: map[string]any{
		"api_key": sentinel + "k",
		"nested":  map[string]any{"secret": sentinel + "s", "other": "x"},
		"ref":     refStr("p#r"),
		"number":  3,
	}}
	before := mustJSON(t, in)
	rec := newRecorder()

	out, err := MapPolicyCredentials(in, []string{"api_key", "nested.secret", "ref", "number", "missing"}, rec.fn)
	if err != nil {
		t.Fatal(err)
	}
	assertEachSeenOnce(t, before, rec)
	if left := sentinels(mustJSON(t, out)); len(left) != 0 {
		t.Errorf("credentials left unmapped: %v", left)
	}
	if mustJSON(t, in) != before {
		t.Error("input policy was modified")
	}
	if out.Settings["ref"] != refStr("p#r") {
		t.Error("reference changed")
	}
	if got, _ := MapPolicyCredentials(in, nil, rec.fn); got != in {
		t.Error("a policy with no credential paths must be returned as is")
	}
}

func TestMapCredentialsPropagateErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	rec := newRecorder()
	rec.err = boom
	if _, err := MapAuthCredentials(&auth.Auth{Config: auth.Config{OAuth2: &auth.OAuth2Config{ClientSecret: "s"}}}, rec.fn); !errors.Is(err, boom) {
		t.Errorf("auth err = %v", err)
	}
	if _, err := MapConsumerCredentials(&consumer.Consumer{LBConfig: &consumer.LBConfig{EmbeddingConfig: &registry.EmbeddingConfig{Auth: &registry.APIKeyAuth{APIKey: "k"}}}}, rec.fn); !errors.Is(err, boom) {
		t.Errorf("consumer err = %v", err)
	}
	if _, err := MapGatewayCredentials(&gateway.Gateway{Telemetry: &telemetry.Telemetry{Exporters: []telemetry.ExporterConfig{{Settings: map[string]any{"dsn": "d"}}}}}, rec.fn); !errors.Is(err, boom) {
		t.Errorf("gateway err = %v", err)
	}
	if _, err := MapPolicyCredentials(&policy.Policy{Settings: map[string]any{"k": "v"}}, []string{"k"}, rec.fn); !errors.Is(err, boom) {
		t.Errorf("policy err = %v", err)
	}
}
