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

package catalog

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
)

func TestProviderAuthOptions_AzureVariants(t *testing.T) {
	t.Parallel()

	opts := ProviderAuthOptions(providers.ProviderAzure)
	if len(opts) != 3 {
		t.Fatalf("len(auth_types) = %d, want 3", len(opts))
	}

	variants := make(map[string]AuthTypeOption, len(opts))
	for _, opt := range opts {
		if opt.Type != "azure" {
			t.Fatalf("type = %q, want azure", opt.Type)
		}
		if opt.Variant == "" {
			t.Fatal("expected variant for azure auth option")
		}
		variants[opt.Variant] = opt
	}

	apiKey := variants["api_key"]
	if !fieldRequired(apiKey.Fields, "endpoint") || !fieldRequired(apiKey.Fields, "api_key") {
		t.Fatalf("api_key variant fields = %+v", apiKey.Fields)
	}
	if fieldPresent(apiKey.Fields, "tenant_id") || fieldPresent(apiKey.Fields, "use_managed_identity") {
		t.Fatalf("api_key variant must not expose other credential fields: %+v", apiKey.Fields)
	}

	servicePrincipal := variants["service_principal"]
	for _, key := range []string{"endpoint", "tenant_id", "client_id", "client_secret"} {
		if !fieldRequired(servicePrincipal.Fields, key) {
			t.Fatalf("service_principal missing required field %q: %+v", key, servicePrincipal.Fields)
		}
	}

	managedIdentity := variants["managed_identity"]
	if !fieldRequired(managedIdentity.Fields, "endpoint") || !fieldRequired(managedIdentity.Fields, "use_managed_identity") {
		t.Fatalf("managed_identity variant fields = %+v", managedIdentity.Fields)
	}
	if defaultVal, ok := fieldDefault(managedIdentity.Fields, "use_managed_identity"); !ok || defaultVal != true {
		t.Fatalf("use_managed_identity default = %#v, want true", defaultVal)
	}
}

func TestProviderAuthOptions_BedrockVariants(t *testing.T) {
	t.Parallel()

	opts := ProviderAuthOptions(providers.ProviderBedrock)
	if len(opts) != 2 {
		t.Fatalf("len(auth_types) = %d, want 2", len(opts))
	}

	variants := make(map[string]AuthTypeOption, len(opts))
	for _, opt := range opts {
		if opt.Type != "aws" {
			t.Fatalf("type = %q, want aws", opt.Type)
		}
		variants[opt.Variant] = opt
	}

	accessKey := variants["access_key"]
	for _, key := range []string{"region", "access_key_id", "secret_access_key"} {
		if !fieldRequired(accessKey.Fields, key) {
			t.Fatalf("access_key missing required field %q: %+v", key, accessKey.Fields)
		}
	}
	if fieldRequired(accessKey.Fields, "use_role") {
		t.Fatalf("access_key variant must not require use_role: %+v", accessKey.Fields)
	}

	assumeRole := variants["assume_role"]
	for _, key := range []string{"region", "role", "use_role"} {
		if !fieldRequired(assumeRole.Fields, key) {
			t.Fatalf("assume_role missing required field %q: %+v", key, assumeRole.Fields)
		}
	}
	for _, key := range []string{"access_key_id", "secret_access_key"} {
		if fieldRequired(assumeRole.Fields, key) {
			t.Fatalf("assume_role must not require %q (IRSA / default chain): %+v", key, assumeRole.Fields)
		}
	}
	if defaultVal, ok := fieldDefault(assumeRole.Fields, "use_role"); !ok || defaultVal != true {
		t.Fatalf("use_role default = %#v, want true", defaultVal)
	}
}

func TestProviderAuthOptions_SageMakerMatchesBedrockButTheRegionText(t *testing.T) {
	t.Parallel()

	sagemaker := ProviderAuthOptions(providers.ProviderSageMaker)
	bedrock := ProviderAuthOptions(providers.ProviderBedrock)
	if len(sagemaker) != len(bedrock) {
		t.Fatalf("sagemaker has %d auth options, bedrock %d", len(sagemaker), len(bedrock))
	}
	for i := range sagemaker {
		got, want := sagemaker[i], bedrock[i]
		got.Fields = slices.Clone(got.Fields)
		for j := range got.Fields {
			if got.Fields[j].Key != "region" {
				continue
			}
			if got.Fields[j].Description != "AWS region of the SageMaker endpoint." {
				t.Fatalf("sagemaker region description = %q", got.Fields[j].Description)
			}
			if want.Fields[j].Description != "AWS region hosting the Bedrock models." {
				t.Fatalf("bedrock region description changed to %q", want.Fields[j].Description)
			}
			got.Fields[j].Description = want.Fields[j].Description
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("sagemaker auth option %d = %+v, want the Bedrock AWS option %+v", i, got, want)
		}
	}
}

func TestProviderAuthOptions_VertexPassthrough(t *testing.T) {
	t.Parallel()

	opts := ProviderAuthOptions(providers.ProviderVertex)
	if len(opts) != 2 {
		t.Fatalf("len(auth_types) = %d, want 2", len(opts))
	}
	if opts[0].Type != "gcp_service_account" {
		t.Fatalf("first type = %q, want gcp_service_account", opts[0].Type)
	}
	if opts[1].Type != "passthrough" {
		t.Fatalf("second type = %q, want passthrough", opts[1].Type)
	}
	if len(opts[1].Fields) != 0 {
		t.Fatalf("passthrough fields = %+v, want none", opts[1].Fields)
	}
}

func TestProviderAuthOptions_SimpleProvidersOmitVariant(t *testing.T) {
	t.Parallel()

	opts := ProviderAuthOptions(providers.ProviderOpenAI)
	if len(opts) != 1 {
		t.Fatalf("len(auth_types) = %d, want 1", len(opts))
	}

	raw, err := json.Marshal(opts[0])
	if err != nil {
		t.Fatalf("marshal auth option: %v", err)
	}
	if string(raw) != `{"type":"api_key","label":"API Key","fields":[{"key":"api_key","label":"API Key","type":"string","required":true,"secret":true}]}` {
		t.Fatalf("unexpected json: %s", raw)
	}
}

func TestProviderAuthOptions_OpenAICompatibleHeaderFields(t *testing.T) {
	t.Parallel()

	opts := ProviderAuthOptions(providers.ProviderOpenAICompatible)
	if len(opts) != 1 {
		t.Fatalf("len(auth_types) = %d, want 1", len(opts))
	}

	opt := opts[0]
	if opt.Type != "api_key" {
		t.Fatalf("type = %q, want api_key", opt.Type)
	}
	for _, key := range []string{"api_key", "header_name", "header_value"} {
		if !fieldPresent(opt.Fields, key) {
			t.Fatalf("missing field %q: %+v", key, opt.Fields)
		}
	}
	if fieldRequired(opt.Fields, "api_key") {
		t.Fatal("api_key must not be required when header auth is supported")
	}
}

func TestProviderAuthOptions_ReturnsIndependentCopies(t *testing.T) {
	first := ProviderAuthOptions(providers.ProviderOpenAI)
	first[0].Label = "mutated"
	first[0].Fields[0].Label = "mutated"

	second := ProviderAuthOptions(providers.ProviderOpenAI)
	if second[0].Label == "mutated" || second[0].Fields[0].Label == "mutated" {
		t.Fatal("provider auth options share mutable catalog state")
	}
}

func fieldRequired(fields []AuthField, key string) bool {
	for _, field := range fields {
		if field.Key == key {
			return field.Required
		}
	}
	return false
}

func fieldPresent(fields []AuthField, key string) bool {
	for _, field := range fields {
		if field.Key == key {
			return true
		}
	}
	return false
}

func fieldDefault(fields []AuthField, key string) (any, bool) {
	for _, field := range fields {
		if field.Key == key {
			return field.Default, true
		}
	}
	return nil, false
}

func TestProviderCapabilities_EmbeddingsProviders(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		providers.ProviderOpenAI,
		providers.ProviderOpenAICompatible,
		providers.ProviderAzure,
		providers.ProviderCohere,
		providers.ProviderMistral,
		providers.ProviderVertex,
		providers.ProviderBedrock,
	} {
		caps := ProviderCapabilities(code)
		if !caps["embeddings"] {
			t.Fatalf("%s capabilities missing embeddings: %v", code, caps)
		}
	}
	if ProviderCapabilities(providers.ProviderAnthropic)["embeddings"] {
		t.Fatal("anthropic must not advertise embeddings")
	}
}

func TestProviderCapabilities_FilesProviders(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		providers.ProviderOpenAI,
		providers.ProviderAzure,
		providers.ProviderOpenRouter,
		providers.ProviderXAI,
		providers.ProviderMistral,
		providers.ProviderAnthropic,
	} {
		caps := ProviderCapabilities(code)
		if !caps["files"] {
			t.Fatalf("%s capabilities missing files: %v", code, caps)
		}
	}
	if ProviderCapabilities(providers.ProviderOpenAICompatible)["files"] {
		t.Fatal("openai_compatible must not advertise files")
	}
}

func TestProviderCapabilities_ImagesProviders(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		providers.ProviderOpenAI,
		providers.ProviderAzure,
		providers.ProviderOpenAICompatible,
		providers.ProviderOpenRouter,
	} {
		caps := ProviderCapabilities(code)
		if !caps["images"] {
			t.Fatalf("%s capabilities missing images: %v", code, caps)
		}
	}
	if ProviderCapabilities(providers.ProviderAnthropic)["images"] {
		t.Fatal("anthropic must not advertise images")
	}
	if ProviderCapabilities(providers.ProviderGroq)["images"] {
		t.Fatal("groq must not advertise images")
	}
}

func TestProviderCapabilities_AudioProviders(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		providers.ProviderOpenAI,
		providers.ProviderOpenAICompatible,
		providers.ProviderAzure,
		providers.ProviderOpenRouter,
		providers.ProviderGroq,
		providers.ProviderMistral,
	} {
		caps := ProviderCapabilities(code)
		if !caps["audio_speech"] || !caps["audio_transcription"] {
			t.Fatalf("%s capabilities missing audio: %v", code, caps)
		}
	}
	if ProviderCapabilities(providers.ProviderAnthropic)["audio_speech"] {
		t.Fatal("anthropic must not advertise audio_speech")
	}
	if ProviderCapabilities(providers.ProviderXAI)["audio_transcription"] {
		t.Fatal("xai must not advertise audio_transcription")
	}
}
