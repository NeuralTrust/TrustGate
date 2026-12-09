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

package registry

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
)

func TestBackend_New_HappyPath(t *testing.T) {
	t.Parallel()
	gwID := ids.New[ids.GatewayKind]()
	b, err := NewLLMRegistry(gwID, "openai-1", "primary",
		&LLMTarget{Provider: "openai", Auth: NewAPIKeyAuth("sk-test")})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if b.ID.IsNil() {
		t.Fatal("ID is zero")
	}
	if b.GatewayID != gwID {
		t.Fatalf("GatewayID = %s, want %s", b.GatewayID, gwID)
	}
	if b.Provider() != "openai" {
		t.Fatalf("Provider = %q, want openai", b.Provider())
	}
	if b.CreatedAt.IsZero() || b.UpdatedAt.IsZero() {
		t.Fatal("timestamps are zero")
	}
}

func TestBackend_Validate_Rejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		mutate  func(*Registry)
		wantErr error
	}{
		{
			name:    "empty name",
			mutate:  func(b *Registry) { b.Name = "" },
			wantErr: commonerrors.ErrValidation,
		},
		{
			name:    "nil gateway id",
			mutate:  func(b *Registry) { b.GatewayID = ids.GatewayID{} },
			wantErr: ErrInvalidGatewayID,
		},
		{
			name:    "no provider",
			mutate:  func(b *Registry) { b.LLMTarget.Provider = "" },
			wantErr: ErrInvalidRegistry,
		},
		{
			name:    "no auth",
			mutate:  func(b *Registry) { b.LLMTarget.Auth = nil },
			wantErr: ErrInvalidRegistry,
		},
		{
			name:    "invalid auth",
			mutate:  func(b *Registry) { b.LLMTarget.Auth = &TargetAuth{Type: AuthTypeAPIKey} },
			wantErr: ErrInvalidRegistry,
		},
		{
			name:    "invalid pricing discount",
			mutate:  func(b *Registry) { b.LLMTarget.Pricing = &Pricing{Discount: 1.5} },
			wantErr: ErrInvalidPricing,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := &Registry{
				ID:        ids.New[ids.RegistryKind](),
				GatewayID: ids.New[ids.GatewayKind](),
				Name:      "x",
				LLMTarget: &LLMTarget{Provider: "openai", Auth: NewAPIKeyAuth("sk-test")},
			}
			tc.mutate(b)
			err := b.Validate()
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want wrap of %v", err, tc.wantErr)
			}
		})
	}
}

func TestBackend_Validate_OpenAICompatible(t *testing.T) {
	t.Parallel()
	gwID := ids.New[ids.GatewayKind]()

	b, err := NewLLMRegistry(gwID, "compat-2", "", &LLMTarget{
		Provider:        "openai_compatible",
		ProviderOptions: map[string]any{"base_url": "https://api.together.xyz/v1"},
		Auth:            NewAPIKeyAuth("sk-test"),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if b.Provider() != "openai_compatible" {
		t.Fatalf("Provider = %q, want openai_compatible", b.Provider())
	}
}

func TestBackend_Rehydrate(t *testing.T) {
	t.Parallel()
	id := ids.New[ids.RegistryKind]()
	gwID := ids.New[ids.GatewayKind]()
	now := time.Now().UTC()
	b := Rehydrate(RehydrateParams{
		ID:          id,
		GatewayID:   gwID,
		Name:        "x",
		Description: "desc",
		LLMTarget: &LLMTarget{
			Provider:        "anthropic",
			ProviderOptions: map[string]any{"k": "v"},
			Auth:            NewAPIKeyAuth("sk-1"),
		},
		CreatedAt: now,
		UpdatedAt: now,
	})
	if b.ID != id || b.GatewayID != gwID {
		t.Fatal("identity mismatch after rehydrate")
	}
	if b.Type != TypeLLM {
		t.Fatalf("Type = %q, want %q (default for legacy rows)", b.Type, TypeLLM)
	}
	if b.Provider() != "anthropic" {
		t.Fatalf("Provider = %q", b.Provider())
	}
	if !b.CreatedAt.Equal(now) {
		t.Fatal("CreatedAt mismatch")
	}
}

func TestBackend_Rehydrate_MCP(t *testing.T) {
	t.Parallel()
	id := ids.New[ids.RegistryKind]()
	gwID := ids.New[ids.GatewayKind]()
	now := time.Now().UTC()
	target := &MCPTarget{
		URL:  "https://mcp.example.com/mcp",
		Auth: &MCPAuth{Mode: MCPAuthModeNone},
	}
	b := Rehydrate(RehydrateParams{
		ID:        id,
		GatewayID: gwID,
		Name:      "github",
		Type:      TypeMCP,
		MCPTarget: target,
		CreatedAt: now,
		UpdatedAt: now,
	})
	if b.Type != TypeMCP {
		t.Fatalf("Type = %q, want %q", b.Type, TypeMCP)
	}
	if b.MCPTarget == nil || b.MCPTarget.URL != "https://mcp.example.com/mcp" {
		t.Fatalf("MCPTarget lost on rehydrate: %+v", b.MCPTarget)
	}
	if err := b.Validate(); err != nil {
		t.Fatalf("rehydrated MCP registry should validate: %v", err)
	}
}

func TestTargetAuth_Validate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		auth    *TargetAuth
		wantErr bool
	}{
		{name: "api_key ok", auth: NewAPIKeyAuth("sk-1")},
		{name: "api_key missing payload", auth: &TargetAuth{Type: AuthTypeAPIKey}, wantErr: true},
		{name: "api_key empty fields", auth: &TargetAuth{Type: AuthTypeAPIKey, APIKey: &APIKeyAuth{}}, wantErr: true},
		{name: "azure ok with api key", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", APIKey: "az-key"}}},
		{name: "azure ok with service principal", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", ClientID: "client", ClientSecret: "secret", TenantID: "tenant"}}},
		{name: "azure ok with managed identity", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", UseManagedIdentity: true}}},
		{name: "azure missing key and identity", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x"}}, wantErr: true},
		{name: "azure missing endpoint", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{APIKey: "az-key"}}, wantErr: true},
		{name: "azure incomplete service principal", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", ClientID: "client", ClientSecret: "secret"}}, wantErr: true},
		{name: "azure client id only", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", ClientID: "client"}}, wantErr: true},
		{name: "azure tenant id only", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", TenantID: "tenant"}}, wantErr: true},
		{name: "azure client secret only", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", ClientSecret: "secret"}}, wantErr: true},
		{name: "azure api key mixed with service principal", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", APIKey: "az-key", ClientID: "client", ClientSecret: "secret", TenantID: "tenant"}}, wantErr: true},
		{name: "azure api key mixed with managed identity", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", APIKey: "az-key", UseManagedIdentity: true}}, wantErr: true},
		{name: "azure service principal mixed with managed identity", auth: &TargetAuth{Type: AuthTypeAzure, Azure: &AzureAuth{Endpoint: "https://x", ClientID: "client", ClientSecret: "secret", TenantID: "tenant", UseManagedIdentity: true}}, wantErr: true},
		{name: "azure nil payload", auth: &TargetAuth{Type: AuthTypeAzure}, wantErr: true},
		{name: "aws ok with access keys", auth: &TargetAuth{Type: AuthTypeAWS, AWS: &AWSAuth{Region: "us-east-1", AccessKeyID: "AKIA", SecretAccessKey: "secret"}}},
		{name: "aws ok assume role", auth: &TargetAuth{Type: AuthTypeAWS, AWS: &AWSAuth{Region: "us-east-1", UseRole: true, Role: "arn:aws:iam::123:role/x"}}},
		{name: "aws missing region", auth: &TargetAuth{Type: AuthTypeAWS, AWS: &AWSAuth{AccessKeyID: "AKIA", SecretAccessKey: "secret"}}, wantErr: true},
		{name: "aws missing keys", auth: &TargetAuth{Type: AuthTypeAWS, AWS: &AWSAuth{Region: "us-east-1"}}, wantErr: true},
		{name: "aws assume role missing role", auth: &TargetAuth{Type: AuthTypeAWS, AWS: &AWSAuth{Region: "us-east-1", UseRole: true}}, wantErr: true},
		{name: "aws nil payload", auth: &TargetAuth{Type: AuthTypeAWS}, wantErr: true},
		{name: "oauth2 ok", auth: NewOAuth2Auth(&TargetOAuthConfig{TokenURL: "https://x", GrantType: "client_credentials"})},
		{name: "oauth2 missing token_url", auth: NewOAuth2Auth(&TargetOAuthConfig{GrantType: "client_credentials"}), wantErr: true},
		{name: "oauth2 missing grant_type", auth: NewOAuth2Auth(&TargetOAuthConfig{TokenURL: "https://x"}), wantErr: true},
		{name: "oauth2 nil config", auth: &TargetAuth{Type: AuthTypeOAuth2}, wantErr: true},
		{name: "gcp ok", auth: NewGCPServiceAccountAuth(`{"type":"service_account","token_uri":"https://oauth2.googleapis.com/token"}`)},
		{name: "gcp hostile token_uri", auth: NewGCPServiceAccountAuth(`{"type":"service_account","token_uri":"http://169.254.169.254/"}`), wantErr: true},
		{name: "gcp external_account", auth: NewGCPServiceAccountAuth(`{"type":"external_account"}`), wantErr: true},
		{name: "gcp not json", auth: NewGCPServiceAccountAuth("eyJ..."), wantErr: true},
		{name: "gcp empty", auth: &TargetAuth{Type: AuthTypeGCPServiceAccount}, wantErr: true},
		{name: "passthrough ok", auth: &TargetAuth{Type: AuthTypePassthrough}},
		{name: "unknown type", auth: &TargetAuth{Type: "weird"}, wantErr: true},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.auth.Validate()
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestAzureAuth_CredentialMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		auth    *AzureAuth
		want    AzureCredentialMode
		wantErr bool
	}{
		{name: "api key", auth: &AzureAuth{Endpoint: "https://x", APIKey: "az-key"}, want: AzureCredentialModeAPIKey},
		{name: "service principal", auth: &AzureAuth{Endpoint: "https://x", ClientID: "client", ClientSecret: "secret", TenantID: "tenant"}, want: AzureCredentialModeServicePrincipal},
		{name: "default azure credential", auth: &AzureAuth{Endpoint: "https://x", UseManagedIdentity: true}, want: AzureCredentialModeDefaultAzureCredential},
		{name: "mixed modes", auth: &AzureAuth{Endpoint: "https://x", APIKey: "az-key", UseManagedIdentity: true}, wantErr: true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := tc.auth.CredentialMode()
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("CredentialMode() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRegistry_Rehydrate_AllowsLegacyAzureWithoutEndpoint(t *testing.T) {
	t.Parallel()

	auth := &TargetAuth{
		Type:  AuthTypeAzure,
		Azure: &AzureAuth{APIKey: "legacy-key"},
	}
	got := Rehydrate(RehydrateParams{
		ID:        ids.New[ids.RegistryKind](),
		GatewayID: ids.New[ids.GatewayKind](),
		Name:      "legacy-azure",
		LLMTarget: &LLMTarget{Provider: "azure", Auth: auth},
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	})

	if got.Auth() == nil || got.Auth().Azure == nil {
		t.Fatalf("legacy Azure auth not rehydrated: %+v", got.Auth())
	}
	if got.Auth().Azure.APIKey != "legacy-key" {
		t.Fatalf("legacy Azure APIKey = %q, want legacy-key", got.Auth().Azure.APIKey)
	}
	if err := got.Validate(); err == nil {
		t.Fatal("Validate() = nil, want writes to reject missing azure.endpoint")
	}
}

func TestEmbeddingConfig_ValueAndScan(t *testing.T) {
	t.Parallel()
	original := &EmbeddingConfig{
		Provider: "openai",
		Model:    "text-embedding-3-small",
		Auth:     &APIKeyAuth{APIKey: "sk-e"},
	}
	v, err := original.Value()
	if err != nil {
		t.Fatalf("Value: %v", err)
	}
	bytes, ok := v.([]byte)
	if !ok {
		t.Fatalf("Value returned %T, want []byte", v)
	}
	var rt EmbeddingConfig
	if err := rt.Scan(bytes); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rt.Provider != original.Provider || rt.Model != original.Model {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", rt, original)
	}
}

func TestRegistry_ScopeKey(t *testing.T) {
	t.Parallel()
	shelf := ids.New[ids.RegistryKind]()
	plain := &Registry{ID: ids.New[ids.RegistryKind]()}
	if !plain.InstanceOf.IsNil() {
		t.Fatal("a registry built from storage must not carry InstanceOf")
	}
	if plain.ScopeKey() != plain.ID {
		t.Fatalf("ScopeKey = %s, want own id %s", plain.ScopeKey(), plain.ID)
	}
	clone := &Registry{ID: ids.New[ids.RegistryKind](), InstanceOf: shelf}
	if clone.ScopeKey() != shelf {
		t.Fatalf("ScopeKey = %s, want shelf id %s", clone.ScopeKey(), shelf)
	}
}

func TestRegistry_InstanceOfNeverSerialises(t *testing.T) {
	t.Parallel()
	clone := &Registry{ID: ids.New[ids.RegistryKind](), InstanceOf: ids.New[ids.RegistryKind]()}
	raw, err := json.Marshal(clone)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "instance_of") || strings.Contains(string(raw), clone.InstanceOf.String()) {
		t.Fatalf("InstanceOf is a request-scoped view and must not reach JSON, got %s", raw)
	}
	var back Registry
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !back.InstanceOf.IsNil() {
		t.Fatal("InstanceOf must not round-trip through JSON")
	}
}

func TestBackend_Validate_SageMakerRegion(t *testing.T) {
	t.Parallel()
	gwID := ids.New[ids.GatewayKind]()
	target := func(region string) *LLMTarget {
		return &LLMTarget{
			Provider:        "sagemaker",
			ProviderOptions: map[string]any{"endpoint_name": "example-chat-endpoint"},
			Auth:            &TargetAuth{Type: AuthTypeAWS, AWS: &AWSAuth{Region: region, UseRole: true, Role: "test-role"}},
		}
	}

	if _, err := NewLLMRegistry(gwID, "sm-ok", "", target("eu-west-1")); err != nil {
		t.Fatalf("valid region rejected: %v", err)
	}
	for _, region := range []string{"eu-west-1 ", "EU-WEST-1", "eu-west-1.attacker.example", "eu-west"} {
		_, err := NewLLMRegistry(gwID, "sm-bad", "", target(region))
		if !errors.Is(err, ErrInvalidRegistry) {
			t.Errorf("region %q: err = %v, want ErrInvalidRegistry", region, err)
		}
	}

	apiKey := target("eu-west-1")
	apiKey.Auth = NewAPIKeyAuth("test-key")
	if _, err := NewLLMRegistry(gwID, "sm-api-key", "", apiKey); !errors.Is(err, ErrInvalidRegistry) {
		t.Errorf("api_key auth: err = %v, want ErrInvalidRegistry", err)
	}

	strayAWS := target("eu-west-1")
	strayAWS.Auth = NewAPIKeyAuth("test-key")
	strayAWS.Auth.AWS = &AWSAuth{Region: "eu-west-1"}
	if _, err := NewLLMRegistry(gwID, "sm-stray-aws", "", strayAWS); !errors.Is(err, ErrInvalidRegistry) {
		t.Errorf("api_key auth with an aws block: err = %v, want ErrInvalidRegistry", err)
	}

	noAuth := target("eu-west-1")
	noAuth.Auth = nil
	if err := noAuth.validate(false); !errors.Is(err, ErrInvalidRegistry) {
		t.Errorf("no auth: err = %v, want ErrInvalidRegistry", err)
	}
}
