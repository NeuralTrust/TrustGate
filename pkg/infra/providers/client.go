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

package providers

import (
	"context"
	"iter"
	"net/http"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
)

const (
	ProviderOpenAI           = provider.OpenAI
	ProviderOpenAICompatible = provider.OpenAICompatible
	ProviderGoogle           = provider.Google
	ProviderVertex           = provider.Vertex
	ProviderAnthropic        = provider.Anthropic
	ProviderBedrock          = provider.Bedrock
	ProviderAzure            = provider.Azure
	ProviderMistral          = provider.Mistral
	ProviderGroq             = provider.Groq
	ProviderDeepSeek         = provider.DeepSeek
	ProviderXAI              = provider.XAI
	ProviderCerebras         = provider.Cerebras
	ProviderOpenRouter       = provider.OpenRouter
	ProviderCohere           = provider.Cohere
	ProviderMoonshot         = provider.Moonshot
	ProviderDigitalOcean     = provider.DigitalOcean
	ProviderWatsonx          = provider.Watsonx
	ProviderSageMaker        = provider.SageMaker
)

type Config struct {
	Credentials   Credentials    `json:"credentials"`
	AllowedModels []string       `json:"allowed_models"`
	DefaultModel  string         `json:"default_model"`
	Model         string         `json:"model"`
	MaxTokens     int            `json:"max_tokens,omitempty"`
	Temperature   float64        `json:"temperature,omitempty"`
	SystemPrompt  string         `json:"system_prompt,omitempty"`
	Instructions  []string       `json:"instructions,omitempty"`
	Options       map[string]any `json:"options,omitempty"`
	// CacheRetentionMapped reports that the gateway re-encoded the body from
	// the caller's wire format, so any prompt_cache_retention in it was
	// mapped by the gateway and a client may drop it when the provider
	// rejects it. A key the caller sent on a passthrough is never dropped.
	CacheRetentionMapped bool `json:"-"`
	// AnthropicBeta is the caller's anthropic-beta flags, comma-joined, on an
	// Anthropic-to-Anthropic passthrough: the body carries the beta fields as
	// the caller wrote them, and Anthropic only accepts them with the opt-in.
	// On Bedrock it holds the flags Claude on Bedrock takes, which the client
	// sends as additionalModelRequestFields.anthropic_beta.
	AnthropicBeta string `json:"-"`
}

type Credentials struct {
	ApiKey     string            `json:"api_key"`           // #nosec G117 -- DTO field for provider API key configuration
	Headers    map[string]string `json:"headers,omitempty"` // #nosec G117 -- custom auth headers copied from registry auth
	AwsBedrock *AwsBedrock       `json:"aws,omitempty"`
	Azure      *Azure            `json:"azure,omitempty"`
	GCP        *GCP              `json:"gcp,omitempty"`
	// PoolKey keys pooled clients built from credentials that came from
	// secret references: "ref:<registry>:<fingerprint>". It changes when a
	// referenced value rotates, even when the key's id does not. Empty for
	// stored credentials, which keep their usual pool keys.
	PoolKey string `json:"-"`
}

// RefPoolKeyPrefix returns the part of a PoolKey shared by every version of
// one registry's referenced credentials.
func RefPoolKeyPrefix(poolKey string) string {
	if i := strings.LastIndex(poolKey, ":"); i > 0 {
		return poolKey[:i+1]
	}
	return poolKey
}

type GCP struct {
	ServiceAccountJSON string `json:"service_account_json"` // #nosec G117 -- DTO field for GCP service account configuration
	// FromCaller marks a key sent by the caller on a passthrough registry
	// rather than stored on the registry.
	FromCaller bool `json:"-"`
}

type AwsBedrock struct {
	Region       string `json:"region"`
	AccessKey    string `json:"access_key"`    // #nosec G117 -- DTO field for AWS access key configuration
	SecretKey    string `json:"secret_key"`    // #nosec G117 -- DTO field for AWS secret key configuration
	SessionToken string `json:"session_token"` // #nosec G117 -- DTO field for AWS session token configuration
	UseRole      bool   `json:"use_role"`
	RoleARN      string `json:"role_arn"`
}

type AzureAuthMode string

const (
	AzureAuthModeAPIKey                 AzureAuthMode = "api_key"
	AzureAuthModeServicePrincipal       AzureAuthMode = "service_principal"
	AzureAuthModeDefaultAzureCredential AzureAuthMode = "default_azure_credential" // #nosec G101 -- auth mode identifier, not a credential value
)

type Azure struct {
	Endpoint     string        `json:"endpoint"`
	ApiVersion   string        `json:"api_version"`
	AuthMode     AzureAuthMode `json:"auth_mode"`
	UseIdentity  bool          `json:"use_identity"`
	TenantID     string        `json:"tenant_id"`
	ClientID     string        `json:"client_id"`
	ClientSecret string        `json:"client_secret"` // #nosec G117 -- Azure client secret credential
}

//go:generate mockery --name=Client --dir=. --output=./mocks --filename=client_mock.go --case=underscore --with-expecter
type Client interface {
	Completions(
		ctx context.Context,
		config *Config,
		reqBody []byte,
	) ([]byte, error)
	// The outer error carries pre-stream failures; mid-stream read errors surface as the sequence's second value.
	CompletionsStream(
		ctx context.Context,
		config *Config,
		reqBody []byte,
	) (iter.Seq2[[]byte, error], error)
}

type EmbeddingsClient interface {
	Embeddings(ctx context.Context, config *Config, reqBody []byte) ([]byte, error)
}

type RerankClient interface {
	Rerank(ctx context.Context, config *Config, reqBody []byte) ([]byte, error)
}

// NativeBedrockRequest is a Bedrock Runtime call relayed exactly as the client
// made it. Path and RawPath are the decoded and escaped forms of the upstream
// path; Headers are the client's, filtered by the client before anything is
// forwarded.
type NativeBedrockRequest struct {
	Path    string
	RawPath string
	Stream  bool
	Body    []byte
	Headers http.Header
	// MaxResponseBytes bounds a buffered answer; zero is the provider's default.
	MaxResponseBytes int64
}

// NativeBedrockResponse is what Bedrock answered, unmodified. Body is set for a
// buffered call and for any non-2xx answer. Frames is set only for a 2xx stream
// and yields each raw eventstream frame; the consumer must drain it, which
// closes the upstream body.
type NativeBedrockResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Frames     iter.Seq2[[]byte, error]
}

// NativeBedrockClient relays a Bedrock Runtime request without translating it.
//
//go:generate mockery --name=NativeBedrockClient --dir=. --output=./mocks --filename=native_bedrock_client_mock.go --case=underscore --with-expecter
type NativeBedrockClient interface {
	InvokeNative(ctx context.Context, config *Config, req NativeBedrockRequest) (*NativeBedrockResponse, error)
}
