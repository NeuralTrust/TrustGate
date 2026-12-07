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
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/mitchellh/mapstructure"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
)

const (
	OpenAIAPICompletions = "completions"
	OpenAIAPIResponses   = "responses"
	AzureAPIDeployments  = "deployments"
	AzureAPIOpenAIV1     = "openai_v1"
	AzureAPIResponses    = "responses"
	AzureAPIAnthropic    = "anthropic"

	vertexDefaultAPIVersion = "v1"

	// WatsonxDefaultAPIVersion is the watsonx.ai API version date sent when a
	// registry does not pin one. IBM keys response behaviour to this date.
	WatsonxDefaultAPIVersion = "2025-10-01"
)

type AzureOptions struct {
	API string `mapstructure:"api"`
}

func DecodeAzureOptions(options map[string]any) (AzureOptions, error) {
	var opts AzureOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return AzureOptions{}, fmt.Errorf("azure: invalid provider_options: %w", err)
		}
	}

	opts.API = strings.TrimSpace(opts.API)
	switch opts.API {
	case "", AzureAPIDeployments:
		opts.API = AzureAPIDeployments
	case AzureAPIOpenAIV1, AzureAPIResponses, AzureAPIAnthropic:
	default:
		return AzureOptions{}, fmt.Errorf(
			"azure: provider_options.api must be %q, %q, %q, or %q, got %q",
			AzureAPIDeployments,
			AzureAPIOpenAIV1,
			AzureAPIResponses,
			AzureAPIAnthropic,
			opts.API,
		)
	}
	return opts, nil
}

type OpenAICompatibleOptions struct {
	BaseURL string            `mapstructure:"base_url"`
	Headers map[string]string `mapstructure:"headers"`
}

func DecodeOpenAICompatibleOptions(options map[string]any) (OpenAICompatibleOptions, error) {
	var opts OpenAICompatibleOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return OpenAICompatibleOptions{}, fmt.Errorf("openai_compatible: invalid provider_options: %w", err)
		}
	}

	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL == "" {
		return OpenAICompatibleOptions{}, fmt.Errorf("openai_compatible: base_url is required")
	}
	if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
		return OpenAICompatibleOptions{}, fmt.Errorf("openai_compatible: %w", err)
	}

	return opts, nil
}

type OpenAIOptions struct {
	API     string `mapstructure:"api"`
	BaseURL string `mapstructure:"base_url"`
}

func DecodeOpenAIOptions(options map[string]any) (OpenAIOptions, error) {
	var opts OpenAIOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return OpenAIOptions{}, fmt.Errorf("openai: invalid provider_options: %w", err)
		}
	}

	opts.API = strings.TrimSpace(opts.API)
	switch opts.API {
	case "", OpenAIAPICompletions, OpenAIAPIResponses:
	default:
		return OpenAIOptions{}, fmt.Errorf("openai: provider_options.api must be %q or %q, got %q", OpenAIAPICompletions, OpenAIAPIResponses, opts.API)
	}

	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return OpenAIOptions{}, fmt.Errorf("openai: %w", err)
		}
	}

	return opts, nil
}

type VertexOptions struct {
	Project  string `mapstructure:"project"`
	Location string `mapstructure:"location"`
	Version  string `mapstructure:"version"`
	BaseURL  string `mapstructure:"base_url"`
}

// vertexLocationPattern matches a GCP region (us-central1, europe-west4), a
// multi-region (us, eu) or global. It has no dot, slash, colon, '@', '#', '?'
// or '%', so it cannot change the host it is put in.
var vertexLocationPattern = regexp.MustCompile(`^[a-z]+(-[a-z]+)*[0-9]*$`)

func DecodeVertexOptions(options map[string]any) (VertexOptions, error) {
	var opts VertexOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return VertexOptions{}, fmt.Errorf("vertex: invalid provider_options: %w", err)
		}
	}

	opts.Project = strings.TrimSpace(opts.Project)
	// The location reaches both the host and the URL path, where mixed case would not resolve.
	opts.Location = strings.ToLower(strings.TrimSpace(opts.Location))
	opts.Version = strings.TrimSpace(opts.Version)

	if opts.Project == "" {
		return VertexOptions{}, fmt.Errorf("vertex: provider_options.project is required")
	}
	if opts.Location == "" {
		return VertexOptions{}, fmt.Errorf("vertex: provider_options.location is required")
	}
	// The location is interpolated into the HOST of a credentialed request, so a value that can change the host is a token leak, not a typo.
	if !vertexLocationPattern.MatchString(opts.Location) {
		return VertexOptions{}, fmt.Errorf(
			"vertex: provider_options.location must be a GCP region or multi-region such as us-central1, eu or global",
		)
	}
	if opts.Version == "" {
		opts.Version = vertexDefaultAPIVersion
	}

	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return VertexOptions{}, fmt.Errorf("vertex: %w", err)
		}
	}

	return opts, nil
}

var (
	watsonxProjectIDPattern  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	watsonxAPIVersionPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// WatsonxOptions are the provider_options of an IBM watsonx.ai registry.
// BaseURL replaces the regional endpoint, for private or dedicated endpoints.
type WatsonxOptions struct {
	Region     string `mapstructure:"region"`
	ProjectID  string `mapstructure:"project_id"`
	APIVersion string `mapstructure:"api_version"`
	BaseURL    string `mapstructure:"base_url"`
}

// Endpoint returns the base URL inference and model listing calls go to.
func (o WatsonxOptions) Endpoint() string {
	if o.BaseURL != "" {
		return o.BaseURL
	}
	return "https://" + provider.WatsonxHost(o.Region)
}

func DecodeWatsonxOptions(options map[string]any) (WatsonxOptions, error) {
	var opts WatsonxOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return WatsonxOptions{}, fmt.Errorf("watsonx: invalid provider_options: %w", err)
		}
	}

	opts.Region = strings.ToLower(strings.TrimSpace(opts.Region))
	opts.ProjectID = strings.ToLower(strings.TrimSpace(opts.ProjectID))
	opts.APIVersion = strings.TrimSpace(opts.APIVersion)
	opts.BaseURL = strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")

	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return WatsonxOptions{}, fmt.Errorf("watsonx: %w", err)
		}
	}
	if opts.Region == "" && opts.BaseURL == "" {
		return WatsonxOptions{}, fmt.Errorf("watsonx: provider_options.region is required")
	}
	if opts.Region != "" && provider.WatsonxHost(opts.Region) == "" {
		return WatsonxOptions{}, fmt.Errorf(
			"watsonx: provider_options.region must be one of %s, got %q",
			strings.Join(provider.WatsonxRegions(), ", "), opts.Region,
		)
	}
	if opts.ProjectID == "" {
		return WatsonxOptions{}, fmt.Errorf("watsonx: provider_options.project_id is required")
	}
	if !watsonxProjectIDPattern.MatchString(opts.ProjectID) {
		return WatsonxOptions{}, fmt.Errorf("watsonx: provider_options.project_id must be a watsonx.ai project ID (a UUID)")
	}
	if opts.APIVersion == "" {
		opts.APIVersion = WatsonxDefaultAPIVersion
	}
	if !watsonxAPIVersionPattern.MatchString(opts.APIVersion) {
		return WatsonxOptions{}, fmt.Errorf("watsonx: provider_options.api_version must be a date in YYYY-MM-DD form")
	}
	if _, err := time.Parse(time.DateOnly, opts.APIVersion); err != nil {
		return WatsonxOptions{}, fmt.Errorf("watsonx: provider_options.api_version must be a valid date in YYYY-MM-DD form")
	}
	return opts, nil
}

var sageMakerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9](-*[a-zA-Z0-9]){0,62}$`)

const (
	sageMakerNameMaxLen            = 63
	sageMakerServedModelNameMaxLen = 256
)

// SageMakerOptions are the provider_options of an Amazon SageMaker registry.
// The region lives in the registry's AWS auth, like Bedrock's.
type SageMakerOptions struct {
	// EndpointName is the SageMaker real-time endpoint every call invokes.
	EndpointName string `mapstructure:"endpoint_name"`
	// InferenceComponent selects one inference component of an endpoint that
	// hosts several models.
	InferenceComponent string `mapstructure:"inference_component"`
	// TargetVariant selects one production variant of the endpoint.
	TargetVariant string `mapstructure:"target_variant"`
	// ServedModelName, when set, replaces the request's model before it is
	// sent, for containers that only answer to the name they serve.
	ServedModelName string `mapstructure:"served_model_name"`
}

// DecodeSageMakerOptions decodes and validates the provider_options of a
// SageMaker registry.
func DecodeSageMakerOptions(options map[string]any) (SageMakerOptions, error) {
	var opts SageMakerOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return SageMakerOptions{}, fmt.Errorf("sagemaker: invalid provider_options: %w", err)
		}
	}

	opts.EndpointName = strings.TrimSpace(opts.EndpointName)
	opts.InferenceComponent = strings.TrimSpace(opts.InferenceComponent)
	opts.TargetVariant = strings.TrimSpace(opts.TargetVariant)
	opts.ServedModelName = strings.TrimSpace(opts.ServedModelName)

	if opts.EndpointName == "" {
		return SageMakerOptions{}, fmt.Errorf("sagemaker: provider_options.endpoint_name is required")
	}
	for _, f := range []struct{ key, value string }{
		{"endpoint_name", opts.EndpointName},
		{"inference_component", opts.InferenceComponent},
		{"target_variant", opts.TargetVariant},
	} {
		if f.value != "" && (len(f.value) > sageMakerNameMaxLen || !sageMakerNamePattern.MatchString(f.value)) {
			return SageMakerOptions{}, fmt.Errorf(
				"sagemaker: provider_options.%s must be a SageMaker name: up to %d letters, digits and hyphens, starting and ending with a letter or digit", f.key, sageMakerNameMaxLen,
			)
		}
	}
	if opts.InferenceComponent != "" && opts.TargetVariant != "" {
		return SageMakerOptions{}, fmt.Errorf("sagemaker: provider_options.inference_component and target_variant cannot both be set")
	}
	if len(opts.ServedModelName) > sageMakerServedModelNameMaxLen {
		return SageMakerOptions{}, fmt.Errorf("sagemaker: provider_options.served_model_name must be at most %d characters", sageMakerServedModelNameMaxLen)
	}
	return opts, nil
}

type CohereOptions struct {
	BaseURL string `mapstructure:"base_url"`
}

type MistralOptions struct {
	BaseURL string `mapstructure:"base_url"`
}

type AnthropicOptions struct {
	BaseURL string `mapstructure:"base_url"`
}

func DecodeAnthropicOptions(options map[string]any) (AnthropicOptions, error) {
	var opts AnthropicOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return AnthropicOptions{}, fmt.Errorf("anthropic: invalid provider_options: %w", err)
		}
	}
	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return AnthropicOptions{}, fmt.Errorf("anthropic: %w", err)
		}
	}
	return opts, nil
}

type GroqOptions struct {
	BaseURL string `mapstructure:"base_url"`
}

type OpenRouterOptions struct {
	BaseURL string `mapstructure:"base_url"`
}

func DecodeGroqOptions(options map[string]any) (GroqOptions, error) {
	var opts GroqOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return GroqOptions{}, fmt.Errorf("groq: invalid provider_options: %w", err)
		}
	}
	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return GroqOptions{}, fmt.Errorf("groq: %w", err)
		}
	}
	return opts, nil
}

func DecodeOpenRouterOptions(options map[string]any) (OpenRouterOptions, error) {
	var opts OpenRouterOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return OpenRouterOptions{}, fmt.Errorf("openrouter: invalid provider_options: %w", err)
		}
	}
	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return OpenRouterOptions{}, fmt.Errorf("openrouter: %w", err)
		}
	}
	return opts, nil
}

func DecodeMistralOptions(options map[string]any) (MistralOptions, error) {
	var opts MistralOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return MistralOptions{}, fmt.Errorf("mistral: invalid provider_options: %w", err)
		}
	}
	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return MistralOptions{}, fmt.Errorf("mistral: %w", err)
		}
	}
	return opts, nil
}

func DecodeCohereOptions(options map[string]any) (CohereOptions, error) {
	var opts CohereOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return CohereOptions{}, fmt.Errorf("cohere: invalid provider_options: %w", err)
		}
	}
	opts.BaseURL = strings.TrimSpace(opts.BaseURL)
	if opts.BaseURL != "" {
		if err := validateHTTPBaseURL(opts.BaseURL); err != nil {
			return CohereOptions{}, fmt.Errorf("cohere: %w", err)
		}
	}
	return opts, nil
}

func validateHTTPBaseURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("base_url must be a valid http(s) URL, got %q", raw)
	}
	return nil
}

// Reasoning modes of a Bedrock registry.
const (
	BedrockReasoningDrop    = "drop"
	BedrockReasoningForward = "forward"
)

// BedrockOptions are the provider_options of a Bedrock registry. Reasoning
// decides whether the thinking, effort and anthropic-beta options of an
// Anthropic Messages request reach Claude: turning thinking on changes the
// latency and cost of every call that asks for it, so it is opt-in.
type BedrockOptions struct {
	Reasoning string `mapstructure:"reasoning"`
}

// ForwardsReasoning reports whether the registry sends reasoning options on.
func (o BedrockOptions) ForwardsReasoning() bool {
	return o.Reasoning == BedrockReasoningForward
}

func DecodeBedrockOptions(options map[string]any) (BedrockOptions, error) {
	var opts BedrockOptions
	if len(options) > 0 {
		if err := mapstructure.Decode(options, &opts); err != nil {
			return BedrockOptions{}, fmt.Errorf("bedrock: invalid provider_options: %w", err)
		}
	}
	opts.Reasoning = strings.ToLower(strings.TrimSpace(opts.Reasoning))
	switch opts.Reasoning {
	case "":
		opts.Reasoning = BedrockReasoningDrop
	case BedrockReasoningDrop, BedrockReasoningForward:
	default:
		return BedrockOptions{}, fmt.Errorf("bedrock: provider_options.reasoning must be %q or %q",
			BedrockReasoningDrop, BedrockReasoningForward)
	}
	return opts, nil
}
