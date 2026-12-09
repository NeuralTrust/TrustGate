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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateProviderOptions(t *testing.T) {
	tests := []struct {
		name        string
		provider    string
		options     map[string]any
		errContains string
	}{
		{name: "unknown provider is not validated", provider: "anthropic", options: map[string]any{"foo": "bar"}},

		{name: "bedrock without options", provider: ProviderBedrock, options: nil},
		{name: "bedrock keeps unknown keys", provider: ProviderBedrock, options: map[string]any{"foo": "bar"}},
		{name: "bedrock forwards reasoning", provider: ProviderBedrock, options: map[string]any{"reasoning": "forward"}},
		{name: "bedrock drops reasoning", provider: ProviderBedrock, options: map[string]any{"reasoning": " Drop "}},
		{name: "bedrock unknown reasoning mode", provider: ProviderBedrock, options: map[string]any{"reasoning": "yes"}, errContains: "reasoning"},
		{name: "bedrock non-string reasoning", provider: ProviderBedrock, options: map[string]any{"reasoning": true}, errContains: "bedrock"},

		{name: "openai_compatible with base_url", provider: ProviderOpenAICompatible, options: map[string]any{"base_url": "https://host/v1"}},
		{name: "openai_compatible with http base_url", provider: ProviderOpenAICompatible, options: map[string]any{"base_url": "http://localhost:8080/v1"}},
		{name: "openai_compatible missing base_url", provider: ProviderOpenAICompatible, options: nil, errContains: "base_url"},
		{name: "openai_compatible empty base_url", provider: ProviderOpenAICompatible, options: map[string]any{"base_url": ""}, errContains: "base_url"},
		{name: "openai_compatible whitespace base_url", provider: ProviderOpenAICompatible, options: map[string]any{"base_url": "   "}, errContains: "base_url"},
		{name: "openai_compatible base_url without scheme", provider: ProviderOpenAICompatible, options: map[string]any{"base_url": "host/v1"}, errContains: "base_url"},
		{name: "openai_compatible base_url with bad scheme", provider: ProviderOpenAICompatible, options: map[string]any{"base_url": "ftp://host/v1"}, errContains: "base_url"},
		{name: "openai_compatible non-string base_url", provider: ProviderOpenAICompatible, options: map[string]any{"base_url": 123}, errContains: "openai_compatible"},

		{name: "openai no options is valid", provider: ProviderOpenAI, options: nil},
		{name: "openai explicit completions", provider: ProviderOpenAI, options: map[string]any{"api": "completions"}},
		{name: "openai responses", provider: ProviderOpenAI, options: map[string]any{"api": "responses"}},
		{name: "openai custom base_url", provider: ProviderOpenAI, options: map[string]any{"base_url": "https://host/v1"}},
		{name: "openai invalid api", provider: ProviderOpenAI, options: map[string]any{"api": "chat"}, errContains: "api"},
		{name: "openai invalid base_url", provider: ProviderOpenAI, options: map[string]any{"base_url": "host/v1"}, errContains: "base_url"},
		{name: "openai non-string api", provider: ProviderOpenAI, options: map[string]any{"api": 123}, errContains: "openai"},

		{name: "azure defaults to deployments", provider: ProviderAzure, options: nil},
		{name: "azure deployments", provider: ProviderAzure, options: map[string]any{"api": AzureAPIDeployments}},
		{name: "azure openai v1", provider: ProviderAzure, options: map[string]any{"api": AzureAPIOpenAIV1}},
		{name: "azure responses", provider: ProviderAzure, options: map[string]any{"api": AzureAPIResponses}},
		{name: "azure anthropic", provider: ProviderAzure, options: map[string]any{"api": AzureAPIAnthropic}},
		{name: "azure invalid api", provider: ProviderAzure, options: map[string]any{"api": "chat"}, errContains: "api"},
		{name: "azure non-string api", provider: ProviderAzure, options: map[string]any{"api": 123}, errContains: "azure"},

		{name: "vertex valid", provider: ProviderVertex, options: map[string]any{"project": "p", "location": "us-central1"}},
		{name: "vertex custom version", provider: ProviderVertex, options: map[string]any{"project": "p", "location": "eu-west1", "version": "v1beta1"}},
		{name: "vertex missing project", provider: ProviderVertex, options: map[string]any{"location": "us-central1"}, errContains: "project"},
		{name: "vertex missing location", provider: ProviderVertex, options: map[string]any{"project": "p"}, errContains: "location"},
		{name: "vertex nil options", provider: ProviderVertex, options: nil, errContains: "project"},
		{name: "vertex project wrong type", provider: ProviderVertex, options: map[string]any{"project": 123, "location": "l"}, errContains: "vertex"},
		{name: "vertex embeddings base_url", provider: ProviderVertex, options: map[string]any{"project": "p", "location": "us-central1", "base_url": "https://host/v1"}},
		{name: "vertex invalid base_url", provider: ProviderVertex, options: map[string]any{"project": "p", "location": "us-central1", "base_url": "host/v1"}, errContains: "base_url"},

		{name: "watsonx valid", provider: ProviderWatsonx, options: map[string]any{"region": "eu-de", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13"}},
		{name: "watsonx region is case-insensitive", provider: ProviderWatsonx, options: map[string]any{"region": " EU-DE ", "project_id": "0F8C3A52-7F4E-4D2B-9A61-2B7C0E5D9F13"}},
		{name: "watsonx pinned api version", provider: ProviderWatsonx, options: map[string]any{"region": "us-south", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13", "api_version": "2024-05-01"}},
		{name: "watsonx base_url instead of region", provider: ProviderWatsonx, options: map[string]any{"base_url": "https://private.eu-de.ml.cloud.ibm.com", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13"}},
		{name: "watsonx nil options", provider: ProviderWatsonx, options: nil, errContains: "region"},
		{name: "watsonx unknown region", provider: ProviderWatsonx, options: map[string]any{"region": "eu-de.evil.example", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13"}, errContains: "region"},
		{name: "watsonx missing project", provider: ProviderWatsonx, options: map[string]any{"region": "eu-de"}, errContains: "project_id"},
		{name: "watsonx project not a uuid", provider: ProviderWatsonx, options: map[string]any{"region": "eu-de", "project_id": "my-project"}, errContains: "project_id"},
		{name: "watsonx malformed api version", provider: ProviderWatsonx, options: map[string]any{"region": "eu-de", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13", "api_version": "v1"}, errContains: "api_version"},
		{name: "watsonx impossible api version date", provider: ProviderWatsonx, options: map[string]any{"region": "eu-de", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13", "api_version": "2025-13-40"}, errContains: "api_version"},
		{name: "watsonx invalid base_url", provider: ProviderWatsonx, options: map[string]any{"region": "eu-de", "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13", "base_url": "eu-de.ml.cloud.ibm.com"}, errContains: "base_url"},
		{name: "watsonx region wrong type", provider: ProviderWatsonx, options: map[string]any{"region": 1, "project_id": "0f8c3a52-7f4e-4d2b-9a61-2b7c0e5d9f13"}, errContains: "watsonx"},

		{name: "sagemaker endpoint only", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint"}},
		{name: "sagemaker with inference component", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint", "inference_component": "example-component"}},
		{name: "sagemaker with target variant", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint", "target_variant": "AllTraffic"}},
		{name: "sagemaker with served model name", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": "org/example-model"}},
		{name: "sagemaker nil options", provider: ProviderSageMaker, options: nil, errContains: "endpoint_name"},
		{name: "sagemaker blank endpoint", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "  "}, errContains: "endpoint_name"},
		{name: "sagemaker endpoint with dot", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example.endpoint"}, errContains: "endpoint_name"},
		{name: "sagemaker endpoint ending in hyphen", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-"}, errContains: "endpoint_name"},
		{name: "sagemaker endpoint too long", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": strings.Repeat("a", 64)}, errContains: "endpoint_name"},
		{name: "sagemaker endpoint too long through hyphens", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "a" + strings.Repeat("-", 70) + "b"}, errContains: "endpoint_name"},
		{name: "sagemaker endpoint at the length limit", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": strings.Repeat("a", 63)}},
		{name: "sagemaker bad inference component", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint", "inference_component": "bad_name"}, errContains: "inference_component"},
		{name: "sagemaker bad target variant", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint", "target_variant": "bad/variant"}, errContains: "target_variant"},
		{name: "sagemaker component and variant together", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint", "inference_component": "example-component", "target_variant": "AllTraffic"}, errContains: "cannot both be set"},
		{name: "sagemaker served model name too long", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": "example-chat-endpoint", "served_model_name": strings.Repeat("m", 257)}, errContains: "served_model_name"},
		{name: "sagemaker endpoint wrong type", provider: ProviderSageMaker, options: map[string]any{"endpoint_name": 1}, errContains: "sagemaker"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateProviderOptions(tt.provider, tt.options)
			if tt.errContains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errContains)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestDecodeBedrockOptions_ReasoningDefaultsToDrop(t *testing.T) {
	opts, err := DecodeBedrockOptions(nil)
	require.NoError(t, err)
	assert.False(t, opts.ForwardsReasoning())

	opts, err = DecodeBedrockOptions(map[string]any{"reasoning": "FORWARD"})
	require.NoError(t, err)
	assert.True(t, opts.ForwardsReasoning())
}

func TestDecodeSageMakerOptions_TrimsValues(t *testing.T) {
	opts, err := DecodeSageMakerOptions(map[string]any{
		"endpoint_name":       " example-chat-endpoint ",
		"inference_component": " example-component ",
		"served_model_name":   " org/example-model ",
	})
	require.NoError(t, err)
	assert.Equal(t, SageMakerOptions{
		EndpointName:       "example-chat-endpoint",
		InferenceComponent: "example-component",
		ServedModelName:    "org/example-model",
	}, opts)
}
