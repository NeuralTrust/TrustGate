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
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers"
)

type OptionFieldType string

const (
	OptionFieldTypeString OptionFieldType = "string"
	OptionFieldTypeEnum   OptionFieldType = "enum"
	OptionFieldTypeMap    OptionFieldType = "map"
)

type ProviderOptionField struct {
	Key         string                  `json:"key"`
	Label       string                  `json:"label"`
	Type        OptionFieldType         `json:"type"`
	Description string                  `json:"description,omitempty"`
	Required    bool                    `json:"required,omitempty"`
	Default     any                     `json:"default,omitempty"`
	Enum        []appplugins.EnumOption `json:"enum,omitempty"`
}

var providerOptionsCatalog = map[string][]ProviderOptionField{
	providers.ProviderOpenAI: {
		{
			Key:         "api",
			Label:       "API",
			Type:        OptionFieldTypeEnum,
			Description: "OpenAI API surface to target.",
			Enum: []appplugins.EnumOption{
				{Value: providers.OpenAIAPICompletions, Label: "Completions"},
				{Value: providers.OpenAIAPIResponses, Label: "Responses"},
			},
		},
		{
			Key:         "base_url",
			Label:       "Base URL",
			Type:        OptionFieldTypeString,
			Description: "Optional override for the OpenAI base URL (http/https).",
		},
	},
	providers.ProviderAzure: {
		{
			Key:         "api",
			Label:       "API surface",
			Type:        OptionFieldTypeEnum,
			Description: "Azure inference protocol used by this registry.",
			Default:     providers.AzureAPIDeployments,
			Enum: []appplugins.EnumOption{
				{Value: providers.AzureAPIDeployments, Label: "Azure OpenAI deployments"},
				{Value: providers.AzureAPIOpenAIV1, Label: "Foundry OpenAI v1 chat"},
				{Value: providers.AzureAPIResponses, Label: "Foundry OpenAI v1 responses"},
				{Value: providers.AzureAPIAnthropic, Label: "Foundry Anthropic messages"},
			},
		},
	},
	providers.ProviderOpenAICompatible: {
		{
			Key:         "base_url",
			Label:       "Base URL",
			Type:        OptionFieldTypeString,
			Description: "Base URL of the OpenAI-compatible endpoint (http/https).",
			Required:    true,
		},
		{
			Key:         "headers",
			Label:       "Headers",
			Type:        OptionFieldTypeMap,
			Description: "Extra HTTP headers sent with every upstream request.",
		},
	},
	providers.ProviderAnthropic: {
		{
			Key:         "base_url",
			Label:       "Base URL",
			Type:        OptionFieldTypeString,
			Description: "e.g. https://proxy.example.com/v1",
		},
	},
	providers.ProviderBedrock: {
		{
			Key:         "reasoning",
			Label:       "Reasoning",
			Type:        OptionFieldTypeEnum,
			Description: "Whether thinking, effort and anthropic-beta from Anthropic Messages requests reach Claude models. Thinking adds latency and output tokens.",
			Default:     providers.BedrockReasoningDrop,
			Enum: []appplugins.EnumOption{
				{Value: providers.BedrockReasoningDrop, Label: "Drop (as before)"},
				{Value: providers.BedrockReasoningForward, Label: "Forward to Claude"},
			},
		},
	},
	providers.ProviderWatsonx: {
		{
			Key:         "region",
			Label:       "Region",
			Type:        OptionFieldTypeEnum,
			Description: "IBM Cloud region of the watsonx.ai service instance.",
			Required:    true,
			Enum: []appplugins.EnumOption{
				{Value: "us-south", Label: "Dallas (us-south)"},
				{Value: "eu-de", Label: "Frankfurt (eu-de)"},
				{Value: "eu-gb", Label: "London (eu-gb)"},
				{Value: "jp-tok", Label: "Tokyo (jp-tok)"},
				{Value: "au-syd", Label: "Sydney (au-syd)"},
				{Value: "ca-tor", Label: "Toronto (ca-tor)"},
			},
		},
		{
			Key:         "project_id",
			Label:       "Project ID",
			Type:        OptionFieldTypeString,
			Description: "watsonx.ai project ID (Project > Manage > General). Every call is billed to this project.",
			Required:    true,
		},
		{
			Key:         "api_version",
			Label:       "API Version",
			Type:        OptionFieldTypeString,
			Description: "watsonx.ai API version date (YYYY-MM-DD).",
			Default:     providers.WatsonxDefaultAPIVersion,
		},
		{
			Key:         "base_url",
			Label:       "Base URL",
			Type:        OptionFieldTypeString,
			Description: "Optional override of the regional endpoint, e.g. a private endpoint (http/https).",
		},
	},
	providers.ProviderSageMaker: {
		{
			Key:         "endpoint_name",
			Label:       "Endpoint Name",
			Type:        OptionFieldTypeString,
			Description: "Name of the SageMaker real-time endpoint, in the region set in the authentication. It must serve an OpenAI-compatible chat container (LMI, vLLM or TGI Messages API).",
			Required:    true,
		},
		{
			Key:         "inference_component",
			Label:       "Inference Component",
			Type:        OptionFieldTypeString,
			Description: "Inference component to invoke, for an endpoint that hosts several models. Leave empty otherwise.",
		},
		{
			Key:         "target_variant",
			Label:       "Target Variant",
			Type:        OptionFieldTypeString,
			Description: "Production variant to invoke instead of the endpoint's traffic split. Cannot be combined with an inference component.",
		},
		{
			Key:         "served_model_name",
			Label:       "Served Model Name",
			Type:        OptionFieldTypeString,
			Description: "Model name the container serves, sent in place of the requested model (vLLM requires it to match). Leave empty to send the requested model unchanged.",
		},
	},
	providers.ProviderVertex: {
		{
			Key:         "project",
			Label:       "Project",
			Type:        OptionFieldTypeString,
			Description: "GCP project ID hosting the Vertex AI models. Defaults to project_id from the service account JSON when omitted.",
			Required:    false,
		},
		{
			Key:         "location",
			Label:       "Location",
			Type:        OptionFieldTypeString,
			Description: "GCP region of the Vertex AI endpoint (e.g. us-central1).",
			Required:    true,
		},
		{
			Key:         "version",
			Label:       "API Version",
			Type:        OptionFieldTypeString,
			Description: "Vertex AI API version.",
			Default:     "v1",
		},
	},
}

func ProviderOptions(code string) []ProviderOptionField {
	if opts, ok := providerOptionsCatalog[code]; ok {
		return opts
	}
	return []ProviderOptionField{}
}

func ProviderCapabilities(code string) map[string]bool {
	return providers.ProviderCapabilities(code)
}
