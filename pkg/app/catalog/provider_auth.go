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
	"slices"

	providerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/provider"
)

type AuthFieldType string

const (
	AuthFieldTypeString  AuthFieldType = "string"
	AuthFieldTypeBoolean AuthFieldType = "boolean"
)

type AuthField struct {
	Key         string        `json:"key"`
	Label       string        `json:"label"`
	Type        AuthFieldType `json:"type"`
	Description string        `json:"description,omitempty"`
	Required    bool          `json:"required,omitempty"`
	Secret      bool          `json:"secret,omitempty"`
	Default     any           `json:"default,omitempty"`
}

type AuthTypeOption struct {
	Type        string      `json:"type"`
	Variant     string      `json:"variant,omitempty"`
	Label       string      `json:"label"`
	Description string      `json:"description,omitempty"`
	Fields      []AuthField `json:"fields"`
}

var (
	apiKeyAuthOption = AuthTypeOption{
		Type:  "api_key",
		Label: "API Key",
		Fields: []AuthField{
			{
				Key:      "api_key",
				Label:    "API Key",
				Type:     AuthFieldTypeString,
				Required: true,
				Secret:   true,
			},
		},
	}

	openAICompatibleAuthOption = AuthTypeOption{
		Type:        "api_key",
		Label:       "API Key",
		Description: "Authenticate with a bearer API key and/or a custom header pair.",
		Fields: []AuthField{
			{
				Key:         "api_key",
				Label:       "API Key",
				Type:        AuthFieldTypeString,
				Description: "Secret API key sent as a Bearer token (optional if using a custom header).",
				Secret:      true,
			},
			{
				Key:         "header_name",
				Label:       "Header Name",
				Type:        AuthFieldTypeString,
				Description: "Custom HTTP header name used to authenticate requests.",
			},
			{
				Key:         "header_value",
				Label:       "Header Value",
				Type:        AuthFieldTypeString,
				Description: "Value for the custom authentication header.",
				Secret:      true,
			},
		},
	}

	azureEndpointField = AuthField{
		Key:         "endpoint",
		Label:       "Endpoint",
		Type:        AuthFieldTypeString,
		Description: "Azure OpenAI or Microsoft Foundry resource endpoint URL.",
		Required:    true,
	}
	azureVersionField = AuthField{
		Key:         "version",
		Label:       "API Version",
		Type:        AuthFieldTypeString,
		Description: "API version for the legacy Azure OpenAI deployments surface; ignored by Foundry v1 APIs.",
	}

	azureAuthOptions = []AuthTypeOption{
		{
			Type:    "azure",
			Variant: "api_key",
			Label:   "API Key",
			Fields: []AuthField{
				azureEndpointField,
				azureVersionField,
				{
					Key:      "api_key",
					Label:    "API Key",
					Type:     AuthFieldTypeString,
					Required: true,
					Secret:   true,
				},
			},
		},
		{
			Type:    "azure",
			Variant: "service_principal",
			Label:   "Service principal",
			Fields: []AuthField{
				azureEndpointField,
				{
					Key:      "tenant_id",
					Label:    "Tenant ID",
					Type:     AuthFieldTypeString,
					Required: true,
				},
				{
					Key:      "client_id",
					Label:    "Client ID",
					Type:     AuthFieldTypeString,
					Required: true,
				},
				{
					Key:      "client_secret",
					Label:    "Client Secret",
					Type:     AuthFieldTypeString,
					Required: true,
					Secret:   true,
				},
			},
		},
		{
			Type:    "azure",
			Variant: "managed_identity",
			Label:   "Managed identity",
			Fields: []AuthField{
				azureEndpointField,
				{
					Key:      "use_managed_identity",
					Label:    "Use Managed Identity",
					Type:     AuthFieldTypeBoolean,
					Required: true,
					Default:  true,
				},
			},
		},
	}

	awsRegionField = AuthField{
		Key:         "region",
		Label:       "Region",
		Type:        AuthFieldTypeString,
		Description: "AWS region hosting the Bedrock models.",
		Required:    true,
	}
	awsAccessKeyField = AuthField{
		Key:         "access_key_id",
		Label:       "Access Key ID",
		Type:        AuthFieldTypeString,
		Description: "AWS access key ID.",
		Required:    true,
	}
	awsSecretKeyField = AuthField{
		Key:         "secret_access_key",
		Label:       "Secret Access Key",
		Type:        AuthFieldTypeString,
		Description: "AWS secret access key.",
		Required:    true,
		Secret:      true,
	}

	awsAuthOptions = []AuthTypeOption{
		{
			Type:    "aws",
			Variant: "access_key",
			Label:   "Access key",
			Fields: []AuthField{
				awsRegionField,
				awsAccessKeyField,
				awsSecretKeyField,
				{
					Key:         "session_token",
					Label:       "Session Token",
					Type:        AuthFieldTypeString,
					Description: "Temporary session token for STS credentials.",
					Secret:      true,
				},
			},
		},
		{
			Type:    "aws",
			Variant: "assume_role",
			Label:   "Assume role",
			Fields: []AuthField{
				awsRegionField,
				{
					Key:         "role",
					Label:       "Role ARN",
					Type:        AuthFieldTypeString,
					Description: "IAM role ARN to assume via STS.",
					Required:    true,
				},
				{
					Key:         "use_role",
					Label:       "Assume Role",
					Type:        AuthFieldTypeBoolean,
					Description: "Assume the configured IAM role. On EKS, base credentials come from the pod IRSA identity (no access keys).",
					Required:    true,
					Default:     true,
				},
			},
		},
	}

	watsonxAuthOption = AuthTypeOption{
		Type:        "api_key",
		Label:       "IBM Cloud API key",
		Description: "The gateway exchanges the key for IBM Cloud IAM tokens and refreshes them before they expire.",
		Fields: []AuthField{
			{
				Key:         "api_key",
				Label:       "IBM Cloud API key",
				Type:        AuthFieldTypeString,
				Description: "API key of a user or service ID with access to the watsonx.ai project.",
				Required:    true,
				Secret:      true,
			},
		},
	}

	gcpServiceAccountAuthOption = AuthTypeOption{
		Type:  "gcp_service_account",
		Label: "GCP Service Account",
		Fields: []AuthField{
			{
				Key:         "gcp_service_account",
				Label:       "Service Account JSON",
				Type:        AuthFieldTypeString,
				Description: "GCP service account credentials JSON.",
				Required:    true,
				Secret:      true,
			},
		},
	}

	passthroughAuthOption = AuthTypeOption{
		Type:        "passthrough",
		Label:       "Passthrough",
		Description: "No credentials are stored. The caller sends Authorization: Bearer on each request with a GCP access token, or with a service-account key (JSON or base64 JSON) from which the gateway mints one.",
		Fields:      []AuthField{},
	}
)

var providerAuthCatalog = map[string][]AuthTypeOption{
	providerdomain.OpenAI:           {apiKeyAuthOption},
	providerdomain.OpenAICompatible: {openAICompatibleAuthOption},
	providerdomain.Google:           {apiKeyAuthOption},
	providerdomain.Vertex:           {gcpServiceAccountAuthOption, passthroughAuthOption},
	providerdomain.Anthropic:        {apiKeyAuthOption},
	providerdomain.Bedrock:          awsAuthOptions,
	providerdomain.Azure:            azureAuthOptions,
	providerdomain.Mistral:          {apiKeyAuthOption},
	providerdomain.Groq:             {apiKeyAuthOption},
	providerdomain.DeepSeek:         {apiKeyAuthOption},
	providerdomain.XAI:              {apiKeyAuthOption},
	providerdomain.Cerebras:         {apiKeyAuthOption},
	providerdomain.OpenRouter:       {apiKeyAuthOption},
	providerdomain.Cohere:           {apiKeyAuthOption},
	providerdomain.Moonshot:         {apiKeyAuthOption},
	providerdomain.DigitalOcean:     {apiKeyAuthOption},
	providerdomain.Watsonx:          {watsonxAuthOption},
	providerdomain.SageMaker:        sageMakerAuthOptions,
}

// sageMakerAuthOptions are the AWS options with a region description that
// names the endpoint, not Bedrock models.
var sageMakerAuthOptions = withAWSRegionDescription("AWS region of the SageMaker endpoint.")

func withAWSRegionDescription(description string) []AuthTypeOption {
	out := make([]AuthTypeOption, len(awsAuthOptions))
	for i, option := range awsAuthOptions {
		option.Fields = slices.Clone(option.Fields)
		for j := range option.Fields {
			if option.Fields[j].Key == awsRegionField.Key {
				option.Fields[j].Description = description
			}
		}
		out[i] = option
	}
	return out
}

func ProviderAuthOptions(code string) []AuthTypeOption {
	if opts, ok := providerAuthCatalog[code]; ok {
		cloned := slices.Clone(opts)
		for i := range cloned {
			cloned[i].Fields = slices.Clone(cloned[i].Fields)
		}
		return cloned
	}
	return []AuthTypeOption{}
}
