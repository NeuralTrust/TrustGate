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
	"fmt"

	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
)

type LLMTarget struct {
	Provider        string         `json:"provider"`
	ProviderOptions map[string]any `json:"provider_options,omitempty"`
	Auth            *TargetAuth    `json:"auth,omitempty"`
	HealthChecks    *HealthChecks  `json:"health_checks,omitempty"`
	Pricing         *Pricing       `json:"pricing,omitempty"`
	// ModelLabels maps a model id or inference profile ARN to the display
	// name analytics show for it.
	ModelLabels map[string]string `json:"model_labels,omitempty"`
	// UnreadableProviderHeaders names provider_options.headers whose stored
	// values could not be decrypted. An update that echoes them empty or masked
	// keeps the stored ciphertext.
	UnreadableProviderHeaders []string `json:"-"`
}

// BedrockRegion is the AWS region of a Bedrock target, or "" when the target
// is not Bedrock or its AWS auth names no region.
func (t *LLMTarget) BedrockRegion() string {
	if t == nil || t.Provider != provider.Bedrock || t.Auth == nil || t.Auth.AWS == nil {
		return ""
	}
	return t.Auth.AWS.Region
}

func (t *LLMTarget) Validate() error {
	return t.validate(true)
}

// validate checks the target; requireAuth is false only for a managed
// registry, whose credentials NeuralTrust supplies.
func (t *LLMTarget) validate(requireAuth bool) error {
	if t == nil {
		return fmt.Errorf("%w: llm_target is required for LLM registries", ErrInvalidRegistry)
	}
	if t.Provider == "" {
		return fmt.Errorf("%w: provider is required", ErrInvalidRegistry)
	}
	if !provider.IsValid(t.Provider) {
		return fmt.Errorf("%w: unsupported provider %q", ErrInvalidRegistry, t.Provider)
	}
	if requireAuth && t.Auth == nil {
		return fmt.Errorf("%w: auth is required", ErrInvalidRegistry)
	}
	if t.Auth != nil {
		if err := t.Auth.Validate(); err != nil {
			return err
		}
	}
	if err := validateSageMakerAuth(t); err != nil {
		return err
	}
	if t.HealthChecks != nil {
		if err := t.HealthChecks.Validate(); err != nil {
			return err
		}
	}
	if err := NormalizeForwardClientHeaders(t.ProviderOptions); err != nil {
		return err
	}
	if t.Pricing != nil {
		if err := t.Pricing.Validate(); err != nil {
			return err
		}
		if t.Pricing.IsZero() {
			t.Pricing = nil
		}
	}
	labels, err := NormalizeModelLabels(t.ModelLabels)
	if err != nil {
		return err
	}
	t.ModelLabels = labels
	return nil
}

func (t *LLMTarget) ResolveSecretsFrom(prev *LLMTarget) {
	if t == nil || prev == nil {
		return
	}
	t.Auth.ResolveSecretsFrom(prev.Auth)
}

// validateSageMakerAuth checks what a SageMaker registry needs from its auth:
// AWS credentials, and a region shaped like an AWS region code, since the
// region becomes part of the host every call goes to.
func validateSageMakerAuth(t *LLMTarget) error {
	if t.Provider != provider.SageMaker {
		return nil
	}
	if t.Auth == nil || t.Auth.Type != AuthTypeAWS || t.Auth.AWS == nil {
		return fmt.Errorf("%w: a sagemaker registry needs aws auth", ErrInvalidRegistry)
	}
	if !provider.ValidAWSRegion(t.Auth.AWS.Region) {
		return fmt.Errorf("%w: auth.aws.region must be an AWS region code such as eu-west-1, got %q", ErrInvalidRegistry, t.Auth.AWS.Region)
	}
	return nil
}
