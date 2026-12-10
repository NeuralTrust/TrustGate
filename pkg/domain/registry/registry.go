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
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
)

type Registry struct {
	ID          ids.RegistryID `json:"id"`
	GatewayID   ids.GatewayID  `json:"gateway_id"`
	Name        string         `json:"name"`
	Type        Type           `json:"type"`
	Enabled     bool           `json:"enabled"`
	Managed     bool           `json:"managed,omitempty"` // NeuralTrust's own credentials; platform-only changes (managed.go)
	Description string         `json:"description,omitempty"`
	LLMTarget   *LLMTarget     `json:"llm_target,omitempty"`
	MCPTarget   *MCPTarget     `json:"mcp_target,omitempty"`
	A2ATarget   *A2ATarget     `json:"a2a_target,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`

	// InstanceOf names the shelf registry a per-principal Store clone derives
	// from. It is a request-scoped view built by the Store scoper: never
	// persisted and never carried by the config snapshot.
	InstanceOf ids.RegistryID `json:"-"`

	// credentialUnavailable marks a runtime copy in which a referenced
	// credential could not be resolved and was left empty. Only the
	// materializer sets it, on copies it owns; it is never persisted,
	// encoded or cached outside a gateway's runtime data.
	credentialUnavailable bool
	// secretSource and secretDigest tie a runtime copy to the stored
	// registry it was materialized from, and fingerprint the values it
	// received, so credential-keyed caches change key when a referenced
	// value rotates and an upstream rejection can re-read the references.
	secretSource *Registry
	secretDigest string
}

// SecretSource returns the stored registry b was materialized from, nil when
// b holds no resolved reference.
func (b *Registry) SecretSource() *Registry {
	if b == nil {
		return nil
	}
	return b.secretSource
}

// SecretDigest fingerprints the values b's references resolved to, empty
// when b holds none. It is a keyed hash, safe in cache keys and never a
// value.
func (b *Registry) SecretDigest() string {
	if b == nil {
		return ""
	}
	return b.secretDigest
}

// BindSecrets records, on a runtime copy, the stored registry it was
// materialized from and the fingerprint of its resolved values.
func (b *Registry) BindSecrets(source *Registry, digest string) {
	b.secretSource, b.secretDigest = source, digest
}

// CredentialUnavailable reports whether a referenced credential of b could
// not be resolved, so calling the registry must fail with
// ErrSecretUnavailable instead of sending an empty credential.
func (b *Registry) CredentialUnavailable() bool {
	return b != nil && b.credentialUnavailable
}

// MarkCredentialUnavailable sets CredentialUnavailable on b, a runtime copy.
func (b *Registry) MarkCredentialUnavailable() {
	b.credentialUnavailable = true
}

// ScopeKey returns the registry id an MCP policy scope has to name to reach
// this registry: the shelf id for a Store instance clone, otherwise its own id.
func (b *Registry) ScopeKey() ids.RegistryID {
	if !b.InstanceOf.IsNil() {
		return b.InstanceOf
	}
	return b.ID
}

func NewLLMRegistry(
	gatewayID ids.GatewayID,
	name, description string,
	target *LLMTarget,
) (*Registry, error) {
	id, err := ids.NewV7[ids.RegistryKind]()
	if err != nil {
		return nil, fmt.Errorf("registry: generate uuid: %w", err)
	}
	now := time.Now().UTC()
	b := &Registry{
		ID:          id,
		GatewayID:   gatewayID,
		Name:        name,
		Type:        TypeLLM,
		Enabled:     true,
		Description: description,
		LLMTarget:   target,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

func NewMCPRegistry(
	gatewayID ids.GatewayID,
	name, description string,
	target *MCPTarget,
) (*Registry, error) {
	id, err := ids.NewV7[ids.RegistryKind]()
	if err != nil {
		return nil, fmt.Errorf("registry: generate uuid: %w", err)
	}
	now := time.Now().UTC()
	b := &Registry{
		ID:          id,
		GatewayID:   gatewayID,
		Name:        name,
		Type:        TypeMCP,
		Enabled:     true,
		Description: description,
		MCPTarget:   target,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

// NewA2ARegistry builds an enabled A2A registry around a target whose card is
// already pinned.
func NewA2ARegistry(
	gatewayID ids.GatewayID,
	name, description string,
	target *A2ATarget,
) (*Registry, error) {
	id, err := ids.NewV7[ids.RegistryKind]()
	if err != nil {
		return nil, fmt.Errorf("registry: generate uuid: %w", err)
	}
	now := time.Now().UTC()
	b := &Registry{
		ID:          id,
		GatewayID:   gatewayID,
		Name:        name,
		Type:        TypeA2A,
		Enabled:     true,
		Description: description,
		A2ATarget:   target,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Registry) IsMCP() bool {
	return b.Type == TypeMCP
}

func (b *Registry) Provider() string {
	if b.LLMTarget == nil {
		return ""
	}
	return b.LLMTarget.Provider
}

func (b *Registry) BedrockRegion() string {
	return b.LLMTarget.BedrockRegion()
}

func (b *Registry) ProviderOptions() map[string]any {
	if b.LLMTarget == nil {
		return nil
	}
	return b.LLMTarget.ProviderOptions
}

func (b *Registry) Auth() *TargetAuth {
	if b.LLMTarget == nil {
		return nil
	}
	return b.LLMTarget.Auth
}

func (b *Registry) HealthChecks() *HealthChecks {
	if b.LLMTarget == nil {
		return nil
	}
	return b.LLMTarget.HealthChecks
}

func (b *Registry) Pricing() *Pricing {
	if b.LLMTarget == nil {
		return nil
	}
	return b.LLMTarget.Pricing
}

// ModelLabels returns the registry's model display names. The map is shared
// with every in-flight request served from the cached registry: treat it as
// read-only and maps.Clone it before changing it.
func (b *Registry) ModelLabels() map[string]string {
	if b.LLMTarget == nil {
		return nil
	}
	return b.LLMTarget.ModelLabels
}

type RehydrateParams struct {
	ID          ids.RegistryID
	GatewayID   ids.GatewayID
	Name        string
	Type        Type
	Enabled     bool
	Description string
	LLMTarget   *LLMTarget
	MCPTarget   *MCPTarget
	A2ATarget   *A2ATarget
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func Rehydrate(params RehydrateParams) *Registry {
	regType := params.Type
	if regType == "" {
		regType = TypeLLM
	}
	return &Registry{
		ID:          params.ID,
		GatewayID:   params.GatewayID,
		Name:        params.Name,
		Type:        regType,
		Enabled:     params.Enabled,
		Description: params.Description,
		LLMTarget:   params.LLMTarget,
		MCPTarget:   params.MCPTarget,
		A2ATarget:   params.A2ATarget,
		CreatedAt:   params.CreatedAt,
		UpdatedAt:   params.UpdatedAt,
	}
}

func (b *Registry) Validate() error {
	if b.Name == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidRegistry)
	}
	if b.GatewayID.IsNil() {
		return ErrInvalidGatewayID
	}
	if b.Type == "" {
		b.Type = TypeLLM
	}
	switch b.Type {
	case TypeLLM:
		return b.validateLLM()
	case TypeMCP:
		return b.validateMCP()
	case TypeA2A:
		return b.validateA2A()
	default:
		return fmt.Errorf("%w: unsupported type %q", ErrInvalidRegistry, b.Type)
	}
}

func (b *Registry) validateLLM() error {
	if b.MCPTarget != nil {
		return fmt.Errorf("%w: mcp_target is only valid for MCP registries", ErrInvalidRegistry)
	}
	if b.A2ATarget != nil {
		return fmt.Errorf("%w: a2a_target is only valid for A2A registries", ErrInvalidRegistry)
	}
	if b.Managed {
		return b.validateManagedLLM()
	}
	return b.LLMTarget.Validate()
}

func (b *Registry) validateMCP() error {
	if b.LLMTarget != nil {
		return fmt.Errorf("%w: llm_target is only valid for LLM registries", ErrInvalidRegistry)
	}
	if b.A2ATarget != nil {
		return fmt.Errorf("%w: a2a_target is only valid for A2A registries", ErrInvalidRegistry)
	}
	if b.MCPTarget == nil {
		return fmt.Errorf("%w: mcp_target is required for MCP registries", ErrInvalidMCPTarget)
	}
	b.MCPTarget.Normalize()
	return b.MCPTarget.Validate()
}

func (b *Registry) validateA2A() error {
	if b.LLMTarget != nil {
		return fmt.Errorf("%w: llm_target is only valid for LLM registries", ErrInvalidRegistry)
	}
	if b.MCPTarget != nil {
		return fmt.Errorf("%w: mcp_target is only valid for MCP registries", ErrInvalidRegistry)
	}
	b.A2ATarget.Normalize()
	return b.A2ATarget.Validate()
}
