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

package request

import (
	"fmt"
	"strings"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
)

// TestConnectionModeHealth marks a background health check: the test only
// makes free, read-only calls to the provider.
const TestConnectionModeHealth = "health"

type TestConnectionRequest struct {
	RegistryID      string             `json:"registry_id,omitempty"`
	Provider        string             `json:"provider,omitempty"`
	ProviderOptions map[string]any     `json:"provider_options,omitempty"`
	Auth            *TargetAuthRequest `json:"auth,omitempty"`
	// Mode is empty for a test a user asked for, or "health" for a
	// background health check, which never sends a request the provider may
	// bill (an Amazon SageMaker test otherwise may send a one-token
	// inference). When that leaves the provider unchecked, the result is not
	// ok and its stage is "unsupported".
	Mode string `json:"mode,omitempty" enums:"health"`
}

// IsHealthCheck reports a background health check.
func (r TestConnectionRequest) IsHealthCheck() bool {
	return r.Mode == TestConnectionModeHealth
}

func (r TestConnectionRequest) IsByID() bool {
	return strings.TrimSpace(r.RegistryID) != ""
}

func (r *TestConnectionRequest) Normalize() {
	if r == nil || r.IsByID() {
		return
	}
	r.ProviderOptions = inferVertexProject(r.Provider, r.ProviderOptions, r.Auth)
}

func (r TestConnectionRequest) Validate() error {
	if r.Mode != "" && r.Mode != TestConnectionModeHealth {
		return fmt.Errorf("mode must be empty or %q: %w", TestConnectionModeHealth, commonerrors.ErrValidation)
	}
	if r.IsByID() {
		if r.Provider != "" || r.Auth != nil {
			return fmt.Errorf("registry_id cannot be combined with provider/auth: %w", commonerrors.ErrValidation)
		}
		return nil
	}
	if strings.TrimSpace(r.Provider) == "" {
		return fmt.Errorf("provider is required when registry_id is not set: %w", commonerrors.ErrValidation)
	}
	if r.Auth == nil {
		return fmt.Errorf("auth is required when registry_id is not set: %w", commonerrors.ErrValidation)
	}
	if err := r.Auth.ToDomain().Validate(); err != nil {
		return err
	}
	return nil
}

func (r TestConnectionRequest) ToAuth() *domain.TargetAuth {
	return r.Auth.ToDomain()
}
