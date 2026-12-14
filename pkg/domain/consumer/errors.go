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

package consumer

import (
	"fmt"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
)

var (
	ErrNotFound         = fmt.Errorf("consumer: %w", commonerrors.ErrNotFound)
	ErrAlreadyExists    = fmt.Errorf("consumer: %w", commonerrors.ErrAlreadyExists)
	ErrHasDependents    = fmt.Errorf("consumer: %w", commonerrors.ErrHasDependents)
	ErrInvalidGatewayID = fmt.Errorf("consumer: invalid gateway_id: %w", commonerrors.ErrValidation)
	ErrInvalidAuthID    = fmt.Errorf("consumer: invalid auth_id: %w", commonerrors.ErrValidation)
	ErrInvalidName      = fmt.Errorf("consumer: invalid name: %w", commonerrors.ErrValidation)
	ErrInvalidType      = fmt.Errorf("consumer: invalid type: %w", commonerrors.ErrValidation)
	ErrInvalidSlug      = fmt.Errorf("consumer: invalid slug: %w", commonerrors.ErrValidation)
	ErrInvalidAudience  = fmt.Errorf("consumer: invalid audience: %w", commonerrors.ErrValidation)
	ErrInvalidAuthLink  = fmt.Errorf("consumer: invalid auth link: %w", commonerrors.ErrValidation)

	ErrAudienceImmutable = fmt.Errorf("consumer: audience cannot change: %w", commonerrors.ErrValidation)
	ErrPersonalAuthsBulk = fmt.Errorf("consumer: a personal consumer's auths change only by attach and detach: %w", commonerrors.ErrValidation)
	ErrPersonalNoDefault = fmt.Errorf("consumer: a personal consumer needs a concrete default model on at least one primary (non-fallback) registry: %w", commonerrors.ErrValidation)
	ErrAudienceMismatch  = fmt.Errorf("consumer: auth does not match the consumer audience: %w", commonerrors.ErrValidation)

	ErrInvalidLBConfig    = fmt.Errorf("consumer: invalid lb_config: %w", commonerrors.ErrValidation)
	ErrSlugAlreadyExists  = fmt.Errorf("consumer: slug already exists: %w", commonerrors.ErrAlreadyExists)
	ErrInvalidFallback    = fmt.Errorf("consumer: invalid fallback: %w", commonerrors.ErrValidation)
	ErrInvalidModelPolicy = fmt.Errorf("consumer: invalid model policy: %w", commonerrors.ErrValidation)

	// ErrDataPlaneTooOld is a lowest-latency pool on a gateway whose data
	// plane does not run that algorithm yet.
	ErrDataPlaneTooOld = fmt.Errorf("consumer: a data plane of this gateway does not run the lowest-latency algorithm; upgrade it first: %w", commonerrors.ErrValidation)

	ErrInvalidToolkit  = fmt.Errorf("consumer: invalid toolkit: %w", commonerrors.ErrValidation)
	ErrInvalidIdentity = fmt.Errorf("consumer: invalid identity: %w", commonerrors.ErrValidation)

	ErrInvalidAuthBinding = fmt.Errorf("consumer: invalid auth_binding: %w", commonerrors.ErrValidation)
	ErrInvalidEndUser     = fmt.Errorf("consumer: invalid end user: %w", commonerrors.ErrValidation)
	ErrInvalidFailMode    = fmt.Errorf("consumer: invalid fail_mode: %w", commonerrors.ErrValidation)
	ErrInvalidLabelSets   = fmt.Errorf("consumer: invalid label_sets: %w", commonerrors.ErrValidation)

	ErrPolicyProtocolMismatch = fmt.Errorf("consumer: policy protocol mismatch: %w", commonerrors.ErrValidation)

	// ErrPolicyScopeDoesNotCross is returned when an mcp_scope would not
	// survive the crossing into the plane of a non-MCP consumer. What decides
	// it is the scope's own dimension and the plugin behind the policy, not
	// the consumer's type: a scope that narrows by group alone is attachable
	// to any consumer as long as its plugin does not resolve tool or registry
	// names (RUN-1621, rules 2 and 7).
	ErrPolicyScopeDoesNotCross = fmt.Errorf("consumer: this mcp_scope does not cross into the consumer's plane: %w", ErrPolicyProtocolMismatch)

	// ErrPolicyMCPWide refuses to attach a consumer to an MCP-wide policy. The
	// policy already runs on every MCP consumer and the load path ignores its
	// links, so a link would show a consumer as covered where nothing changes;
	// the promotion removed the links the policy had. It wraps ErrValidation,
	// which the HTTP layer answers with 422.
	ErrPolicyMCPWide = fmt.Errorf("consumer: policy is MCP-wide: it already runs on every MCP consumer; demote it before attaching a consumer: %w", commonerrors.ErrValidation)
)
