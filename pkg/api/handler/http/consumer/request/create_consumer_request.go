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
	"time"
	"unicode/utf8"

	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
)

type CreateConsumerRequest struct {
	Name          string                   `json:"name"`
	Type          string                   `json:"type,omitempty"`
	LBConfig      *LBConfigRequest         `json:"lb_config,omitempty"`
	Headers       map[string]string        `json:"headers,omitempty"`
	Active        *bool                    `json:"active,omitempty"`
	Fallback      *FallbackRequest         `json:"fallback,omitempty"`
	Registries    []RegistryBindingRequest `json:"registries,omitempty"`
	ModelPolicies []ModelPolicyRequest     `json:"model_policies,omitempty"`
	Toolkit       []ToolkitEntryRequest    `json:"toolkit,omitempty"`
	FailMode      string                   `json:"fail_mode,omitempty"`
	Identity      *IdentityRequest         `json:"identity,omitempty"`
	AuthBinding   *AuthBindingRequest      `json:"auth_binding,omitempty"`
	// Audience is application (the default) or personal. It is set at create
	// and cannot change afterwards.
	Audience string `json:"audience,omitempty" enums:"application,personal" default:"application"`
	// Description is free text for the people managing the consumer. It plays
	// no part in routing, policy evaluation or matching.
	Description string `json:"description,omitempty" maxLength:"500"`
}

// AuthBindingRequest narrows which callers of a shared auth (external IdP,
// mTLS CA) may enter the consumer. Omitted or empty lists accept every caller
// the auth verifies.
type AuthBindingRequest struct {
	// AllowedClientIDs are the azp / client_id values accepted on a bearer JWT.
	AllowedClientIDs []string `json:"allowed_client_ids,omitempty"`
	// AllowedCertificateSubjects are the client-certificate common names or SAN
	// DNS names accepted over mTLS.
	AllowedCertificateSubjects []string `json:"allowed_certificate_subjects,omitempty"`
	// RequiredClaims are claims a bearer token must carry, each mapped to the
	// values it may hold (any one of them; an empty list accepts any value).
	// At most 32 claims of 32 values each.
	RequiredClaims map[string][]string `json:"required_claims,omitempty"`
	// ForbiddenClaims are claims a bearer token must not carry, e.g. email,
	// upn, name and preferred_username to keep people's tokens off an agent
	// route. At most 32.
	ForbiddenClaims []string `json:"forbidden_claims,omitempty"`
}

// ToDomain maps the request onto the domain binding; nil when omitted.
func (r *AuthBindingRequest) ToDomain() *domain.AuthBinding {
	if r == nil {
		return nil
	}
	var required map[string][]string
	if len(r.RequiredClaims) > 0 {
		required = make(map[string][]string, len(r.RequiredClaims))
		for name, values := range r.RequiredClaims {
			required[name] = append([]string(nil), values...)
		}
	}
	return &domain.AuthBinding{
		AllowedClientIDs:           append([]string(nil), r.AllowedClientIDs...),
		AllowedCertificateSubjects: append([]string(nil), r.AllowedCertificateSubjects...),
		RequiredClaims:             required,
		ForbiddenClaims:            append([]string(nil), r.ForbiddenClaims...),
	}
}

// IdentityRequest is accepted and ignored.
//
// It used to declare who a consumer acts for. Nothing declares that any more:
// who a request runs as is read from the request — a verified person is their
// token's subject, a machine credential naming an end user acts for that
// person, one naming nobody acts as the application. The fields stay on the
// wire so a client written against the old shape is not refused; what it asks for
// is what it now gets by sending (or not sending) the end-user header.
type IdentityRequest struct {
	ActsForUsers  bool   `json:"acts_for_users"`
	Source        string `json:"source,omitempty"`
	EndUserHeader bool   `json:"end_user_header,omitempty"`
}

// ToDomain maps the request onto the domain identity; nil when omitted.
func (r *IdentityRequest) ToDomain() *domain.Identity {
	if r == nil {
		return nil
	}
	return &domain.Identity{}
}

type RegistryBindingRequest struct {
	ID string `json:"id"`
	// Weight is the relative weighted-round-robin share on a 1..100 scale.
	Weight        *int                        `json:"weight,omitempty" example:"1" minimum:"1" maximum:"100"`
	ModelPolicies *RegistryModelPolicyRequest `json:"model_policies,omitempty"`
}

type RegistryModelPolicyRequest struct {
	Allowed []string `json:"allowed,omitempty"`
	Default string   `json:"default,omitempty"`
}

type ToolkitEntryRequest struct {
	RegistryID string `json:"registry_id"`
	Tool       string `json:"tool,omitempty"`
	Prompt     string `json:"prompt,omitempty"`
	Resource   string `json:"resource,omitempty"`
	ExposeAs   string `json:"expose_as,omitempty"`
}

func parseToolkit(raw []ToolkitEntryRequest) (domain.Toolkit, error) {
	if raw == nil {
		return nil, nil
	}
	out := make(domain.Toolkit, 0, len(raw))
	for i, e := range raw {
		id, err := ids.Parse[ids.RegistryKind](e.RegistryID)
		if err != nil {
			return nil, fmt.Errorf("toolkit[%d]: invalid registry_id %q: %w", i, e.RegistryID, commonerrors.ErrValidation)
		}
		out = append(out, domain.ToolkitEntry{
			RegistryID: id,
			Tool:       e.Tool,
			Prompt:     e.Prompt,
			Resource:   e.Resource,
			ExposeAs:   e.ExposeAs,
		})
	}
	return out, nil
}

type ModelPolicyRequest struct {
	RegistryID string   `json:"registry_id"`
	Allowed    []string `json:"allowed,omitempty"`
	Default    string   `json:"default,omitempty"`
}

type FallbackRequest struct {
	Enabled  bool                   `json:"enabled"`
	Triggers []string               `json:"triggers,omitempty"`
	Budget   *FallbackBudgetRequest `json:"budget,omitempty"`
	Chain    []string               `json:"chain,omitempty"`
}

type FallbackBudgetRequest struct {
	MaxAttempts       int `json:"max_attempts,omitempty"`
	MaxTotalLatencyMs int `json:"max_total_latency_ms,omitempty"`
}

type LBConfigRequest struct {
	Enabled         bool                       `json:"enabled"`
	Algorithm       string                     `json:"algorithm,omitempty"`
	PoolAlias       string                     `json:"pool_alias,omitempty"`
	Members         []LBPoolMemberRequest      `json:"members,omitempty"`
	EmbeddingConfig *EmbeddingConfigRequest    `json:"embedding_config,omitempty"`
	SmartRouting    *SmartRoutingConfigRequest `json:"smart_routing,omitempty"`
	// Latency tunes the lowest-latency algorithm. Omitted fields take their
	// defaults, and so does an omitted block.
	Latency *LBLatencyRequest `json:"latency,omitempty"`
}

// LBLatencyRequest is the lowest-latency settings block of lb_config.
type LBLatencyRequest struct {
	// Metric compares routes by e2e (whole request), ttfb (first streamed byte)
	// or tpot (time per output token). Defaults to e2e.
	Metric *string `json:"metric,omitempty" enums:"e2e,ttfb,tpot" example:"e2e"`
	// WindowSeconds is the half-life of the moving average. Defaults to 300.
	WindowSeconds *int `json:"window_seconds,omitempty" example:"300" minimum:"10" maximum:"3600"`
	// TolerancePct is how far behind the fastest route a route may be and still
	// share traffic. Defaults to 20.
	TolerancePct *float64 `json:"tolerance_pct,omitempty" example:"20" minimum:"0" maximum:"1000"`
	// ExplorationPct is the share of requests sent to routes outside the band
	// or with stale data, so they are measured again. Defaults to 2.
	ExplorationPct *float64 `json:"exploration_pct,omitempty" example:"2" minimum:"0" maximum:"50"`
	// PreferCheaper gives cheaper routes more weight inside the band. Defaults
	// to false.
	PreferCheaper *bool `json:"prefer_cheaper,omitempty" example:"false"`
	// ExposeRouteHeader returns the provider, model and selection reason in a
	// response header. Defaults to true.
	ExposeRouteHeader *bool `json:"expose_route_header,omitempty" example:"true"`
}

// ToDomain fills every omitted field with its default. Ranges are checked by
// the domain.
func (r *LBLatencyRequest) ToDomain() *domain.LBLatency {
	if r == nil {
		return nil
	}
	out := domain.DefaultLBLatency()
	if r.Metric != nil {
		out.Metric = latency.Metric(*r.Metric)
	}
	if r.WindowSeconds != nil {
		out.WindowSeconds = *r.WindowSeconds
	}
	if r.TolerancePct != nil {
		out.TolerancePct = *r.TolerancePct
	}
	if r.ExplorationPct != nil {
		out.ExplorationPct = *r.ExplorationPct
	}
	if r.PreferCheaper != nil {
		out.PreferCheaper = *r.PreferCheaper
	}
	if r.ExposeRouteHeader != nil {
		out.ExposeRouteHeader = *r.ExposeRouteHeader
	}
	return &out
}

type SmartRoutingConfigRequest struct {
	SR1   *SR1ConfigRequest         `json:"sr1,omitempty"`
	Tiers []SmartRoutingTierRequest `json:"tiers"`
}

type SmartRoutingTierRequest struct {
	MinScore   float64 `json:"min_score"`
	RegistryID string  `json:"registry_id"`
	// Model selects which route of the registry this tier targets. It is required
	// when the pool declares the registry more than once.
	Model string `json:"model,omitempty"`
}

type LBPoolMemberRequest struct {
	RegistryID string   `json:"registry_id"`
	Models     []string `json:"models,omitempty"`
	// Model pins this pool entry to a single model, which is what allows the same
	// registry to appear several times as independently balanced routes.
	Model string `json:"model,omitempty"`
	// Weight is the relative weighted-round-robin share of this route on a 1..100
	// scale, defaulting to the consumer's registry weight.
	Weight *int `json:"weight,omitempty" example:"1" minimum:"1" maximum:"100"`
}

func (r *FallbackRequest) ToFallback() (*domain.Fallback, error) {
	if r == nil {
		return nil, nil
	}
	chain, err := parseUUIDList[ids.RegistryKind](r.Chain, "fallback.chain")
	if err != nil {
		return nil, err
	}
	triggers := make([]domain.FallbackTrigger, 0, len(r.Triggers))
	for _, t := range r.Triggers {
		triggers = append(triggers, domain.FallbackTrigger(t))
	}
	budget := domain.FallbackBudget{}
	if r.Budget != nil {
		budget.MaxAttempts = r.Budget.MaxAttempts
		budget.MaxTotalLatency = time.Duration(r.Budget.MaxTotalLatencyMs) * time.Millisecond
	}
	return &domain.Fallback{
		Enabled:  r.Enabled,
		Triggers: triggers,
		Budget:   budget,
		Chain:    chain,
	}, nil
}

type EmbeddingConfigRequest struct {
	Provider string             `json:"provider"`
	Model    string             `json:"model"`
	Auth     *APIKeyAuthRequest `json:"auth,omitempty"`
}

type APIKeyAuthRequest struct {
	APIKey        string `json:"api_key,omitempty"` // #nosec G117
	HeaderName    string `json:"header_name,omitempty"`
	HeaderValue   string `json:"header_value,omitempty"`
	ParamName     string `json:"param_name,omitempty"`
	ParamValue    string `json:"param_value,omitempty"`
	ParamLocation string `json:"param_location,omitempty"`
}

func (s *SmartRoutingConfigRequest) ToDomain() (*registrydomain.SmartRoutingConfig, error) {
	if s == nil {
		return nil, nil
	}
	tiers := make([]registrydomain.SmartRoutingTier, 0, len(s.Tiers))
	for i, tier := range s.Tiers {
		registryID, err := ids.Parse[ids.RegistryKind](tier.RegistryID)
		if err != nil {
			return nil, fmt.Errorf("lb_config.smart_routing.tiers[%d]: invalid registry_id %q: %w", i, tier.RegistryID, commonerrors.ErrValidation)
		}
		tiers = append(tiers, registrydomain.SmartRoutingTier{
			MinScore:   tier.MinScore,
			RegistryID: registryID,
			Model:      tier.Model,
		})
	}
	sr1 := &registrydomain.SR1Config{CacheTTLSeconds: 300}
	if s.SR1 != nil {
		sr1.CacheTTLSeconds = s.SR1.CacheTTLSeconds
		sr1.EscapeHatchEnabled = s.SR1.EscapeHatchEnabled
	}
	return &registrydomain.SmartRoutingConfig{Tiers: tiers, SR1: sr1}, nil
}

func (e *EmbeddingConfigRequest) ToDomain() *registrydomain.EmbeddingConfig {
	if e == nil {
		return nil
	}
	out := &registrydomain.EmbeddingConfig{
		Provider: e.Provider,
		Model:    e.Model,
	}
	if e.Auth != nil {
		out.Auth = &registrydomain.APIKeyAuth{
			APIKey:        e.Auth.APIKey,
			HeaderName:    e.Auth.HeaderName,
			HeaderValue:   e.Auth.HeaderValue,
			ParamName:     e.Auth.ParamName,
			ParamValue:    e.Auth.ParamValue,
			ParamLocation: e.Auth.ParamLocation,
		}
	}
	return out
}

func (r CreateConsumerRequest) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("name is required: %w", commonerrors.ErrValidation)
	}
	if len(r.Name) > 255 {
		return fmt.Errorf("name too long (max 255): %w", commonerrors.ErrValidation)
	}
	if err := validateDescription(r.Description); err != nil {
		return err
	}
	_, err := domain.ParseAudience(r.Audience)
	return err
}

func validateDescription(description string) error {
	if strings.ContainsRune(description, 0) {
		return fmt.Errorf("description must not contain NUL characters: %w", commonerrors.ErrValidation)
	}
	if utf8.RuneCountInString(description) > domain.MaxDescriptionLen {
		return fmt.Errorf("description too long (max %d characters): %w", domain.MaxDescriptionLen, commonerrors.ErrValidation)
	}
	return nil
}

func (r CreateConsumerRequest) ToType() domain.Type {
	return domain.Type(strings.ToUpper(strings.TrimSpace(r.Type)))
}

// ToAudience returns the requested audience, empty when the body sets none.
func (r CreateConsumerRequest) ToAudience() domain.Audience {
	return domain.Audience(r.Audience)
}

func (r CreateConsumerRequest) ToLBConfig() (*domain.LBConfig, error) {
	return r.LBConfig.ToDomain()
}

func (r CreateConsumerRequest) ToFallback() (*domain.Fallback, error) {
	return r.Fallback.ToFallback()
}

func (r CreateConsumerRequest) ToMCPPolicy() (*domain.MCPPolicy, error) {
	toolkit, err := parseToolkit(r.Toolkit)
	if err != nil {
		return nil, err
	}
	if toolkit == nil && strings.TrimSpace(r.FailMode) == "" {
		return nil, nil
	}
	return &domain.MCPPolicy{
		Toolkit:  toolkit,
		FailMode: domain.FailMode(strings.ToLower(strings.TrimSpace(r.FailMode))),
	}, nil
}

func (r CreateConsumerRequest) ToRegistryBindings() ([]ids.RegistryID, map[ids.RegistryID]int, domain.ModelPolicies, error) {
	policies, err := parseModelPolicies(r.ModelPolicies)
	if err != nil {
		return nil, nil, nil, err
	}
	bindings, policies, err := parseRegistryBindings(r.Registries, policies)
	if err != nil {
		return nil, nil, nil, err
	}
	if bindings == nil {
		return nil, nil, policies, nil
	}
	return bindings.IDs, bindings.Weights, policies, nil
}

// parseRegistryBindings turns the wire registry bindings into the domain
// association set and merges every per-binding model policy into policies,
// which may be nil. An empty list yields a nil binding set.
func parseRegistryBindings(
	raw []RegistryBindingRequest,
	policies domain.ModelPolicies,
) (*domain.RegistryBindings, domain.ModelPolicies, error) {
	if len(raw) == 0 {
		return nil, policies, nil
	}
	bindings := &domain.RegistryBindings{
		IDs:     make([]ids.RegistryID, 0, len(raw)),
		Weights: make(map[ids.RegistryID]int, len(raw)),
	}
	for i, binding := range raw {
		id, err := ids.Parse[ids.RegistryKind](binding.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("registries[%d]: invalid id %q: %w", i, binding.ID, commonerrors.ErrValidation)
		}
		if _, dup := bindings.Weights[id]; dup {
			return nil, nil, fmt.Errorf("registries[%d]: duplicate id %q: %w", i, binding.ID, commonerrors.ErrValidation)
		}
		weight, err := normalizeBindingWeight(binding.Weight)
		if err != nil {
			return nil, nil, fmt.Errorf("registries[%d]: %w", i, err)
		}
		bindings.IDs = append(bindings.IDs, id)
		bindings.Weights[id] = weight
		if binding.ModelPolicies == nil {
			continue
		}
		if policies == nil {
			policies = make(domain.ModelPolicies, len(raw))
		}
		if _, dup := policies[id]; dup {
			return nil, nil, fmt.Errorf(
				"registries[%d]: model policy for %q already declared in model_policies: %w",
				i, binding.ID, commonerrors.ErrValidation,
			)
		}
		policies[id] = domain.ModelPolicy{
			Allowed: binding.ModelPolicies.Allowed,
			Default: binding.ModelPolicies.Default,
		}
	}
	return bindings, policies, nil
}

func normalizeBindingWeight(weight *int) (int, error) {
	if weight == nil {
		return domain.DefaultRegistryWeight, nil
	}
	if *weight < domain.DefaultRegistryWeight || *weight > domain.MaxRegistryWeight {
		return 0, fmt.Errorf(
			"weight must be between %d and %d: %w",
			domain.DefaultRegistryWeight, domain.MaxRegistryWeight, commonerrors.ErrValidation,
		)
	}
	return *weight, nil
}

func (r *LBConfigRequest) ToDomain() (*domain.LBConfig, error) {
	if r == nil {
		return nil, nil
	}
	members := make([]domain.LBPoolMember, 0, len(r.Members))
	for i, member := range r.Members {
		registryID, err := ids.Parse[ids.RegistryKind](member.RegistryID)
		if err != nil {
			return nil, fmt.Errorf("lb_config.members[%d]: invalid registry_id %q: %w", i, member.RegistryID, commonerrors.ErrValidation)
		}
		members = append(members, domain.LBPoolMember{
			RegistryID: registryID,
			Models:     member.Models,
			Model:      member.Model,
			Weight:     member.Weight,
		})
	}
	smartRouting, err := r.SmartRouting.ToDomain()
	if err != nil {
		return nil, err
	}
	config := &domain.LBConfig{
		Enabled:         r.Enabled,
		Algorithm:       r.Algorithm,
		PoolAlias:       r.PoolAlias,
		Members:         members,
		EmbeddingConfig: r.EmbeddingConfig.ToDomain(),
		SmartRouting:    smartRouting,
		Latency:         r.Latency.ToDomain(),
	}
	if config.Enabled && config.Algorithm == "" {
		config.Algorithm = algorithm.RoundRobin
	}
	if smartRouting != nil || r.Algorithm == algorithm.SmartRouting {
		policies := make(domain.ModelPolicies, len(members))
		known := make(map[ids.RegistryID]struct{}, len(members))
		for _, member := range members {
			known[member.RegistryID] = struct{}{}
			policy := policies[member.RegistryID]
			policy.Allowed = append(policy.Allowed, member.Models...)
			if model := member.RouteModel(); model != "" {
				policy.Allowed = append(policy.Allowed, model)
			}
			policies[member.RegistryID] = policy
		}
		validation := *config
		if smartRouting != nil {
			shape := *smartRouting
			shape.LegacyThresholds = true
			validation.SmartRouting = &shape
		}
		validation.Enabled = true
		if err := validation.ValidateTierRegistries(known); err != nil {
			return nil, fmt.Errorf("lb_config: %w: %w", commonerrors.ErrValidation, err)
		}
		if err := validation.Validate(policies); err != nil {
			return nil, fmt.Errorf("lb_config: %w: %w", commonerrors.ErrValidation, err)
		}
	}
	return config, nil
}

func parseModelPolicies(raw []ModelPolicyRequest) (domain.ModelPolicies, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(domain.ModelPolicies, len(raw))
	for i, mp := range raw {
		id, err := ids.Parse[ids.RegistryKind](mp.RegistryID)
		if err != nil {
			return nil, fmt.Errorf("model_policies[%d]: invalid registry_id %q: %w", i, mp.RegistryID, commonerrors.ErrValidation)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("model_policies[%d]: duplicate registry_id %q: %w", i, mp.RegistryID, commonerrors.ErrValidation)
		}
		out[id] = domain.ModelPolicy{Allowed: mp.Allowed, Default: mp.Default}
	}
	return out, nil
}

func parseUUIDList[K ids.Kind](raw []string, field string) ([]ids.ID[K], error) {
	out := make([]ids.ID[K], 0, len(raw))
	for i, s := range raw {
		id, err := ids.Parse[K](s)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: invalid uuid %q: %w", field, i, s, commonerrors.ErrValidation)
		}
		out = append(out, id)
	}
	return out, nil
}
