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

package readmodel

import (
	"sort"
	"strings"
	"time"

	authdomain "github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	catalogdomain "github.com/NeuralTrust/TrustGate/pkg/domain/catalog"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	gatewaydomain "github.com/NeuralTrust/TrustGate/pkg/domain/gateway"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	keygroupdomain "github.com/NeuralTrust/TrustGate/pkg/domain/keygroup"
	oauthclientdomain "github.com/NeuralTrust/TrustGate/pkg/domain/oauthclient"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	ratelimitdomain "github.com/NeuralTrust/TrustGate/pkg/domain/ratelimit"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	storeaccessdomain "github.com/NeuralTrust/TrustGate/pkg/domain/storeaccess"
)

type CatalogModel struct {
	ProviderCode string
	Model        catalogdomain.Model
}

// VerificationKey is one public key data planes use to verify RS256 playground
// tokens minted by the control plane. Verification material only: distributing
// it grants the ability to check signatures, never to produce them.
type VerificationKey struct {
	KID string
	PEM string
}

type Data struct {
	Version             string
	Gateways            []gatewaydomain.Gateway
	Consumers           []consumerdomain.Consumer
	Registries          []registrydomain.Registry
	Policies            []policydomain.Policy
	Auths               []authdomain.Auth
	Providers           []catalogdomain.Provider
	CatalogModels       []CatalogModel
	StoreGrants         []storeaccessdomain.Grant
	StorePolicies       []storeaccessdomain.Policy
	StoreEveryone       []storeaccessdomain.Everyone
	StoreAgentAccess    []storeaccessdomain.AgentAccess
	PlaygroundTokenKeys []VerificationKey
	// TenantCaps are the plan caps of the tenants the gateways above belong to.
	// A scoped snapshot carries only its own tenant.
	TenantCaps []ratelimitdomain.TenantCaps
	// SessionRevocations are default-IdP revocations for the gateways above,
	// still inside the marker lifetime. A snapshot from before the field, or
	// one with none, is not a revocation. A data plane that does not know the
	// field skips it.
	SessionRevocations []SessionRevocation
	// UsageEnforcement tells the data plane to block exhausted tenants and to
	// wait for the list of them before it reports ready.
	UsageEnforcement bool
	// KeyGroupBudgets are the budgets of the directory groups whose keys the
	// gateways above serve. A snapshot from before the field carries none, and
	// a data plane that does not know it holds no group to a budget.
	KeyGroupBudgets []keygroupdomain.Budget
	// OAuthClients are the confidential OAuth clients an admin registered for
	// the gateways above. The token endpoint of a DB-less plane reads them; a
	// snapshot from before the field carries none.
	OAuthClients []oauthclientdomain.Client
}

// SessionRevocation is one default-IdP subject revoked at RevokedAt.
type SessionRevocation struct {
	GatewayID string
	Org       string
	Subject   string
	RevokedAt time.Time
}

type Snapshot struct {
	data Data

	gatewaysByID     map[ids.GatewayID]*gatewaydomain.Gateway
	gatewaysBySlug   map[string]*gatewaydomain.Gateway
	gatewaysByDomain map[string]*gatewaydomain.Gateway

	consumersByID       map[ids.ConsumerID]*consumerdomain.Consumer
	consumersByGateway  map[ids.GatewayID][]*consumerdomain.Consumer
	consumersActiveSlug map[string]*consumerdomain.Consumer
	consumersByAuth     map[ids.AuthID][]*consumerdomain.Consumer

	registriesByID      map[ids.RegistryID]*registrydomain.Registry
	registriesByGateway map[ids.GatewayID]map[ids.RegistryID]*registrydomain.Registry
	registriesOrdered   map[ids.GatewayID][]*registrydomain.Registry
	registriesByCode    map[ids.GatewayID]map[string][]*registrydomain.Registry

	policiesByID      map[ids.PolicyID]*policydomain.Policy
	policiesByGateway map[ids.GatewayID]map[ids.PolicyID]*policydomain.Policy
	policiesOrdered   map[ids.GatewayID][]*policydomain.Policy

	authsByID           map[ids.AuthID]*authdomain.Auth
	authsByGateway      map[ids.GatewayID]map[ids.AuthID]*authdomain.Auth
	authsByAPIKeyHash   map[string]*authdomain.Auth
	authsByOwner        map[authOwnerKey]*authdomain.Auth
	authsOfOwner        map[authOwnerKey][]*authdomain.Auth
	authsEnabledByAge   []*authdomain.Auth
	authsEnabledGateway map[ids.GatewayID][]*authdomain.Auth

	providersOrdered      []*catalogdomain.Provider
	catalogByProviderSlug map[string]*catalogdomain.Model
	catalogByProviderCode map[string][]*catalogdomain.Model
	catalogAll            []*catalogdomain.Model

	storeGrantsByGateway   map[ids.GatewayID][]*storeaccessdomain.Grant
	storePoliciesByGateway map[ids.GatewayID][]*storeaccessdomain.Policy
	storeEveryoneByGateway map[ids.GatewayID]*storeaccessdomain.Everyone
	agentAccessByGateway   map[ids.GatewayID][]*storeaccessdomain.AgentAccess

	tenantCaps       map[string]*ratelimitdomain.TenantCaps
	sessionRevokedAt map[sessionRevocationKey]time.Time

	keyGroupBudgetsByGateway map[ids.GatewayID][]*keygroupdomain.Budget

	oauthClientsByID map[string]*oauthclientdomain.Client
}

type sessionRevocationKey struct {
	gatewayID string
	org       string
	subject   string
}

func Build(data Data) *Snapshot {
	s := &Snapshot{
		data:                   data,
		gatewaysByID:           make(map[ids.GatewayID]*gatewaydomain.Gateway, len(data.Gateways)),
		gatewaysBySlug:         make(map[string]*gatewaydomain.Gateway, len(data.Gateways)),
		gatewaysByDomain:       make(map[string]*gatewaydomain.Gateway),
		consumersByID:          make(map[ids.ConsumerID]*consumerdomain.Consumer, len(data.Consumers)),
		consumersByGateway:     make(map[ids.GatewayID][]*consumerdomain.Consumer),
		consumersActiveSlug:    make(map[string]*consumerdomain.Consumer),
		consumersByAuth:        make(map[ids.AuthID][]*consumerdomain.Consumer),
		registriesByID:         make(map[ids.RegistryID]*registrydomain.Registry, len(data.Registries)),
		registriesByGateway:    make(map[ids.GatewayID]map[ids.RegistryID]*registrydomain.Registry),
		registriesOrdered:      make(map[ids.GatewayID][]*registrydomain.Registry),
		registriesByCode:       make(map[ids.GatewayID]map[string][]*registrydomain.Registry),
		policiesByID:           make(map[ids.PolicyID]*policydomain.Policy, len(data.Policies)),
		policiesByGateway:      make(map[ids.GatewayID]map[ids.PolicyID]*policydomain.Policy),
		policiesOrdered:        make(map[ids.GatewayID][]*policydomain.Policy),
		authsByID:              make(map[ids.AuthID]*authdomain.Auth, len(data.Auths)),
		authsByGateway:         make(map[ids.GatewayID]map[ids.AuthID]*authdomain.Auth),
		authsByAPIKeyHash:      make(map[string]*authdomain.Auth),
		authsByOwner:           make(map[authOwnerKey]*authdomain.Auth),
		authsOfOwner:           make(map[authOwnerKey][]*authdomain.Auth),
		authsEnabledGateway:    make(map[ids.GatewayID][]*authdomain.Auth),
		catalogByProviderSlug:  make(map[string]*catalogdomain.Model, len(data.CatalogModels)),
		catalogByProviderCode:  make(map[string][]*catalogdomain.Model),
		catalogAll:             make([]*catalogdomain.Model, 0, len(data.CatalogModels)),
		storeGrantsByGateway:   make(map[ids.GatewayID][]*storeaccessdomain.Grant),
		storePoliciesByGateway: make(map[ids.GatewayID][]*storeaccessdomain.Policy),
		storeEveryoneByGateway: make(map[ids.GatewayID]*storeaccessdomain.Everyone),
		agentAccessByGateway:   make(map[ids.GatewayID][]*storeaccessdomain.AgentAccess),
		tenantCaps:             make(map[string]*ratelimitdomain.TenantCaps, len(data.TenantCaps)),
		sessionRevokedAt:       make(map[sessionRevocationKey]time.Time, len(data.SessionRevocations)),

		keyGroupBudgetsByGateway: make(map[ids.GatewayID][]*keygroupdomain.Budget),
		oauthClientsByID:         make(map[string]*oauthclientdomain.Client, len(data.OAuthClients)),
	}
	for i := range s.data.TenantCaps {
		c := &s.data.TenantCaps[i]
		s.tenantCaps[c.TenantID] = c
	}
	for i := range s.data.SessionRevocations {
		rev := s.data.SessionRevocations[i]
		if rev.GatewayID == "" || rev.Org == "" || rev.Subject == "" || rev.RevokedAt.IsZero() {
			continue
		}
		s.sessionRevokedAt[sessionRevocationKey{gatewayID: rev.GatewayID, org: rev.Org, subject: rev.Subject}] = rev.RevokedAt
	}

	s.buildGateways()
	s.buildConsumers()
	s.buildRegistries()
	s.buildPolicies()
	s.buildAuths()
	s.buildCatalog()
	s.buildStoreGrants()
	s.buildKeyGroupBudgets()
	s.buildOAuthClients()

	return s
}

func (s *Snapshot) buildOAuthClients() {
	for i := range s.data.OAuthClients {
		c := &s.data.OAuthClients[i]
		s.oauthClientsByID[c.ClientID] = c
	}
}

// OAuthClient returns the confidential OAuth client registered under
// clientID, or nil. The client is the snapshot's own: read it, never modify
// it.
func (s *Snapshot) OAuthClient(clientID string) *oauthclientdomain.Client {
	return s.oauthClientsByID[clientID]
}

func (s *Snapshot) buildKeyGroupBudgets() {
	for i := range s.data.KeyGroupBudgets {
		b := &s.data.KeyGroupBudgets[i]
		s.keyGroupBudgetsByGateway[b.GatewayID] = append(s.keyGroupBudgetsByGateway[b.GatewayID], b)
	}
}

// KeyGroupBudgetsByGateway returns the group budgets of gatewayID. The
// budgets are the snapshot's own: read them, never modify them.
func (s *Snapshot) KeyGroupBudgetsByGateway(gatewayID ids.GatewayID) []*keygroupdomain.Budget {
	return s.keyGroupBudgetsByGateway[gatewayID]
}

func (s *Snapshot) buildStoreGrants() {
	for i := range s.data.StoreGrants {
		g := &s.data.StoreGrants[i]
		s.storeGrantsByGateway[g.GatewayID] = append(s.storeGrantsByGateway[g.GatewayID], g)
	}
	for i := range s.data.StorePolicies {
		p := &s.data.StorePolicies[i]
		s.storePoliciesByGateway[p.GatewayID] = append(s.storePoliciesByGateway[p.GatewayID], p)
	}
	for i := range s.data.StoreEveryone {
		e := &s.data.StoreEveryone[i]
		s.storeEveryoneByGateway[e.GatewayID] = e
	}
	for i := range s.data.StoreAgentAccess {
		a := &s.data.StoreAgentAccess[i]
		s.agentAccessByGateway[a.GatewayID] = append(s.agentAccessByGateway[a.GatewayID], a)
	}
}

// StoreAgentAccessByGateway returns a gateway's agent access rows. The slice
// is shared and must not be modified.
func (s *Snapshot) StoreAgentAccessByGateway(gatewayID ids.GatewayID) []*storeaccessdomain.AgentAccess {
	return s.agentAccessByGateway[gatewayID]
}

// StoreEveryoneByGateway returns a gateway's Everyone Store access, or nil.
func (s *Snapshot) StoreEveryoneByGateway(gatewayID ids.GatewayID) *storeaccessdomain.Everyone {
	return s.storeEveryoneByGateway[gatewayID]
}

// StorePoliciesByGateway returns a gateway's per-principal Store access
// policies in snapshot order (nil when it has none).
func (s *Snapshot) StorePoliciesByGateway(gatewayID ids.GatewayID) []*storeaccessdomain.Policy {
	return s.storePoliciesByGateway[gatewayID]
}

// SessionRevokedAt is the revocation instant for this default-IdP subject, or
// false when this snapshot has no marker. A missing marker is not a revocation.
func (s *Snapshot) SessionRevokedAt(gatewayID, org, subject string) (time.Time, bool) {
	if s == nil {
		return time.Time{}, false
	}
	at, ok := s.sessionRevokedAt[sessionRevocationKey{gatewayID: gatewayID, org: org, subject: subject}]
	return at, ok
}

// StoreGrantsByGateway returns a gateway's MCP Store access grants in snapshot
// order (nil when it has none).
func (s *Snapshot) StoreGrantsByGateway(gatewayID ids.GatewayID) []*storeaccessdomain.Grant {
	return s.storeGrantsByGateway[gatewayID]
}

func (s *Snapshot) buildGateways() {
	for i := range s.data.Gateways {
		g := &s.data.Gateways[i]
		s.gatewaysByID[g.ID] = g
		if slug := gatewaydomain.NormalizeSlug(g.Slug); slug != "" {
			s.gatewaysBySlug[slug] = g
		}
		if g.Domain != "" {
			s.gatewaysByDomain[g.Domain] = g
		}
	}
}

func (s *Snapshot) buildConsumers() {
	ordered := make([]*consumerdomain.Consumer, len(s.data.Consumers))
	for i := range s.data.Consumers {
		ordered[i] = &s.data.Consumers[i]
	}
	sort.SliceStable(ordered, func(a, b int) bool {
		return recencyDescIDAsc(ordered[a].CreatedAt, ordered[a].ID.String(), ordered[b].CreatedAt, ordered[b].ID.String())
	})
	for _, c := range ordered {
		s.consumersByID[c.ID] = c
		s.consumersByGateway[c.GatewayID] = append(s.consumersByGateway[c.GatewayID], c)
		if c.Active {
			s.consumersActiveSlug[strings.TrimSpace(c.Slug)] = c
		}
		for _, authID := range c.AuthIDs {
			s.consumersByAuth[authID] = append(s.consumersByAuth[authID], c)
		}
	}
}

func (s *Snapshot) buildRegistries() {
	for i := range s.data.Registries {
		r := &s.data.Registries[i]
		s.registriesByID[r.ID] = r
		byID, ok := s.registriesByGateway[r.GatewayID]
		if !ok {
			byID = make(map[ids.RegistryID]*registrydomain.Registry)
			s.registriesByGateway[r.GatewayID] = byID
		}
		byID[r.ID] = r
		s.registriesOrdered[r.GatewayID] = append(s.registriesOrdered[r.GatewayID], r)
		if r.MCPTarget != nil {
			code := strings.TrimSpace(r.MCPTarget.Code)
			if code == "" {
				continue
			}
			byCode, ok := s.registriesByCode[r.GatewayID]
			if !ok {
				byCode = make(map[string][]*registrydomain.Registry)
				s.registriesByCode[r.GatewayID] = byCode
			}
			byCode[code] = append(byCode[code], r)
		}
	}
}

func (s *Snapshot) buildPolicies() {
	ordered := make([]*policydomain.Policy, len(s.data.Policies))
	for i := range s.data.Policies {
		ordered[i] = &s.data.Policies[i]
	}
	sort.SliceStable(ordered, func(a, b int) bool {
		x, y := ordered[a], ordered[b]
		if x.Priority != y.Priority {
			return x.Priority < y.Priority
		}
		if !x.CreatedAt.Equal(y.CreatedAt) {
			return x.CreatedAt.Before(y.CreatedAt)
		}
		return x.ID.String() < y.ID.String()
	})
	for _, p := range ordered {
		s.policiesByID[p.ID] = p
		byID, ok := s.policiesByGateway[p.GatewayID]
		if !ok {
			byID = make(map[ids.PolicyID]*policydomain.Policy)
			s.policiesByGateway[p.GatewayID] = byID
		}
		byID[p.ID] = p
		s.policiesOrdered[p.GatewayID] = append(s.policiesOrdered[p.GatewayID], p)
	}
}

func (s *Snapshot) buildAuths() {
	for i := range s.data.Auths {
		a := &s.data.Auths[i]
		s.authsByID[a.ID] = a
		byID, ok := s.authsByGateway[a.GatewayID]
		if !ok {
			byID = make(map[ids.AuthID]*authdomain.Auth)
			s.authsByGateway[a.GatewayID] = byID
		}
		byID[a.ID] = a
		if a.Type == authdomain.TypeAPIKey && a.Enabled && a.KeyHash != "" {
			s.authsByAPIKeyHash[a.KeyHash] = a
		}
		if a.IsOwned() {
			s.authsByOwner[authOwnerKey{gatewayID: a.GatewayID, ownerID: a.OwnerID, groupID: a.GroupID}] = a
			owner := authOwnerKey{gatewayID: a.GatewayID, ownerID: a.OwnerID}
			s.authsOfOwner[owner] = append(s.authsOfOwner[owner], a)
		}
	}
	for _, keys := range s.authsOfOwner {
		sort.SliceStable(keys, func(a, b int) bool {
			return recencyDescIDAsc(keys[a].CreatedAt, keys[a].ID.String(), keys[b].CreatedAt, keys[b].ID.String())
		})
	}

	enabled := make([]*authdomain.Auth, 0, len(s.data.Auths))
	for i := range s.data.Auths {
		if s.data.Auths[i].Enabled {
			enabled = append(enabled, &s.data.Auths[i])
		}
	}

	byAge := append([]*authdomain.Auth(nil), enabled...)
	sort.SliceStable(byAge, func(a, b int) bool {
		return recencyAscIDAsc(byAge[a].CreatedAt, byAge[a].ID.String(), byAge[b].CreatedAt, byAge[b].ID.String())
	})
	s.authsEnabledByAge = byAge

	byGateway := append([]*authdomain.Auth(nil), enabled...)
	sort.SliceStable(byGateway, func(a, b int) bool {
		return recencyDescIDAsc(byGateway[a].CreatedAt, byGateway[a].ID.String(), byGateway[b].CreatedAt, byGateway[b].ID.String())
	})
	for _, a := range byGateway {
		s.authsEnabledGateway[a.GatewayID] = append(s.authsEnabledGateway[a.GatewayID], a)
	}
}

func (s *Snapshot) buildCatalog() {
	providers := make([]*catalogdomain.Provider, len(s.data.Providers))
	for i := range s.data.Providers {
		providers[i] = &s.data.Providers[i]
	}
	sort.SliceStable(providers, func(a, b int) bool { return providers[a].Code < providers[b].Code })
	s.providersOrdered = providers

	entries := make([]*CatalogModel, len(s.data.CatalogModels))
	for i := range s.data.CatalogModels {
		entries[i] = &s.data.CatalogModels[i]
	}
	sort.SliceStable(entries, func(a, b int) bool {
		if entries[a].ProviderCode != entries[b].ProviderCode {
			return entries[a].ProviderCode < entries[b].ProviderCode
		}
		return entries[a].Model.Slug < entries[b].Model.Slug
	})
	for _, e := range entries {
		model := &e.Model
		s.catalogByProviderSlug[catalogKey(e.ProviderCode, model.Slug)] = model
		s.catalogByProviderCode[e.ProviderCode] = append(s.catalogByProviderCode[e.ProviderCode], model)
		s.catalogAll = append(s.catalogAll, model)
	}
}

func catalogKey(providerCode, slug string) string {
	return providerCode + "\x00" + slug
}

func recencyDescIDAsc(at time.Time, id string, bt time.Time, bid string) bool {
	if !at.Equal(bt) {
		return at.After(bt)
	}
	return id < bid
}

func recencyAscIDAsc(at time.Time, id string, bt time.Time, bid string) bool {
	if !at.Equal(bt) {
		return at.Before(bt)
	}
	return id < bid
}

func (s *Snapshot) Version() string { return s.data.Version }

// PlaygroundTokenKeys returns the verification keys for RS256 playground
// tokens carried by this snapshot.
func (s *Snapshot) PlaygroundTokenKeys() []VerificationKey { return s.data.PlaygroundTokenKeys }

func (s *Snapshot) Data() Data { return s.data }

// UsageEnforcement reports whether the control plane enforces usage states.
func (s *Snapshot) UsageEnforcement() bool { return s.data.UsageEnforcement }

// TenantCapsByTenantID returns the plan caps stored for the tenant. The second
// result is false when the snapshot has none, which is every tenant in a
// snapshot compiled before caps were stored per tenant.
func (s *Snapshot) TenantCapsByTenantID(tenantID string) (*ratelimitdomain.TenantCaps, bool) {
	c, ok := s.tenantCaps[tenantID]
	return c, ok
}

func (s *Snapshot) GatewayByID(id ids.GatewayID) (*gatewaydomain.Gateway, bool) {
	g, ok := s.gatewaysByID[id]
	return g, ok
}

func (s *Snapshot) GatewayBySlug(slug string) (*gatewaydomain.Gateway, bool) {
	g, ok := s.gatewaysBySlug[gatewaydomain.NormalizeSlug(slug)]
	return g, ok
}

func (s *Snapshot) GatewayByDomain(host string) (*gatewaydomain.Gateway, bool) {
	if host == "" {
		return nil, false
	}
	g, ok := s.gatewaysByDomain[host]
	return g, ok
}

func (s *Snapshot) ConsumerByID(id ids.ConsumerID) (*consumerdomain.Consumer, bool) {
	c, ok := s.consumersByID[id]
	return c, ok
}

func (s *Snapshot) ConsumersByGateway(gatewayID ids.GatewayID) []*consumerdomain.Consumer {
	return s.consumersByGateway[gatewayID]
}

func (s *Snapshot) ConsumerActiveBySlug(slug string) (*consumerdomain.Consumer, bool) {
	c, ok := s.consumersActiveSlug[strings.TrimSpace(slug)]
	return c, ok
}

func (s *Snapshot) ConsumersByAuthID(authID ids.AuthID) []*consumerdomain.Consumer {
	return s.consumersByAuth[authID]
}

func (s *Snapshot) RegistryByID(id ids.RegistryID) (*registrydomain.Registry, bool) {
	r, ok := s.registriesByID[id]
	return r, ok
}

func (s *Snapshot) RegistriesByIDs(gatewayID ids.GatewayID, registryIDs []ids.RegistryID) []*registrydomain.Registry {
	byID := s.registriesByGateway[gatewayID]
	if byID == nil {
		return nil
	}
	out := make([]*registrydomain.Registry, 0, len(registryIDs))
	seen := make(map[ids.RegistryID]struct{}, len(registryIDs))
	for _, id := range registryIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if r, ok := byID[id]; ok {
			out = append(out, r)
		}
	}
	return out
}

// RegistriesByGateway returns every registry attached to a gateway, in snapshot
// order (the compiled read side for the Store installer/scoper's List). The
// returned pointers alias the snapshot; callers that mutate must clone first.
func (s *Snapshot) RegistriesByGateway(gatewayID ids.GatewayID) []*registrydomain.Registry {
	return s.registriesOrdered[gatewayID]
}

// RegistriesByCatalogCode returns a gateway's registries for one MCP catalog code.
func (s *Snapshot) RegistriesByCatalogCode(gatewayID ids.GatewayID, code string) []*registrydomain.Registry {
	return s.registriesByCode[gatewayID][code]
}

func (s *Snapshot) PolicyByID(id ids.PolicyID) (*policydomain.Policy, bool) {
	p, ok := s.policiesByID[id]
	return p, ok
}

func (s *Snapshot) PoliciesByIDs(gatewayID ids.GatewayID, policyIDs []ids.PolicyID) []*policydomain.Policy {
	byID := s.policiesByGateway[gatewayID]
	if byID == nil {
		return nil
	}
	out := make([]*policydomain.Policy, 0, len(policyIDs))
	seen := make(map[ids.PolicyID]struct{}, len(policyIDs))
	for _, id := range policyIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if p, ok := byID[id]; ok {
			out = append(out, p)
		}
	}
	return out
}

func (s *Snapshot) PoliciesByGateway(gatewayID ids.GatewayID) []*policydomain.Policy {
	return s.policiesOrdered[gatewayID]
}

func (s *Snapshot) AuthByID(id ids.AuthID) (*authdomain.Auth, bool) {
	a, ok := s.authsByID[id]
	return a, ok
}

func (s *Snapshot) AuthsByIDs(gatewayID ids.GatewayID, authIDs []ids.AuthID) []*authdomain.Auth {
	byID := s.authsByGateway[gatewayID]
	if byID == nil {
		return nil
	}
	out := make([]*authdomain.Auth, 0, len(authIDs))
	seen := make(map[ids.AuthID]struct{}, len(authIDs))
	for _, id := range authIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if a, ok := byID[id]; ok {
			out = append(out, a)
		}
	}
	return out
}

func (s *Snapshot) AuthByAPIKeyHash(keyHash string) (*authdomain.Auth, bool) {
	a, ok := s.authsByAPIKeyHash[keyHash]
	return a, ok
}

// authOwnerKey names one key of an owner: the one held for groupID, their
// personal key when groupID is empty. Without a group it also names the owner,
// for the list of all their keys.
type authOwnerKey struct {
	gatewayID ids.GatewayID
	ownerID   string
	groupID   string
}

// AuthByOwnerAndGroup returns the key ownerID holds on gatewayID for groupID,
// their personal key when groupID is empty.
func (s *Snapshot) AuthByOwnerAndGroup(gatewayID ids.GatewayID, ownerID, groupID string) (*authdomain.Auth, bool) {
	if ownerID == "" {
		return nil, false
	}
	a, ok := s.authsByOwner[authOwnerKey{gatewayID: gatewayID, ownerID: ownerID, groupID: groupID}]
	return a, ok
}

// AuthsByOwner returns every key ownerID holds on gatewayID, newest first.
func (s *Snapshot) AuthsByOwner(gatewayID ids.GatewayID, ownerID string) []*authdomain.Auth {
	if ownerID == "" {
		return nil
	}
	return s.authsOfOwner[authOwnerKey{gatewayID: gatewayID, ownerID: ownerID}]
}

func (s *Snapshot) AuthsEnabledByTypes(types []authdomain.Type) []*authdomain.Auth {
	if len(types) == 0 {
		return nil
	}
	want := make(map[authdomain.Type]struct{}, len(types))
	for _, t := range types {
		want[t] = struct{}{}
	}
	out := make([]*authdomain.Auth, 0)
	for _, a := range s.authsEnabledByAge {
		if _, ok := want[a.Type]; ok {
			out = append(out, a)
		}
	}
	return out
}

// AuthsEnabledByGatewayAndType returns the enabled application credentials of
// authType on gatewayID, newest first. Personal keys are left out.
func (s *Snapshot) AuthsEnabledByGatewayAndType(gatewayID ids.GatewayID, authType authdomain.Type) []*authdomain.Auth {
	out := make([]*authdomain.Auth, 0)
	want := authdomain.NormalizeType(authType)
	for _, a := range s.authsEnabledGateway[gatewayID] {
		if !a.IsOwned() && authdomain.NormalizeType(a.Type) == want {
			out = append(out, a)
		}
	}
	return out
}

func (s *Snapshot) Providers() []*catalogdomain.Provider {
	return s.providersOrdered
}

func (s *Snapshot) CatalogModelByProviderSlug(providerCode, slug string) (*catalogdomain.Model, bool) {
	m, ok := s.catalogByProviderSlug[catalogKey(providerCode, slug)]
	return m, ok
}

func (s *Snapshot) CatalogModelsByProviderCode(providerCode string) []*catalogdomain.Model {
	if providerCode == "" {
		return s.catalogAll
	}
	return s.catalogByProviderCode[providerCode]
}
