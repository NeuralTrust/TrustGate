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

package secretref

import (
	"slices"

	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/secretref"
)

// slot is the value at one declared location of a registry.
type slot struct {
	path  []string
	value string
	hosts []string
}

const headersKey = "headers"

var (
	llmHeadersPrefix = []string{"llm_target", "provider_options", headersKey}
	mcpHeadersPrefix = []string{"mcp_target", headersKey}
	a2aHeadersPrefix = []string{"a2a_target", headersKey}
)

func llmAuth(r *registry.Registry) *registry.TargetAuth {
	if r.LLMTarget == nil {
		return nil
	}
	return r.LLMTarget.Auth
}

func llmAPIKey(r *registry.Registry) *registry.APIKeyAuth {
	if a := llmAuth(r); a != nil {
		return a.APIKey
	}
	return nil
}

func llmAWS(r *registry.Registry) *registry.AWSAuth {
	if a := llmAuth(r); a != nil {
		return a.AWS
	}
	return nil
}

func llmAzure(r *registry.Registry) *registry.AzureAuth {
	if a := llmAuth(r); a != nil {
		return a.Azure
	}
	return nil
}

func llmOAuth(r *registry.Registry) *registry.TargetOAuthConfig {
	if a := llmAuth(r); a != nil {
		return a.OAuth
	}
	return nil
}

func mcpAuth(r *registry.Registry) *registry.MCPAuth {
	if r.MCPTarget == nil {
		return nil
	}
	return r.MCPTarget.Auth
}

func a2aAuth(r *registry.Registry) *registry.MCPAuth {
	if r.A2ATarget == nil {
		return nil
	}
	return r.A2ATarget.Auth
}

func a2aCloud(r *registry.Registry) *registry.A2ACloudAuth {
	if r.A2ATarget == nil {
		return nil
	}
	return r.A2ATarget.CloudAuth
}

func fieldOf[P any](p *P, at func(*P) *string) *string {
	if p == nil {
		return nil
	}
	return at(p)
}

var (
	llmFields = []credentialField[*registry.Registry]{
		{path: []string{"llm_target", "auth", "api_key", "api_key"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAPIKey(r), func(k *registry.APIKeyAuth) *string { return &k.APIKey })
		}},
		{path: []string{"llm_target", "auth", "api_key", "header_value"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAPIKey(r), func(k *registry.APIKeyAuth) *string { return &k.HeaderValue })
		}},
		{path: []string{"llm_target", "auth", "api_key", "param_value"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAPIKey(r), func(k *registry.APIKeyAuth) *string { return &k.ParamValue })
		}},
		{path: []string{"llm_target", "auth", "aws", "access_key_id"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAWS(r), func(w *registry.AWSAuth) *string { return &w.AccessKeyID })
		}},
		{path: []string{"llm_target", "auth", "aws", "secret_access_key"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAWS(r), func(w *registry.AWSAuth) *string { return &w.SecretAccessKey })
		}},
		{path: []string{"llm_target", "auth", "aws", "session_token"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAWS(r), func(w *registry.AWSAuth) *string { return &w.SessionToken })
		}},
		{path: []string{"llm_target", "auth", "azure", "api_key"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAzure(r), func(z *registry.AzureAuth) *string { return &z.APIKey })
		}},
		{path: []string{"llm_target", "auth", "azure", "client_secret"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmAzure(r), func(z *registry.AzureAuth) *string { return &z.ClientSecret })
		}},
		{path: []string{"llm_target", "auth", "oauth", "client_secret"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmOAuth(r), func(o *registry.TargetOAuthConfig) *string { return &o.ClientSecret })
		}},
		{path: []string{"llm_target", "auth", "oauth", "refresh_token"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmOAuth(r), func(o *registry.TargetOAuthConfig) *string { return &o.RefreshToken })
		}},
		{path: []string{"llm_target", "auth", "oauth", "password"}, at: func(r *registry.Registry) *string {
			return fieldOf(llmOAuth(r), func(o *registry.TargetOAuthConfig) *string { return &o.Password })
		}},
		{path: []string{"llm_target", "auth", "gcp_service_account"}, at: func(r *registry.Registry) *string {
			if a := llmAuth(r); a != nil {
				return a.GCPServiceAccount
			}
			return nil
		}},
	}
	mcpFields = []credentialField[*registry.Registry]{
		{path: []string{"mcp_target", "auth", "value"}, at: func(r *registry.Registry) *string {
			return fieldOf(mcpAuth(r), func(a *registry.MCPAuth) *string { return &a.Value })
		}},
		{path: []string{"mcp_target", "auth", "client_secret"}, at: func(r *registry.Registry) *string {
			return fieldOf(mcpAuth(r), func(a *registry.MCPAuth) *string { return &a.ClientSecret })
		}},
	}
	a2aFields = []credentialField[*registry.Registry]{
		{path: []string{"a2a_target", "auth", "value"}, at: func(r *registry.Registry) *string {
			return fieldOf(a2aAuth(r), func(a *registry.MCPAuth) *string { return &a.Value })
		}},
		{path: []string{"a2a_target", "auth", "client_secret"}, at: func(r *registry.Registry) *string {
			return fieldOf(a2aAuth(r), func(a *registry.MCPAuth) *string { return &a.ClientSecret })
		}},
	}
	a2aCloudFields = []credentialField[*registry.Registry]{
		{path: []string{"a2a_target", "cloud_auth", "aws", "access_key_id"}, at: func(r *registry.Registry) *string {
			if c := a2aCloud(r); c != nil && c.AWS != nil {
				return &c.AWS.AccessKeyID
			}
			return nil
		}},
		{path: []string{"a2a_target", "cloud_auth", "aws", "secret_access_key"}, at: func(r *registry.Registry) *string {
			if c := a2aCloud(r); c != nil && c.AWS != nil {
				return &c.AWS.SecretAccessKey
			}
			return nil
		}},
		{path: []string{"a2a_target", "cloud_auth", "aws", "session_token"}, at: func(r *registry.Registry) *string {
			if c := a2aCloud(r); c != nil && c.AWS != nil {
				return &c.AWS.SessionToken
			}
			return nil
		}},
		{path: []string{"a2a_target", "cloud_auth", "azure", "client_secret"}, at: func(r *registry.Registry) *string {
			if c := a2aCloud(r); c != nil && c.Azure != nil {
				return &c.Azure.ClientSecret
			}
			return nil
		}},
		{path: []string{"a2a_target", "cloud_auth", "gcp", "service_account_json"}, at: func(r *registry.Registry) *string {
			if c := a2aCloud(r); c != nil && c.GCP != nil {
				return &c.GCP.ServiceAccountJSON
			}
			return nil
		}},
	}
)

// eachRegistrySlot calls visit for every credential location of r that is
// set. A fixed field has its full path in prefix and an empty key; a header
// has its map's path in prefix and its name in key. The prefixes are shared:
// visit must not modify or keep them.
func eachRegistrySlot(r *registry.Registry, visit func(prefix []string, key, value string)) {
	fields := func(list []credentialField[*registry.Registry]) {
		for i := range list {
			if v := list[i].at(r); v != nil {
				visit(list[i].path, "", *v)
			}
		}
	}
	fields(llmFields)
	if t := r.LLMTarget; t != nil {
		switch headers := t.ProviderOptions[headersKey].(type) {
		case map[string]any:
			for k, v := range headers {
				if s, ok := v.(string); ok {
					visit(llmHeadersPrefix, k, s)
				}
			}
		case map[string]string:
			for k, v := range headers {
				visit(llmHeadersPrefix, k, v)
			}
		}
	}
	fields(mcpFields)
	if t := r.MCPTarget; t != nil {
		for k, v := range t.Headers {
			visit(mcpHeadersPrefix, k, v)
		}
	}
	fields(a2aFields)
	if t := r.A2ATarget; t != nil {
		for k, v := range t.Headers {
			visit(a2aHeadersPrefix, k, v)
		}
	}
	fields(a2aCloudFields)
}

func slotPath(prefix []string, key string) []string {
	if key == "" {
		return slices.Clone(prefix)
	}
	return append(slices.Clone(prefix), key)
}

// registryHasRef reports whether any declared location of r holds a
// reference-shaped value. It allocates nothing, so a registry without
// references costs a few comparisons.
func registryHasRef(r *registry.Registry) bool {
	if r == nil {
		return false
	}
	found := false
	eachRegistrySlot(r, func(_ []string, _, value string) {
		found = found || domain.IsRef(value)
	})
	return found
}

// registrySlots lists the declared locations of r that hold a
// reference-shaped value.
func registrySlots(r *registry.Registry) []slot {
	var out []slot
	eachRegistrySlot(r, func(prefix []string, key, value string) {
		if domain.IsRef(value) {
			path := slotPath(prefix, key)
			out = append(out, slot{path: path, value: value, hosts: registryHosts(r, path)})
		}
	})
	return out
}

// copyRegistry returns a copy of r whose credential-bearing parts are its
// own, so setting a slot never writes through to r. Everything else,
// unexported and json:"-" fields included, is shared or copied by value.
func copyRegistry(r *registry.Registry) *registry.Registry {
	c := *r
	if r.LLMTarget != nil {
		t := *r.LLMTarget
		if r.LLMTarget.Auth != nil {
			a := *r.LLMTarget.Auth
			if a.APIKey != nil {
				k := *a.APIKey
				a.APIKey = &k
			}
			if a.AWS != nil {
				w := *a.AWS
				a.AWS = &w
			}
			if a.Azure != nil {
				z := *a.Azure
				a.Azure = &z
			}
			if a.OAuth != nil {
				o := *a.OAuth
				a.OAuth = &o
			}
			if a.GCPServiceAccount != nil {
				s := *a.GCPServiceAccount
				a.GCPServiceAccount = &s
			}
			t.Auth = &a
		}
		if r.LLMTarget.ProviderOptions != nil {
			opts := make(map[string]any, len(r.LLMTarget.ProviderOptions))
			for k, v := range r.LLMTarget.ProviderOptions {
				opts[k] = v
			}
			switch headers := opts[headersKey].(type) {
			case map[string]any:
				copied := make(map[string]any, len(headers))
				for k, v := range headers {
					copied[k] = v
				}
				opts[headersKey] = copied
			case map[string]string:
				copied := make(map[string]string, len(headers))
				for k, v := range headers {
					copied[k] = v
				}
				opts[headersKey] = copied
			}
			t.ProviderOptions = opts
		}
		c.LLMTarget = &t
	}
	if r.MCPTarget != nil {
		t := *r.MCPTarget
		if r.MCPTarget.Auth != nil {
			a := *r.MCPTarget.Auth
			t.Auth = &a
		}
		if r.MCPTarget.Headers != nil {
			headers := make(map[string]string, len(r.MCPTarget.Headers))
			for k, v := range r.MCPTarget.Headers {
				headers[k] = v
			}
			t.Headers = headers
		}
		c.MCPTarget = &t
	}
	if r.A2ATarget != nil {
		t := *r.A2ATarget
		if r.A2ATarget.Auth != nil {
			a := *r.A2ATarget.Auth
			t.Auth = &a
		}
		if r.A2ATarget.Headers != nil {
			headers := make(map[string]string, len(r.A2ATarget.Headers))
			for k, v := range r.A2ATarget.Headers {
				headers[k] = v
			}
			t.Headers = headers
		}
		if ca := r.A2ATarget.CloudAuth; ca != nil {
			cc := *ca
			if ca.AWS != nil {
				w := *ca.AWS
				cc.AWS = &w
			}
			if ca.Azure != nil {
				z := *ca.Azure
				cc.Azure = &z
			}
			if ca.GCP != nil {
				g := *ca.GCP
				cc.GCP = &g
			}
			t.CloudAuth = &cc
		}
		c.A2ATarget = &t
	}
	return &c
}

// setSlot writes value at path of c, a copy from copyRegistry. path is one
// that registrySlots returned for the same registry.
func setSlot(c *registry.Registry, path []string, value string) {
	if len(path) == 0 {
		return
	}
	switch {
	case len(path) == len(llmHeadersPrefix)+1 && slices.Equal(path[:len(llmHeadersPrefix)], llmHeadersPrefix):
		switch headers := c.LLMTarget.ProviderOptions[headersKey].(type) {
		case map[string]any:
			headers[path[len(path)-1]] = value
		case map[string]string:
			headers[path[len(path)-1]] = value
		}
		return
	case len(path) == len(mcpHeadersPrefix)+1 && slices.Equal(path[:len(mcpHeadersPrefix)], mcpHeadersPrefix):
		c.MCPTarget.Headers[path[len(path)-1]] = value
		return
	case len(path) == len(a2aHeadersPrefix)+1 && slices.Equal(path[:len(a2aHeadersPrefix)], a2aHeadersPrefix):
		c.A2ATarget.Headers[path[len(path)-1]] = value
		return
	}
	for _, list := range [][]credentialField[*registry.Registry]{llmFields, mcpFields, a2aFields, a2aCloudFields} {
		for i := range list {
			if slices.Equal(list[i].path, path) {
				if v := list[i].at(c); v != nil {
					*v = value
				}
				return
			}
		}
	}
}

// Use is a declared location of an entity and the reference-shaped value it
// holds.
type Use struct {
	Path []string
	Raw  string
	// Hosts are where the entity sends the value; empty when that cannot be
	// told, which a store with allowed destinations refuses.
	Hosts []string
	// SelfAddressed marks a value that names its own host, such as a
	// database DSN: no entity field can redirect it.
	SelfAddressed bool
	// Entity and ID name the entity that holds the value, for the health a
	// plane reports.
	Entity domain.Entity
	ID     string
}

// RegistryReferences lists the declared locations of r that hold a
// reference, and the paths of those that embed one inside a longer value,
// such as "Bearer secret://…", which is refused: only a whole value can be a
// reference.
func RegistryReferences(r *registry.Registry) (uses []Use, embedded []Use) {
	if r == nil {
		return nil, nil
	}
	for _, s := range registrySlots(r) {
		uses = append(uses, Use{Path: s.path, Raw: s.value, Hosts: s.hosts, Entity: domain.EntityRegistry, ID: r.ID.String()})
	}
	for _, s := range registryEmbedded(r) {
		embedded = append(embedded, Use{Path: s.path, Raw: s.value})
	}
	return uses, embedded
}

// registryEmbedded lists declared locations whose value contains the scheme
// without being a reference.
func registryEmbedded(r *registry.Registry) []slot {
	var out []slot
	eachRegistrySlot(r, func(prefix []string, key, value string) {
		if !domain.IsRef(value) && domain.ContainsRef(value) {
			out = append(out, slot{path: slotPath(prefix, key), value: value})
		}
	})
	return out
}

// MapRegistryCredentials returns r with fn applied to every credential it
// holds. Empty values and values that are or embed a reference are left as
// they are. r is never modified: the result is a copy when anything changed,
// and r itself otherwise.
func MapRegistryCredentials(r *registry.Registry, fn CredentialFunc) (*registry.Registry, error) {
	if r == nil {
		return nil, nil
	}
	var out *registry.Registry
	var err error
	eachRegistrySlot(r, func(prefix []string, key, value string) {
		if err != nil || !mappable(value) {
			return
		}
		mapped, ferr := fn(value)
		if ferr != nil {
			err = ferr
			return
		}
		if out == nil {
			out = copyRegistry(r)
		}
		setSlot(out, slotPath(prefix, key), mapped)
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		return r, nil
	}
	return out, nil
}
