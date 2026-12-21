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
	"context"
	"slices"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/domain/auth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/secretref"
)

var authFields = []credentialField[*auth.Auth]{
	{path: []string{"config", "oauth2", "client_secret"}, at: func(a *auth.Auth) *string {
		if a.Config.OAuth2 == nil {
			return nil
		}
		return &a.Config.OAuth2.ClientSecret
	}},
	{path: []string{"config", "oauth2", "exchange_client_secret"}, at: func(a *auth.Auth) *string {
		if a.Config.OAuth2 == nil {
			return nil
		}
		return &a.Config.OAuth2.ExchangeClientSecret
	}},
}

func authHosts(c *auth.OAuth2Config, key string) []string {
	if key == "client_secret" {
		return hostList(c.TokenURL, c.IntrospectionURL)
	}
	return hostList(c.TokenURL)
}

// AuthRefs lists the identity provider secrets of a that hold a reference or
// embed one, and where a sends them: the provider's issuer and endpoints.
func AuthRefs(a *auth.Auth) EntityRefs {
	refs := EntityRefs{GatewayID: a.GatewayID, Entity: domain.EntityAuth, ID: a.ID.String()}
	c := a.Config.OAuth2
	if c == nil {
		return refs
	}
	refs.Destination = strings.Join([]string{c.Issuer, c.TokenURL, c.AuthorizeURL, c.IntrospectionURL, c.UserInfoURL, c.JWKSURL}, "\x00")
	for _, f := range authFields {
		value := *f.at(a)
		path := slices.Clone(f.path)
		switch {
		case domain.IsRef(value):
			refs.Uses = append(refs.Uses, Use{Path: path, Raw: value, Hosts: authHosts(c, path[len(path)-1])})
		case domain.ContainsRef(value):
			refs.Embedded = append(refs.Embedded, Use{Path: path, Raw: value})
		}
	}
	return refs.owned()
}

func copyAuth(a *auth.Auth) *auth.Auth {
	cp := *a
	if a.Config.OAuth2 != nil {
		cfg := *a.Config.OAuth2
		cp.Config.OAuth2 = &cfg
	}
	return &cp
}

func setAuthField(a *auth.Auth, key, value string) {
	for _, f := range authFields {
		if f.path[len(f.path)-1] == key {
			if v := f.at(a); v != nil {
				*v = value
			}
			return
		}
	}
}

// MapAuthCredentials returns a with fn applied to every identity provider
// secret it holds. Empty values and values that are or embed a reference are
// left as they are. a is never modified: the result is a copy when anything
// changed, and a itself otherwise.
func MapAuthCredentials(a *auth.Auth, fn CredentialFunc) (*auth.Auth, error) {
	if a == nil {
		return nil, nil
	}
	var out *auth.Auth
	for _, f := range authFields {
		v := f.at(a)
		if v == nil || !mappable(*v) {
			continue
		}
		mapped, err := fn(*v)
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = copyAuth(a)
		}
		*f.at(out) = mapped
	}
	if out == nil {
		return a, nil
	}
	return out, nil
}

// GatewayAuths returns auths with every one whose identity provider secrets
// hold a reference replaced by a copy carrying the resolved values, or empty
// ones where they do not resolve. source names the part of the gateway's
// runtime data the auths build. The input auths are never modified.
func GatewayAuths(ctx context.Context, r ValuesResolver, gatewayID ids.GatewayID, source string, auths []*auth.Auth) []*auth.Auth {
	type owner struct {
		index int
		key   string
	}
	var uses []Use
	var owners []owner
	for i, a := range auths {
		if a == nil {
			continue
		}
		for _, u := range AuthRefs(a).Uses {
			uses = append(uses, u)
			owners = append(owners, owner{index: i, key: u.Path[len(u.Path)-1]})
		}
	}
	resolved := r.Values(ctx, gatewayID, source, uses)
	if len(uses) == 0 {
		return auths
	}
	out := append([]*auth.Auth(nil), auths...)
	copied := map[int]bool{}
	for i, o := range owners {
		if !copied[o.index] {
			out[o.index] = copyAuth(auths[o.index])
			copied[o.index] = true
		}
		setAuthField(out[o.index], o.key, resolved[i].Value)
	}
	return out
}
