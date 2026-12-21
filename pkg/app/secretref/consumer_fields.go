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

	"github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	"github.com/NeuralTrust/TrustGate/pkg/domain/provider"
	"github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/secretref"
)

// ValuesResolver resolves the declared locations of an entity; the
// Materializer is one.
type ValuesResolver interface {
	Values(ctx context.Context, gatewayID ids.GatewayID, source string, uses []Use) []Resolved
}

func consumerEmbeddingAuth(c *consumer.Consumer) *registry.APIKeyAuth {
	if c.LBConfig == nil || c.LBConfig.EmbeddingConfig == nil {
		return nil
	}
	return c.LBConfig.EmbeddingConfig.Auth
}

var consumerFields = []credentialField[*consumer.Consumer]{
	{path: []string{"lb_config", "embedding_config", "auth", "api_key"}, at: func(c *consumer.Consumer) *string {
		return fieldOf(consumerEmbeddingAuth(c), func(a *registry.APIKeyAuth) *string { return &a.APIKey })
	}},
	{path: []string{"lb_config", "embedding_config", "auth", "header_value"}, at: func(c *consumer.Consumer) *string {
		return fieldOf(consumerEmbeddingAuth(c), func(a *registry.APIKeyAuth) *string { return &a.HeaderValue })
	}},
	{path: []string{"lb_config", "embedding_config", "auth", "param_value"}, at: func(c *consumer.Consumer) *string {
		return fieldOf(consumerEmbeddingAuth(c), func(a *registry.APIKeyAuth) *string { return &a.ParamValue })
	}},
}

// ConsumerRefs lists the declared locations of c that hold a reference or
// embed one, and where c sends them: its embedding provider and model.
func ConsumerRefs(c *consumer.Consumer) EntityRefs {
	refs := EntityRefs{GatewayID: c.GatewayID, Entity: domain.EntityConsumer, ID: c.ID.String()}
	if c.LBConfig == nil || c.LBConfig.EmbeddingConfig == nil {
		return refs
	}
	e := c.LBConfig.EmbeddingConfig
	refs.Destination = e.Provider + "\x00" + e.Model
	if e.Auth == nil {
		return refs
	}
	hosts := hostList(provider.DefaultHost(e.Provider))
	for _, f := range consumerFields {
		if !domain.IsLocation(domain.EntityConsumer, f.path) {
			continue
		}
		value := *f.at(c)
		path := slices.Clone(f.path)
		switch {
		case domain.IsRef(value):
			refs.Uses = append(refs.Uses, Use{Path: path, Raw: value, Hosts: hosts})
		case domain.ContainsRef(value):
			refs.Embedded = append(refs.Embedded, Use{Path: path, Raw: value})
		}
	}
	return refs.owned()
}

// MapConsumerCredentials returns c with fn applied to every embedding
// credential it holds. Empty values and values that are or embed a reference
// are left as they are. c is never modified: the result is a copy when
// anything changed, and c itself otherwise.
func MapConsumerCredentials(c *consumer.Consumer, fn CredentialFunc) (*consumer.Consumer, error) {
	if c == nil {
		return nil, nil
	}
	var out *consumer.Consumer
	for _, f := range consumerFields {
		v := f.at(c)
		if v == nil || !mappable(*v) {
			continue
		}
		mapped, err := fn(*v)
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = copyConsumerEmbedding(c)
		}
		*f.at(out) = mapped
	}
	if out == nil {
		return c, nil
	}
	return out, nil
}

func setConsumerField(c *consumer.Consumer, key, value string) {
	for _, f := range consumerFields {
		if f.path[len(f.path)-1] == key {
			if v := f.at(c); v != nil {
				*v = value
			}
			return
		}
	}
}

// GatewayConsumers returns consumers with every one whose embedding
// credential is a reference replaced by a copy carrying the resolved value,
// or an empty one when it does not resolve. It records what the gateway's
// consumers use, so a change invalidates the gateway. The input consumers are
// never modified.
func GatewayConsumers(ctx context.Context, r ValuesResolver, gatewayID ids.GatewayID, consumers []*consumer.Consumer) []*consumer.Consumer {
	type owner struct {
		index int
		key   string
	}
	var uses []Use
	var owners []owner
	for i, c := range consumers {
		if c == nil {
			continue
		}
		for _, u := range ConsumerRefs(c).Uses {
			uses = append(uses, u)
			owners = append(owners, owner{index: i, key: u.Path[len(u.Path)-1]})
		}
	}
	resolved := r.Values(ctx, gatewayID, SourceConsumers, uses)
	if len(uses) == 0 {
		return consumers
	}
	out := append([]*consumer.Consumer(nil), consumers...)
	copied := map[int]bool{}
	for i, o := range owners {
		if !copied[o.index] {
			out[o.index] = copyConsumerEmbedding(consumers[o.index])
			copied[o.index] = true
		}
		setConsumerField(out[o.index], o.key, resolved[i].Value)
	}
	return out
}

func copyConsumerEmbedding(c *consumer.Consumer) *consumer.Consumer {
	cp := *c
	lb := *c.LBConfig
	emb := *lb.EmbeddingConfig
	auth := *emb.Auth
	emb.Auth = &auth
	lb.EmbeddingConfig = &emb
	cp.LBConfig = &lb
	return &cp
}
