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

package llmcost

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
)

type verdictCatalog appcatalog.Verdict

func (v verdictCatalog) Lists(context.Context, string, string) appcatalog.Verdict {
	return appcatalog.Verdict(v)
}

func TestApplyDowngrade(t *testing.T) {
	chat := func() *infracontext.RequestContext {
		return &infracontext.RequestContext{Provider: "groq", SourceFormat: "openai", ProxyCapability: "chat", Body: []byte(`{"model":"openai/gpt-oss-20b"}`)}
	}
	tests := []struct {
		name    string
		catalog ModelCatalog
		req     *infracontext.RequestContext
		wantOK  bool
	}{
		{name: "no catalog", req: chat(), wantOK: true},
		{name: "provider lists the target", catalog: verdictCatalog(appcatalog.VerdictListed), req: chat(), wantOK: true},
		{name: "provider catalog cannot tell", catalog: verdictCatalog(appcatalog.VerdictUnknown), req: chat(), wantOK: true},
		{name: "provider does not list the target", catalog: verdictCatalog(appcatalog.VerdictAbsent), req: chat()},
		{
			name: "embeddings call",
			req: &infracontext.RequestContext{Provider: "mistral", SourceFormat: "openai_embeddings", ProxyCapability: "embeddings",
				Body: []byte(`{"model":"mistral-embed","input":"hi"}`)},
		},
		{
			name: "embeddings format without a capability",
			req:  &infracontext.RequestContext{Provider: "openai", SourceFormat: "openai_embeddings", Body: []byte(`{"model":"text-embedding-3-small","input":"hi"}`)},
		},
		{
			name: "rerank call",
			req:  &infracontext.RequestContext{Provider: "cohere", ProxyCapability: "rerank", Body: []byte(`{"model":"rerank-v3.5"}`)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := string(tt.req.Body)
			model, rewritten, headers, ok := ApplyDowngrade(context.Background(), tt.catalog, nil, tt.req, "orig", "gpt-4o-mini")
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, body, string(tt.req.Body), "the request body is never rewritten in place")
			if !tt.wantOK {
				assert.Empty(t, model)
				assert.Nil(t, rewritten)
				assert.Nil(t, headers)
				return
			}
			assert.Equal(t, "gpt-4o-mini", model)
			assert.JSONEq(t, `{"model":"gpt-4o-mini"}`, string(rewritten))
			assert.Equal(t, []string{"orig→gpt-4o-mini"}, headers[DowngradeHeader])
		})
	}
}

type stubLiveDeployments struct {
	listed bool
	known  bool
}

func (s stubLiveDeployments) DeploymentListed(context.Context, string, string, string, string) (bool, bool) {
	return s.listed, s.known
}

func TestApplyDowngrade_AzureLiveDeployments(t *testing.T) {
	azureChat := func() *infracontext.RequestContext {
		return &infracontext.RequestContext{
			Provider:        "azure",
			SourceFormat:    "openai",
			ProxyCapability: "chat",
			GatewayID:       "gw",
			RegistryID:      "reg",
			Body:            []byte(`{"model":"gpt-5.4-mini-std"}`),
		}
	}
	tests := []struct {
		name   string
		live   LiveDeployments
		wantOK bool
	}{
		{name: "target deployment is listed", live: stubLiveDeployments{listed: true, known: true}, wantOK: true},
		{name: "target deployment is absent", live: stubLiveDeployments{known: true}},
		{name: "live listing unavailable", live: stubLiveDeployments{}, wantOK: true},
		{name: "no live listing", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := azureChat()
			model, rewritten, headers, ok := ApplyDowngrade(context.Background(), verdictCatalog(appcatalog.VerdictUnknown), tt.live, req, "orig", "gpt-4o-mini")
			assert.Equal(t, tt.wantOK, ok)
			if !tt.wantOK {
				assert.Empty(t, model)
				assert.Nil(t, rewritten)
				assert.Nil(t, headers)
				return
			}
			assert.Equal(t, "gpt-4o-mini", model)
			assert.JSONEq(t, `{"model":"gpt-4o-mini"}`, string(rewritten))
			assert.Equal(t, []string{"orig→gpt-4o-mini"}, headers[DowngradeHeader])
		})
	}
}
