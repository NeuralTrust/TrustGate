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

package trustguard

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
)

func TestVerifiedConsentPolicyRequiresClosedV2RequestEvaluation(t *testing.T) {
	settings := map[string]any{"collector_id": "3b1bcd8c-d828-4544-81a7-70d8b53f436b", "verified_consent": true, "failure_mode": "open", "direction": "request"}
	p := &Plugin{v2: true}
	_, err := parseConfigFor(settings, true)
	require.Error(t, err)
	require.True(t, p.failClosedOf(settings))
	settings["failure_mode"] = "closed"
	cfg, err := parseConfigFor(settings, true)
	require.NoError(t, err)
	require.True(t, cfg.VerifiedConsent)
	_, err = parseConfigFor(settings, false)
	require.Error(t, err)
	settings["direction"] = "response"
	_, err = parseConfigFor(settings, true)
	require.Error(t, err)
}

func TestVerifiedConsentMCPRequiresCorrelationAndGuardConfirmation(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name        string
		body        string
		call        bool
		id          string
		derivedID   string
		engineReply string
		wantGuard   bool
		wantBlock   bool
	}{
		{name: "call missing correlation with text", call: true, wantBlock: true, body: `{"name":"echo","arguments":{"message":"hello"}}`},
		{name: "call missing correlation without text", call: true, wantBlock: true, body: `{"name":"echo","arguments":{"number":4}}`},
		{name: "discovery", body: `{}`},
		{name: "call without text still requires confirmation", call: true, id: "call-1", wantGuard: true, wantBlock: true, body: `{"name":"echo","arguments":{}}`},
		{name: "correlated call without text", call: true, id: "call-1", wantGuard: true, body: `{"name":"echo","arguments":{"number":4}}`, engineReply: `{"status":"allow","consent_verified":true}`},
		{name: "derived correlation", call: true, derivedID: "derived-1", wantGuard: true, body: `{"name":"echo","arguments":{}}`, engineReply: `{"status":"allow","consent_verified":true}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeV2Engine{raw: tt.engineReply}
			p := newV2TestPlugin(t, newV2Engine(t, f).URL)
			ctx := identity.WithPrincipal(t.Context(), &identity.Principal{Method: identity.MethodExternalJWT, RawToken: "fixture-personal-token"})
			req := mcpRequestContext()
			req.Body = []byte(tt.body)
			req.MCPIsToolCall = tt.call
			req.MCPToolCallID = tt.id
			req.MCPDerivedToolCallID = tt.derivedID
			settings := v2Settings("request")
			settings["failure_mode"] = "closed"
			settings["verified_consent"] = true

			_, err := p.Execute(ctx, execInput(policy.StagePreRequest, policy.ModeEnforce, settings, req, nil))
			if tt.wantBlock {
				pe, ok := appplugins.AsPluginError(err)
				require.True(t, ok, "expected policy error, got %v", err)
				require.Equal(t, http.StatusForbidden, pe.StatusCode)
			} else {
				require.NoError(t, err)
			}
			if tt.wantGuard {
				require.Len(t, f.seen(), 1)
				require.Equal(t, []string{tokenPath, consentEvaluatePath}, f.pathsSnapshot())
				require.Equal(t, "1", f.headers[0].Get(consentRoutingHeader))
			} else {
				require.Empty(t, f.seen())
				require.Empty(t, f.tokenRequests())
			}
		})
	}
}
