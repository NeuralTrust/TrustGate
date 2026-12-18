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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
)

const consentFixtureToken = "fixture-personal-token"

func personalPrincipal() *identity.Principal {
	return &identity.Principal{Method: identity.MethodExternalJWT, RawToken: consentFixtureToken}
}

func verifiedConsentSettings() map[string]any {
	s := v2Settings("request")
	s["failure_mode"] = "closed"
	s["verified_consent"] = true
	return s
}

func TestVerifiedConsentPolicyRequiresClosedV2RequestEvaluation(t *testing.T) {
	settings := map[string]any{"collector_id": "3b1bcd8c-d828-4544-81a7-70d8b53f436b", "verified_consent": true, "failure_mode": "open", "direction": "request"}
	p := newV2TestPlugin(t, "http://127.0.0.1:1")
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
		principal   *identity.Principal
		mode        policy.Mode
		engineReply string
		wantGuard   bool
		wantBlock   bool
		wantReason  string
	}{
		{name: "call missing correlation with text", call: true, wantBlock: true, wantReason: failureReasonToolCallIDMissing, body: `{"name":"echo","arguments":{"message":"hello"}}`},
		{name: "call missing correlation without text", call: true, wantBlock: true, wantReason: failureReasonToolCallIDMissing, body: `{"name":"echo","arguments":{"number":4}}`},
		{name: "discovery", body: `{}`},
		{name: "call without text still requires confirmation", call: true, id: "call-1", wantGuard: true, wantBlock: true, wantReason: failureReasonConsentNotVerified, body: `{"name":"echo","arguments":{}}`},
		{name: "correlated call without text", call: true, id: "call-1", wantGuard: true, body: `{"name":"echo","arguments":{"number":4}}`, engineReply: `{"status":"allow","consent_verified":true}`},
		{name: "derived correlation", call: true, derivedID: "derived-1", wantGuard: true, body: `{"name":"echo","arguments":{}}`, engineReply: `{"status":"allow","consent_verified":true}`},
		{name: "shadow answer is not enforced consent", call: true, id: "call-1", wantGuard: true, wantBlock: true, wantReason: failureReasonConsentNotVerified, body: `{"name":"echo","arguments":{}}`, engineReply: `{"status":"allow","shadow":true,"consent_verified":true}`},
		{name: "no principal", call: true, id: "call-1", principal: &identity.Principal{}, wantBlock: true, wantReason: failureReasonPersonalCredentialMissing, body: `{"name":"echo","arguments":{}}`},
		{name: "api key principal", call: true, id: "call-1", principal: &identity.Principal{Method: identity.MethodAPIKey, RawToken: "k"}, wantBlock: true, wantReason: failureReasonPersonalCredentialMissing, body: `{"name":"echo","arguments":{}}`},
		{name: "external jwt without raw token", call: true, id: "call-1", principal: &identity.Principal{Method: identity.MethodExternalJWT}, wantBlock: true, wantReason: failureReasonPersonalCredentialMissing, body: `{"name":"echo","arguments":{}}`},
		{name: "observe mode refuses instead of forwarding", call: true, id: "call-1", mode: policy.ModeObserve, wantBlock: true, wantReason: failureReasonConsentNotEnforced, body: `{"name":"echo","arguments":{}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeV2Engine{raw: tt.engineReply}
			p := newV2TestPlugin(t, newV2Engine(t, f).URL)
			principal := tt.principal
			if principal == nil {
				principal = personalPrincipal()
			}
			ctx := t.Context()
			if principal.Method != "" {
				ctx = identity.WithPrincipal(ctx, principal)
			}
			req := mcpRequestContext()
			req.Body = []byte(tt.body)
			req.MCPIsToolCall = tt.call
			if tt.call {
				req.MCPDestructiveHint = new(true)
			}
			req.MCPToolCallID = tt.id
			req.MCPDerivedToolCallID = tt.derivedID
			mode := tt.mode
			if mode == "" {
				mode = policy.ModeEnforce
			}
			event, span := newEvent()

			_, err := p.Execute(ctx, execInputWithEvent(policy.StagePreRequest, mode, verifiedConsentSettings(), req, nil, event))
			if tt.wantBlock {
				pe, ok := appplugins.AsPluginError(err)
				require.True(t, ok, "expected policy error, got %v", err)
				require.Equal(t, http.StatusForbidden, pe.StatusCode)
				extras, ok := span.PluginAttrsCopy().Extras.(guardData)
				require.True(t, ok)
				require.Equal(t, tt.wantReason, extras.FailureReason)
				require.Equal(t, appplugins.DecisionFailedClosed, extras.Decision)
			} else {
				require.NoError(t, err)
			}
			if tt.wantGuard {
				seen := f.seen()
				require.Len(t, seen, 1)
				require.Equal(t, []string{tokenPath, consentEvaluatePath}, f.pathsSnapshot())
				require.Equal(t, "1", f.headers[0].Get(consentRoutingHeader))
				user, ok := seen[0].Assets["user"].(map[string]any)
				require.True(t, ok, "assets.user missing: %v", seen[0].Assets)
				require.Equal(t, consentFixtureToken, user["token"])
			} else {
				require.Empty(t, f.seen())
				require.Empty(t, f.tokenRequests())
			}
		})
	}
}

func TestVerifiedConsentThroughMCPRunner(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		mode      policy.Mode
		wantBlock bool
		wantGuard bool
	}{
		{name: "enforce sends the tool call to v2", mode: policy.ModeEnforce, wantGuard: true},
		{name: "observe refuses the tool call", mode: policy.ModeObserve, wantBlock: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeV2Engine{raw: `{"status":"allow","consent_verified":true}`}
			p := newV2TestPlugin(t, newV2Engine(t, f).URL)
			reg := appplugins.NewRegistry()
			require.NoError(t, reg.Register(p))
			runner := appmcp.NewPluginRunner(appplugins.NewExecutor(reg, nil), nil)
			rc := &appconsumer.RoutableConsumer{
				Consumer: &consumerdomain.Consumer{Type: consumerdomain.TypeMCP},
				Policies: []*policy.Policy{{
					Enabled:  true,
					Slug:     PluginNameV2,
					Mode:     tt.mode,
					Stages:   []policy.Stage{policy.StagePreRequest},
					Settings: verifiedConsentSettings(),
				}},
			}
			call := appmcp.ToolCall{Exposed: "echo", NativeTool: "echo", Arguments: json.RawMessage(`{"number":4}`), ClientToolCallID: "call-1"}

			_, err := runner.PreRequest(identity.WithPrincipal(t.Context(), personalPrincipal()), rc, call)
			if tt.wantBlock {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if tt.wantGuard {
				require.Equal(t, []string{tokenPath, consentEvaluatePath}, f.pathsSnapshot())
			} else {
				require.Empty(t, f.seen())
			}
		})
	}
}

func TestConsentEndpointMustBeSecure(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		baseURL string
		ok      bool
	}{
		{name: "https", baseURL: "https://guard.example.com", ok: true},
		{name: "loopback http", baseURL: "http://127.0.0.1:8080", ok: true},
		{name: "localhost http", baseURL: "http://localhost:8080", ok: true},
		{name: "ipv6 loopback http", baseURL: "http://[::1]:8080", ok: true},
		{name: "remote http", baseURL: "http://guard.example.com"},
		{name: "other scheme", baseURL: "ftp://guard.example.com"},
		{name: "userinfo", baseURL: "https://u:p@guard.example.com"},
		{name: "query", baseURL: "https://guard.example.com/?q=1"},
		{name: "no host", baseURL: "https://"},
		{name: "unparseable", baseURL: "https://guard.example.com:port"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkConsentEndpoint(tt.baseURL + consentEvaluatePath)
			if tt.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errConsentEndpointInsecure)
			require.Equal(t, failureReasonConsentEndpointInsecure, reasonOfError(context.Background(), err))
		})
	}
}

func TestConsentCallDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()

	var elsewhere atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(origin.Close)

	c := newClient(testTimeout, withBaseTransport(testTransport(t)))
	_, err := c.Guard(t.Context(), origin.URL, "service-token", "", GuardRequest{UserToken: consentFixtureToken}, false)

	require.Error(t, err)
	require.Zero(t, elsewhere.Load(), "the user's credential followed a redirect")
}
