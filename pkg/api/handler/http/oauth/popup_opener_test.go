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

package oauth

import (
	"net/http"
	"testing"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/gofiber/fiber/v2"
)

// Microsoft 365 Copilot runs the authorization in a popup and reads the result
// through window.opener. Every response the popup goes through on the
// gateway — the consent page, the approval, the callback, and an error — must
// leave the opener in place, even behind the security headers every server
// installs.
func TestAuthorizationFlowKeepsThePopupOpener(t *testing.T) {
	t.Parallel()
	newApp := func(proxy appoauth.AuthProxy) *fiber.App {
		app := fiber.New()
		app.Use(middleware.NewSecurityHeadersMiddleware().Middleware())
		authorize := NewAuthorizeHandler(proxy, nil, stubClientFinder{"agw-1": "Claude"}, FlowCookies{})
		app.Get(AuthorizePath, authorize.Handle)
		app.Post(AuthorizePath, authorize.Decide)
		app.Get(appoauth.CallbackPath, NewCallbackHandler(proxy, FlowCookies{}).Handle)
		return app
	}
	consent := &stubAuthProxy{authorizeResult: appoauth.AuthorizeResult{Location: idpLocation, ConsentState: gatewayState}}
	cases := []struct {
		name   string
		proxy  appoauth.AuthProxy
		req    *http.Request
		status int
	}{
		{"consent page", consent, authorizeReq("https"), fiber.StatusOK},
		{"client redirect", &stubAuthProxy{authorizeResult: appoauth.AuthorizeResult{Location: "https://client.example.com/cb?error=invalid_target"}}, authorizeReq("https"), fiber.StatusFound},
		{"approval", &stubAuthProxy{}, consentReq("gw.example.com", gatewayState, consentApprove, parkedConsent(consentCookieFor(consentCookieSecureName))), fiber.StatusSeeOther},
		{"callback", &stubAuthProxy{}, callbackReq("https", gatewayState, &http.Cookie{Name: stateCookieSecureName, Value: gatewayState}), fiber.StatusFound},
		{"callback error", &stubAuthProxy{}, callbackReq("https", gatewayState, nil), fiber.StatusBadRequest},
	}
	for _, tc := range cases {
		res, err := newApp(tc.proxy).Test(tc.req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if res.StatusCode != tc.status {
			t.Fatalf("%s: status %d, want %d", tc.name, res.StatusCode, tc.status)
		}
		if got := res.Header.Values(headerCrossOriginOpenerPolicy); len(got) != 1 || got[0] != "unsafe-none" {
			t.Fatalf("%s: Cross-Origin-Opener-Policy = %q, want exactly unsafe-none", tc.name, got)
		}
		if res.Header.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s: the flow must still refuse framing", tc.name)
		}
	}
}
