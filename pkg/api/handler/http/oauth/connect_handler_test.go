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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	"github.com/gofiber/fiber/v2"
)

type stubConnectService struct {
	page        *appoauth.ConnectPage
	err         error
	gotProvider string
	gotInstance string
	gotBaseURL  string
	startErr    error
	receiveErr  error
	callbackErr error
	callbacks   int
	gotOrigin   string
	originErr   error
	direct      bool
	finishes    map[string]*appoauth.ConnectFinish
	callbackArg []string
}

func (s *stubConnectService) CreateTicket(context.Context, ids.GatewayID, string, string) (string, error) {
	return "t", nil
}

func (s *stubConnectService) CreateServerTicket(context.Context, ids.GatewayID, string, string, string, string) (string, error) {
	return "t", nil
}

func (s *stubConnectService) CreateAppTicket(
	context.Context,
	ids.GatewayID,
	string,
	string,
	ids.ConsumerID,
	ids.AuthID,
	[]string,
	string,
) (string, error) {
	return "t", nil
}

func (s *stubConnectService) Page(context.Context, string) (*appoauth.ConnectPage, error) {
	return s.page, s.err
}

func (s *stubConnectService) Statuses(context.Context, ids.GatewayID, string, string) ([]appoauth.ProviderStatus, error) {
	return nil, nil
}

func (s *stubConnectService) Start(_ context.Context, baseURL, startOrigin, _, provider, instanceID string) (*appoauth.ConnectStart, error) {
	s.gotBaseURL = strings.Clone(baseURL)
	s.gotOrigin = strings.Clone(startOrigin)
	s.gotProvider = strings.Clone(provider)
	s.gotInstance = strings.Clone(instanceID)
	if s.startErr != nil {
		return nil, s.startErr
	}
	return &appoauth.ConnectStart{Location: "https://github.com/login/oauth/authorize?x=1", State: "the-state"}, nil
}

func (s *stubConnectService) StartOrigin(_ context.Context, _, origin, _ string) (string, error) {
	if s.originErr != nil {
		return "", s.originErr
	}
	return origin, nil
}

func (s *stubConnectService) ReceiveCallback(_ context.Context, provider, state, code, errCode, errDesc string) (*appoauth.CallbackReceipt, error) {
	if s.receiveErr != nil {
		return nil, s.receiveErr
	}
	if state != "the-state" {
		return nil, &appoauth.OAuthError{Code: "invalid_request", Description: "unknown or expired state"}
	}
	if s.direct {
		return &appoauth.CallbackReceipt{Direct: true}, nil
	}
	if s.finishes == nil {
		s.finishes = map[string]*appoauth.ConnectFinish{}
	}
	// Fiber reuses the request's buffers once the handler returns, so whatever
	// the stub keeps beyond the request is copied, as the real store's JSON is.
	s.finishes["fin"] = &appoauth.ConnectFinish{
		Provider: strings.Clone(provider), State: strings.Clone(state), Code: strings.Clone(code),
		ErrCode: strings.Clone(errCode), ErrDesc: strings.Clone(errDesc),
	}
	return &appoauth.CallbackReceipt{FinishURL: "https://start.example" + appoauth.ConnectFinishPath + "?f=fin"}, nil
}

// testConnectFlow is a stub that serves as both the connect service and its
// handoff.
type testConnectFlow interface {
	ConnectFlow
	appoauth.ConnectHandoff
}

func newTestConnectHandler(flow testConnectFlow, catalog appcatalog.MCPServerCatalog, publicBase string) *ConnectHandler {
	return NewConnectHandler(flow, flow, catalog, publicBase, FlowCookies{})
}

func (s *stubConnectService) TakeFinish(_ context.Context, token string) (*appoauth.ConnectFinish, error) {
	f, ok := s.finishes[token]
	if !ok {
		return nil, appoauth.ErrConnectFinishNotFound
	}
	delete(s.finishes, token)
	return f, nil
}

func (s *stubConnectService) Callback(_ context.Context, baseURL, provider, state, code, errCode, _ string) (string, error) {
	s.gotBaseURL = baseURL
	s.callbacks++
	s.callbackArg = []string{strings.Clone(provider), strings.Clone(state), strings.Clone(code), strings.Clone(errCode)}
	return "t", s.callbackErr
}

// boundFinish is the finish request of a flow whose provider answered with
// query, from the browser that started it: it carries that flow's cookie.
func boundFinish(stub *stubConnectService, provider, query string) *http.Request {
	q, _ := url.ParseQuery(query)
	if stub.finishes == nil {
		stub.finishes = map[string]*appoauth.ConnectFinish{}
	}
	stub.finishes["fin"] = &appoauth.ConnectFinish{
		Provider: provider, State: q.Get("state"), Code: q.Get("code"),
		ErrCode: q.Get("error"), ErrDesc: q.Get("error_description"),
	}
	req := httptest.NewRequest(fiber.MethodGet, ConnectFinishPath+"?f=fin", nil)
	req.Host = "localhost"
	req.AddCookie(&http.Cookie{Name: connectCookiePlainPrefix + connectBinding(q.Get("state"))[:8], Value: connectBinding(q.Get("state"))})
	return req
}

// ownPagePost is a start submitted from a page of this gateway, on a local
// plain-http host.
func ownPagePost(target string) *http.Request {
	req := httptest.NewRequest(fiber.MethodPost, target, nil)
	req.Host = "localhost"
	req.Header.Set(headerSecFetchSite, "same-origin")
	return req
}

func (s *stubConnectService) Disconnect(context.Context, string, string, string) error { return nil }

func (s *stubConnectService) RefreshAuth(context.Context, ids.GatewayID, *registrydomain.Registry) (*registrydomain.MCPAuth, error) {
	return nil, nil
}

func (s *stubConnectService) ChainURL(context.Context, string, ids.GatewayID, string, string, string) (string, error) {
	return "", nil
}

func TestConnectPage_RouteMatchesNestedConsumerPaths(t *testing.T) {
	t.Parallel()
	h := newTestConnectHandler(&stubConnectService{page: &appoauth.ConnectPage{
		ConsumerPath: "/v1/mcp/dev",
		Providers:    []appoauth.ProviderStatus{{Provider: "github", Registry: "github-mcp"}},
	}}, nil, "")
	app := fiber.New()
	app.Get("/+/connect", h.Page)

	res, err := app.Test(httptest.NewRequest("GET", "/v1/mcp/dev/connect?ticket=abc", nil))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "github") || !strings.Contains(string(body), "/oauth/connect/github?ticket=abc") {
		t.Fatalf("page body missing provider button: %s", body)
	}
}

func TestConnectPage_ScopedToOneServerRendersSingleCard(t *testing.T) {
	t.Parallel()
	// A ticket scoped to a catalog code (Code set) renders the focused
	// single-server connect page, not the full provider grid.
	h := newTestConnectHandler(&stubConnectService{page: &appoauth.ConnectPage{
		ConsumerPath: "/dev",
		Code:         "com.notion/mcp",
		Providers: []appoauth.ProviderStatus{
			{Provider: "com.notion/mcp", Code: "com.notion/mcp", Registry: "Notion"},
			{Provider: "app.linear/mcp", Code: "app.linear/mcp", Registry: "Linear"},
		},
	}}, nil, "")
	app := fiber.New()
	app.Get("/+/connect", h.Page)

	res, err := app.Test(httptest.NewRequest("GET", "/dev/connect?ticket=abc", nil))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	s := string(body)
	// Focused on Notion, with its connect button, and NOT showing Linear.
	if !strings.Contains(s, "Connect your") || !strings.Contains(s, "/oauth/connect/com.notion/mcp?ticket=abc") {
		t.Fatalf("single-server page missing focused connect button: %s", s)
	}
	if strings.Contains(s, "Linear") {
		t.Fatalf("single-server page must not list other providers: %s", s)
	}
}

func TestConnectPage_MissingTicketIs401(t *testing.T) {
	t.Parallel()
	h := newTestConnectHandler(&stubConnectService{}, nil, "")
	app := fiber.New()
	app.Get("/+/connect", h.Page)
	res, err := app.Test(httptest.NewRequest("GET", "/v1/mcp/dev/connect", nil))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", res.StatusCode)
	}
}

func TestConnectPage_ExpiredTicketIs401(t *testing.T) {
	t.Parallel()
	h := newTestConnectHandler(&stubConnectService{err: appoauth.ErrTicketNotFound}, nil, "")
	app := fiber.New()
	app.Get("/+/connect", h.Page)
	res, err := app.Test(httptest.NewRequest("GET", "/x/connect?ticket=stale", nil))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", res.StatusCode)
	}
}

func TestConnectStart_RedirectsToTheProvider(t *testing.T) {
	t.Parallel()
	h := newTestConnectHandler(&stubConnectService{}, nil, "")
	app := fiber.New()
	app.Post(ConnectStartPath, h.Start)
	res, err := app.Test(ownPagePost("/oauth/connect/github?ticket=abc"))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusFound {
		t.Fatalf("status = %d, want 302", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "https://github.com/login/oauth/authorize?x=1" {
		t.Fatalf("Location = %q, want the provider", loc)
	}
	if res.Header.Get(fiber.HeaderCacheControl) != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", res.Header.Get(fiber.HeaderCacheControl))
	}
}

func TestConnectStart_ProviderWithSlash(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Post(ConnectStartPath, h.Start)
	res, err := app.Test(ownPagePost("/oauth/connect/app.linear/mcp?ticket=abc"))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusFound {
		t.Fatalf("status = %d, want 302", res.StatusCode)
	}
	if stub.gotProvider != "app.linear/mcp" {
		t.Fatalf("provider = %q, want app.linear/mcp", stub.gotProvider)
	}
}

// The connect page links a provider raw, but a client that builds the URL
// properly escapes the slash - and the SDK's connect link does. Read as written
// it names a provider no consumer has, and the link 404s on a server that is
// configured perfectly well.
func TestConnectStart_ProviderWithEscapedSlash(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Post(ConnectStartPath, h.Start)
	res, err := app.Test(ownPagePost("/oauth/connect/app.linear%2Fmcp?ticket=abc"))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusFound {
		t.Fatalf("status = %d, want 302", res.StatusCode)
	}
	if stub.gotProvider != "app.linear/mcp" {
		t.Fatalf("provider = %q, want app.linear/mcp", stub.gotProvider)
	}
}

func TestConnectStart_UsesConfiguredPublicBaseURL(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{}
	h := newTestConnectHandler(stub, nil, "https://oauth.mcp.example.com/")
	app := fiber.New()
	app.Post(ConnectStartPath, h.Start)
	req := ownPagePost("/oauth/connect/com.google.workspace/calendar?ticket=abc")
	req.Host = "gw-tenant.mcp.example.com"
	req.Header.Set(fiber.HeaderXForwardedProto, "https")
	res, err := app.Test(req)
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusFound {
		t.Fatalf("status = %d, want 302", res.StatusCode)
	}
	if stub.gotBaseURL != "https://oauth.mcp.example.com" {
		t.Fatalf("baseURL = %q, want fixed public base", stub.gotBaseURL)
	}
	if stub.gotProvider != "com.google.workspace/calendar" {
		t.Fatalf("provider = %q", stub.gotProvider)
	}
}

func TestConnectFinish_UsesConfiguredPublicBaseURL(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{page: &appoauth.ConnectPage{
		ConsumerPath: "/tools/mcp",
		Providers:    []appoauth.ProviderStatus{{Provider: "github", Registry: "g", Linked: true}},
	}}
	h := newTestConnectHandler(stub, nil, "https://oauth.mcp.example.com")
	app := fiber.New()
	app.Get(ConnectFinishPath, h.Finish)
	req := boundFinish(stub, "github", "state=s&code=c")
	req.Host = "gw-tenant.mcp.example.com"
	req.Header.Set(fiber.HeaderXForwardedProto, "https")
	req.Header.Set("Cookie", connectCookieSecurePrefix+connectBinding("s")[:8]+"="+connectBinding("s"))
	res, err := app.Test(req)
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	if stub.gotBaseURL != "https://oauth.mcp.example.com" {
		t.Fatalf("baseURL = %q, want fixed public base", stub.gotBaseURL)
	}
}

func TestConnectStart_FallsBackToRequestBaseURL(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Post(ConnectStartPath, h.Start)
	req := ownPagePost("/oauth/connect/github?ticket=abc")
	req.Host = "gw-tenant.mcp.example.com"
	req.Header.Set(fiber.HeaderXForwardedProto, "https")
	res, err := app.Test(req)
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusFound {
		t.Fatalf("status = %d, want 302", res.StatusCode)
	}
	if stub.gotBaseURL != "https://gw-tenant.mcp.example.com" {
		t.Fatalf("baseURL = %q, want request origin", stub.gotBaseURL)
	}
}

// sequencedConnectFlow answers Page with each page in turn, then keeps
// answering the last: a server that reaches the plane on the Nth look.
type sequencedConnectFlow struct {
	stubConnectService
	pages []*appoauth.ConnectPage
	calls int
}

func (s *sequencedConnectFlow) Page(context.Context, string) (*appoauth.ConnectPage, error) {
	page := s.pages[min(s.calls, len(s.pages)-1)]
	s.calls++
	return page, nil
}

func connectPageBody(t *testing.T, h *ConnectHandler, target string) string {
	t.Helper()
	app := fiber.New()
	app.Get("/+/connect", h.Page)
	res, err := app.Test(httptest.NewRequest("GET", target, nil), -1)
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	return string(body)
}

var (
	linearNotHereYet = &appoauth.ConnectPage{ConsumerPath: "/store/mcp", Code: "app.linear/mcp"}
	linearArrived    = &appoauth.ConnectPage{
		ConsumerPath: "/store/mcp",
		Code:         "app.linear/mcp",
		Providers:    []appoauth.ProviderStatus{{Provider: "app.linear/mcp", Code: "app.linear/mcp", Registry: "linear-mcp"}},
	}
)

// Right after a connect, config-sync brings the server within moments. The
// page waits for it instead of showing "getting ready" and reloading into the
// real page, which read as an error first.
func TestConnectPage_HoldsForAServerThatIsArriving(t *testing.T) {
	t.Parallel()
	flow := &sequencedConnectFlow{pages: []*appoauth.ConnectPage{linearNotHereYet, linearNotHereYet, linearArrived}}
	h := newTestConnectHandler(flow, nil, "")
	h.holdFor, h.holdEvery = time.Second, time.Millisecond

	body := connectPageBody(t, h, "/store/mcp/connect?ticket=tk")
	if strings.Contains(body, "ready</h1>") || strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("page said it was getting ready although the server arrived while it waited: %s", body)
	}
	if !strings.Contains(body, "/oauth/connect/app.linear/mcp?ticket=tk") {
		t.Fatalf("page is not the server's connect card: %s", body)
	}
	if flow.calls != 3 {
		t.Fatalf("Page was read %d times, want 3", flow.calls)
	}
}

// A server that does not arrive within the hold still gets the "getting ready"
// page, with its own logo rather than the generic MCP mark.
func TestConnectPage_FallsBackToGettingReadyAfterTheHold(t *testing.T) {
	t.Parallel()
	h := newTestConnectHandler(&sequencedConnectFlow{pages: []*appoauth.ConnectPage{linearNotHereYet}}, nil, "")
	h.holdFor, h.holdEvery = 20*time.Millisecond, time.Millisecond

	body := connectPageBody(t, h, "/store/mcp/connect?ticket=tk")
	if !strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("page did not fall back to reloading: %s", body)
	}
	if !strings.Contains(body, `src="/oauth/brands/mcp/linear.svg"`) {
		t.Fatalf("page does not show the server's own logo: %s", body)
	}
}

// A page whose server is already here, and one past the last attempt, answer
// at once.
func TestConnectPage_DoesNotHoldWhenThereIsNothingToWaitFor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		page   *appoauth.ConnectPage
		target string
	}{
		{"server already here", linearArrived, "/store/mcp/connect?ticket=tk"},
		{"last attempt spent", linearNotHereYet, "/store/mcp/connect?ticket=tk&wait=4"},
	} {
		flow := &sequencedConnectFlow{pages: []*appoauth.ConnectPage{tc.page}}
		h := newTestConnectHandler(flow, nil, "")
		h.holdFor, h.holdEvery = time.Minute, time.Millisecond
		_ = connectPageBody(t, h, tc.target)
		if flow.calls != 1 {
			t.Fatalf("%s: Page was read %d times, want 1", tc.name, flow.calls)
		}
	}
}

// Calendly refusing the gateway's client registration is the upstream's answer,
// not a gateway fault: it must not surface as a 500, and the page keeps the
// status and the registered RFC 7591 code (never the response body) for whoever
// fixes the configuration.
func TestConnectStart_RejectedRegistrationIsBadGateway(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{startErr: fmt.Errorf("%w (status 400, invalid_client_metadata)",
		appoauth.ErrUpstreamRegistrationRejected)}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Post(ConnectStartPath, h.Start)
	res, err := app.Test(ownPagePost("/oauth/connect/com.calendly/mcp?ticket=abc"))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusBadGateway {
		t.Fatalf("status = %d, want 502", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "The provider refused to register this gateway") {
		t.Fatalf("body does not explain the failure: %s", body)
	}
	if !strings.Contains(string(body), "invalid_client_metadata") {
		t.Fatalf("body must keep the upstream reason: %s", body)
	}
}

// An upstream with no OAuth metadata is the provider's shape. It must not
// surface as a plain-text 500; the body is the JSON error shape.
func TestConnectStart_UndiscoverableUpstreamIsJSONBadGateway(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{startErr: fmt.Errorf("%w (https://mcp.example/mcp?db=analytics)", appoauth.ErrUpstreamNotDiscoverable)}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Post(ConnectStartPath, h.Start)
	res, err := app.Test(ownPagePost("/oauth/connect/legacy?ticket=abc"))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusBadGateway {
		t.Fatalf("status = %d, want 502", res.StatusCode)
	}
	if ct := res.Header.Get(fiber.HeaderContentType); !strings.Contains(ct, fiber.MIMEApplicationJSON) {
		t.Fatalf("content-type = %q, want json", ct)
	}
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var body httpio.ErrorBody
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("body is not the JSON error shape: %v", err)
	}
	if body.Error != "upstream_not_discoverable" {
		t.Fatalf("error = %q", body.Error)
	}
	if !strings.Contains(body.Message, "does not publish OAuth metadata") {
		t.Fatalf("message = %q", body.Message)
	}
	if strings.Contains(string(raw), "/mcp") || strings.Contains(string(raw), "db=analytics") {
		t.Fatalf("body echoed the upstream URL path or query: %s", raw)
	}
}

// An upstream that refuses the sign-in redirects back with a bare RFC 6749 code
// (Axiom sends error=invalid_target and nothing else). The page has to say what
// happened and what to do, not echo the code on its own.
func TestConnectFinish_UpstreamErrorRendersActionableFlash(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{
		page: &appoauth.ConnectPage{
			ConsumerPath: "/tools/mcp",
			Providers:    []appoauth.ProviderStatus{{Provider: "co.axiom/mcp", Registry: "axiom"}},
		},
		callbackErr: &appoauth.OAuthError{Code: "invalid_target"},
	}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Get(ConnectFinishPath, h.Finish)
	res, err := app.Test(boundFinish(stub, "co.axiom/mcp", "state=s&error=invalid_target"))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	if res.StatusCode != fiber.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	body, _ := io.ReadAll(res.Body)
	html := string(body)
	if !strings.Contains(html, "The provider rejected the sign-in request") {
		t.Fatalf("flash does not explain the failure: %s", html)
	}
	if !strings.Contains(html, "(invalid_target)") {
		t.Fatalf("flash must keep the upstream code for operators: %s", html)
	}
}

func TestCallbackFlash(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"denied", &appoauth.OAuthError{Code: "access_denied"}, "Sign-in was cancelled or access was not granted. Try again to connect your account. (access_denied)"},
		{"with description", &appoauth.OAuthError{Code: "invalid_scope", Description: "unknown scope foo"}, "(invalid_scope: unknown scope foo)"},
		{"unavailable", &appoauth.OAuthError{Code: "temporarily_unavailable"}, "Wait a moment and try again. (temporarily_unavailable)"},
		{"unknown code", &appoauth.OAuthError{Code: "weird"}, "Sign-in with the provider failed."},
		{"not an oauth error", io.ErrUnexpectedEOF, io.ErrUnexpectedEOF.Error()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := callbackFlash(tc.err); !strings.Contains(got, tc.want) {
				t.Fatalf("callbackFlash = %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

// Back from the provider with the account connected, a page opened from the
// Portal returns there on its own; the same page opened later stays put, so
// Disconnect can still be reached.
func TestConnectFinish_ReturnsToTheResumeURLOnceConnected(t *testing.T) {
	t.Parallel()
	const portal = "https://app.neuraltrust.ai/v2/team/portal"
	stub := &stubConnectService{page: &appoauth.ConnectPage{
		ConsumerPath: "/store/mcp",
		Code:         "com.notion/mcp",
		ResumeURL:    portal,
		Providers:    []appoauth.ProviderStatus{{Provider: "com.notion/mcp", Code: "com.notion/mcp", Registry: "Notion", Linked: true}},
	}}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Get(ConnectFinishPath, h.Finish)
	app.Get("/+/connect", h.Page)

	body := func(req *http.Request) string {
		target := req.URL.String()
		res, err := app.Test(req)
		if err != nil {
			t.Fatalf("route test: %v", err)
		}
		if res.StatusCode != fiber.StatusOK {
			t.Fatalf("%s: status = %d", target, res.StatusCode)
		}
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	after := body(boundFinish(stub, "com.notion/mcp", "state=s&code=c"))
	if !strings.Contains(after, `window.location.replace("`+portal+`")`) {
		t.Fatalf("callback page must return to the Portal on its own: %s", after)
	}
	if !strings.Contains(after, "taking you back") {
		t.Fatalf("callback page must say it is taking the user back: %s", after)
	}
	later := body(httptest.NewRequest(fiber.MethodGet, "/store/mcp/connect?ticket=t", nil))
	if strings.Contains(later, "window.location.replace") {
		t.Fatalf("a page opened later must not navigate away: %s", later)
	}
	if !strings.Contains(later, `href="`+portal+`"`) {
		t.Fatalf("a page opened later still links back: %s", later)
	}
}

// A connect that failed stays on the page with its error, resume URL or not.
func TestConnectFinish_DoesNotReturnAfterAFailedConnect(t *testing.T) {
	t.Parallel()
	stub := &stubConnectService{
		page: &appoauth.ConnectPage{
			ConsumerPath: "/store/mcp",
			Code:         "com.notion/mcp",
			ResumeURL:    "https://app.neuraltrust.ai/v2/team/portal",
			Providers:    []appoauth.ProviderStatus{{Provider: "com.notion/mcp", Code: "com.notion/mcp", Registry: "Notion"}},
		},
		callbackErr: &appoauth.OAuthError{Code: "access_denied"},
	}
	h := newTestConnectHandler(stub, nil, "")
	app := fiber.New()
	app.Get(ConnectFinishPath, h.Finish)
	res, err := app.Test(boundFinish(stub, "com.notion/mcp", "state=s&error=access_denied"))
	if err != nil {
		t.Fatalf("route test: %v", err)
	}
	b, _ := io.ReadAll(res.Body)
	if strings.Contains(string(b), "window.location.replace") {
		t.Fatalf("a failed connect must not navigate away: %s", b)
	}
}
