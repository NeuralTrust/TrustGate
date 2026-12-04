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

package mcp_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcphttp "github.com/NeuralTrust/TrustGate/pkg/api/handler/http/mcp"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	"github.com/NeuralTrust/TrustGate/pkg/app/mcp/mocks"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	pluginmocks "github.com/NeuralTrust/TrustGate/pkg/app/plugins/mocks"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	vaultdomain "github.com/NeuralTrust/TrustGate/pkg/domain/vault"
	vaultmocks "github.com/NeuralTrust/TrustGate/pkg/domain/vault/mocks"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/pertoolratelimit"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/mock"
)

const mcpPath = "/virtual/mcp"

func newApp(t *testing.T, composer appmcp.Composer, consumerType consumerdomain.Type, authorized bool) *fiber.App {
	t.Helper()
	return newAppWithRunner(t, composer, noopRunner(), consumerType, authorized)
}

func noopRunner() *appmcp.PluginRunner {
	return appmcp.NewPluginRunner(nil, discardLogger())
}

func newAppWithRunner(t *testing.T, composer appmcp.Composer, plugins *appmcp.PluginRunner, consumerType consumerdomain.Type, authorized bool) *fiber.App {
	t.Helper()
	return newAppWithRunnerAndLimiter(t, composer, plugins, nil, consumerType, authorized)
}

func newAppWithRunnerAndLimiter(t *testing.T, composer appmcp.Composer, plugins *appmcp.PluginRunner, limiter ratelimitapp.Checker, consumerType consumerdomain.Type, authorized bool) *fiber.App {
	t.Helper()
	authID := ids.New[ids.AuthKind]()
	gwID := ids.New[ids.GatewayKind]()
	cons := &consumerdomain.Consumer{
		ID:        ids.New[ids.ConsumerKind](),
		GatewayID: gwID,
		Name:      "virtual",
		Type:      consumerType,
		Slug:      "virtual",
		Active:    true,
	}
	if authorized {
		cons.AuthIDs = []ids.AuthID{authID}
	}
	data := appconsumer.NewData(gwID, []appconsumer.RoutableConsumer{{Consumer: cons}})

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), authID)
		ctx = appconsumer.WithData(ctx, data)
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(mcphttp.NewRPCGateway(composer, plugins, limiter), nil)
	app.Post(mcpPath, handler.Handle)
	app.Get(mcpPath, handler.MethodNotAllowed)
	return app
}

// newAppWithRegistries builds an MCP consumer bound to the given registries, so
// a test can observe how the initialize response reflects the tool surface.
func newAppWithRegistries(t *testing.T, registries ...*registrydomain.Registry) *fiber.App {
	t.Helper()
	authID := ids.New[ids.AuthKind]()
	gwID := ids.New[ids.GatewayKind]()
	cons := &consumerdomain.Consumer{
		ID:        ids.New[ids.ConsumerKind](),
		GatewayID: gwID,
		Name:      "virtual",
		Type:      consumerdomain.TypeMCP,
		Slug:      "virtual",
		Active:    true,
		AuthIDs:   []ids.AuthID{authID},
	}
	data := appconsumer.NewData(gwID, []appconsumer.RoutableConsumer{
		{Consumer: cons, Registries: registries},
	})

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), authID)
		ctx = appconsumer.WithData(ctx, data)
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(
		mcphttp.NewRPCGateway(mocks.NewComposer(t), noopRunner(), nil),
		nil,
	)
	app.Post(mcpPath, handler.Handle)
	return app
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func rpcCall(t *testing.T, app *fiber.App, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(fiber.MethodPost, mcpPath, strings.NewReader(body))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	var decoded map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &decoded)
	}
	return res.StatusCode, decoded
}

func TestHandler_DefaultIdP_AllowedWithoutAttachedAuth(t *testing.T) {
	t.Parallel()
	// An MCP consumer with no identity provider of its own (empty AuthIDs)
	// authenticated via the built-in NeuralTrust default IdP: the resolved
	// AuthID is the well-known default sentinel, which the handler must accept
	// even though it is not attached to the consumer.
	gwID := ids.New[ids.GatewayKind]()
	cons := &consumerdomain.Consumer{
		ID:        ids.New[ids.ConsumerKind](),
		GatewayID: gwID,
		Name:      "virtual",
		Type:      consumerdomain.TypeMCP,
		Slug:      "virtual",
		Active:    true,
	}
	data := appconsumer.NewData(gwID, []appconsumer.RoutableConsumer{{Consumer: cons}})

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), appauth.DefaultIdPAuthID())
		ctx = appconsumer.WithData(ctx, data)
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(mcphttp.NewRPCGateway(mocks.NewComposer(t), noopRunner(), nil), nil)
	app.Post(mcpPath, handler.Handle)

	status, _ := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d, want 200 (default IdP must be accepted for a consumer with no attached auth)", status)
	}
}

func TestHandler_Store_SyntheticConsumerServesFixedURL(t *testing.T) {
	t.Parallel()
	// The MCP Store is not in the gateway's persisted consumer data; the handler
	// synthesises it from the reserved /store/mcp path and serves it, so the
	// fixed catalog URL initializes on any gateway.
	const storePath = "/store/mcp"
	gwID := ids.New[ids.GatewayKind]()
	data := appconsumer.NewData(gwID, nil)

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), appauth.DefaultIdPAuthID())
		ctx = appconsumer.WithGatewayID(ctx, gwID)
		ctx = appconsumer.WithData(ctx, data)
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(
		mcphttp.NewRPCGateway(mocks.NewComposer(t), noopRunner(), nil),
		nil,
	)
	app.Post(storePath, handler.Handle)

	req := httptest.NewRequest(
		fiber.MethodPost,
		storePath,
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`),
	)
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != fiber.StatusOK {
		t.Fatalf("status = %d, want 200 (the synthetic Store must initialize at its fixed URL)", res.StatusCode)
	}
}

func TestHandler_Store_ToolCallUsesGatewayWidePolicies(t *testing.T) {
	t.Parallel()
	const storePath = "/store/mcp"
	gwID := ids.New[ids.GatewayKind]()
	globalPolicy := &policydomain.Policy{
		ID:        ids.New[ids.PolicyKind](),
		GatewayID: gwID,
		Slug:      "per_tool_rate_limiter",
		Enabled:   true,
		Global:    true,
		Stages:    []policydomain.Stage{policydomain.StagePreRequest},
	}
	pluginRegistry := appplugins.NewRegistry()
	if err := pluginRegistry.Register(pertoolratelimit.New(nil, nil)); err != nil {
		t.Fatalf("register plugin: %v", err)
	}
	data := appconsumer.NewData(gwID, nil)
	data.StoreConsumer = &appconsumer.RoutableConsumer{
		Consumer:   consumerdomain.BuildStoreConsumer(gwID),
		Policies:   []*policydomain.Policy{globalPolicy},
		PolicyPlan: appplugins.NewStagePlan(pluginRegistry, []*policydomain.Policy{globalPolicy}, discardLogger()),
	}

	executor := pluginmocks.NewExecutor(t)
	executor.EXPECT().RunStage(mock.Anything, mock.MatchedBy(func(in appplugins.StageInput) bool {
		return in.Stage == policydomain.StagePreRequest &&
			len(in.Policies) == 1 && in.Policies[0].ID == globalPolicy.ID &&
			in.Plan != nil && in.Plan.Has(policydomain.StagePreRequest)
	})).Return(nil, &appplugins.PluginError{StatusCode: 429, Message: "rate limit exceeded"}).Once()

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), appauth.DefaultIdPAuthID())
		ctx = appconsumer.WithGatewayID(ctx, gwID)
		ctx = appconsumer.WithData(ctx, data)
		c.SetUserContext(ctx)
		return c.Next()
	})
	composer := mocks.NewComposer(t)
	expectResolve(composer, "notion-search")
	handler := mcphttp.NewHandler(
		mcphttp.NewRPCGateway(composer, appmcp.NewPluginRunner(executor, discardLogger()), nil),
		nil,
	)
	app.Post(storePath, handler.Handle)

	req := httptest.NewRequest(
		fiber.MethodPost,
		storePath,
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"notion-search","arguments":{}}}`),
	)
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !strings.Contains(string(raw), `"code":-32004`) {
		t.Fatalf("response = %s, want rate-limit JSON-RPC error", raw)
	}
	composer.AssertNotCalled(t, "Invoke", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

func TestHandler_Initialize_EchoesSupportedVersion(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	status, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d", status)
	}
	result := body["result"].(map[string]any)
	if result["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocolVersion = %v, want echo of requested", result["protocolVersion"])
	}
	// The gateway steers the agent to route through TrustGate rather than wiring
	// upstream MCP servers directly into the client.
	instructions, _ := result["instructions"].(string)
	if !strings.Contains(instructions, "TrustGate") || !strings.Contains(instructions, "bypass") {
		t.Fatalf("initialize must carry governance instructions, got %q", instructions)
	}
}

// Claude's hosted connectors keep the tool list they fetched when the connector
// was added, so the instructions tell the model how to learn what the user has
// now and reach it, instead of sending the user to reconnect.
func TestHandler_Initialize_InstructionsPointPastAStaleToolList(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	_, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	instructions, _ := body["result"].(map[string]any)["instructions"].(string)
	for _, want := range []string{appmcp.SearchToolName, "with no arguments", appmcp.GatewayCallToolName} {
		if !strings.Contains(instructions, want) {
			t.Fatalf("instructions %q do not mention %s", instructions, want)
		}
	}
}

// Claude drops notifications/tools/list_changed from a server that did not
// declare the capability, so advertising it is what makes the push stream
// usable at all.
func TestHandler_Initialize_AdvertisesToolListChanged(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	_, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	capabilities := body["result"].(map[string]any)["capabilities"].(map[string]any)
	tools := capabilities["tools"].(map[string]any)
	if tools["listChanged"] != true {
		t.Fatalf("tools.listChanged = %v, want true", tools["listChanged"])
	}
}

// A client that asks initialize for a revision the gateway does not know is
// answered with one it can speak: never 2026-07-28, which has no initialize
// and which such a client refuses ("Server's protocol version is not
// supported"), as Cursor did when it offered 2025-11-25 before that was listed.
func TestHandler_Initialize_NegotiatesAVersionTheClientSpeaks(t *testing.T) {
	t.Parallel()
	cases := []struct{ requested, want string }{
		{"2025-11-25", "2025-11-25"},
		{"2025-06-18", "2025-06-18"},
		{"2026-07-28", "2026-07-28"},
		{"2025-09-01", "2025-06-18"},
		{"2027-01-01", "2025-11-25"},
		{"", "2025-11-25"},
		{"1999-01-01", "2024-11-05"},
	}
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	for _, tc := range cases {
		_, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+tc.requested+`"}}`)
		result := body["result"].(map[string]any)
		if result["protocolVersion"] != tc.want {
			t.Errorf("requested %q: protocolVersion = %v, want %s", tc.requested, result["protocolVersion"], tc.want)
		}
	}
}

func TestHandler_ToolsList_ComposedSurface(t *testing.T) {
	t.Parallel()
	composer := mocks.NewComposer(t)
	composer.EXPECT().ListTools(mock.MatchedBy(func(ctx context.Context) bool {
		original := requestmeta.FromContext(ctx)
		return original != nil && original.IP != "" && len(original.Headers["Content-Type"]) == 1
	}), mock.Anything).
		Return([]appmcp.Tool{{Name: "gh_search"}}, nil).Once()
	app := newApp(t, composer, consumerdomain.TypeMCP, true)

	status, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d", status)
	}
	tools := body["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "gh_search" {
		t.Fatalf("tools = %v", tools)
	}
}

func TestHandler_ToolsList_RecordsClientRevision(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{"": false, "2025-06-18": false, "2025-11-25": false, "2026-07-28": true}
	for header, typed := range cases {
		t.Run("header "+header, func(t *testing.T) {
			t.Parallel()
			composer := mocks.NewComposer(t)
			composer.EXPECT().ListTools(mock.MatchedBy(func(ctx context.Context) bool {
				return appmcp.ClientAcceptsTypedOutput(ctx) == typed
			}), mock.Anything).Return([]appmcp.Tool{{Name: "gh_search"}}, nil).Once()
			app := newApp(t, composer, consumerdomain.TypeMCP, true)

			req := httptest.NewRequest(fiber.MethodPost, mcpPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
			if header != "" {
				req.Header.Set("MCP-Protocol-Version", header)
			}
			res, err := app.Test(req, -1)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			_ = res.Body.Close()
			if res.StatusCode != fiber.StatusOK {
				t.Fatalf("status = %d", res.StatusCode)
			}
		})
	}
}

func TestHandler_ToolsCall_PassesUpstreamRPCErrorThrough(t *testing.T) {
	t.Parallel()
	composer := mocks.NewComposer(t)
	expectToolCall(composer, "boom", nil, &appmcp.RPCError{Code: -32099, Message: "upstream exploded"})
	app := newApp(t, composer, consumerdomain.TypeMCP, true)

	status, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"boom"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("JSON-RPC errors must ride on HTTP 200, got %d", status)
	}
	rpcErr := body["error"].(map[string]any)
	if rpcErr["code"].(float64) != -32099 || rpcErr["message"] != "upstream exploded" {
		t.Fatalf("error = %v, want upstream error verbatim", rpcErr)
	}
}

// The consent refusal must reach the agent, so it rides on HTTP 200 carrying
// the JSON-RPC error and the connect URL. Any 4xx here is read by MCP clients
// as a transport failure: they drop the connection and restart authentication
// without ever parsing the body.
func TestHandler_ToolsCall_ConsentRequiredRidesOn200(t *testing.T) {
	t.Parallel()
	composer := mocks.NewComposer(t)
	composer.EXPECT().Resolve(mock.Anything, mock.Anything, "notion-search").
		Return(nil, &appmcp.ConsentRequiredError{
			Provider: "com.notion/mcp", Ticket: "tk", Path: "/virtual/mcp",
			Cause: appmcp.ConsentCauseRegisteredClientLost,
		}).Once()
	app := newApp(t, composer, consumerdomain.TypeMCP, true)

	status, body := rpcCall(t, app,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"notion-search"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d, want 200 so the client parses the JSON-RPC error", status)
	}
	rpcErr := body["error"].(map[string]any)
	if rpcErr["code"].(float64) != -32003 {
		t.Fatalf("code = %v, want -32003", rpcErr["code"])
	}
	data := rpcErr["data"].(map[string]any)
	if data["provider"] != "com.notion/mcp" {
		t.Fatalf("provider = %v", data["provider"])
	}
	connectURL, _ := data["connect_url"].(string)
	if !strings.Contains(connectURL, "/virtual/mcp/connect?ticket=tk") {
		t.Fatalf("connect_url = %q, want the consumer's connect page", connectURL)
	}
	// Which condition asked for the reconnect. Without it a client reports every
	// cause as "the session expired" and the real one is only in the gateway's
	// logs.
	if data["cause"] != appmcp.ConsentCauseRegisteredClientLost {
		t.Fatalf("cause = %v, want the condition that produced the prompt", data["cause"])
	}
}

// A name no registry owns is invalid params, and the message is the unknown-tool
// text rather than another server's consent prompt (ENG-2178).
func TestHandler_ToolsCall_UnknownToolIsInvalidParams(t *testing.T) {
	t.Parallel()
	composer := mocks.NewComposer(t)
	composer.EXPECT().Resolve(mock.Anything, mock.Anything, "ghost").
		Return(nil, &appmcp.UnknownToolError{Name: "ghost"}).Once()
	app := newApp(t, composer, consumerdomain.TypeMCP, true)

	status, body := rpcCall(t, app,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ghost"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d, want 200 so the client parses the JSON-RPC error", status)
	}
	rpcErr := body["error"].(map[string]any)
	if rpcErr["code"].(float64) != -32602 {
		t.Fatalf("code = %v, want -32602", rpcErr["code"])
	}
	if msg, _ := rpcErr["message"].(string); msg != "Unknown tool: ghost" {
		t.Fatalf("message = %q, want the unknown-tool message", msg)
	}
}

// The server that owns the tool is installed but unreachable. The caller is
// told which server and which state, not handed a generic internal error and
// not another server's consent.
func TestHandler_ToolsCall_UnavailableOwnerNamesServer(t *testing.T) {
	t.Parallel()
	composer := mocks.NewComposer(t)
	composer.EXPECT().Resolve(mock.Anything, mock.Anything, "graphite_list_diffs").
		Return(nil, &appmcp.ServerNotServingError{Server: "Graphite", State: appmcp.InventoryStateUnavailable}).Once()
	app := newApp(t, composer, consumerdomain.TypeMCP, true)

	status, body := rpcCall(t, app,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"graphite_list_diffs"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d, want 200 so the client parses the JSON-RPC error", status)
	}
	rpcErr := body["error"].(map[string]any)
	if rpcErr["code"].(float64) != -32603 {
		t.Fatalf("code = %v, want -32603", rpcErr["code"])
	}
	msg, _ := rpcErr["message"].(string)
	if msg != `mcp: server "Graphite" is unavailable` {
		t.Fatalf("message = %q, want the server and its state", msg)
	}
}

// A tool the toolkit forbids is reported to the agent as a policy denial over
// HTTP 200, so the client surfaces the reason instead of failing the transport.
func TestHandler_ToolsCall_ToolNotPermittedRidesOn200(t *testing.T) {
	t.Parallel()
	composer := mocks.NewComposer(t)
	composer.EXPECT().Resolve(mock.Anything, mock.Anything, "notion-search").
		Return(nil, &appmcp.ToolNotPermittedError{Tool: "notion-search"}).Once()
	app := newApp(t, composer, consumerdomain.TypeMCP, true)

	status, body := rpcCall(t, app,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"notion-search"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d, want 200 so the client parses the JSON-RPC error", status)
	}
	rpcErr := body["error"].(map[string]any)
	if rpcErr["code"].(float64) != -32001 {
		t.Fatalf("code = %v, want the policy-blocked code", rpcErr["code"])
	}
	if msg, _ := rpcErr["message"].(string); !strings.Contains(msg, "not permitted") {
		t.Fatalf("message = %q, want it to say the tool is not permitted", msg)
	}
}

// A person whose Store access is None is told so: an opaque internal error left
// them, and the SDK, with nothing to act on.
func TestHandler_ToolsCall_StoreInstallDisabledSaysWhy(t *testing.T) {
	t.Parallel()
	composer := mocks.NewComposer(t)
	composer.EXPECT().Resolve(mock.Anything, mock.Anything, "github-search").
		Return(nil, appmcp.ErrStoreInstallDisabled).Once()
	app := newApp(t, composer, consumerdomain.TypeMCP, true)

	status, body := rpcCall(t, app,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"github-search"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d, want 200 so the client parses the JSON-RPC error", status)
	}
	rpcErr := body["error"].(map[string]any)
	if rpcErr["code"].(float64) != -32001 {
		t.Fatalf("code = %v, want the policy-blocked code", rpcErr["code"])
	}
	if msg, _ := rpcErr["message"].(string); !strings.Contains(msg, "turned off for you") {
		t.Fatalf("message = %q, want it to say installing is off", msg)
	}
}

// serverInfo.version carries a fingerprint of the tool surface, so a client
// that caches a server's tool list keyed on its reported version re-lists once
// the consumer gains or loses a registry. A constant "1.0" left a newly
// attached registry invisible no matter how often the client reconnected.
func TestHandler_Initialize_VersionTracksTheToolSurface(t *testing.T) {
	t.Parallel()
	reg := func(name string) *registrydomain.Registry {
		r, err := registrydomain.NewMCPRegistry(
			ids.New[ids.GatewayKind](), name, "",
			&registrydomain.MCPTarget{URL: "https://" + name + ".example.com/mcp"},
		)
		if err != nil {
			t.Fatalf("registry: %v", err)
		}
		return r
	}
	notion, linear := reg("notion"), reg("linear")

	versionFor := func(regs ...*registrydomain.Registry) string {
		app := newAppWithRegistries(t, regs...)
		_, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
		info := body["result"].(map[string]any)["serverInfo"].(map[string]any)
		return info["version"].(string)
	}

	one := versionFor(notion)
	if !strings.HasPrefix(one, "1.0+") {
		t.Fatalf("version = %q, want the implementation version plus a fingerprint", one)
	}
	if again := versionFor(notion); again != one {
		t.Fatalf("version is unstable for the same configuration: %q vs %q", one, again)
	}
	// Order must not matter, only the set.
	if versionFor(notion, linear) != versionFor(linear, notion) {
		t.Fatal("version must not depend on registry ordering")
	}
	if two := versionFor(notion, linear); two == one {
		t.Fatalf("version %q did not change after attaching a registry", two)
	}
}

// Federation skips upstreams pending consent, so connecting an account on the
// connect page adds tools without changing any registry. The reported version
// has to move with the caller's credentials too, or Claude keeps replaying the
// tool list it cached against the previous version.
func TestHandler_Initialize_VersionTracksConnectedAccounts(t *testing.T) {
	t.Parallel()
	gwID := ids.New[ids.GatewayKind]()
	linear, err := registrydomain.NewMCPRegistry(gwID, "linear", "", &registrydomain.MCPTarget{
		URL: "https://linear.example.com/mcp",
		Auth: &registrydomain.MCPAuth{
			Mode:         registrydomain.MCPAuthModeForwarded,
			Provider:     "linear",
			ClientID:     "cid",
			AuthorizeURL: "https://linear.example.com/authorize",
			TokenURL:     "https://linear.example.com/token",
		},
	})
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	linkedAt := time.Date(2026, 8, 28, 9, 0, 0, 0, time.UTC)

	versionWith := func(creds []*vaultdomain.Credential) string {
		vault := vaultmocks.NewRepository(t)
		vault.EXPECT().ListByPrincipal(mock.Anything, gwID, "alice").Return(creds, nil)
		app := newAppWithVault(t, gwID, linear, vault)
		_, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
		return body["result"].(map[string]any)["serverInfo"].(map[string]any)["version"].(string)
	}

	pending := versionWith(nil)
	linked := versionWith([]*vaultdomain.Credential{{Provider: "linear", UpdatedAt: linkedAt}})
	reconnected := versionWith([]*vaultdomain.Credential{{Provider: "linear", UpdatedAt: linkedAt.Add(time.Hour)}})
	unrelated := versionWith([]*vaultdomain.Credential{{Provider: "notion", UpdatedAt: linkedAt}})

	if linked == pending {
		t.Fatalf("version %q did not change after connecting the provider", linked)
	}
	if reconnected == linked {
		t.Fatalf("version %q did not change after reconnecting the provider", reconnected)
	}
	// A provider this consumer does not federate moves the version too, and
	// that is the trade taken deliberately. The version is now the same surface
	// the notification stream watches — every credential, install and grant of
	// this caller — because narrowing it to the consumer's own registries is
	// what left the MCP Store, whose consumer holds none, reporting one
	// unchanging version to every client forever. A spurious re-list costs one
	// tools/list; a missed one costs a person finding a menu item.
	if unrelated == pending {
		t.Fatalf("version %q did not move when the caller connected an account", unrelated)
	}
}

// newAppWithVault builds an MCP consumer bound to one registry and authenticated
// as a fixed principal, so a test can observe how the caller's stored
// credentials reach the initialize response.
func newAppWithVault(
	t *testing.T,
	gwID ids.GatewayID,
	registry *registrydomain.Registry,
	vault vaultdomain.Repository,
) *fiber.App {
	t.Helper()
	authID := ids.New[ids.AuthKind]()
	cons := &consumerdomain.Consumer{
		ID:        ids.New[ids.ConsumerKind](),
		GatewayID: gwID,
		Name:      "virtual",
		Type:      consumerdomain.TypeMCP,
		Slug:      "virtual",
		Active:    true,
		AuthIDs:   []ids.AuthID{authID},
	}
	data := appconsumer.NewData(gwID, []appconsumer.RoutableConsumer{
		{Consumer: cons, Registries: []*registrydomain.Registry{registry}},
	})

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), authID)
		ctx = appconsumer.WithData(ctx, data)
		ctx = identity.WithPrincipal(ctx, &identity.Principal{
			Subject: "alice",
			Method:  identity.MethodJWT,
		})
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(
		mcphttp.NewRPCGateway(mocks.NewComposer(t), noopRunner(), nil),
		appmcp.NewSurfaceWatcher(vault, nil),
	)
	app.Post(mcpPath, handler.Handle)
	return app
}

func TestHandler_ServerDiscover_ReturnsModernResult(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	status, body := rpcCall(t, app, `{
		"jsonrpc": "2.0",
		"id": 1,
		"method": "server/discover",
		"params": {
			"_meta": {
				"io.modelcontextprotocol/protocolVersion": "2026-07-28",
				"io.modelcontextprotocol/clientInfo": {"name": "Anthropic/ClaudeAI", "version": "1.0.0"},
				"io.modelcontextprotocol/clientCapabilities": {
					"extensions": {
						"io.modelcontextprotocol/ui": {
							"mimeTypes": ["text/html;profile=mcp-app"]
						}
					}
				}
			}
		}
	}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if _, ok := body["error"]; ok {
		t.Fatalf("unexpected JSON-RPC error: %v", body["error"])
	}
	result := body["result"].(map[string]any)
	if result["resultType"] != "complete" {
		t.Fatalf("resultType = %v, want complete", result["resultType"])
	}
	// A client probing with 2026-07-28 gets it back, and initialize will
	// negotiate it: what discover advertises and what initialize accepts are
	// one list, because a client told about a revision the handshake then
	// refuses is downgraded silently and goes on applying the newer rules.
	versions, _ := result["supportedVersions"].([]any)
	if len(versions) == 0 || versions[0] != "2026-07-28" {
		t.Fatalf("supportedVersions = %v, want the newest revision first", versions)
	}
	if result["cacheScope"] != "private" {
		t.Fatalf("cacheScope = %v, want private", result["cacheScope"])
	}
	capabilities := result["capabilities"].(map[string]any)
	for _, kind := range []string{"tools", "prompts", "resources"} {
		if _, ok := capabilities[kind]; !ok {
			t.Fatalf("capabilities missing %s: %v", kind, capabilities)
		}
	}
}

func TestHandler_UnknownMethod_MapsToMethodNotFound(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	_, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":3,"method":"tools/subscribe"}`)
	if code := body["error"].(map[string]any)["code"].(float64); code != -32601 {
		t.Fatalf("code = %v, want -32601 method not found", code)
	}
}

func TestHandler_Notification_Returns202(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	status, _ := rpcCall(t, app, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if status != fiber.StatusAccepted {
		t.Fatalf("status = %d, want 202", status)
	}
}

func TestHandler_ParseError(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	_, body := rpcCall(t, app, `{not json`)
	if code := body["error"].(map[string]any)["code"].(float64); code != -32700 {
		t.Fatalf("code = %v, want -32700 parse error", code)
	}
}

func TestHandler_CredentialNotAllowed_Forbidden(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, false)
	status, _ := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != fiber.StatusForbidden {
		t.Fatalf("status = %d, want 403 for a credential not attached to the consumer", status)
	}
}

func TestHandler_NonMCPConsumer_NotFound(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeLLM, true)
	status, _ := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if status != fiber.StatusNotFound {
		t.Fatalf("status = %d, want 404 for a non-MCP consumer", status)
	}
}

func TestHandler_GETIs405(t *testing.T) {
	t.Parallel()
	app := newApp(t, mocks.NewComposer(t), consumerdomain.TypeMCP, true)
	req := httptest.NewRequest(fiber.MethodGet, mcpPath, nil)
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != fiber.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405 (anything else loops MCP clients)", res.StatusCode)
	}
	if allow := res.Header.Get(fiber.HeaderAllow); allow != fiber.MethodPost {
		t.Fatalf("Allow = %q, want POST", allow)
	}
}

func TestHandler_StampsJWTEmailOnTrace(t *testing.T) {
	t.Parallel()
	authID := ids.New[ids.AuthKind]()
	gwID := ids.New[ids.GatewayKind]()
	cons := &consumerdomain.Consumer{
		ID:        ids.New[ids.ConsumerKind](),
		GatewayID: gwID,
		Name:      "virtual",
		Type:      consumerdomain.TypeMCP,
		Slug:      "virtual",
		Active:    true,
		AuthIDs:   []ids.AuthID{authID},
	}
	data := appconsumer.NewData(gwID, []appconsumer.RoutableConsumer{{Consumer: cons}})
	rt := trace.New("trace-id", trace.Metadata{})
	principal := &identity.Principal{
		Subject: "user-1",
		Method:  identity.MethodJWT,
		Claims:  map[string]any{"email": "ada@example.com"},
	}

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), authID)
		ctx = appconsumer.WithData(ctx, data)
		ctx = identity.WithPrincipal(ctx, principal)
		ctx = trace.NewContext(ctx, rt)
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(
		mcphttp.NewRPCGateway(mocks.NewComposer(t), noopRunner(), nil),
		nil,
	)
	app.Post(mcpPath, handler.Handle)

	status, _ := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d", status)
	}
	meta := rt.Metadata()
	if meta.PrincipalSubject != "user-1" {
		t.Fatalf("subject = %q, want user-1", meta.PrincipalSubject)
	}
	if meta.PrincipalMethod != string(identity.MethodJWT) {
		t.Fatalf("method = %q, want jwt", meta.PrincipalMethod)
	}
	if meta.PrincipalEmail != "ada@example.com" {
		t.Fatalf("email = %q, want ada@example.com", meta.PrincipalEmail)
	}
	if meta.AuthKind != "" {
		t.Fatalf("auth kind = %q, want none for a token", meta.AuthKind)
	}
}

func TestHandler_StampsVaultEmailOnAPIKeyTrace(t *testing.T) {
	t.Parallel()
	authID := ids.New[ids.AuthKind]()
	gwID := ids.New[ids.GatewayKind]()
	cons := &consumerdomain.Consumer{
		ID:        ids.New[ids.ConsumerKind](),
		GatewayID: gwID,
		Name:      "virtual",
		Type:      consumerdomain.TypeMCP,
		Slug:      "virtual",
		Active:    true,
		AuthIDs:   []ids.AuthID{authID},
	}
	data := appconsumer.NewData(gwID, []appconsumer.RoutableConsumer{{Consumer: cons}})
	rt := trace.New("trace-id", trace.Metadata{})
	principal := &identity.Principal{Subject: "dogfood-key", Method: identity.MethodAPIKey}
	vault := vaultmocks.NewRepository(t)
	// The credential's name is what called; the account it reaches belongs to
	// the application, so the vault is read under the consumer's subject.
	// Read twice per handshake: once for the trace's email, once for the surface
	// version. The watcher caches, so the second is usually free.
	vault.EXPECT().
		ListByPrincipal(mock.Anything, gwID, consumerdomain.AppSubject(cons.ID)).
		Return([]*vaultdomain.Credential{{AccountRef: "ada@gmail.com", Provider: "google"}}, nil)

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		ctx := appconsumer.WithAuthID(c.UserContext(), authID)
		ctx = appconsumer.WithData(ctx, data)
		ctx = identity.WithPrincipal(ctx, principal)
		ctx = trace.NewContext(ctx, rt)
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(
		mcphttp.NewRPCGateway(mocks.NewComposer(t), noopRunner(), nil),
		appmcp.NewSurfaceWatcher(vault, nil),
	)
	app.Post(mcpPath, handler.Handle)

	status, _ := rpcCall(t, app, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if status != fiber.StatusOK {
		t.Fatalf("status = %d", status)
	}
	meta := rt.Metadata()
	if meta.PrincipalSubject != "dogfood-key" {
		t.Fatalf("subject = %q, want dogfood-key", meta.PrincipalSubject)
	}
	if meta.PrincipalMethod != string(identity.MethodAPIKey) {
		t.Fatalf("method = %q, want api_key", meta.PrincipalMethod)
	}
	if meta.PrincipalEmail != "ada@gmail.com" {
		t.Fatalf("email = %q, want ada@gmail.com", meta.PrincipalEmail)
	}
	if meta.AuthKind != trace.AuthKindApplication {
		t.Fatalf("auth kind = %q, want application", meta.AuthKind)
	}
}

// A group key on the Store is attributed as the proxy plane attributes it: a
// personal key, with its spend on the group it is held for.
func TestHandler_StampsTheGroupKeyOnTheStoreTrace(t *testing.T) {
	t.Parallel()
	const storePath = "/store/mcp"
	gwID := ids.New[ids.GatewayKind]()
	data := appconsumer.NewData(gwID, nil)
	rt := trace.New("trace-id", trace.Metadata{})
	principal := &identity.Principal{Subject: "alice", Method: identity.MethodPersonalKey}

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		c.Locals(middleware.KeyGroupIDLocal, "g-data")
		ctx := appconsumer.WithAuthID(c.UserContext(), ids.New[ids.AuthKind]())
		ctx = appconsumer.WithGatewayID(ctx, gwID)
		ctx = appconsumer.WithData(ctx, data)
		ctx = identity.WithPrincipal(ctx, principal)
		ctx = trace.NewContext(ctx, rt)
		c.SetUserContext(ctx)
		return c.Next()
	})
	handler := mcphttp.NewHandler(
		mcphttp.NewRPCGateway(mocks.NewComposer(t), noopRunner(), nil),
		nil,
	)
	app.Post(storePath, handler.Handle)

	req := httptest.NewRequest(fiber.MethodPost, storePath,
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`))
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	res, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != fiber.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	meta := rt.Metadata()
	if meta.AuthKind != trace.AuthKindPersonal {
		t.Fatalf("auth kind = %q, want personal", meta.AuthKind)
	}
	if meta.AuthGroupID != "g-data" {
		t.Fatalf("auth group = %q, want g-data", meta.AuthGroupID)
	}
}

// A missing or refused per-user header value is something the person types,
// not an account to connect: the message says so and never names the header.
// The Employee Portal lists only Store servers, so only the Store's message
// names it. The data a client reads is unchanged.
func TestHandler_ToolsCall_UserHeaderConsentMessage(t *testing.T) {
	t.Parallel()
	for cause, want := range map[string]string{
		appmcp.ConsentCauseUserHeaderMissing:    "keyed needs a value only you can provide",
		appmcp.ConsentCauseUserHeaderRejected:   "keyed refused the value you entered",
		appmcp.ConsentCauseUserHeaderUnreadable: "the value you entered for keyed can no longer be used",
	} {
		for path, portal := range map[string]bool{"/store/mcp": true, "/virtual/mcp": false} {
			composer := mocks.NewComposer(t)
			composer.EXPECT().Resolve(mock.Anything, mock.Anything, "keyed-search").
				Return(nil, &appmcp.ConsentRequiredError{Provider: "keyed", Ticket: "tk", Path: path, Cause: cause}).Once()
			app := newApp(t, composer, consumerdomain.TypeMCP, true)

			_, body := rpcCall(t, app, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"keyed-search"}}`)
			rpcErr := body["error"].(map[string]any)
			msg, _ := rpcErr["message"].(string)
			if rpcErr["code"].(float64) != -32003 {
				t.Fatalf("%s %s: code = %v, want -32003", cause, path, rpcErr["code"])
			}
			for _, part := range []string{"user consent required: ", want, path + "/connect?ticket=tk"} {
				if !strings.Contains(msg, part) {
					t.Fatalf("%s %s: message %q lacks %q", cause, path, msg, part)
				}
			}
			if strings.Contains(msg, "Employee Portal") != portal {
				t.Fatalf("%s %s: message %q, want Employee Portal mentioned = %v", cause, path, msg, portal)
			}
			if strings.Contains(msg, "X-") {
				t.Fatalf("%s %s: message names a header: %q", cause, path, msg)
			}
			data := rpcErr["data"].(map[string]any)
			if data["cause"] != cause || !strings.Contains(data["connect_url"].(string), "/connect?ticket=tk") {
				t.Fatalf("%s %s: data = %v", cause, path, data)
			}
		}
	}
}
