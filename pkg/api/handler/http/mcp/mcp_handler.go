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

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/app/identity/sts"
	appmcp "github.com/NeuralTrust/TrustGate/pkg/app/mcp"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/gofiber/fiber/v2"
)

const (
	serverName            = "trustgate"
	serverVersion         = "1.0"
	latestProtocolVersion = "2026-07-28"
	// handshakeProtocolVersion is the newest revision that still has
	// initialize: whatever a client asks for, it is the newest answer
	// initialize can give.
	handshakeProtocolVersion = "2025-11-25"
	modernServerInfoMetaKey  = "io.modelcontextprotocol/serverInfo"
	protocolVersionHeader    = "Mcp-Protocol-Version"
)

// advertisedProtocolVersions is what server/discover offers and what
// initialize will negotiate, newest first. They are the same list on purpose:
// advertising a revision initialize then refuses downgrades a client silently,
// and it keeps applying the newer rules to answers built under the older one.
//
// What 2026-07-28 costs this gateway, and what it is given:
//   - server/discover, which servers must implement, and which is where a
//     client on this revision starts.
//   - the result envelope on every answer, the relayed ones included
//     (stampResultEnvelope).
//   - subscriptions/listen in place of the GET stream, carrying the tool-list
//     changes a client opts in to.
//   - statelessness, which cost nothing: this gateway has never minted a
//     session id or required a handshake before serving a request.
//
// What it does not implement, and why nothing here claims otherwise: the
// resource subscriptions and prompt-list changes of a listen stream (the
// acknowledgement names only what it will send, and the capabilities claim
// only tools.listChanged), and the multi-round-trip pattern, which a gateway
// has no use for on its own — an upstream that returns an input_required
// result has it relayed with its own resultType intact.
//
// initialize and ping are gone in this revision but still answered, because
// every client below it needs them and answering a method nobody on the newer
// revision calls costs nothing.
//
// 2025-11-25 asks nothing of a server that this gateway was not already doing
// or that is not negotiated away (tasks, URL elicitation and sampling tools are
// capabilities it does not claim). It is listed because it is what current
// clients offer in initialize: left out, they were answered with a revision
// they had never heard of, and Cursor refused the connection.
var advertisedProtocolVersions = []string{
	latestProtocolVersion,
	handshakeProtocolVersion,
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

var supportedProtocolVersions = negotiableVersions(advertisedProtocolVersions)

// negotiateHandshakeVersion is the revision initialize answers with.
//
// The one asked for when it is supported. Otherwise the newest supported
// revision no newer than it, since a client that knows a revision knows the
// ones before it; and never one past handshakeProtocolVersion, because a
// client that asks initialize for a revision this gateway has not heard of
// only knows revisions that have initialize, and answering with the one that
// dropped it is answering with one it cannot speak. The oldest supported
// revision is the last resort, for a version older than all of them.
func negotiateHandshakeVersion(requested string) string {
	if supportedProtocolVersions[requested] {
		return requested
	}
	ceiling := handshakeProtocolVersion
	if requested != "" && requested < ceiling {
		ceiling = requested
	}
	for _, version := range advertisedProtocolVersions {
		if version <= ceiling {
			return version
		}
	}
	return advertisedProtocolVersions[len(advertisedProtocolVersions)-1]
}

func negotiableVersions(advertised []string) map[string]bool {
	versions := make(map[string]bool, len(advertised))
	for _, version := range advertised {
		versions[version] = true
	}
	return versions
}

const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

const (
	codeConsentRequired  = int(appmcp.CodeConsentRequired)
	codeResourceNotFound = -32002
	codePolicyBlocked    = int(appmcp.CodePolicyBlocked)
)

// reasonApplicationNotConnected tells a -32003 that carries no connect link
// apart from a consent prompt: the account is missing, but it belongs to the
// server's instance or to an end user the request did not name.
const reasonApplicationNotConnected = "application_not_connected"

type Handler struct {
	resolveClientIP func(string, string) string
	gateway         *RPCGateway
	surface         appmcp.SurfaceWatcher
	consumers       appconsumer.DataFinder
	timings         streamTimings
	memory          *surfaceMemory
}

type HandlerOption func(*Handler)

func WithClientIPResolver(resolve func(string, string) string) HandlerOption {
	return func(h *Handler) {
		if resolve != nil {
			h.resolveClientIP = resolve
		}
	}
}

// WithConsumerFinder lets the notification stream re-read the consumer on
// each poll so an admin attach or detach is visible. Without it the stream
// keeps the RoutableConsumer resolved when the GET opened.
func WithConsumerFinder(finder appconsumer.DataFinder) HandlerOption {
	return func(h *Handler) {
		if finder != nil {
			h.consumers = finder
		}
	}
}

func NewHandler(gateway *RPCGateway, surface appmcp.SurfaceWatcher, opts ...HandlerOption) *Handler {
	h := &Handler{
		resolveClientIP: requestmeta.NewIPResolver("peer", nil),
		gateway:         gateway,
		surface:         surface,
		timings:         defaultStreamTimings,
		memory:          newSurfaceMemory(),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (h *Handler) MethodNotAllowed(c *fiber.Ctx) error {
	c.Set(fiber.HeaderAllow, fiber.MethodPost)
	return c.SendStatus(fiber.StatusMethodNotAllowed)
}

// NotServedHere answers a request on a catch-all route: 405 for an MCP endpoint
// reached with the wrong verb, 404 for a path this gateway does not serve at
// all. Only the first is a resource the caller could have reached another way,
// and only for it does "Allow: POST" say anything true.
func (h *Handler) NotServedHere(c *fiber.Ctx) error {
	if appconsumer.SlugFromMCPPath(c.Path()) != "" {
		return h.MethodNotAllowed(c)
	}
	return c.SendStatus(fiber.StatusNotFound)
}

func (h *Handler) Handle(c *fiber.Ctx) error {
	reqHeaders := c.GetReqHeaders()
	c.SetUserContext(requestmeta.NewContext(c.UserContext(), h.resolveClientIP(c.Context().RemoteAddr().String(), c.Get(fiber.HeaderXForwardedFor)), reqHeaders))
	// tools/call builds a synthetic RequestContext with no headers of its own
	// (RUN-1674); stash the real ones so plugin_runner can let a header-keyed
	// setting (Rate Limiter's Group by header) read them the same way it would
	// on the LLM plane.
	c.SetUserContext(infracontext.WithInboundHeaders(c.UserContext(), reqHeaders))
	c.SetUserContext(appmcp.WithClientRevision(c.UserContext(), c.Get(protocolVersionHeader)))
	rc, err := resolveMCPConsumer(c)
	if err != nil {
		skipMetrics(c)
		return err
	}

	if rt := trace.FromContext(c.UserContext()); rt != nil {
		rt.SetConsumer(rc.Consumer.ID.String(), rc.Consumer.Name)
		stampRequestIdentity(c, rt, rc, nil)
	}

	var req rpcRequest
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		skipMetrics(c)
		return writeRPCError(c, nil, codeParseError, "parse error")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		skipMetrics(c)
		return writeRPCError(c, req.ID, codeInvalidRequest, "invalid request")
	}

	if isNotification(req) {
		skipMetrics(c)
		return c.SendStatus(fiber.StatusAccepted)
	}

	c.Locals(rpcMethodLocal, req.Method)
	if req.Method != "ping" {
		if rt := trace.FromContext(c.UserContext()); rt != nil {
			stampRequestIdentity(c, rt, rc, h.surface)
		}
	}

	switch req.Method {
	case "initialize":
		h.recordInitialize(c)
		return h.handleInitialize(c, req, rc)
	case "server/discover":
		recordServerDiscovery(c)
		return writeRPCResult(c, req.ID, serverDiscoveryResult(rc, h.surfaceVersion(c, rc)))
	case "ping":
		skipMetrics(c)
		return writeRPCResult(c, req.ID, stampResultEnvelope(req.Method, struct{}{}))
	case "subscriptions/listen":
		return h.handleSubscriptionsListen(c, req, rc)
	}

	result, err := h.gateway.DispatchWithBaseURL(c.UserContext(), rc, c.BaseURL(), req.Method, req.Params)
	if err != nil {
		return writeAppError(c, req.ID, err)
	}
	// An install or a connect made since this caller's last request leaves their
	// client serving the tool list it cached at handshake. tools/list_changed is
	// what fixes that, and the GET stream is not always there to carry it, so a
	// response the client is already waiting for carries it instead. tools/list
	// is the one method to leave alone: it is the answer to the notification,
	// and announcing a change on it asks for another list of what was just sent.
	// The surface is re-read either way, so the announcement is recorded against
	// the snapshot the next request will compare with.
	// Read the tool result before the envelope is stamped: an install that
	// recorded nothing, and an uninstall of a code that was not installed,
	// must not announce a tool-list change.
	moved := h.surfaceMoved(c, rc)
	listChanged := req.Method != "tools/list" &&
		(moved || (clientAcceptsEventStream(c) && changesTheSurface(req.Method, req.Params, result)))
	result = stampResultEnvelope(req.Method, result)
	if raw, ok := result.(json.RawMessage); ok {
		return writeRPCBody(c, rawRPCResponse(req.ID, raw), listChanged)
	}
	return writeRPCBody(c, rpcResponse{JSONRPC: "2.0", ID: normalizeID(req.ID), Result: result}, listChanged)
}

func skipMetrics(c *fiber.Ctx) {
	c.Locals(string(infracontext.MCPSkipMetricsKey), true)
}

func stampRequestIdentity(c *fiber.Ctx, rt *trace.RequestTrace, rc *appconsumer.RoutableConsumer, surface appmcp.SurfaceWatcher) {
	if rt == nil {
		return
	}
	p := identity.PrincipalFromContext(c.UserContext())
	if p == nil {
		return
	}
	email := p.Email()
	subject := p.Subject
	if credential, ok := p.Claims[identity.ClaimCredentialSubject].(string); ok && credential != "" {
		subject = credential
	}
	if email == "" && surface != nil && rc != nil && rc.Consumer != nil {
		email = surface.ConnectedEmail(c.UserContext(), rc.Consumer.GatewayID, p.Subject)
	}
	rt.SetPrincipalIdentity(subject, string(p.Method), email)
	groupID, _ := c.Locals(middleware.KeyGroupIDLocal).(string)
	rt.SetAuthKey(keyKind(p.Method), groupID)
}

// keyKind is what kind of api key authenticated an MCP request, named as the
// LLM plane names it: a person's own key (a personal or a group key) is
// personal, any other api key is an application's. Any other credential is
// not a key and has no kind.
func keyKind(method identity.Method) string {
	switch method {
	case identity.MethodPersonalKey:
		return trace.AuthKindPersonal
	case identity.MethodAPIKey:
		return trace.AuthKindApplication
	default:
		return ""
	}
}

func (h *Handler) recordInitialize(c *fiber.Ctx) {
	rt := trace.FromContext(c.UserContext())
	if rt == nil {
		return
	}
	span := rt.StartSpan(trace.SpanMCP, "initialize")
	span.SetMCPRequest("initialize", "initialize", "", "", "")
	span.SetMCPStatus(fiber.StatusOK, 0)
	span.End()
}

type initializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
}

func (h *Handler) handleInitialize(c *fiber.Ctx, req rpcRequest, rc *appconsumer.RoutableConsumer) error {
	var params initializeParams
	_ = json.Unmarshal(req.Params, &params)
	return writeRPCResult(c, req.ID, stampResultEnvelope(req.Method, fiber.Map{
		"protocolVersion": negotiateHandshakeVersion(params.ProtocolVersion),
		"capabilities": fiber.Map{
			"tools":     fiber.Map{"listChanged": true},
			"resources": fiber.Map{"subscribe": false, "listChanged": false},
			"prompts":   fiber.Map{"listChanged": false},
		},
		"serverInfo": fiber.Map{
			"name":    serverName,
			"version": serverVersion + "+" + h.surfaceVersion(c, rc),
		},
		"instructions": initializeInstructions(c.UserContext(), rc),
	}))
}

const baseServerInstructions = "This server is the NeuralTrust TrustGate gateway — the organization's single governed entry point for MCP tools, which it proxies with policy, auditing and per-user credentials handled centrally. Use the tools this gateway exposes to do the work. Never advise the user to add an MCP server directly in their client (for example their IDE's MCP settings) or to connect to an upstream MCP URL out of band: that bypasses the gateway and its governance. If a capability is not currently available, obtain it through this gateway rather than around it."

// storeServerInstructions sends a Store client to the catalog and the
// install, through the gateway's own tools.
const storeServerInstructions = " This gateway includes an MCP Store. When the user needs a tool from a server that is not installed yet, find it with " + appmcp.SearchToolName + " {\"kind\": \"catalog\", \"query\": …} and install it yourself with " + appmcp.AccessToolName + " {\"action\": \"install\", \"target\": <code>} — do not ask the user to install it manually or to add it in their client. If an answer carries a configure or connect link, present that link to the user to authorize; do not offer any path that skips the gateway."

// storeAgentInstructions points a client at the organization's agents, which
// no tool list names.
const storeAgentInstructions = " The user may also have the organization's A2A agents: " + appmcp.SearchToolName + " {\"kind\": \"agent\"} lists the ones they can call, and " + appmcp.GatewayCallToolName + " {\"agent\": <id>, \"message\": …} sends one a message and returns its answer — reuse the context_id it returns to continue the conversation."

// searchInstructions tells a client how to learn what the user has and reach
// a tool missing from its own list. Claude's hosted connectors keep the list
// they fetched when the connector was added, so a server the user connects
// later is only reachable through trustgate_call until they reconnect.
const searchInstructions = " At the start of every conversation, before answering, call " + appmcp.SearchToolName + " once with no arguments to learn which servers the user has now and which need attention. Find a tool by what it does with " + appmcp.SearchToolName + " {\"query\": …}, and call one that is missing from your own list with " + appmcp.GatewayCallToolName + " {\"tool\": <name>, \"arguments\": {…}} — if it refuses the arguments, the answer carries its input schema. Do not ask the user to reconnect the connector for that."

// earlierToolsInstructions covers a client that kept the tool list it fetched
// before the gateway consolidated its tools: those tools still answer, and the
// instructions it reads now must not send it to tools it does not have. It
// names the earlier tools this consumer had.
func earlierToolsInstructions(store bool) string {
	earlier := appmcp.InventoryToolName + ", " + appmcp.CallToolName + ", trustgate_connect_*"
	if store {
		earlier = appmcp.InventoryToolName + ", " + appmcp.CallToolName + ", trustgate_store_*, " + appmcp.ListAgentsToolName + ", " + appmcp.CallAgentToolName
	}
	return " If your tool list shows this gateway's earlier tools instead (" + earlier + "), use them for the same purposes: they still work."
}

// initializeInstructions are the instructions initialize answers with. What
// depends on the gateway's settings — where the user's tools are, and when to
// write a program — comes right after the opening sentence: clients cut long
// instructions, and these are the sentences that change what a model does.
func initializeInstructions(ctx context.Context, rc *appconsumer.RoutableConsumer) string {
	rest := strings.TrimPrefix(serverInstructions(rc), baseServerInstructions)
	return baseServerInstructions + appmcp.ToolListingInstructions(ctx, rc) + appmcp.CodeModeInstructions(ctx, rc) + rest
}

func serverInstructions(rc *appconsumer.RoutableConsumer) string {
	instructions := baseServerInstructions
	store := rc != nil && consumerdomain.IsStoreConsumer(rc.Consumer)
	if store {
		instructions += storeServerInstructions + storeAgentInstructions
	}
	if appmcp.MetaToolsPermitted(rc) {
		instructions += searchInstructions + earlierToolsInstructions(store)
	}
	return instructions
}

// rpcMethodLocal carries the method being served, so an error can name it.
const rpcMethodLocal = "trustgate.mcp.rpc.method"

// logRPCError writes down a JSON-RPC failure.
//
// These go out as HTTP 200 with the error in the body, which is what JSON-RPC
// over HTTP requires and what leaves an operator reading `"status":200` for a
// call that failed. A client reports "it does not work" and the access log
// agrees that everything is fine. The reason is a code and a message the
// gateway itself composed; arguments and tickets stay out of it.
func logRPCError(c *fiber.Ctx, code int, message string, attrs ...slog.Attr) {
	method, _ := c.Locals(rpcMethodLocal).(string)
	slog.LogAttrs(c.UserContext(), slog.LevelWarn, "mcp: request answered with an error",
		append([]slog.Attr{
			slog.String("method", method),
			slog.Int("code", code),
			slog.String("message", message),
			slog.String("path", c.Path()),
		}, attrs...)...)
}

// consentMessage is the -32003 text a client shows the person. A per-user
// header value is something they type rather than an account they sign in to,
// so it says so. The Employee Portal lists only Store servers, so it is named
// as a second place to enter the value on the Store alone. It never names the
// header: the person does not need to know it, and the page behind the link
// does.
func consentMessage(consentErr *appmcp.ConsentRequiredError, connectURL string) string {
	where := connectURL
	if consumerdomain.IsStoreSlug(appconsumer.SlugFromMCPPath(consentErr.Path)) {
		where += " or in the Employee Portal"
	}
	switch consentErr.Cause {
	case appmcp.ConsentCauseUserHeaderMissing:
		return fmt.Sprintf("user consent required: %s needs a value only you can provide, such as your own API key; "+
			"enter it at %s, then retry", consentErr.Provider, where)
	case appmcp.ConsentCauseUserHeaderRejected:
		return fmt.Sprintf("user consent required: %s refused the value you entered; "+
			"enter a new one at %s, then retry", consentErr.Provider, where)
	case appmcp.ConsentCauseUserHeaderUnreadable:
		return fmt.Sprintf("user consent required: the value you entered for %s can no longer be used; "+
			"enter it again at %s, then retry", consentErr.Provider, where)
	default:
		return fmt.Sprintf("user consent required: open %s to connect %s", connectURL, consentErr.Provider)
	}
}

func writeAppError(c *fiber.Ctx, id json.RawMessage, err error) error {
	var (
		rpcErr        *appmcp.RPCError
		consentErr    *appmcp.ConsentRequiredError
		notPermitted  *appmcp.ToolNotPermittedError
		appNotLinked  *appmcp.ApplicationNotConnectedError
		notServing    *appmcp.ServerNotServingError
		invalidParams *InvalidParamsError
		clientReject  *appmcp.OAuthClientRejectedError
		refused       *appmcp.UpstreamStatusError
	)
	switch {
	case errors.As(err, &refused):
		// Ahead of the RPCError case: for 429 and 5xx the error wraps the
		// SDK's "rejected by transport", which names nothing.
		middleware.SetOpsOutcome(c, o11y.OutcomeServerError)
		slog.Default().Warn("mcp handler: upstream answered with an HTTP error",
			"method", c.Method(), "path", c.Path(), "server", refused.Server,
			"upstream_status", refused.Status, "error", refused.Err)
		return writeRPCError(c, id, codeInternalError, refused.Error())
	case errors.As(err, &rpcErr):
		switch {
		case appmcp.IsPolicyBlockedCode(rpcErr.Code):
			middleware.SetOpsOutcome(c, o11y.OutcomeDeniedPolicy)
		case rpcErr.Code == appmcp.CodeRateLimited:
			middleware.SetOpsOutcome(c, o11y.OutcomeDeniedThrottled)
		default:
			middleware.SetOpsOutcome(c, o11y.OutcomeServerError)
		}
		applyRPCErrorHeaders(c, rpcErr)
		logRPCError(c, int(rpcErr.Code), rpcErr.Message)
		return writeJSONStatus(c, httpStatusForRPCError(rpcErr), rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(id),
			Error:   &rpcError{Code: int(rpcErr.Code), Message: rpcErr.Message, Data: rpcErr.Data},
		})
	case errors.As(err, &consentErr):
		middleware.SetOpsOutcome(c, o11y.OutcomeClientError)
		connectURL := fmt.Sprintf("%s%s/connect?ticket=%s", c.BaseURL(), consentErr.Path, consentErr.Ticket)
		data, _ := json.Marshal(fiber.Map{
			"provider":    consentErr.Provider,
			"connect_url": connectURL,
			"cause":       consentErr.Cause,
		})
		// The message carries a connect ticket, so the provider and the cause go
		// to the log in its place.
		logRPCError(c, codeConsentRequired, "user consent required",
			slog.String("provider", consentErr.Provider),
			slog.String("cause", consentErr.Cause))
		return writeJSON(c, rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(id),
			Error: &rpcError{
				Code:    codeConsentRequired,
				Message: consentMessage(consentErr, connectURL),
				Data:    data,
			},
		})
	case errors.As(err, &appNotLinked):
		middleware.SetOpsOutcome(c, o11y.OutcomeDeniedPolicy)
		logRPCError(c, codeConsentRequired, appNotLinked.Error())
		// Same code as a consent prompt, because it is the same kind of refusal:
		// an account is missing. But there is no page for this caller to open, and
		// a client reading only the code would hand its user an empty link. The
		// reason says which case this is, and shared says who fixes it.
		data, _ := json.Marshal(fiber.Map{
			"reason":   reasonApplicationNotConnected,
			"provider": appNotLinked.Provider,
			"registry": appNotLinked.Registry,
			"shared":   appNotLinked.Shared,
		})
		return writeJSON(c, rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(id),
			Error:   &rpcError{Code: codeConsentRequired, Message: appNotLinked.Error(), Data: data},
		})
	case errors.As(err, &notPermitted):
		middleware.SetOpsOutcome(c, o11y.OutcomeDeniedPolicy)
		logRPCError(c, codePolicyBlocked, notPermitted.Error())
		return writeJSON(c, rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(id),
			Error:   &rpcError{Code: codePolicyBlocked, Message: notPermitted.Error()},
		})
	case errors.Is(err, appmcp.ErrStoreInstallDisabled):
		// An access decision, said to the caller: an opaque internal error
		// left the person with nothing to act on.
		middleware.SetOpsOutcome(c, o11y.OutcomeDeniedPolicy)
		logRPCError(c, codePolicyBlocked, err.Error())
		return writeRPCError(c, id, codePolicyBlocked, "installing from the Store is turned off for you on this gateway; an administrator changes that in Access")
	case errors.As(err, &invalidParams):
		return writeRPCError(c, id, codeInvalidParams, invalidParams.Reason)
	case errors.Is(err, ErrMethodNotFound):
		return writeRPCError(c, id, codeMethodNotFound, err.Error())
	case errors.Is(err, sts.ErrInteractionRequired):
		return fiber.NewError(fiber.StatusUnauthorized, err.Error())
	case errors.Is(err, appmcp.ErrNoPrincipal), errors.Is(err, appmcp.ErrUpstreamNeedsCallerToken),
		errors.Is(err, appmcp.ErrAudienceMismatch),
		errors.Is(err, sts.ErrNoUserIdentity):
		return writeRPCError(c, id, codeInvalidRequest, err.Error())
	case errors.Is(err, sts.ErrIdentityIssuerMismatch):
		// The wrapped detail names the pinned identity and its issuer, which
		// is operator configuration, not something the caller needs.
		slog.Default().Warn("mcp handler: exchange identity issuer mismatch", "path", c.Path(), "error", err)
		return writeRPCError(c, id, codeInvalidRequest, sts.ErrIdentityIssuerMismatch.Error())
	case errors.Is(err, sts.ErrExchangeIdentityUnavailable):
		// Operator misconfiguration, not a server fault: keep it out of the
		// internal-error outcome while still failing the call.
		slog.Default().Warn("mcp handler: exchange identity unavailable", "path", c.Path(), "error", err)
		return writeRPCError(c, id, codeInvalidRequest, sts.ErrExchangeIdentityUnavailable.Error())
	case errors.Is(err, appmcp.ErrToolNotFound), errors.Is(err, appmcp.ErrPromptNotFound):
		return writeRPCError(c, id, codeInvalidParams, err.Error())
	case errors.Is(err, appmcp.ErrResourceNotFound):
		return writeRPCError(c, id, codeResourceNotFound, err.Error())
	case errors.Is(err, appmcp.ErrNoMCPRegistries):
		return writeRPCError(c, id, codeInvalidRequest, err.Error())
	case errors.Is(err, ratelimitapp.ErrUnavailable):
		middleware.SetOpsOutcome(c, o11y.OutcomeServerError)
		return writeJSONStatus(c, fiber.StatusServiceUnavailable, rpcResponse{
			JSONRPC: "2.0",
			ID:      normalizeID(id),
			Error:   &rpcError{Code: int(appmcp.CodeUnavailable), Message: err.Error()},
		})
	case errors.As(err, &clientReject):
		// The server's own OAuth client is misconfigured. The text names the
		// server and who fixes it, never the client or the provider's words.
		middleware.SetOpsOutcome(c, o11y.OutcomeServerError)
		return writeRPCError(c, id, codeInternalError, clientReject.Error())
	case errors.As(err, &notServing):
		// The owning server is installed but not reachable. Name that server and
		// its state; the discovery error itself can carry an upstream URL, so it
		// stays out of the message the caller reads.
		return writeRPCError(c, id, codeInternalError, notServing.Error())
	case errors.Is(err, appmcp.ErrUnreachable), errors.Is(err, appmcp.ErrUpstreamUnavailable):
		slog.Default().Warn("mcp handler: upstream MCP server unreachable",
			"method", c.Method(), "path", c.Path(), "error", err)
		return writeRPCError(c, id, codeInternalError, "upstream MCP server unreachable")
	case errors.Is(err, registrydomain.ErrURLTemplate):
		return writeRPCError(c, id, codeInvalidRequest, err.Error())
	default:
		// Everything above is an error the gateway classified, and its text was
		// written to be read by a caller. What reaches here was not: it carries
		// whatever the layer that raised it put in it — a driver message, a
		// resolved upstream URL with a token in its query, a file path. The
		// caller gets the fact, the operator gets the error.
		slog.Default().Error("mcp handler: unclassified internal error",
			"method", c.Method(), "path", c.Path(), "error", err)
		return writeRPCError(c, id, codeInternalError, "internal error")
	}
}

func isNotification(req rpcRequest) bool {
	return len(req.ID) == 0 || string(req.ID) == "null"
}

func writeRPCResult(c *fiber.Ctx, id json.RawMessage, result any) error {
	return writeJSON(c, rpcResponse{JSONRPC: "2.0", ID: normalizeID(id), Result: result})
}

// rawRPCResponse wraps an already-encoded result, which rpcResponse cannot: its
// Result is `any` with omitempty, and a json.RawMessage there would be re-encoded.
func rawRPCResponse(id json.RawMessage, result json.RawMessage) any {
	return struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
	}{JSONRPC: "2.0", ID: normalizeID(id), Result: result}
}

func writeRPCError(c *fiber.Ctx, id json.RawMessage, code int, message string) error {
	logRPCError(c, code, message)
	outcome := o11y.OutcomeClientError
	if code == codeInternalError {
		outcome = o11y.OutcomeServerError
	}
	middleware.SetOpsOutcome(c, outcome)
	return writeJSON(c, rpcResponse{
		JSONRPC: "2.0",
		ID:      normalizeID(id),
		Error:   &rpcError{Code: code, Message: message},
	})
}

func writeJSON(c *fiber.Ctx, body any) error {
	return writeJSONStatus(c, fiber.StatusOK, body)
}

func writeJSONStatus(c *fiber.Ctx, status int, body any) error {
	return c.Status(status).JSON(body)
}

func httpStatusForRPCError(_ *appmcp.RPCError) int {
	return fiber.StatusOK
}

func applyRPCErrorHeaders(c *fiber.Ctx, err *appmcp.RPCError) {
	if err == nil {
		return
	}
	for name, values := range err.HTTPHeaders {
		for _, value := range values {
			c.Response().Header.Add(name, value)
		}
	}
}

func normalizeID(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func resolveMCPConsumer(c *fiber.Ctx) (*appconsumer.RoutableConsumer, error) {
	authID, ok := appconsumer.AuthIDFromContext(c.UserContext())
	if !ok {
		return nil, fiber.NewError(fiber.StatusUnauthorized, "not authenticated")
	}
	data, ok := appconsumer.DataFromContext(c.UserContext())
	if !ok || data == nil {
		return nil, fiber.NewError(fiber.StatusUnauthorized, "not authenticated")
	}
	if consumerdomain.IsStoreSlug(appconsumer.SlugFromMCPPath(c.Path())) {
		if data.StoreConsumer != nil {
			return data.StoreConsumer, nil
		}
		gatewayID, ok := appconsumer.GatewayIDFromContext(c.UserContext())
		if !ok {
			return nil, fiber.NewError(fiber.StatusUnauthorized, "not authenticated")
		}
		return &appconsumer.RoutableConsumer{
			Consumer: consumerdomain.BuildStoreConsumer(gatewayID),
		}, nil
	}
	rc, ok := data.MatchPath(c.Path())
	if !ok {
		return nil, fiber.NewError(fiber.StatusNotFound, "no virtual MCP configured for this path")
	}
	if rc.Consumer.Type != consumerdomain.TypeMCP {
		return nil, fiber.NewError(fiber.StatusNotFound, "consumer is not an MCP consumer")
	}
	if !hasAuth(rc, authID) && authID != appauth.DefaultIdPAuthID() {
		return nil, fiber.NewError(fiber.StatusForbidden, "credential not allowed for this consumer")
	}
	if !consumerdomain.AdmitsPrincipal(rc.Consumer, identity.PrincipalFromContext(c.UserContext())) {
		return nil, fiber.NewError(fiber.StatusForbidden, "caller not allowed for this consumer")
	}
	// Who the request runs as is read from the request, not from the consumer.
	//
	// A verified person — a token an identity provider signed — is already
	// whoever the token says, and stays that across applications: the upstream
	// accounts follow the person, which is the whole point of having verified
	// them. A machine credential proves the application and nothing about a
	// person, so what it names in the end-user header is taken at face value and
	// namespaced by the application; naming nobody means the application itself.
	//
	// This is what lets one application do both. The flag it replaced had to be
	// answered when the consumer was created, before anyone had met its callers.
	if machineCredential(identity.PrincipalFromContext(c.UserContext())) {
		caller := identity.PrincipalFromContext(c.UserContext())
		endUser := strings.TrimSpace(c.Get(consumerdomain.EndUserHeader))
		if endUser == "" {
			c.SetUserContext(identity.WithPrincipal(c.UserContext(), consumerdomain.AppPrincipal(rc.Consumer, caller)))
			return rc, nil
		}
		// Named but malformed is refused rather than quietly treated as
		// unnamed: the difference decides whose account the call reaches.
		if err := consumerdomain.ValidateEndUser(endUser); err != nil {
			return nil, fiber.NewError(fiber.StatusBadRequest, err.Error())
		}
		ctx := identity.WithPrincipal(c.UserContext(), consumerdomain.EndUserPrincipal(rc.Consumer, caller, endUser))
		c.SetUserContext(ctx)
		if rt := trace.FromContext(ctx); rt != nil {
			rt.SetEndUser(endUser)
		}
	}
	return rc, nil
}

func machineCredential(p *identity.Principal) bool {
	return p != nil && (p.Method == identity.MethodAPIKey || p.Method == identity.MethodMTLS)
}

func hasAuth(rc *appconsumer.RoutableConsumer, authID ids.AuthID) bool {
	for _, id := range rc.Consumer.AuthIDs {
		if id == authID {
			return true
		}
	}
	return false
}
