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

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/textproto"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/api/handler/http/httpio"
	"github.com/NeuralTrust/TrustGate/pkg/api/middleware"
	apiresolver "github.com/NeuralTrust/TrustGate/pkg/api/resolver"
	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	appproxy "github.com/NeuralTrust/TrustGate/pkg/app/proxy"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	commonerrors "github.com/NeuralTrust/TrustGate/pkg/common/errors"
	"github.com/NeuralTrust/TrustGate/pkg/common/requestmeta"
	domainconsumer "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/o11y"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
	"github.com/gofiber/fiber/v2"
)

var newline = []byte("\n")

var errNotAuthenticated = errors.New("request is not authenticated")
var errPathNotFound = errors.New("no consumer matches the request path")
var errForbidden = errors.New("credential is not authorized for the matched application")
var errMethodNotAllowed = errors.New("method is not allowed for this route")

// errNoModelAccess answers a valid personal key linked to no personal
// consumer: its owner has no model access on the gateway.
var errNoModelAccess = errors.New("this key has no model access; ask your admin to grant it")

// callerCredentialMessage answers a passthrough call whose Authorization
// carried a provider key the gateway could not use. It never echoes the key.
const callerCredentialMessage = "the provider credential in Authorization was rejected; send a valid access token or service-account key"

// managedLimitMessage answers a request that only a managed registry could
// serve once the tenant reached its monthly limit for them.
const managedLimitMessage = "TrustGate blocked this request: the organization reached its monthly limit for NeuralTrust-provided models. Add your own provider or upgrade the plan to resume."

const (
	errCodePluginRejected        = "plugin_rejected"
	errCodeUnauthenticated       = "unauthenticated"
	errCodeForbidden             = "forbidden"
	errCodeNotFound              = "not_found"
	errCodeMethodNotAllowed      = "method_not_allowed"
	errCodeNoBackendAvailable    = "no_backend_available"
	errCodeInvalidRequest        = "invalid_request"
	errCodeInvalidRequestBody    = "invalid_request_body"
	errCodeContextLengthExceeded = "context_length_exceeded"
	errCodeInvalidModel          = "invalid_model"
	errCodeModelNotAllowed       = "model_not_allowed"
	errCodeModelNotChatCapable   = "model_not_chat_capable"
	errCodeNoModelAccess         = "no_model_access"
	errCodeModelNotSupported     = "model_not_supported"
	errCodeProviderCredential    = "provider_credential_error"
	errCodeSecretUnavailable     = "secret_unavailable"
	errCodeCallerCredential      = "invalid_provider_credential"
	errCodeBackendError          = "backend_error"
	errCodeUpstreamTimeout       = adapter.UpstreamTimeoutCode
	errCodeRateLimitUnavailable  = "rate_limit_unavailable"
)

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
	"Content-Length":      {},
}

type ForwardedHandler struct {
	resolveClientIP func(string, string) string
	forwarder       appproxy.Forwarder
	models          appproxy.ModelsLister
	storeSelector   appproxy.StoreSelector
	storeModels     appproxy.StoreModels
	logger          *slog.Logger
	now             func() time.Time
}

func NewForwardedHandler(forwarder appproxy.Forwarder) *ForwardedHandler {
	return &ForwardedHandler{
		forwarder:       forwarder,
		resolveClientIP: requestmeta.NewIPResolver("peer", nil),
		logger:          slog.Default(),
		now:             time.Now,
	}
}

func (h *ForwardedHandler) WithClientIPResolver(resolve func(string, string) string) *ForwardedHandler {
	if resolve != nil {
		h.resolveClientIP = resolve
	}
	return h
}

// WithLogger sets the logger the handler reports stream writer panics to.
// A nil logger keeps the current one.
func (h *ForwardedHandler) WithLogger(logger *slog.Logger) *ForwardedHandler {
	if logger != nil {
		h.logger = logger
	}
	return h
}

func (h *ForwardedHandler) WithModels(lister appproxy.ModelsLister) *ForwardedHandler {
	h.models = lister
	return h
}

// WithStore serves /store/v1/* with selector picking the personal consumer and
// models listing what the caller's key reaches.
func (h *ForwardedHandler) WithStore(selector appproxy.StoreSelector, models appproxy.StoreModels) *ForwardedHandler {
	h.storeSelector = selector
	h.storeModels = models
	return h
}

// HandleBedrockNative godoc
// @Summary      Proxy a native Amazon Bedrock Runtime call
// @Description  Relays a native Amazon Bedrock Runtime request to the consumer's Bedrock registry exactly as the client sent it: Converse and ConverseStream, InvokeModel and InvokeModelWithResponseStream, answered in Bedrock's own format. The consumer authenticates with its X-AG-API-Key (or another application credential such as a client certificate); an AWS SigV4 Authorization header is accepted and ignored, it does not authenticate the call. model_id is a model ID, an inference profile ID or a URL-encoded ARN. Policies inspect and mask the call but never otherwise rewrite it; the one exception is a Prompt Template policy with apply_on_native_bedrock, which edits only the system and messages fields. A mask that cannot be carried onto the body refuses the call with a 403 AccessDeniedException, and the policy chain records blocked with the cause. Every error the gateway makes uses the AWS envelope ({"__type": "...", "message": "..."}) with the x-amzn-ErrorType header, and Bedrock's own errors are relayed unchanged.
// @Tags         proxy
// @Accept       json
// @Produce      json
// @Param        consumer_slug      path   string  true   "Consumer slug"
// @Param        model_id           path   string  true   "Model ID, inference profile ID or URL-encoded ARN"
// @Param        Authorization      header string  false  "An AWS SigV4 Authorization header is accepted and ignored; authenticate with X-AG-API-Key"
// @Param        X-AG-API-Key       header string  false  "API key for inline consumers"
// @Param        body               body   object  true   "The Bedrock Runtime request body for the operation"
// @Success      200                {object}  map[string]interface{}
// @Failure      400                {object}  httpio.BedrockErrorBody
// @Failure      401                {object}  httpio.BedrockErrorBody
// @Failure      403                {object}  httpio.BedrockErrorBody
// @Failure      404                {object}  httpio.BedrockErrorBody
// @Failure      429                {object}  httpio.BedrockErrorBody
// @Failure      500                {object}  httpio.BedrockErrorBody
// @Failure      502                {object}  httpio.BedrockErrorBody
// @Router       /{consumer_slug}/model/{model_id}/converse [post]
// @Router       /{consumer_slug}/model/{model_id}/converse-stream [post]
// @Router       /{consumer_slug}/model/{model_id}/invoke [post]
// @Router       /{consumer_slug}/model/{model_id}/invoke-with-response-stream [post]
// It exists for the OpenAPI spec: routing goes through Handle.
func (h *ForwardedHandler) HandleBedrockNative(c *fiber.Ctx) error {
	return h.Handle(c)
}

// HandleGeminiNativeEmbeddings godoc
// @Summary      Proxy a native Gemini or Vertex embeddings call
// @Description  Accepts the Gemini and Vertex embedContent and batchEmbedContents calls the Google Gen AI SDK sends, on the Gemini path /v1beta/models/{model} and on the Vertex paths /{v1|v1beta1}/projects/{project}/locations/{location}/publishers/google/models/{model} and /{v1|v1beta1}/publishers/google/models/{model}. The model comes from the path; project and location are ignored and the upstream URL comes from the consumer's registry, which can be any provider that serves embeddings. embedContent answers {"embedding":{"values":[...]}} and batchEmbedContents answers {"embeddings":[{"values":[...]}]}, a batch of one included. The text parts of one content become one vector. taskType, title and outputDimensionality reach Vertex; taskType maps to Cohere input_type and outputDimensionality to dimensions for OpenAI and Azure; other targets drop them. A batch mixing taskType or outputDimensionality values, or a non-text part, is a 400. Errors use the Gemini error object ({"error":{"code":...,"message":"...","status":"..."}}). Any other action, such as countTokens, is a 404.
// @Tags         proxy
// @Accept       json
// @Produce      json
// @Param        consumer_slug      path   string  true   "Consumer slug"
// @Param        model              path   string  true   "Model ID, such as gemini-embedding-001"
// @Param        X-AG-API-Key       header string  false  "API key for inline consumers"
// @Param        body               body   object  true   "An embedContent or batchEmbedContents request body"
// @Success      200                {object}  map[string]interface{}
// @Failure      400                {object}  map[string]interface{}
// @Failure      401                {object}  map[string]interface{}
// @Failure      403                {object}  map[string]interface{}
// @Failure      404                {object}  map[string]interface{}
// @Failure      429                {object}  map[string]interface{}
// @Failure      502                {object}  map[string]interface{}
// @Router       /{consumer_slug}/v1beta/models/{model}:embedContent [post]
// @Router       /{consumer_slug}/v1beta/models/{model}:batchEmbedContents [post]
// It exists for the OpenAPI spec: routing goes through Handle.
func (h *ForwardedHandler) HandleGeminiNativeEmbeddings(c *fiber.Ctx) error {
	return h.Handle(c)
}

// Handle godoc
// @Summary      Proxy chat completion
// @Description  Forwards an OpenAI Chat Completions request to the selected provider. Proxy plane route: /{consumer_slug}/v1/chat/completions. Other fixed routes include /v1/messages (Anthropic) and /v1/responses (OpenAI Responses). Inline consumers may authenticate with an api key via X-AG-API-Key, x-api-key, or Authorization: Bearer ag_….
// @Tags         proxy
// @Accept       json
// @Produce      json
// @Param        consumer_slug      path   string  true   "Consumer slug"
// @Param        X-AG-API-Key       header string  false  "API key for inline consumers"
// @Param        x-api-key          header string  false  "API key for inline consumers (Anthropic-compatible clients)"
// @Param        Authorization      header string  false  "Bearer ag_… for inline api-key auth, or Bearer JWT for OAuth2/OIDC consumers"
// @Param        X-AG-Gateway-Slug  header string  false  "Gateway slug when using header-based gateway discovery"
// @Param        body               body   object  true   "OpenAI Chat Completions request body"
// @Success      200                {object}  map[string]interface{}
// @Failure      400                {object}  httpio.ErrorBody
// @Failure      401                {object}  httpio.ErrorBody
// @Failure      403                {object}  httpio.ErrorBody
// @Failure      404                {object}  httpio.ErrorBody
// @Failure      502                {object}  httpio.ErrorBody
// @Router       /{consumer_slug}/v1/chat/completions [post]
func (h *ForwardedHandler) Handle(c *fiber.Ctx) error {
	c.SetUserContext(requestmeta.NewContext(c.UserContext(), h.resolveClientIP(c.Context().RemoteAddr().String(), c.Get(fiber.HeaderXForwardedFor)), c.GetReqHeaders()))
	route, err := proxyRoute(c)
	if err != nil {
		return writeProxyError(c, err)
	}
	if domainconsumer.IsStoreSlug(route.ConsumerSlug) {
		return h.handleStore(c, route)
	}
	gatewayID, consumer, authCtx, err := resolveConsumer(c, route)
	if err != nil {
		return writeProxyError(c, err)
	}

	stampConsumerTrace(c, consumer)
	stampCallerTrace(c, authCtx)
	if !route.AllowsMethod(c.Method()) {
		return methodNotAllowed(c, route)
	}
	if err := stampEndUser(c, consumer); err != nil {
		return writeProxyError(c, err)
	}

	if route.Capability == apiresolver.CapabilityModels {
		return h.handleModels(c, route, consumer)
	}

	data, _ := appconsumer.DataFromContext(c.UserContext())
	return h.forward(c, appproxy.ForwardInput{
		GatewayID: gatewayID,
		Consumer:  consumer,
		Data:      data,
		Request:   h.newForwardRequest(c, gatewayID, route, authCtx, consumer),
	})
}

func (h *ForwardedHandler) handleStore(c *fiber.Ctx, route apiresolver.ProxyRoute) error {
	// The store serves the OpenAI-shaped routes only: a native Bedrock route is
	// never parsed under its slug, and one that got here anyway is refused rather
	// than selected and relayed.
	if h.storeSelector == nil || h.storeModels == nil || route.Capability == apiresolver.CapabilityFiles ||
		route.IsBedrockNative() {
		return writeProxyError(c, errPathNotFound)
	}
	gatewayID, authCtx, data, err := requestCaller(c)
	if err != nil {
		return writeProxyError(c, err)
	}
	if authCtx.Method != appauth.MethodAPIKey || authCtx.OwnerID == "" {
		return writeProxyError(c, errNotAuthenticated)
	}
	stampCallerTrace(c, authCtx)
	if !route.AllowsMethod(c.Method()) {
		return methodNotAllowed(c, route)
	}
	stampKeyOwner(c, authCtx.OwnerID)
	links := data.StoreLinks(authCtx.AuthID)
	if route.Capability == apiresolver.CapabilityModels {
		return serveModels(c, route, h.storeModels, appproxy.StoreModelsInput{Links: links, Data: data})
	}
	if len(links) == 0 {
		return writeProxyError(c, errNoModelAccess)
	}
	reqCtx := h.newForwardRequest(c, gatewayID, route, authCtx, nil)
	// A group key is held to its group's budget, as the gateway's data has
	// it; nil for a personal key or a group with none.
	reqCtx.KeyGroupBudget = data.KeyGroupBudget(authCtx.KeyGroupID)
	// Selection holds no state, so it runs before the plan limit: a request
	// no linked consumer can serve is refused without spending a plan token.
	sel, err := h.storeSelector.Select(c.UserContext(), appproxy.StoreSelectInput{Links: links, Data: data, Request: reqCtx})
	if err != nil {
		return writeProxyError(c, err)
	}
	limited, err := h.forwarder.Precheck(c.UserContext(), gatewayID, reqCtx)
	if err != nil {
		return writeProxyError(c, err)
	}
	if limited != nil {
		preparePlanRateLimitBody(reqCtx, limited)
		relayHeaders(c, limited.Headers, stampErrorCode(limited))
		return c.Status(limited.StatusCode).Send(limited.Body)
	}
	consumer := sel.Link.Consumer
	authCtx.ConsumerID = consumer.Consumer.ID
	stampConsumerTrace(c, consumer)
	return h.forward(c, appproxy.ForwardInput{
		GatewayID:  gatewayID,
		Consumer:   consumer,
		Data:       data,
		Request:    reqCtx,
		Resolved:   &sel.ResolvedRouting,
		RouteSlug:  route.ConsumerSlug,
		Prechecked: true,
	})
}

func (h *ForwardedHandler) forward(c *fiber.Ctx, in appproxy.ForwardInput) error {
	// The user context is never cancelled when the client goes away, so the
	// upstream request gets a context of its own that ends with the response.
	ctx, cancelCtx := context.WithCancel(c.UserContext())
	done := appplugins.NewRequestDone()
	ctx = done.Bind(ctx)
	cancel := context.CancelFunc(func() {
		done.Run()
		cancelCtx()
	})
	streaming := false
	defer func() {
		if !streaming {
			cancel()
		}
	}()
	result, err := h.forwarder.Forward(ctx, in)
	if err != nil {
		return writeProxyError(c, err)
	}

	preparePlanRateLimitBody(in.Request, result)
	if in.Request.IsBedrockNative() {
		envelopeNativeError(result)
	}
	relayHeaders(c, result.Headers, stampErrorCode(result))

	if result.Stream != nil {
		streaming = true
		return writeStream(c, result, in.Request, done.Run, cancel, h.logger)
	}
	return c.Status(result.StatusCode).Send(result.Body)
}

func methodNotAllowed(c *fiber.Ctx, route apiresolver.ProxyRoute) error {
	c.Set(fiber.HeaderAllow, strings.Join(route.AllowedMethods(), ", "))
	return writeProxyError(c, errMethodNotAllowed)
}

func stampEndUser(c *fiber.Ctx, rc *appconsumer.RoutableConsumer) error {
	endUser, err := endUserAttribution(rc, c.Get(domainconsumer.EndUserHeader))
	if err != nil || endUser == "" {
		return err
	}
	if rt := trace.FromContext(c.UserContext()); rt != nil {
		rt.SetEndUser(endUser)
	}
	return nil
}

// stampKeyOwner attributes a store request to the owner of the personal key
// it was authenticated with. The key is the person, so neither the end-user
// header nor a front-end's identity headers may name someone else.
func stampKeyOwner(c *fiber.Ctx, ownerID string) {
	if rt := trace.FromContext(c.UserContext()); rt != nil {
		rt.SetEndUser(ownerID)
	}
}

func (h *ForwardedHandler) newForwardRequest(
	c *fiber.Ctx,
	gatewayID ids.GatewayID,
	route apiresolver.ProxyRoute,
	authCtx *appauth.AuthContext,
	rc *appconsumer.RoutableConsumer,
) *infracontext.RequestContext {
	reqCtx := buildRequestContext(c, gatewayID, route)
	arrived := h.now().UTC()
	reqCtx.ProcessAt = &arrived
	reqCtx.PlaygroundVerified = authCtx != nil && authCtx.Method == appauth.MethodPlayground
	stampAuth(reqCtx, authCtx)
	principal := identity.PrincipalFromContext(c.UserContext())
	var claims map[string]any
	if principal != nil {
		claims = principal.Claims
	}
	reqCtx.SetCaller(proxyCaller(principal, authCtx, rc, c.Get(domainconsumer.EndUserHeader)), claims)
	return reqCtx
}

// proxyCaller is who an LLM request counts as for a limit split per caller,
// by the same rules as the MCP and agent planes (consumer.CallerSubject):
//
//   - a personal key is its owner, whatever the end-user header says: the key
//     is the person (stampKeyOwner);
//   - an application's api key or client certificate that names an end user
//     is that end user within the application, app:<consumer>:<end user>. The
//     header comes with the application's credential, so the application
//     vouches for it; a caller without that credential cannot name anyone;
//   - an application's api key naming no one is the key, by its id;
//   - anything else, a token above all, is its own subject.
//
// endUserHeader is the raw header; Handle has already refused a malformed one.
func proxyCaller(p *identity.Principal, authCtx *appauth.AuthContext, rc *appconsumer.RoutableConsumer, endUserHeader string) string {
	if authCtx != nil {
		if authCtx.OwnerID != "" {
			return authCtx.OwnerID
		}
		machine := authCtx.Method == appauth.MethodAPIKey || authCtx.Method == appauth.MethodMTLS
		if machine {
			if endUser, err := endUserAttribution(rc, endUserHeader); err == nil && endUser != "" {
				return domainconsumer.EndUserSubject(rc.Consumer.ID, endUser)
			}
		}
		if authCtx.Method == appauth.MethodAPIKey && !authCtx.AuthID.IsNil() {
			return domainconsumer.KeyCaller(authCtx.AuthID.String())
		}
	}
	if p == nil {
		return ""
	}
	return p.Subject
}

// envelopeNativeError gives an error the gateway made itself, a plugin block, a
// rate limit or a refused short circuit, the AWS error envelope, so an AWS SDK
// raises a typed exception from it. An answer marked Upstream is AWS's own and
// stays exactly as AWS sent it.
func envelopeNativeError(result *appproxy.ForwardResult) {
	if result.Upstream || result.Stream != nil || result.StatusCode < fiber.StatusBadRequest {
		return
	}
	extra, body := adapter.BedrockErrorEnvelope(result.StatusCode, result.Body)
	headers := make(map[string][]string)
	for name, values := range result.Headers {
		if _, replaced := extra[textproto.CanonicalMIMEHeaderKey(name)]; !replaced {
			headers[name] = values
		}
	}
	for name, values := range extra {
		headers[name] = values
	}
	result.Headers, result.Body = headers, body
}

// preparePlanRateLimitBody turns a flat plan burst or quota 429 into the
// ingress dialect before it is written, and names the plan in its error code.
// Native Bedrock keeps the flat body: envelopeNativeError wraps that shape in
// the AWS envelope. Retry-After is already on the result and is not touched.
func preparePlanRateLimitBody(req *infracontext.RequestContext, result *appproxy.ForwardResult) {
	if req == nil {
		return
	}
	appproxy.RewritePlanRateLimit(req, result)
}

// stampErrorCode adds the code of an error the gateway answered itself to its
// final client body (errcode.Inject) and returns it for relayHeaders to send
// as the errcode.Header header. Any other result keeps its body and gets "".
func stampErrorCode(result *appproxy.ForwardResult) errcode.Code {
	if result == nil || result.ErrorCode == "" || result.Stream != nil || result.StatusCode < fiber.StatusBadRequest {
		return ""
	}
	result.Body = errcode.Inject(result.Body, result.ErrorCode)
	return result.ErrorCode
}

// canonicalErrorCodeHeader is errcode.Header as textproto spells it.
var canonicalErrorCodeHeader = textproto.CanonicalMIMEHeaderKey(errcode.Header)

// relayHeaders writes the result headers the client may see, and the
// errcode.Header of code when it is set. An errcode.Header from the upstream
// is never relayed: the header marks a gateway error and nothing else.
func relayHeaders(c *fiber.Ctx, headers map[string][]string, code errcode.Code) {
	for name, values := range headers {
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if _, skip := hopByHopHeaders[canonical]; skip {
			continue
		}
		if _, skip := middleware.StrippedProxyResponseHeaders[canonical]; skip {
			continue
		}
		if canonical == canonicalErrorCodeHeader {
			continue
		}
		for _, v := range values {
			c.Response().Header.Add(name, v)
		}
	}
	if code != "" {
		c.Set(errcode.Header, string(code))
	}
}

// writeStream relays result.Stream from the body stream writer and calls
// release and cancel once the writer returns, which a client that went away
// makes happen at the first write that fails. When the stream left an upstream
// read running, as a stream guard cut does to charge the usage the rest of the
// upstream carries, cancel waits for result.StreamSettled instead; release
// does not, since the client already has its whole response.
//
// fasthttp runs the writer on a goroutine of its own that does not recover,
// so a panic from the stream, including one a Responses reader raises again,
// is recovered here and logged, and ends the stream with the stream error
// event unless the stream had already ended.
func writeStream(
	c *fiber.Ctx,
	result *appproxy.ForwardResult,
	req *infracontext.RequestContext,
	release func(),
	cancel context.CancelFunc,
	logger *slog.Logger,
) error {
	if logger == nil {
		logger = slog.Default()
	}
	finalizer, _ := c.Locals(infracontext.StreamMetricsFinalizerKey).(infracontext.StreamMetricsFinalizer)
	statusCode := result.StatusCode
	headers := result.Headers

	// Claim metrics ownership synchronously so the middleware skips its own
	// deferred emission (the finalizer runs later, during body serialization).
	if finalizer != nil {
		c.Locals(infracontext.StreamMetricsOwnedKey, true)
	}

	c.Status(statusCode)
	c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
		defer cancelWhenSettled(result, cancel)
		defer release()
		var captured bytes.Buffer
		if finalizer != nil {
			defer func() {
				finalizer(req, captured.Bytes(), statusCode, headers)
			}()
		}
		// A stream that already ended, with an error event, a failed write or
		// a client already told, can still panic while its iterator unwinds;
		// a second error event after that would corrupt what the client got.
		terminated := false
		// open is whether the last line the client got left an event that no
		// blank line has ended yet. A passthrough relays the upstream's lines
		// as they were read, so a stream can fail between an event's lines.
		open := false
		format := adapter.FormatOpenAI
		if req != nil {
			format = adapter.Format(req.SourceFormat)
		}
		defer func() {
			if r := recover(); r != nil {
				value, stack := appproxy.PanicDetails(r, debug.Stack())
				logger.Error("panic writing proxy stream",
					slog.Any("panic", value),
					slog.String("stack", string(stack)))
				if !terminated {
					writeStreamError(w, &captured, finalizer != nil, format, result.RawFrames, open)
				}
			}
		}()
		for line, err := range result.Stream {
			if _, notified := errors.AsType[*appproxy.ClientNotifiedStreamError](err); notified {
				terminated = true
				endOpenEvent(w, &captured, finalizer != nil, open)
				_ = w.Flush()
				return
			}
			if err != nil {
				terminated = true
				writeStreamError(w, &captured, finalizer != nil, format, result.RawFrames, open)
				return
			}
			if result.RawFrames {
				if finalizer != nil && result.StreamView != nil {
					for _, viewed := range result.StreamView(line) {
						captured.Write(viewed)
						captured.Write(newline)
					}
				}
				if !writeRawFrame(w, line) {
					terminated = true
					return
				}
				continue
			}
			if finalizer != nil {
				captured.Write(line)
				captured.Write(newline)
			}
			if !writeStreamLine(w, line) {
				terminated = true
				return
			}
			open = len(line) > 0
		}
	})
	return nil
}

// cancelWhenSettled cancels the forward context now, or once the upstream
// read the stream left behind has finished. It runs after the stream has
// returned, which is when StreamSettled may be read.
func cancelWhenSettled(result *appproxy.ForwardResult, cancel context.CancelFunc) {
	if result.StreamSettled != nil {
		if settled := result.StreamSettled(); settled != nil {
			go func() {
				<-settled
				cancel()
			}()
			return
		}
	}
	cancel()
}

func writeRawFrame(w *bufio.Writer, frame []byte) bool {
	if _, err := w.Write(frame); err != nil {
		return false
	}
	return w.Flush() == nil
}

func writeStreamLine(w *bufio.Writer, line []byte) bool {
	if _, err := w.Write(line); err != nil {
		return false
	}
	if _, err := w.Write(newline); err != nil {
		return false
	}
	return w.Flush() == nil
}

// writeStreamError ends a stream that failed after its 200 went out. The
// status can no longer change, so an explicit error event, in the client's
// dialect, tells the client the stream was aborted rather than finished.
//
// A native Bedrock stream ends with the exception frame Bedrock itself uses for
// a failure after the 200, which SDKs raise as a typed error, not with an SSE
// event no eventstream parser can read.
//
// open says the client's last event has not been ended by a blank line; see
// endOpenEvent, which ends it before the error event is written.
func writeStreamError(w *bufio.Writer, captured *bytes.Buffer, capture bool, format adapter.Format, raw, open bool) {
	if raw {
		_, _ = w.Write(adapter.BedrockExceptionFrame("internalServerException", adapter.StreamErrorMessageUpstreamTerminated))
		_ = w.Flush()
		return
	}
	event := adapter.StreamErrorEvent(
		format,
		fiber.StatusInternalServerError,
		adapter.StreamErrorTypeUpstream,
		adapter.StreamErrorMessageUpstreamTerminated,
	)
	endOpenEvent(w, captured, capture, open)
	if capture {
		captured.Write(event)
		captured.Write(newline)
	}
	_, _ = w.Write(event)
	_, _ = w.Write(newline)
	_, _ = w.Write(newline)
	_ = w.Flush()
}

// endOpenEvent writes the blank line that ends the event the client has open,
// when open says it has one. A same-format stream relays the upstream's lines
// as they were read, so an upstream that fails between an event's lines leaves
// the client inside that event. Written straight after it, the error event's
// lines would join it, and the client would parse one event whose data is both
// payloads run together, which it cannot read as the stream error it is. A
// stream that ends with the client already told, after its upstream's own
// terminal event, gets that event ended too, or a strict SSE parser drops it
// at the end of the body.
func endOpenEvent(w *bufio.Writer, captured *bytes.Buffer, capture, open bool) {
	if !open {
		return
	}
	if capture {
		captured.Write(newline)
	}
	_, _ = w.Write(newline)
}

func proxyRoute(c *fiber.Ctx) (apiresolver.ProxyRoute, error) {
	if route, ok := c.Locals(apiresolver.ProxyRouteLocalsKey).(apiresolver.ProxyRoute); ok {
		return route, nil
	}
	route, err := apiresolver.ResolveProxyPath(c.Path())
	if err != nil {
		return apiresolver.ProxyRoute{}, errPathNotFound
	}
	return route, nil
}

func requestCaller(c *fiber.Ctx) (ids.GatewayID, *appauth.AuthContext, *appconsumer.Data, error) {
	gatewayID, ok := appconsumer.GatewayIDFromContext(c.UserContext())
	if !ok {
		return ids.GatewayID{}, nil, nil, errNotAuthenticated
	}
	authCtx, ok := appauth.AuthContextFromContext(c.UserContext())
	if !ok {
		return ids.GatewayID{}, nil, nil, errNotAuthenticated
	}
	data, ok := appconsumer.DataFromContext(c.UserContext())
	if !ok || data == nil {
		return ids.GatewayID{}, nil, nil, errNotAuthenticated
	}
	return gatewayID, authCtx, data, nil
}

func resolveConsumer(
	c *fiber.Ctx,
	route apiresolver.ProxyRoute,
) (ids.GatewayID, *appconsumer.RoutableConsumer, *appauth.AuthContext, error) {
	gatewayID, authCtx, data, err := requestCaller(c)
	if err != nil {
		return ids.GatewayID{}, nil, nil, err
	}
	rc, ok := appconsumer.ConsumerFromContext(c.UserContext())
	if !ok {
		rc, ok = data.MatchSlug(route.ConsumerSlug)
		if !ok {
			return ids.GatewayID{}, nil, nil, errPathNotFound
		}
	}
	if rc.Consumer == nil || (rc.Consumer.Type != domainconsumer.TypeLLM && rc.Consumer.Type != "") {
		return ids.GatewayID{}, nil, nil, errPathNotFound
	}
	if !isAuthorizedForConsumer(rc, authCtx) {
		return ids.GatewayID{}, nil, nil, errForbidden
	}
	return gatewayID, rc, authCtx, nil
}

func (h *ForwardedHandler) handleModels(
	c *fiber.Ctx,
	route apiresolver.ProxyRoute,
	consumer *appconsumer.RoutableConsumer,
) error {
	if h.models == nil {
		return writeProxyError(c, appproxy.ErrNoBackendAvailable)
	}
	data, _ := appconsumer.DataFromContext(c.UserContext())
	return serveModels(c, route, h.models, appproxy.ListModelsInput{Consumer: consumer, Data: data})
}

type modelsSource[In any] interface {
	List(ctx context.Context, in In) (*appproxy.ModelsList, error)
	Get(ctx context.Context, in In, id string) (*appproxy.ModelCard, error)
}

func serveModels[In any](c *fiber.Ctx, route apiresolver.ProxyRoute, models modelsSource[In], in In) error {
	if rt := trace.FromContext(c.UserContext()); rt != nil {
		rt.MarkModelsListing()
	}
	id := apiresolver.ModelsIDFromRest(route.Rest)
	if id == "" {
		list, err := models.List(c.UserContext(), in)
		if err != nil {
			return writeProxyError(c, err)
		}
		return c.Status(fiber.StatusOK).JSON(list)
	}
	card, err := models.Get(c.UserContext(), in, id)
	if err != nil {
		return writeProxyError(c, err)
	}
	return c.Status(fiber.StatusOK).JSON(card)
}

func stampConsumerTrace(c *fiber.Ctx, rc *appconsumer.RoutableConsumer) {
	if rc == nil || rc.Consumer == nil {
		return
	}
	if rt := trace.FromContext(c.UserContext()); rt != nil {
		rt.SetConsumer(rc.Consumer.ID.String(), rc.Consumer.Name)
	}
}

func stampCallerTrace(c *fiber.Ctx, authCtx *appauth.AuthContext) {
	rt := trace.FromContext(c.UserContext())
	if rt == nil {
		return
	}
	if authCtx != nil && !authCtx.AuthID.IsNil() {
		rt.SetAuthID(authCtx.AuthID.String())
		rt.SetAuthKey(authKind(authCtx), authCtx.KeyGroupID)
	}
	if p := identity.PrincipalFromContext(c.UserContext()); p != nil {
		rt.SetPrincipalIdentity(p.Subject, string(p.Method), p.Email())
		return
	}
	// A playground token is the only credential that resolves no identity
	// principal. Record only how it authenticated, so the event does not read
	// as an unauthenticated request; the subject stays empty so no user id
	// reaches the guardrails.
	if authCtx != nil && authCtx.Method == appauth.MethodPlayground {
		rt.SetPrincipalIdentity("", string(identity.MethodPlayground), "")
	}
}

// authKind is what kind of api key authenticated the request: a user's own,
// their personal key or a group key, or an application's. Any other
// credential is not a key and has no kind.
func authKind(authCtx *appauth.AuthContext) string {
	switch {
	case authCtx.Method != appauth.MethodAPIKey:
		return ""
	case authCtx.OwnerID != "":
		return trace.AuthKindPersonal
	default:
		return trace.AuthKindApplication
	}
}

// endUserAttribution returns the end-user id the application named, validated;
// empty when it named none. A malformed value is rejected rather than silently
// dropped from the audit trail.
//
// No opt-in: naming the person a call is for is the application's to decide,
// per call, and a consumer flag only ever meant the header was thrown away for
// everyone. What it is worth is attribution — traces, audit, rate limiting —
// which is the same whether or not anybody turned a switch on.
func endUserAttribution(rc *appconsumer.RoutableConsumer, header string) (string, error) {
	if rc == nil || rc.Consumer == nil {
		return "", nil
	}
	endUser := strings.TrimSpace(header)
	if endUser == "" {
		return "", nil
	}
	if err := domainconsumer.ValidateEndUser(endUser); err != nil {
		return "", fmt.Errorf("%w: %s", appproxy.ErrInvalidRequestPayload, err.Error())
	}
	return endUser, nil
}

func isAuthorizedForConsumer(rc *appconsumer.RoutableConsumer, authCtx *appauth.AuthContext) bool {
	if rc == nil || rc.Consumer == nil || authCtx == nil {
		return false
	}
	// Playground tokens are validated upstream (signature, purpose, and
	// consumer-slug binding in the playground identity resolver), so they are
	// authorized for the matched consumer.
	if authCtx.Method == appauth.MethodPlayground {
		return true
	}
	return isCredentialAuthMethod(authCtx.Method) && consumerHasAuth(rc, authCtx.AuthID)
}

func isCredentialAuthMethod(method appauth.Method) bool {
	switch method {
	case appauth.MethodAPIKey, appauth.MethodOAuth2, appauth.MethodOIDC, appauth.MethodMTLS:
		return true
	default:
		return false
	}
}

func consumerHasAuth(rc *appconsumer.RoutableConsumer, authID ids.AuthID) bool {
	if rc == nil || rc.Consumer == nil {
		return false
	}
	for _, id := range rc.Consumer.AuthIDs {
		if id == authID {
			return true
		}
	}
	return false
}

func stampAuth(req *infracontext.RequestContext, authCtx *appauth.AuthContext) {
	if authCtx == nil || authCtx.Method != appauth.MethodAPIKey {
		return
	}
	if !authCtx.AuthID.IsNil() {
		req.AuthID = authCtx.AuthID.String()
	}
	req.OwnerID = authCtx.OwnerID
	req.KeyBudget = authCtx.KeyBudget
	req.KeyGroupID = authCtx.KeyGroupID
}

func buildRequestContext(c *fiber.Ctx, gatewayID ids.GatewayID, route apiresolver.ProxyRoute) *infracontext.RequestContext {
	headers := make(map[string][]string)
	for key, value := range c.Request().Header.All() {
		name := string(key)
		headers[name] = append(headers[name], string(value))
	}

	query := url.Values{}
	for key, value := range c.Context().QueryArgs().All() {
		query.Add(string(key), string(value))
	}

	sessionID := middleware.EffectiveSessionID(c)
	session, _ := infracontext.SessionFromContext(c.UserContext())
	return &infracontext.RequestContext{
		GatewayID:        gatewayID.String(),
		Headers:          headers,
		Method:           strings.Clone(c.Method()),
		Path:             strings.Clone(c.Path()),
		Query:            query,
		Body:             append([]byte(nil), c.Body()...),
		IP:               strings.Clone(c.IP()),
		SessionID:        strings.Clone(sessionID),
		SessionGenerated: sessionID != "" && session.Generated(),
		SourceFormat:     string(route.RequestFormat()),
		ProxyCapability:  string(route.Capability),
		BedrockNative:    route.BedrockTarget(),
	}
}

func writeProxyError(c *fiber.Ctx, err error) error {
	status, body := mapProxyError(err)
	if status == fiber.StatusForbidden &&
		(body.Error == errCodePluginRejected || body.Error == errCodeModelNotAllowed) {
		middleware.SetOpsOutcome(c, o11y.OutcomeDeniedPolicy)
	}
	if rt := trace.FromContext(c.UserContext()); rt != nil {
		rt.SetStatusReason(body.Error)
	}
	if status >= fiber.StatusInternalServerError {
		slog.Default().LogAttrs(c.UserContext(), slog.LevelWarn, "proxy request failed",
			slog.Int("status", status),
			slog.String("code", body.Error),
			slog.String("method", c.Method()),
			slog.String("path", c.Path()),
			slog.String("error", err.Error()),
		)
	}
	c.Set(errcode.Header, body.Code)
	format := adapter.FormatOpenAI
	native := false
	if route, rerr := proxyRoute(c); rerr == nil {
		native = route.IsBedrockNative()
		if route.SourceFormat != "" {
			format = route.SourceFormat
		}
	}
	if native {
		return httpio.WriteBedrockError(c, status, body)
	}
	if adapter.NeedsAdaptedError(format) {
		msg := body.Message
		if msg == "" {
			msg = err.Error()
		}
		return c.Status(status).Type("json").Send(adapter.EncodeErrorBodyWithCode(format, status, msg, body.Code))
	}
	if adapter.OpenAIErrorDialect(format) {
		// error.code is the legacy OpenAI-envelope code (model_not_allowed,
		// upstream_timeout) integrations match on; the trustgate_* code is the
		// top-level one.
		return c.Status(status).Type("json").Send(adapter.EncodeOpenAIGatewayErrorWithCode(status, body.Error, body.Message, body.Code))
	}
	return c.Status(status).JSON(body)
}

// mapProxyError translates err into the status and body the proxy answers
// with. Each case names the trustgate_* code (pkg/domain/errcode) next to the
// legacy error string, so the two cannot drift apart.
func mapProxyError(err error) (int, httpio.ErrorBody) {
	if pe, ok := appplugins.AsPluginError(err); ok {
		return pe.StatusCode, httpio.ErrorBody{Error: errCodePluginRejected, Message: pe.Message, Code: string(appplugins.ErrorCodeOf(pe))}
	}
	body := func(legacy string, code errcode.Code, message string) httpio.ErrorBody {
		return httpio.ErrorBody{Error: legacy, Message: message, Code: string(code)}
	}
	switch {
	case errors.Is(err, errNotAuthenticated):
		return fiber.StatusUnauthorized, body(errCodeUnauthenticated, errcode.Unauthenticated, err.Error())
	case errors.Is(err, errForbidden):
		return fiber.StatusForbidden, body(errCodeForbidden, errcode.Forbidden, err.Error())
	case errors.Is(err, errNoModelAccess):
		return fiber.StatusForbidden, body(errCodeNoModelAccess, errcode.NoModelAccess, err.Error())
	case errors.Is(err, errPathNotFound),
		errors.Is(err, commonerrors.ErrNotFound):
		return fiber.StatusNotFound, body(errCodeNotFound, errcode.NotFound, "")
	case errors.Is(err, errMethodNotAllowed):
		return fiber.StatusMethodNotAllowed, body(errCodeMethodNotAllowed, errcode.MethodNotAllowed, err.Error())
	case errors.Is(err, appproxy.ErrModelNotFound):
		return fiber.StatusNotFound, body(errCodeNotFound, errcode.NotFound, err.Error())
	case errors.Is(err, appproxy.ErrManagedLimitReached):
		return fiber.StatusPaymentRequired, body(middleware.ErrCodeManagedLimit, errcode.ManagedLimit, managedLimitMessage)
	case errors.Is(err, appproxy.ErrNoBackendAvailable),
		errors.Is(err, appproxy.ErrNoBackendsInPool):
		return fiber.StatusServiceUnavailable, body(errCodeNoBackendAvailable, errcode.NoBackendAvailable, err.Error())
	case errors.Is(err, ratelimitapp.ErrUnavailable):
		return fiber.StatusServiceUnavailable, body(errCodeRateLimitUnavailable, errcode.RateLimitUnavailable, err.Error())
	case errors.Is(err, appproxy.ErrAmbiguousRequestBody):
		return fiber.StatusBadRequest, body(errCodeInvalidRequestBody, errcode.InvalidRequestBody, err.Error())
	case errors.Is(err, appproxy.ErrModelNotChatCapable):
		return fiber.StatusBadRequest, body(errCodeModelNotChatCapable, errcode.ModelNotChatCapable, err.Error())
	case errors.Is(err, appproxy.ErrInvalidRequestPayload),
		errors.Is(err, appproxy.ErrCapabilityNotSupported):
		return fiber.StatusBadRequest, body(errCodeInvalidRequest, errcode.InvalidRequest, err.Error())
	case errors.Is(err, appproxy.ErrContextWindowExceeded):
		return fiber.StatusBadRequest, body(errCodeContextLengthExceeded, errcode.ContextLengthExceeded, err.Error())
	case errors.Is(err, routingdomain.ErrInvalidModelRef),
		errors.Is(err, routingdomain.ErrUnknownPoolAlias):
		return fiber.StatusBadRequest, body(errCodeInvalidModel, errcode.InvalidModel, err.Error())
	case errors.Is(err, routingdomain.ErrNoRegistryServesModel):
		return fiber.StatusNotFound, body(errCodeModelNotSupported, errcode.ModelNotSupported, err.Error())
	case errors.Is(err, routingdomain.ErrModelDenied),
		errors.Is(err, appproxy.ErrModelNotAllowed):
		return fiber.StatusForbidden, body(errCodeModelNotAllowed, errcode.ModelNotAllowed, modelDeniedMessage(err))
	case errors.Is(err, registrydomain.ErrSecretUnavailable):
		return fiber.StatusServiceUnavailable, body(errCodeSecretUnavailable, errcode.SecretUnavailable, registrydomain.ErrSecretUnavailable.Error())
	case errors.Is(err, registrydomain.ErrCallerCredentialRejected):
		return fiber.StatusUnauthorized, body(errCodeCallerCredential, errcode.InvalidProviderCredential, callerCredentialMessage)
	case errors.Is(err, registrydomain.ErrCredentialAcquisition):
		return fiber.StatusBadGateway, body(errCodeProviderCredential, errcode.ProviderCredentialError, registrydomain.ErrCredentialAcquisition.Error())
	case isUpstreamTimeout(err):
		return fiber.StatusGatewayTimeout, body(errCodeUpstreamTimeout, errcode.UpstreamTimeout, adapter.UpstreamTimeoutMessage)
	default:
		return fiber.StatusBadGateway, body(errCodeBackendError, errcode.BackendError, "")
	}
}

// isUpstreamTimeout reports a wait for the upstream that ended on a deadline.
// A client cancel is not a timeout: the handler must not turn it into a 504.
func isUpstreamTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// modelDeniedMessage keeps routing internals out of a model_not_allowed body:
// a denial with no client-facing reason gets a generic message.
func modelDeniedMessage(err error) string {
	var denied *routingdomain.ModelDeniedError
	if errors.As(err, &denied) {
		return denied.Reason
	}
	if errors.Is(err, routingdomain.ErrModelDenied) {
		return "the requested model is not allowed"
	}
	return err.Error()
}
