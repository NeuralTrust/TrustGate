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
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"sync/atomic"
	"time"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appgateway "github.com/NeuralTrust/TrustGate/pkg/app/gateway"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	ratelimitapp "github.com/NeuralTrust/TrustGate/pkg/app/ratelimit"
	approuting "github.com/NeuralTrust/TrustGate/pkg/app/routing"
	appsession "github.com/NeuralTrust/TrustGate/pkg/app/session"
	"github.com/NeuralTrust/TrustGate/pkg/config"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/ids"
	policydomain "github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	domain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/algorithm"
	"github.com/NeuralTrust/TrustGate/pkg/infra/cache"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer"
	"github.com/NeuralTrust/TrustGate/pkg/infra/loadbalancer/latency"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

var (
	ErrNoBackendAvailable = errors.New("no backend available")
	// ErrManagedLimitReached is returned when every registry left for the
	// request is managed and the tenant reached its managed limit.
	ErrManagedLimitReached    = errors.New("the organization reached its monthly limit for NeuralTrust-provided models")
	ErrNoBackendsInPool       = errors.New("application has no registries in pool")
	ErrCapabilityNotSupported = errors.New("provider does not support this capability")
	// ErrModelNotChatCapable is returned when a chat request names a catalog
	// model whose known capabilities do not include chat. A model with no
	// capability flags is not this error.
	ErrModelNotChatCapable = errors.New("model does not support chat completions")
	// ErrAmbiguousRequestBody refuses a chat request whose body
	// adapter.HasAmbiguousKeys reports: one that is not valid JSON, starts
	// with a byte order mark, repeats a key, or has two keys the decoder
	// reads as one struct field. It also refuses any request whose top-level
	// model field adapter.HasAmbiguousModelKey reports. The plugins would
	// judge what the decoder reads, and the upstream may read another body or
	// another copy.
	ErrAmbiguousRequestBody = errors.New("request body is not valid JSON, repeats a key, has keys that differ only in case where the gateway decodes it, or does not spell its model field \"model\"")
)

type ForwardInput struct {
	GatewayID ids.GatewayID
	Consumer  *appconsumer.RoutableConsumer
	Data      *appconsumer.Data
	Request   *infracontext.RequestContext
	Resolved  *ResolvedRouting
	RouteSlug string
	// Prechecked reports that the caller already ran Precheck on Request, so
	// Forward neither refuses an ambiguous body nor charges the plan limit a
	// second time.
	Prechecked bool
}

type ForwardResult struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
	Stream     iter.Seq2[[]byte, error]
	// StreamSettled, read once Stream has returned, gives a channel closed
	// when the upstream read Stream left running in the background is done,
	// or nil when it left none. A stream guard cut leaves one: the drain that
	// reads the rest of the upstream so its usage is still charged. The
	// caller keeps the forward context alive until then.
	StreamSettled func() <-chan struct{}
	// Upstream marks a response that is exactly what the provider answered,
	// status, body and stream alike. The handler uses it to leave a native
	// Bedrock answer, AWS errors included, as AWS sent it, and to put the AWS
	// error envelope on every other error the gateway makes itself.
	Upstream bool
	// RawFrames and StreamView carry ProviderResponse's, for a native Bedrock
	// eventstream: Stream yields whole frames the handler writes with no
	// separator, and StreamView turns one into the lines metrics capture.
	RawFrames  bool
	StreamView func(frame []byte) [][]byte
	// ErrorCode marks an error the gateway answered itself, a plugin block, a
	// limit or a refused short circuit, with the code the handler writes into
	// the body and the errcode.Header header. It is empty on everything the
	// provider answered, so a relayed provider error never carries a code.
	ErrorCode errcode.Code
	// headBlocked marks a stream a block verdict cut at its head: the client
	// gets the block, none of the upstream's text.
	headBlocked bool
}

// gatewayAnswered reports an answer the gateway made itself instead of
// relaying the upstream's: an error it raised, or a stream it blocked before
// any of the upstream's text went out.
func (r *ForwardResult) gatewayAnswered() bool {
	return r.ErrorCode != "" || r.headBlocked
}

type forwardRequestDTO struct {
	backend     *domain.Registry
	candidates  *routingdomain.CandidateSet
	routeSource string
	pinned      bool
	request     *infracontext.RequestContext
	response    *infracontext.ResponseContext
	policies    []*policydomain.Policy
	plan        *appplugins.StagePlan
	baseHeaders map[string][]string
	baseline    *trace.RouteBaseline
	tierRouted  bool
	tier        routingdomain.TierChoice
	routeSlug   string
	selection   routingdomain.Selection
	span        *trace.Span
	// reportsRouting is set when the Application's pool reports how it routed
	// each attempt (lowest-latency), so the attempts record what they sent.
	reportsRouting bool
}

//go:generate mockery --name=Forwarder --dir=. --output=./mocks --filename=forwarder_mock.go --case=underscore --with-expecter
type Forwarder interface {
	Forward(ctx context.Context, in ForwardInput) (*ForwardResult, error)
	Precheck(ctx context.Context, gatewayID ids.GatewayID, req *infracontext.RequestContext) (*ForwardResult, error)
}

var _ Forwarder = (*forwarder)(nil)

type forwarder struct {
	balancers  *loadBalancerCache
	invoker    ProviderInvoker
	executor   appplugins.Executor
	sessions   appsession.Store
	pipeline   candidatePipeline
	limiter    ratelimitapp.Checker
	codec      guardCodec
	models     appcatalog.BedrockModelResolver
	masker     NativeBodyMasker
	maxRetries int
	// groupBudget holds a group key's store requests to its group's budget;
	// nil when the plane enforces none.
	groupBudget *groupBudgetStage
	// managedLimit tells whether a tenant's managed registries are blocked;
	// nil when the plane enforces no usage.
	managedLimit ManagedLimit
	// secrets re-reads a registry's secret references after its upstream
	// rejected the credential; nil when the plane resolves none.
	secrets SecretRefresher

	nativeToolHold   time.Duration
	nativeLookupWait time.Duration
	logger           *slog.Logger
}

// ForwarderOption configures an optional forwarder capability.
type ForwarderOption func(*forwarder)

// SecretRefresher re-reads the secret references of a registry the upstream
// rejected and returns a fresh copy when a value changed.
type SecretRefresher interface {
	Refresh(ctx context.Context, reg *domain.Registry) (*domain.Registry, bool)
}

// WithSecretRefresher retries a call once, on the same registry, when its
// upstream rejects a credential read from a secret reference that has
// rotated since it was resolved.
func WithSecretRefresher(r SecretRefresher) ForwarderOption {
	return func(f *forwarder) { f.secrets = r }
}

// ManagedLimit tells whether the managed registries of a tenant must be
// skipped because its usage is exhausted.
type ManagedLimit interface {
	ManagedBlocked(tenantID string) bool
}

// WithManagedLimit makes the forwarder skip managed registries of tenants
// whose usage blocks them, and refuse the request when no other registry is
// left.
func WithManagedLimit(limit ManagedLimit) ForwarderOption {
	return func(f *forwarder) { f.managedLimit = limit }
}

// WithStreamCodec attaches the codec the stream guard segments SSE events
// with. Omitting it leaves the guard unbuilt, which is what keeps tests that do
// not exercise streaming inspection off the path entirely.
func WithStreamCodec(codec guardCodec) ForwarderOption {
	return func(f *forwarder) {
		f.codec = codec
	}
}

// WithForwarderBedrockModelResolver lets the forwarder name the model behind an
// opaque Bedrock ARN before the pre_request stage, so a cost cap and the token
// budgets see it on the first call.
func WithForwarderBedrockModelResolver(models appcatalog.BedrockModelResolver) ForwarderOption {
	return func(f *forwarder) { f.models = models }
}

// WithNativeMasker replaces how a mask is carried onto a native Bedrock body.
// It exists for tests that need a patcher that fails.
func WithNativeMasker(masker NativeBodyMasker) ForwarderOption {
	return func(f *forwarder) { f.masker = masker }
}

// NewForwarder builds the proxy forwarder; nil limiter defaults to noop.
func NewForwarder(
	factory loadbalancer.Factory,
	cacheClient loadbalancer.RedisProvider,
	manager *cache.TTLMapManager,
	invoker ProviderInvoker,
	executor appplugins.Executor,
	sessions appsession.Store,
	resolver approuting.Resolver,
	listing appcatalog.ModelListing,
	limiter ratelimitapp.Checker,
	cfg *config.Config,
	logger *slog.Logger,
	opts ...ForwarderOption,
) Forwarder {
	if limiter == nil {
		limiter = ratelimitapp.NewNoopChecker()
	}
	fwd := &forwarder{
		balancers:  newLoadBalancerCache(factory, cacheClient, manager.GetTTLMap(cache.LoadBalancerTTLName), logger, probeLeaseFromConfig(cfg)),
		invoker:    invoker,
		executor:   executor,
		sessions:   sessions,
		pipeline:   candidatePipeline{resolver: resolver, listing: listing, logger: logger},
		limiter:    limiter,
		masker:     adapter.NativeMasker{},
		maxRetries: maxRetriesFromConfig(cfg),

		nativeToolHold:   nativeToolHoldFromConfig(cfg),
		nativeLookupWait: nativeLookupWaitFromConfig(cfg),
		logger:           logger,
	}
	for _, opt := range opts {
		opt(fwd)
	}
	return fwd
}

func maxRetriesFromConfig(cfg *config.Config) int {
	if cfg == nil || cfg.Provider.MaxRetries < 0 {
		return 0
	}
	return cfg.Provider.MaxRetries
}

// probeLeaseFromConfig covers the longest a readmission probe can take to
// report from when it is sent, for providers bounded by the provider timeouts:
// a buffered call ends by the request timeout, and a stream reports once its
// headers arrive. The margin covers SageMaker raising a 60 s header timeout to
// 65 s, writing the result and clock skew between replicas. Bedrock clients
// are not bounded by these timeouts, so a hung Bedrock probe can be followed
// by one more per lease. Zero leaves the load balancer's default.
func probeLeaseFromConfig(cfg *config.Config) time.Duration {
	if cfg == nil {
		return 0
	}
	longest := max(cfg.Provider.RequestTimeout, cfg.Provider.ResponseHeaderTimeout)
	if longest <= 0 {
		return 0
	}
	return longest + probeLeaseMargin
}

const probeLeaseMargin = 10 * time.Second

func nativeToolHoldFromConfig(cfg *config.Config) time.Duration {
	if cfg == nil || cfg.BedrockNative.ToolHold <= 0 {
		return config.DefaultBedrockNative().ToolHold
	}
	return cfg.BedrockNative.ToolHold
}

func nativeLookupWaitFromConfig(cfg *config.Config) time.Duration {
	if cfg == nil || cfg.BedrockNative.LookupWait <= 0 {
		return config.DefaultBedrockNative().LookupWait
	}
	return cfg.BedrockNative.LookupWait
}

func (f *forwarder) Forward(ctx context.Context, in ForwardInput) (*ForwardResult, error) {
	if in.Consumer == nil || in.Consumer.Consumer == nil {
		return nil, ErrNoBackendsInPool
	}
	if !in.Prechecked {
		if result, err := f.Precheck(ctx, in.GatewayID, in.Request); result != nil || err != nil {
			return result, err
		}
	}

	intent, candidates, err := f.resolveRouting(ctx, in)
	if err != nil {
		return nil, err
	}
	applyIntentToBody(in.Request, intent)

	f.stampConsumerScope(in)
	f.stampContinuation(ctx, in.Request)

	route, err := f.routeBackend(ctx, in.Consumer, in.Request, intent, candidates)
	if err != nil {
		return nil, err
	}
	// Routing resolved by the caller (a Store link) already chose its
	// candidates, so it is never widened to an equivalence group.
	var pool *groupPool
	if in.Resolved == nil {
		pool = f.groupPoolFor(ctx, in.Consumer, in.Request, intent, requestGroup(in.Consumer, in.Request, intent))
	}
	clientBody := in.Request.Body
	if !pool.usable() && f.onlyBlockedManagedLeft(ctx, in.Consumer, route) {
		return nil, ErrManagedLimitReached
	}

	stampTarget(in.Request, route.route.Registry)
	_, in.Request.DefaultModel = routePolicy(candidates, in.Consumer, route.route)
	in.Request.FallbackLeg = route.fromFallback
	f.prefetchGroupModels(ctx, in.Request, pool, route.route.RegistryID())
	f.resolveOpaqueNativeModel(ctx, route.route.Registry, in.Request)
	resp := &infracontext.ResponseContext{
		GatewayID:  in.Request.GatewayID,
		RegistryID: in.Request.RegistryID,
	}
	policies, plan := f.groupBudget.extend(in.Request, in.Consumer.Policies, in.Consumer.PolicyPlan)

	nativeBody := nativeBodySnapshot(in.Request)
	if nativeBody != nil {
		in.Request.NativeMask = &infracontext.NativeMaskLog{}
	}
	if pool.usable() {
		in.Request.MemberPriceGuards = &infracontext.MemberPriceGuards{}
	}
	if short, err := f.runPreRequest(ctx, policies, plan, in.Request, resp); err != nil {
		return nil, err
	} else if short != nil {
		return nativeShortCircuit(in.Request, short, policydomain.StagePreRequest), nil
	}
	if pool.usable() && clientModelKept(in.Request, clientBody, intent.Model) {
		if grouped, ok := f.routeGroup(ctx, in.Consumer, in.Request, intent, candidates, pool); ok {
			route = grouped
			f.stampGroupRoute(ctx, in, candidates, route)
		}
	}
	if base := in.Request.NativeMask.Base(); base != nil {
		nativeBody = base
	}
	if nativeBody != nil && !bytes.Equal(nativeBody, in.Request.Body) {
		masked, pe := f.carryNativeMask(ctx, policydomain.StagePreRequest, in.Request, nativeBody, in.Request.Body, f.masker.MaskRequestWhy)
		if pe != nil {
			return pluginErrorResult(pe), nil
		}
		in.Request.Body = masked
	}

	dto := &forwardRequestDTO{
		backend:     route.route.Registry,
		candidates:  candidates,
		pinned:      route.pinned,
		request:     in.Request,
		response:    resp,
		policies:    policies,
		plan:        plan,
		baseHeaders: cloneHeaders(resp.Headers),
		baseline:    route.baseline,
		routeSlug:   cmp.Or(in.RouteSlug, in.Consumer.Consumer.Slug),

		reportsRouting: in.Consumer.Consumer.LBConfig.ReportsRouting(),
	}
	stream := DetectStream(dto.request)

	result, err := f.invokeWithFailover(ctx, in.Consumer, dto, stream, route)
	stampRouteHeaders(result, in.Consumer.Consumer.LBConfig, dto)
	markServed(result, in.Consumer.Consumer.LBConfig, dto)
	return result, err
}

// markServed flags, on a lowest-latency pool, the attempt whose upstream answer
// the client got, by the same rule as the route header: an answer the gateway
// made itself has none.
func markServed(result *ForwardResult, lbCfg *consumerdomain.LBConfig, dto *forwardRequestDTO) {
	if result == nil || result.gatewayAnswered() || !lbCfg.ReportsRouting() {
		return
	}
	dto.span.MarkServed()
}

// fallbackRouteReason is the route header's reason for an answer from the
// consumer's fallback chain, which the load balancer did not choose.
const fallbackRouteReason = "fallback"

// stampRouteHeaders sets, on the answer of a pool that reports its routing,
// why the route that sent it was chosen, next to the provider and model
// headers. A pool that does not expose its routes gets none of the three. An
// answer the gateway made itself (an error, or a stream blocked at its head),
// or one from a route with no reason (a pinned or chained registry), gets no
// reason. The answer's header map belongs to this request (its response
// context's map, or a copy made for it) and nothing writes it once Forward
// returns, so it is edited in place.
func stampRouteHeaders(result *ForwardResult, lbCfg *consumerdomain.LBConfig, dto *forwardRequestDTO) {
	if result == nil || !lbCfg.ReportsRouting() {
		return
	}
	if !lbCfg.ExposesRoute() {
		for key := range result.Headers {
			if slices.Contains(routeHeaders, textproto.CanonicalMIMEHeaderKey(key)) {
				delete(result.Headers, key)
			}
		}
		return
	}
	reason := string(dto.selection.Reason)
	if dto.request.FallbackLeg {
		reason = fallbackRouteReason
	}
	if reason == "" || result.gatewayAnswered() {
		return
	}
	if result.Headers == nil {
		result.Headers = make(map[string][]string)
	}
	setResponseHeader(result.Headers, headerSelectedReason, reason)
}

// routeHeaders are the headers that name the route that served an answer.
var routeHeaders = []string{headerSelectedProvider, headerSelectedModel, headerSelectedReason}

// ambiguousChatBody reports a chat request whose body the decoder may read
// otherwise than the upstream. It runs before routing and before any plugin.
// Only chat bodies are checked: the tool and prompt plugins judge them
// through the canonical decode, whose struct shapes HasAmbiguousKeys knows.
func ambiguousChatBody(req *infracontext.RequestContext) bool {
	if req == nil || len(req.Body) == 0 {
		return false
	}
	if req.IsBedrockNative() {
		if adapter.BedrockNativeOp(req.BedrockNative.Op).IsConverse() {
			return adapter.HasAmbiguousKeys(adapter.FormatBedrock, req.Body)
		}
		return adapter.HasAmbiguousInvokeKeys(req.Body)
	}
	format := sourceFormatFromRequest(req)
	return adapter.IsChatRequest(req.ProxyCapability, format) && adapter.HasAmbiguousKeys(format, req.Body)
}

// ambiguousRequestBody is the body check every entry point runs before routing.
func ambiguousRequestBody(req *infracontext.RequestContext) bool {
	return ambiguousChatBody(req) || ambiguousModelBody(req)
}

// A native Bedrock body names its model in the path. A chat body that passed
// ambiguousChatBody is already known to be valid JSON, so only its keys are
// scanned.
func ambiguousModelBody(req *infracontext.RequestContext) bool {
	if req == nil || len(req.Body) == 0 || req.IsBedrockNative() {
		return false
	}
	if adapter.IsChatRequest(req.ProxyCapability, sourceFormatFromRequest(req)) {
		return adapter.HasAmbiguousModelKeyIn(req.Body)
	}
	return adapter.HasAmbiguousModelKey(req.Body)
}

// malformedChatMessages reports a chat body whose messages field is present
// and is not an array. It runs with ambiguousChatBody, before routing and
// before any plugin: a guardrail that cannot decode the field would otherwise
// refuse the call as uninspectable. Responses and Gemini do not decode
// messages as that array, and a native invoke body is not a converse request.
func malformedChatMessages(req *infracontext.RequestContext) bool {
	if req == nil || len(req.Body) == 0 {
		return false
	}
	if req.IsBedrockNative() {
		return adapter.BedrockNativeOp(req.BedrockNative.Op).IsConverse() && adapter.ChatMessagesNotArray(req.Body)
	}
	format := sourceFormatFromRequest(req)
	if !adapter.IsChatRequest(req.ProxyCapability, format) {
		return false
	}
	if format == adapter.FormatOpenAIResponses || format == adapter.FormatGemini || format == adapter.FormatVertex {
		return false
	}
	return adapter.ChatMessagesNotArray(req.Body)
}

func (f *forwarder) invokeWithFailover(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	dto *forwardRequestDTO,
	stream bool,
	route routedBackend,
) (*ForwardResult, error) {
	fb := rc.Consumer.Fallback
	triggers := triggersFrom(fb)
	attemptsPerBackend := f.attemptsPerBackend()
	budget := newFailoverBudget(fb)
	lb := route.lb
	excluded := route.excluded
	if excluded == nil {
		excluded = make(map[routingdomain.RouteKey]struct{})
	}

	last := failoverState{}
	lastKind := failureNone
	var misses []modelMiss
	cur := route.first()
	explains := lb != nil && dto.reportsRouting
	sequential := len(route.chain) > 0
	modelMissOnly := sequential
	managedSkipped := false
	probe := &probeHold{lb: lb}
	defer probe.settle(ctx)
	var refused *routingdomain.Route
	failedOpen := false
	// A route refused at admission is still out: when nothing else is left,
	// a pool that fails open sends to it once, as its last resort. Smart
	// routing refuses.
	failOpenOnRefused := func() (candidate, bool) {
		if refused == nil || failedOpen || !failsOpenOnRefusal(lb) {
			return candidate{}, false
		}
		next := *refused
		refused, failedOpen = nil, true
		f.logger.Info("no admitted route left; sending to a refused route",
			slog.String("registry_id", next.RegistryID().String()),
			slog.String("model", next.Model),
		)
		return candidate{route: next, lastResort: true}, true
	}
	for cur.route.Registry != nil {
		bk := cur.route.Registry
		if f.managedBlocked(ctx, bk) {
			managedSkipped = true
			excluded[cur.route.Key()] = struct{}{}
			if route.pinned {
				break
			}
			next, ok := f.nextCandidate(ctx, rc, dto.request, route, excluded, true)
			if !ok {
				if next, ok = failOpenOnRefused(); !ok {
					break
				}
			}
			cur = next
			continue
		}
		admitted := true
		call := newBreakerCall(lb, cur.route, cur.fromFallback, dto.request, bk)
		for r := 0; r < attemptsPerBackend; r++ {
			selectingRegistry := sequential && modelMissOnly
			if selectingRegistry && budget.deadlineExceeded() {
				return f.relayLast(ctx, dto, last)
			}
			if !selectingRegistry && budget.exhausted() {
				return f.relayLast(ctx, dto, last)
			}
			if r == 0 {
				memberResolved, err := f.memberPriceRefusal(ctx, dto.request, upstreamModel(route, cur.route), bk)
				if err != nil {
					// Another member sends another model, so the request moves
					// on within the group, as on a model the member refuses.
					// The refusal is the budget's own answer, as at pre_request.
					if lastKind == failureNone && last.resp == nil && last.rejection == nil {
						last = memberPriceRejection(dto, err)
					}
					break
				}
				// The registry's readmission slot is asked first, so a breaker
				// probe token is only taken for a call that will be sent; a
				// slot the breaker then refuses is released at once.
				if admitted = probe.admit(ctx, cur.route, cur.lastResort) && call.admit(cur.lastResort); !admitted {
					probe.settle(ctx)
					refusedRoute := cur.route
					refused = &refusedRoute
					break
				}
				f.retarget(dto, bk)
				f.stampRoutingPolicy(dto, rc, cur.route)
				if model := upstreamModel(route, cur.route); model != dto.request.UpstreamModel {
					dto.request.UpstreamModel = model
					dto.request.ResolvedModel = ""
				}
				if dto.request.ResolvedModel == "" {
					dto.request.ResolvedModel = memberResolved
				}
				decision := takeRoutingDecision(dto.request)
				dto.tierRouted, dto.tier = decision.TierApplied, decision.Tier
			} else if cur.lastResort && call.probe != 0 {
				call.admit(true)
			}
			budget.recordAttempt()

			dto.request.NativeMask.Reset(policydomain.StagePreResponse)
			dto.request.FallbackLeg = cur.fromFallback
			dto.request.SentModel = ""
			dto.selection = attemptSelection(explains, cur, call.probe != 0, r)
			startedAt := time.Now()
			call.sentAt = startedAt
			callCtx, wrote := call.trace(ctx, stream)
			resp, err := f.invokeOnce(callCtx, bk, dto.request, stream)
			refreshed := false
			if fresh, ok := f.refreshRejectedSecret(ctx, bk, resp); ok {
				bk = fresh
				refreshed = true
				resp, err = f.invokeOnce(callCtx, bk, dto.request, stream)
			}
			call.traits.awaitingAnswer = wrote != nil && wrote.Load()
			if resp != nil {
				dto.request.SentModel = resp.SentModel
			}
			elapsed := time.Since(startedAt)
			outcome := classifyOutcome(resp, err, triggers)
			if stream && resp != nil && resp.Stream != nil {
				call.judgeStream(resp)
			} else {
				call.report(resp, err)
			}
			span := f.recordSpan(ctx, dto, cur.route, cur.fromFallback, budget.attempts, outcome, resp, elapsed)
			dto.span = span
			measured := lb != nil && lb.ObservesLatency() && !refreshed
			if measured && err != nil && isTimeoutError(err) {
				lb.ReportLatency(cur.route, latency.Observation{TimedOut: true})
			}
			switch outcome {
			case OutcomeSuccess:
				probe.succeeded(ctx, bk)
				if stream && resp.Stream != nil {
					if measured {
						resp.Stream = measureStream(resp.Stream, resp.RawFrames, startedAt, resp.ending, func(total time.Duration) {
							lb.ReportLatency(cur.route, latency.Observation{
								Elapsed:      total,
								TTFB:         elapsed,
								Streamed:     true,
								OutputTokens: streamOutputTokens(dto.request),
							})
						}, func() {
							lb.ReportLatency(cur.route, latency.Observation{TimedOut: true})
						})
					}
					// The provider stream is lazy: invokeOnce only measured
					// time-to-first-byte. Keep the LLM span open and re-time it
					// once the stream is fully consumed so provider_ms reflects
					// the real token-generation duration instead of leaking into
					// gateway_ms.
					return f.finalizeStream(ctx, dto, resp, span, startedAt), nil
				}
				if measured {
					lb.ReportLatency(cur.route, latency.Observation{
						Elapsed:      elapsed,
						OutputTokens: outputTokens(resp.Usage),
					})
				}
				result, pe := f.finalizeBodyGated(ctx, dto, resp)
				if pe == nil || !triggers.pluginRejection {
					return result, nil
				}

				modelMissOnly = false
				last = keptRejection(dto, span, result)
				lastKind = failurePluginRejection
				f.logRetry(bk, pe, budget)
			case OutcomeTerminal:
				if resp == nil && memberModelRefused(route, cur.route, err) {
					if lastKind == failureNone && last.resp == nil {
						last = keptAttempt(dto, span, nil, err)
					}
					break
				}
				if resp == nil {
					return nil, err
				}
				if !route.pinned && filesIDNotFound(dto.request, resp) {
					last = keptAttempt(dto, span, resp, nil)
					lastKind = failureNone
					if sequential {
						misses = append(misses, newModelMiss(bk, resp))
					}
					break
				}
				if (sequential || route.groupMember(cur.route)) && (responseCarriesModelNotFound(resp) || nativeAccessDenied(dto.request, resp)) {
					// A group member's miss does not hide an earlier member's
					// failure: that one decides the consumer fallback and is
					// the answer relayed if nothing serves.
					if sequential || lastKind == failureNone {
						last = keptAttempt(dto, span, resp, nil)
						lastKind = failureNone
					}
					misses = append(misses, newModelMiss(bk, resp))
					break
				}
				probe.succeeded(ctx, bk)
				return f.finalizeBody(ctx, dto, resp), nil
			case OutcomeRetryable:
				modelMissOnly = false
				reason := failureReason(resp, err)
				probe.failed(ctx, bk, reason)
				last = keptAttempt(dto, span, resp, err)
				lastKind = classifyFailure(resp, err)
				f.logRetry(bk, reason, budget)
				if !retriesSameBackend(err) || (!cur.lastResort && routeEjected(lb, cur.route, cur.fromFallback)) {
					break
				}
				continue
			}
			break
		}
		excluded[cur.route.Key()] = struct{}{}
		if route.pinned {
			break
		}
		next, ok := f.nextCandidate(ctx, rc, dto.request, route, excluded, chainAllowed(admitted, lastKind, triggers))
		if !ok {
			if next, ok = failOpenOnRefused(); !ok {
				break
			}
		}
		cur = next
	}

	if managedSkipped && budget.attempts == 0 {
		return nil, ErrManagedLimitReached
	}
	if err := refusedOnlyError(refused, budget.attempts); err != nil {
		return nil, err
	}
	if sequential && modelMissOnly && budget.attempts > 0 {
		// A native Bedrock caller is talking to AWS, and AWS's own answer to an
		// unknown model identifier is the error its SDK knows how to read: the
		// status, the x-amzn-ErrorType and the request id. Every registry was
		// probed, so the last answer is relayed as it came instead of being
		// replaced by a gateway 404 the SDK cannot classify.
		if dto.request.IsBedrockNative() && last.resp != nil {
			last.settle(dto)
			return f.finalizeBody(ctx, dto, last.resp), nil
		}
		return nil, noRegistryServesModelError(dto.request.RequestedModel, dto.routeSlug, route.chain, misses)
	}
	return f.relayLast(ctx, dto, last)
}

// onlyBlockedManagedLeft reports whether every registry the request could
// reach is a managed registry its tenant may not use now, so the request is
// refused before the pre-request plugins run and bill anything. It answers
// false whenever the reachable set is not known.
func (f *forwarder) onlyBlockedManagedLeft(ctx context.Context, rc *appconsumer.RoutableConsumer, route routedBackend) bool {
	if f.managedLimit == nil || !f.managedBlocked(ctx, route.route.Registry) {
		return false
	}
	reachable, known := reachableRegistries(rc, route)
	if !known {
		return false
	}
	for _, bk := range reachable {
		if bk == nil || !bk.Managed {
			return false
		}
	}
	return true
}

// reachableRegistries lists every registry the failover loop could try for
// the route: the pinned registry, the chain, or the balancer's routes plus the
// consumer's fallback registries. known is false when that set cannot be
// determined with certainty.
func reachableRegistries(rc *appconsumer.RoutableConsumer, route routedBackend) ([]*domain.Registry, bool) {
	out := []*domain.Registry{route.route.Registry}
	switch {
	case route.pinned:
		return out, true
	case len(route.chain) > 0:
		for _, r := range route.chain {
			out = append(out, r.Registry)
		}
		return out, true
	case route.lb == nil:
		return nil, false
	}
	for _, r := range route.lb.Routes() {
		out = append(out, r.Registry)
	}
	if rc == nil || rc.Consumer == nil {
		return nil, false
	}
	if fb := rc.Consumer.Fallback; fb != nil && fb.Enabled {
		if len(rc.FallbackBackends) < len(fb.Chain) {
			return nil, false
		}
		out = append(out, rc.FallbackBackends...)
	}
	return out, true
}

// managedBlocked reports whether bk is a managed registry the request's tenant
// may not use now.
func (f *forwarder) managedBlocked(ctx context.Context, bk *domain.Registry) bool {
	if f.managedLimit == nil || bk == nil || !bk.Managed {
		return false
	}
	gw, ok := appgateway.FromContext(ctx)
	if !ok {
		return false
	}
	return f.managedLimit.ManagedBlocked(gw.TenantID())
}

type failoverState struct {
	resp      *ProviderResponse
	err       error
	rejection *ForwardResult
	// attempt and span belong to the attempt that produced the kept answer. A
	// group member's miss keeps an earlier member's answer after the request
	// was restamped, and its own span recorded, for the later member.
	attempt attemptStamp
	span    *trace.Span
}

// keptAttempt and keptRejection are the only way the failover loop records an
// answer to relay, so every kept answer carries the stamp and span of its own
// attempt.
func keptAttempt(dto *forwardRequestDTO, span *trace.Span, resp *ProviderResponse, err error) failoverState {
	return failoverState{resp: resp, err: err, attempt: stampOf(dto), span: span}
}

func keptRejection(dto *forwardRequestDTO, span *trace.Span, result *ForwardResult) failoverState {
	return failoverState{rejection: result, attempt: stampOf(dto), span: span}
}

// settle points the request and the trace back at the attempt whose answer is
// relayed.
func (s failoverState) settle(dto *forwardRequestDTO) {
	s.attempt.restore(dto)
	s.span.MarkRelayed()
	dto.span = s.span
}

// attemptStamp holds the per-attempt routing fields the failover loop sets on
// the request, so a relayed answer is attributed to the registry that sent it.
// The registry's own fields are restamped from backend, as retarget stamps
// them. A new per-attempt field belongs here and in
// TestAttemptStamp_RestoresEveryPerAttemptField, which checks the fields it
// sets.
type attemptStamp struct {
	backend       *domain.Registry
	routeSource   string
	tierRouted    bool
	tier          routingdomain.TierChoice
	allowedModels []string
	defaultModel  string
	upstreamModel string
	resolvedModel string
	sentModel     string
	fallbackLeg   bool
	selection     routingdomain.Selection
}

func stampOf(dto *forwardRequestDTO) attemptStamp {
	req := dto.request
	return attemptStamp{
		backend:       dto.backend,
		routeSource:   dto.routeSource,
		tierRouted:    dto.tierRouted,
		tier:          dto.tier,
		allowedModels: req.AllowedModels,
		defaultModel:  req.DefaultModel,
		upstreamModel: req.UpstreamModel,
		resolvedModel: req.ResolvedModel,
		sentModel:     req.SentModel,
		fallbackLeg:   req.FallbackLeg,
		selection:     dto.selection,
	}
}

func (s attemptStamp) restore(dto *forwardRequestDTO) {
	if s.backend == nil {
		return
	}
	req := dto.request
	dto.backend = s.backend
	dto.routeSource = s.routeSource
	dto.tierRouted = s.tierRouted
	dto.tier = s.tier
	stampTarget(req, s.backend)
	req.AllowedModels = s.allowedModels
	req.DefaultModel = s.defaultModel
	req.UpstreamModel = s.upstreamModel
	req.ResolvedModel = s.resolvedModel
	req.SentModel = s.sentModel
	req.FallbackLeg = s.fallbackLeg
	dto.selection = s.selection
	if dto.response != nil {
		dto.response.RegistryID = req.RegistryID
	}
}

func (f *forwarder) relayLast(
	ctx context.Context,
	dto *forwardRequestDTO,
	last failoverState,
) (*ForwardResult, error) {
	last.settle(dto)
	if last.resp != nil {
		return f.finalizeBody(ctx, dto, last.resp), nil
	}
	if last.rejection != nil {
		return last.rejection, nil
	}
	if last.err != nil {
		return nil, last.err
	}
	return nil, ErrNoBackendAvailable
}

// retriesSameBackend reports whether a failed call may be sent to the same
// backend again. One that timed out on our side may not: the provider can
// still be generating the first answer, and charge for it, while the retry
// pays for a second one. A 408 is the provider saying it never got the request
// in time, so it is retried like a 5xx. Either way the failure still moves on
// to the next candidate as the consumer's fallback triggers allow.
func retriesSameBackend(err error) bool {
	return err == nil || !isTimeoutError(err)
}

func (f *forwarder) attemptsPerBackend() int {
	if f.maxRetries < 0 {
		return 1
	}
	return f.maxRetries + 1
}

// first is the candidate the failover loop starts from.
func (rb routedBackend) first() candidate {
	return candidate{route: rb.route, fromFallback: rb.fromFallback, lastResort: rb.lastResort, selection: rb.selection}
}

// candidate is the route the failover loop moves on to and how it was
// reached: the load balancer's pick and why, the consumer's fallback chain, or
// the last resort.
type candidate struct {
	route        routingdomain.Route
	fromFallback bool
	lastResort   bool
	selection    routingdomain.Selection
}

func (f *forwarder) nextCandidate(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	req *infracontext.RequestContext,
	route routedBackend,
	excluded map[routingdomain.RouteKey]struct{},
	allowChain bool,
) (candidate, bool) {
	if len(route.chain) > 0 {
		if next := nextChainRoute(route.chain, excluded); next != nil {
			return candidate{route: *next}, true
		}
		return candidate{}, false
	}
	lb := route.lb
	poolExcluded := withOutsideGroup(excluded, route.outsideGroup)
	// ejectedPick is a pool route the breaker holds out, picked only because
	// no serving route is left: like any last resort, it waits behind the
	// consumer's fallback chain.
	var ejectedPick *candidate
	if lb != nil {
		if sel, err := timedNextRoute(ctx, lb, req, poolExcluded); err == nil && sel.Route != nil {
			if _, seen := poolExcluded[sel.Route.Key()]; !seen {
				pick, viaLastResort := preferServing(ctx, lb, req, poolExcluded, sel)
				next := candidate{route: *pick.Route, selection: pick, lastResort: viaLastResort}
				if !viaLastResort {
					return next, true
				}
				ejectedPick = &next
			}
		}
		if ejectedPick == nil && lb.Algorithm() == algorithm.SmartRouting {
			return candidate{}, false
		}
	}
	if allowChain {
		if bk := firstAvailableFallback(rc, excluded); bk != nil {
			return candidate{route: routingdomain.RouteForRegistry(bk), fromFallback: true}, true
		}
	}
	if ejectedPick != nil {
		return *ejectedPick, true
	}
	if lb != nil {
		if last := lb.LastResort(ctx, poolExcluded); last != nil {
			return candidate{route: *last, lastResort: true}, true
		}
	}
	return candidate{}, false
}

// attemptSelection is why an attempt went to its route, for a pool that
// reports its routing. A further call to the same route is a retry; the route
// taken when every pool route was out is the last resort; a call the circuit
// breaker admitted as a route's probe is half_open. Any other pool route keeps
// the reason the balancer picked it for, except a half_open pick that was not
// admitted as the probe (another request's probe readmitted the route in the
// meantime), which is reported as exploration. An attempt on the consumer's
// fallback chain, or of a pool that does not report its routing, has none.
func attemptSelection(explains bool, c candidate, probe bool, retry int) routingdomain.Selection {
	switch {
	case !explains || c.fromFallback:
		return routingdomain.Selection{}
	case retry > 0:
		return routingdomain.Selection{Reason: routingdomain.SelectionRetry}
	case c.lastResort:
		return routingdomain.Selection{Reason: routingdomain.SelectionLastResort}
	case probe:
		return withReason(c.selection, routingdomain.SelectionHalfOpen)
	case c.selection.Reason == routingdomain.SelectionHalfOpen:
		return withReason(c.selection, routingdomain.SelectionExploration)
	}
	return withReason(c.selection, c.selection.Reason)
}

// withReason is sel's estimate and metric under reason, without its route.
func withReason(sel routingdomain.Selection, reason routingdomain.SelectionReason) routingdomain.Selection {
	return routingdomain.Selection{Reason: reason, Estimate: sel.Estimate, Metric: sel.Metric}
}

// preferServing keeps a failover attempt off the routes that are only offered
// to be probed while a serving route is left: a request that already failed
// once should not spend its next attempt finding out whether a route is back.
// Every ejected route is left out of the second pick, since the strategy offers
// any of them before it scores the rest. With no serving route left, the
// ejected pick is the request's last resort, and it reports so. A route is
// still probed by a request's first routing decision.
func preferServing(
	ctx context.Context,
	lb *loadbalancer.LoadBalancer,
	req *infracontext.RequestContext,
	excluded map[routingdomain.RouteKey]struct{},
	next routingdomain.Selection,
) (routingdomain.Selection, bool) {
	if !lb.RouteEjected(*next.Route) {
		return next, false
	}
	serving := make(map[routingdomain.RouteKey]struct{}, len(excluded)+1)
	maps.Copy(serving, excluded)
	for _, route := range lb.Routes() {
		if lb.RouteEjected(route) {
			serving[route.Key()] = struct{}{}
		}
	}
	if pick, err := timedNextRoute(ctx, lb, req, serving); err == nil && pick.Route != nil {
		return pick, false
	}
	return next, true
}

// memberPriceRefusal is the refusal a pre_request budget left for the model
// an attempt on bk would send as a group member, or nil, with the model behind
// that one when it is an opaque Bedrock ARN the lookup knows. It is asked
// before the route is admitted, so a member refused for its price takes no
// probe, and on a copy of the request pointed at bk, as the attempt would be.
// The ARN is looked up whatever the client's format, since a budget prices the
// model behind it: the attempt carries the result, so it is charged the price
// it was admitted at.
func (f *forwarder) memberPriceRefusal(
	ctx context.Context,
	req *infracontext.RequestContext,
	model string,
	bk *domain.Registry,
) (string, error) {
	if model == "" || req.MemberPriceGuards.Empty() {
		return "", nil
	}
	member := *req
	if model != req.UpstreamModel || bk.ID.String() != req.RegistryID {
		member.ResolvedModel = ""
	}
	stampTarget(&member, bk)
	member.UpstreamModel = model
	if member.ResolvedModel == "" {
		member.ResolvedModel = f.memberModelBehind(ctx, bk, model)
	}
	if err := member.MemberPriceGuards.Check(ctx, &member); err != nil {
		f.logger.WarnContext(ctx, "group member skipped: a blocking budget has no price for its model",
			slog.String("registry_id", bk.ID.String()),
			slog.String("model", model),
			slog.String("resolved_model", member.ResolvedModel))
		return "", err
	}
	return member.ResolvedModel, nil
}

func memberPriceRejection(dto *forwardRequestDTO, err error) failoverState {
	if pe, ok := appplugins.AsPluginError(err); ok {
		return keptRejection(dto, nil, clientErrorResult(dto.request, pe))
	}
	return keptAttempt(dto, nil, nil, err)
}

// refusedOnlyError is the answer of a smart-routing request whose only
// candidates were refused at admission: the same policy exhaustion it gets
// when selection already knows the registry's probe is in flight.
func refusedOnlyError(refused *routingdomain.Route, attempts int) error {
	if refused == nil || attempts > 0 {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrNoBackendAvailable, routingdomain.ErrSR1PolicyExhausted)
}

func failsOpenOnRefusal(lb *loadbalancer.LoadBalancer) bool {
	return lb != nil && lb.Algorithm() != algorithm.SmartRouting
}

// chainAllowed reports whether the consumer fallback chain may be tried for
// the next candidate. The triggers decide after a failure. A route refused at
// admission, by its registry's readmission probe or its circuit breaker, opens
// it whatever came before, as routing does for a pool with no route left.
func chainAllowed(admitted bool, lastKind failureKind, triggers fallbackTriggers) bool {
	return !admitted || triggers.allowsFallback(lastKind)
}

// breakerCall is the calls of one request to one pool route as the circuit
// breaker reads them. Its zero value reports nothing: the route is a consumer
// fallback registry, or its balancer does not eject failing routes.
type breakerCall struct {
	lb             *loadbalancer.LoadBalancer
	route          routingdomain.Route
	ownModel       bool
	probe          uint64
	sentAt         time.Time
	traits         callTraits
	failureCounted *bool
}

func newBreakerCall(
	lb *loadbalancer.LoadBalancer,
	route routingdomain.Route,
	fromFallback bool,
	req *infracontext.RequestContext,
	bk *domain.Registry,
) breakerCall {
	if lb == nil || fromFallback || !lb.EjectsRoutes() {
		return breakerCall{}
	}
	return breakerCall{
		lb:       lb,
		route:    route,
		ownModel: routeOwnsModel(route, req),
		traits: callTraits{
			callerCredentials: passthroughAuth(bk),
			sharedKey:         route.KeyModel() == "",
		},
		failureCounted: new(bool),
	}
}

func (c *breakerCall) active() bool { return c.lb != nil }

// admit asks the breaker, right before a call is sent, whether the route
// takes it, and keeps the probe token its result must carry. A call for
// another model than the route's never takes the route's probe, since its
// result would not tell whether the route is back: while the route is out it
// is refused, unless it is a last resort, which goes without the probe.
func (c *breakerCall) admit(lastResort bool) bool {
	if !c.active() {
		return true
	}
	if !c.ownModel {
		c.probe = 0
		return lastResort || !c.lb.RouteEjected(c.route)
	}
	probe, ok := c.lb.AdmitRoute(c.route, lastResort)
	c.probe = probe
	return ok
}

// trace returns the context to send a buffered call with, which records in
// the returned flag whether the request reached the provider in full. A
// stream, or a call the breaker does not read, is sent with ctx as it is.
func (c *breakerCall) trace(ctx context.Context, stream bool) (context.Context, *atomic.Bool) {
	if !c.active() || stream {
		return ctx, nil
	}
	wrote := new(atomic.Bool)
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(true) },
	}), wrote
}

// report feeds the breaker with the result of a buffered call. A call for
// another model than the route's is neutral.
func (c *breakerCall) report(resp *ProviderResponse, err error) {
	if !c.active() {
		return
	}
	result := neutralCall
	if c.ownModel {
		result = callResult(resp, err, c.traits)
	}
	c.send(result)
}

// judgeStream makes a streamed call report to the breaker when the stream
// ends instead of when its headers arrive, so a stream that fails after its
// 200 counts and a streamed probe readmits only on a clean end. A stream for
// another model than the route's is neutral.
func (c *breakerCall) judgeStream(resp *ProviderResponse) {
	if !c.active() {
		return
	}
	attempt := *c
	resp.Stream = judgeStream(resp.Stream, resp.RawFrames, attempt.traits.rateLimitsNeutral(), resp.ending, func(result routingdomain.CallResult) {
		if !attempt.ownModel {
			result = neutralCall
		}
		attempt.send(result)
	})
}

// send hands a result to the breaker. Retries of one request on one route are
// not independent failures, so only the first failure counts; a probe's
// result, and a failure carrying a Retry-After, always do.
func (c *breakerCall) send(result routingdomain.CallResult) {
	if result.Kind == routingdomain.CallFailure && c.probe == 0 && result.RetryAfter == 0 {
		if *c.failureCounted {
			return
		}
		*c.failureCounted = true
	}
	result.Probe = c.probe
	result.SentAt = c.sentAt
	c.lb.ReportResult(c.route, result)
}

// routeOwnsModel reports whether a call to route sends the model the breaker
// keys the route by: its own model, or its default when the caller may pick
// among the route's allowed models. A call for another allowed model says
// nothing about the model other callers of the route get.
func routeOwnsModel(route routingdomain.Route, req *infracontext.RequestContext) bool {
	if route.Model != "" || route.Default == "" || req == nil {
		return true
	}
	model := requestedModelName(req)
	return model == "" || model == route.Default
}

// requestedModelName is the model the caller named, as routing read it before
// the pre_request plugins ran: a native Bedrock call's model ID, which is
// never routing syntax, else the model of the reference the request was
// routed on. It is empty when the caller named none.
func requestedModelName(req *infracontext.RequestContext) string {
	if req.IsBedrockNative() {
		return req.BedrockNative.ModelID
	}
	intent, err := routingdomain.ParseModelRef(req.RequestedModel)
	if err != nil {
		return ""
	}
	return intent.Model
}

func routeEjected(lb *loadbalancer.LoadBalancer, route routingdomain.Route, fromFallback bool) bool {
	return lb != nil && !fromFallback && lb.RouteEjected(route)
}

func (f *forwarder) recordSpan(
	ctx context.Context,
	dto *forwardRequestDTO,
	route routingdomain.Route,
	fromFallback bool,
	attempt int,
	outcome Outcome,
	resp *ProviderResponse,
	elapsed time.Duration,
) *trace.Span {
	rt := trace.FromContext(ctx)
	if rt == nil {
		return nil
	}
	bk := route.Registry
	span := &trace.Span{
		Type:      trace.SpanLLM,
		Name:      bk.Provider(),
		StartedAt: time.Now().Add(-elapsed),
		LLM: &trace.LLMAttrs{
			RegistryID:        bk.ID.String(),
			Managed:           bk.Managed,
			Provider:          bk.Provider(),
			RouteModel:        route.Model,
			RequestedModel:    dto.request.RequestedModel,
			Attempt:           attempt,
			Fallback:          fromFallback,
			Pinned:            dto.pinned,
			Route:             dto.routeSource,
			Outcome:           outcome.String(),
			Baseline:          dto.baseline,
			ServedPricing:     bk.Pricing(),
			ServedModelLabels: bk.ModelLabels(),
			TierApplied:       dto.tierRouted,
			Tier:              dto.tier,
			Selection:         string(dto.selection.Reason),
			Estimate:          dto.selection.Estimate,
			EstimateMetric:    string(dto.selection.Metric),
			ReportsRouting:    dto.reportsRouting,
		},
	}
	if resp != nil {
		span.SetStatusCode(resp.StatusCode)
		span.ObserveUsage(resp.Usage)
		span.LLM.Model = resp.Model
		span.LLM.SentModel = resp.SentModel
		span.LLM.FinishReason = resp.FinishReason
		span.LLM.TurnID = resp.ResponseID
	}
	_ = rt.AddSpan(span)
	span.End()
	return span
}

// stampConsumerScope records the resolved consumer (and gateway) identity on the
// request so plugins can partition runtime state (e.g. rate-limit counters) by
// the policy scope without re-resolving the consumer from headers or path.
func (f *forwarder) stampConsumerScope(in ForwardInput) {
	if in.Request == nil {
		return
	}
	in.Request.ConsumerID = in.Consumer.Consumer.ID.String()
	in.Request.ConsumerName = in.Consumer.Consumer.Name
	in.Request.ConsumerType = string(in.Consumer.Consumer.Type)
	in.Request.ConsumerAudience = string(in.Consumer.Consumer.AudienceName())
	in.Request.ConsumerSynthetic = consumerdomain.IsStoreConsumer(in.Consumer.Consumer)
	if in.Request.GatewayID == "" {
		in.Request.GatewayID = in.Consumer.Consumer.GatewayID.String()
	}
}

func (f *forwarder) stampContinuation(ctx context.Context, req *infracontext.RequestContext) {
	if f.sessions == nil || req == nil || req.SessionID == "" {
		return
	}
	req.PreviousResponseID = f.sessions.LastTurnID(ctx, sessionScope(req), req.SessionID)
}

func sessionScope(req *infracontext.RequestContext) appsession.Scope {
	return appsession.Scope{GatewayID: req.GatewayID, OwnerID: req.OwnerID}
}

func (f *forwarder) recordSession(
	ctx context.Context,
	req *infracontext.RequestContext,
	turnID, provider, model string,
	statusCode int,
) {
	if f.sessions == nil || req == nil || req.SessionID == "" || turnID == "" {
		return
	}
	if statusCode < 200 || statusCode >= 300 {
		return
	}
	f.sessions.Record(ctx, appsession.RecordInput{
		Scope:     sessionScope(req),
		SessionID: req.SessionID,
		TurnID:    turnID,
		Provider:  provider,
		Model:     model,
	})
}

func (f *forwarder) recordSessionOnStreamEnd(
	ctx context.Context,
	req *infracontext.RequestContext,
	span *trace.Span,
	statusCode int,
	stream iter.Seq2[[]byte, error],
) iter.Seq2[[]byte, error] {
	if f.sessions == nil || span == nil || stream == nil || req == nil || req.SessionID == "" {
		return stream
	}
	return func(yield func([]byte, error) bool) {
		defer func() {
			if attrs, ok := span.LLMAttrsCopy(); ok {
				f.recordSession(ctx, req, attrs.TurnID, attrs.Provider, attrs.Model, statusCode)
			}
		}()
		for line, err := range stream {
			if !yield(line, err) {
				return
			}
		}
	}
}

func (f *forwarder) logRetry(bk *domain.Registry, reason error, budget *failoverBudget) {
	f.logger.Warn("backend invocation failed; failing over",
		slog.String("registry_id", bk.ID.String()),
		slog.String("provider", bk.Provider()),
		slog.Int("attempt", budget.attempts),
		slog.String("reason", reason.Error()),
	)
}

func (f *forwarder) invokeOnce(
	ctx context.Context,
	bk *domain.Registry,
	req *infracontext.RequestContext,
	stream bool,
) (*ProviderResponse, error) {
	if stream {
		return f.invoker.InvokeStream(ctx, bk, req)
	}
	return f.invoker.Invoke(ctx, bk, req)
}

func takeRoutingDecision(req *infracontext.RequestContext) infracontext.RoutingDecision {
	if req == nil || req.RoutingDecision == nil {
		return infracontext.RoutingDecision{}
	}
	decision := *req.RoutingDecision
	req.RoutingDecision = nil
	return decision
}

func (f *forwarder) retarget(dto *forwardRequestDTO, bk *domain.Registry) {
	if dto.request.RegistryID != bk.ID.String() {
		dto.request.ResolvedModel = ""
	}
	dto.backend = bk
	stampTarget(dto.request, bk)
	if dto.response != nil {
		dto.response.RegistryID = bk.ID.String()
	}
}

func stampTarget(req *infracontext.RequestContext, bk *domain.Registry) {
	req.RegistryID = bk.ID.String()
	req.Provider = bk.Provider()
	req.RegistryPricing = bk.Pricing()
	req.RegistryModelLabels = bk.ModelLabels()
}

func failureReason(resp *ProviderResponse, err error) error {
	if err != nil {
		return err
	}
	if resp != nil {
		return fmt.Errorf("backend responded with status %d", resp.StatusCode)
	}
	return ErrNoBackendAvailable
}

func (f *forwarder) finalizeStream(
	ctx context.Context,
	dto *forwardRequestDTO,
	providerResp *ProviderResponse,
	span *trace.Span,
	startedAt time.Time,
) *ForwardResult {
	pluginResp := dto.response
	native := dto.request.IsBedrockNative()
	mergeStreamingResponse(pluginResp, providerResp)
	outcome, pe := f.runPreResponseGated(ctx, dto.policies, dto.plan, dto.request, pluginResp)
	if pe != nil {
		f.drainAsync(providerResp.Stream)
		return clientErrorResult(dto.request, pe)
	}
	if outcome != nil && outcome.ShortCircuit {
		f.drainAsync(providerResp.Stream)
		return applyPlanRateLimitDialect(dto.request, nativeShortCircuit(dto.request, f.shortCircuitStream(ctx, dto, providerResp, pluginResp, outcome), policydomain.StagePreResponse))
	}
	stream := providerResp.Stream
	var cutBarrier func() <-chan struct{}
	var wasCut func() bool
	var finalInspected func() bool
	headBlocked := false
	if guard := f.newStreamGuard(dto, pluginResp); guard != nil {
		remaining, pe := guard.Run(ctx, stream)
		if pe != nil {
			f.drainAsync(remaining)
			retimeSpanAtHeadRefusal(span, startedAt)
			return clientErrorResult(dto.request, pe)
		}
		stream = remaining
		cutBarrier = guard.cutBarrier
		wasCut = guard.wasCut
		finalInspected = guard.wasFinalInspected
		if guard.cutAtHead() {
			headBlocked = true
			// The block replaced a 403 that carried the direction header,
			// and the status has not gone out yet, so the header still can.
			// It is spelled as WithBlockDirection spells it on the 403.
			headers := cloneResponseHeaders(pluginResp.Headers)
			deleteResponseHeader(headers, appplugins.BlockDirectionHeader)
			headers[appplugins.BlockDirectionHeader] = []string{appplugins.BlockDirectionOutput}
			pluginResp.Headers = headers
		}
	}
	stream = f.refreshModelAtStreamEnd(ctx, dto, stream)
	out := f.wrapStreamWithPostResponse(
		ctx, dto.policies, dto.plan, dto.request, pluginResp, stream, cutBarrier, wasCut, finalInspected, providerResp.StreamView)
	out = retimeSpanOnStreamEnd(out, span, startedAt)
	out = f.recordSessionOnStreamEnd(ctx, dto.request, span, providerResp.StatusCode, out)
	return &ForwardResult{
		StatusCode:    providerResp.StatusCode,
		Headers:       pluginResp.Headers,
		Stream:        out,
		StreamSettled: cutBarrier,
		Upstream:      native,
		RawFrames:     providerResp.RawFrames,
		StreamView:    providerResp.StreamView,
		headBlocked:   headBlocked,
	}
}

// shortCircuitStream renders a pre_response stop on the streaming leg. What it
// returns is a buffered response — a status, headers and a body, with no stream
// behind it — so it runs the two tails finalizeBodyGated runs after its own
// short circuit. Without them a plugin-stopped streamed response would be
// invisible to post_response auditing and to session recording while the
// identical buffered response is not, which is an asymmetry nothing downstream
// could explain.
//
// The headers cannot be the ones the outcome carries. They were cloned from the
// provider's streaming response, and text/event-stream in front of a plugin's
// body is a content type the body does not have: an SSE client reads it as a
// stream that never yields an event and never ends. Content-Type is replaced,
// as pluginErrorResult does and with the same reason, and Transfer-Encoding goes
// with it because it described a response that is no longer being sent.
func (f *forwarder) shortCircuitStream(
	ctx context.Context,
	dto *forwardRequestDTO,
	providerResp *ProviderResponse,
	pluginResp *infracontext.ResponseContext,
	outcome *appplugins.StageOutcome,
) *ForwardResult {
	// The response leg is no longer streaming, and saying so is what lets
	// post_response read the body: every output-inspecting plugin skips a
	// response marked streaming, because on that leg the body is empty by
	// construction. Here it is not — it is whatever the plugin handed back.
	pluginResp.Streaming = false
	f.firePostResponse(ctx, dto.policies, dto.plan, dto.request, pluginResp)
	f.recordSession(
		ctx, dto.request, providerResp.ResponseID,
		dto.backend.Provider(), providerResp.Model, providerResp.StatusCode,
	)
	headers := cloneResponseHeaders(outcome.Headers)
	deleteResponseHeader(headers, "Transfer-Encoding")
	if len(outcome.Body) > 0 {
		setResponseHeader(headers, "Content-Type", "application/json")
	}
	return &ForwardResult{
		StatusCode: outcome.StatusCode,
		Headers:    headers,
		Body:       outcome.Body,
		ErrorCode:  responseErrorCode(outcome, providerResp),
	}
}

// newStreamGuard builds the head gate, and returns nil when no policy takes
// part in per-segment inspection. A gateway whose policies do not participate
// keeps the streaming path it has today: not a wrapper that passes through, no
// wrapper at all, so not one extra allocation or indirection sits between the
// provider and the client.
//
// head_chars, on_error and the block-loop knobs come from StreamPlan rather
// than from a literal, so a rewriter that asks for fail_closed is not silently
// run as fail_open.
func (f *forwarder) newStreamGuard(
	dto *forwardRequestDTO,
	resp *infracontext.ResponseContext,
) *streamGuard {
	if f.executor == nil || f.codec == nil {
		return nil
	}
	participates, opts := dto.plan.StreamPlan(policydomain.StagePreResponse)
	if !participates {
		return nil
	}
	runner, ok := f.executor.(segmentRunner)
	if !ok {
		return nil
	}
	guard := newStreamGuard(
		runner,
		f.codec,
		sourceFormatFromRequest(dto.request),
		appplugins.StageInput{
			Stage:    policydomain.StagePreResponse,
			Policies: dto.policies,
			Plan:     dto.plan,
			Request:  dto.request,
			Response: resp,
		},
		streamGuardConfig{
			headChars:             opts.HeadChars,
			onError:               streamOnError(opts.OnError),
			minChars:              opts.MinCharsBetweenEvals,
			maxHold:               time.Duration(opts.MaxHoldMS) * time.Millisecond,
			maxAccumBytes:         opts.MaxAccumulatedBytes,
			toolCallMaxAccumBytes: opts.ToolCallMaxAccumulatedBytes,

			nativeToolHold:  f.nativeToolHold,
			holdChatTools:   opts.ReadsToolCalls,
			holdNativeTools: opts.ReadsToolCalls,
			observeTools:    !opts.EnforcesToolCalls,
		},
		f.logger,
	)
	// A cut abandons the upstream mid-response, which is the same situation
	// drainAsync already exists for: the usage the last chunk carries is read
	// on the way through adaptStream, so draining is what keeps a cut stream
	// charged. post_response then orders itself behind guard.cutBarrier, which
	// is what makes "charged" true rather than aspirational.
	guard.drain = f.drainAsync
	guard.detach = f.goAsync
	if dto.request.IsBedrockNative() {
		// The same segmentation and plugin calls as an SSE stream, over frames:
		// each frame is an event, its decoded text is what is inspected, and the
		// original frame is what is released. Each entry's own stream
		// failure direction is honoured, as on every other stream.
		guard.native = true
		guard.seg.frames = true
	}
	return guard
}

// retimeSpanOnStreamEnd re-times the provider LLM span so its latency spans the
// full stream lifetime (token generation), not just the time-to-first-byte that
// invokeOnce measured. The latency is overwritten when the consumer finishes
// draining the stream, which happens before the metrics finalizer reads it.
func retimeSpanOnStreamEnd(
	stream iter.Seq2[[]byte, error],
	span *trace.Span,
	startedAt time.Time,
) iter.Seq2[[]byte, error] {
	if span == nil || stream == nil {
		return stream
	}
	return func(yield func([]byte, error) bool) {
		defer func() { span.SetLatency(time.Since(startedAt)) }()
		for line, err := range stream {
			if !yield(line, err) {
				return
			}
		}
	}
}

// retimeSpanAtHeadRefusal ends the provider LLM span where the head verdict
// refused the stream, which is where the stream ended for the client. The head
// drain and the guard's hold elapsed inside the span, and the metrics fold takes
// the streamed policies' time back out of the attempt on exactly that premise
// (providerLatency in pkg/app/metrics). Left at time-to-first-byte, the hold was
// taken out of the upstream's share instead, clamping provider_ms to zero when
// the hold was the longer of the two, and the remainder reported it as
// gateway_ms. The drain the refusal hands off runs after the client got its
// answer, so it is not counted.
func retimeSpanAtHeadRefusal(span *trace.Span, startedAt time.Time) {
	if span == nil {
		return
	}
	span.SetLatency(time.Since(startedAt))
}

// drainAsync drains an abandoned provider stream in the background so the
// backend connection is released. The goroutine owns its panic: a drain panic
// is recovered and logged rather than crashing the process.
func (f *forwarder) drainAsync(stream iter.Seq2[[]byte, error]) {
	if stream == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				f.logger.Error("panic draining abandoned provider stream", slog.Any("panic", r))
			}
		}()
		drainStream(stream)
	}()
}

// goAsync runs fn on its own goroutine, which owns its panic: a panic is
// recovered and logged rather than crashing the process.
func (f *forwarder) goAsync(fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				f.logger.Error("panic in detached stream work", slog.Any("panic", r))
			}
		}()
		fn()
	}()
}

func (f *forwarder) finalizeBody(
	ctx context.Context,
	dto *forwardRequestDTO,
	providerResp *ProviderResponse,
) *ForwardResult {
	result, _ := f.finalizeBodyGated(ctx, dto, providerResp)
	return result
}

func (f *forwarder) finalizeBodyGated(
	ctx context.Context,
	dto *forwardRequestDTO,
	providerResp *ProviderResponse,
) (*ForwardResult, *appplugins.PluginError) {
	pluginResp := dto.response
	pluginResp.Headers = cloneHeaders(dto.baseHeaders)
	mergeBufferedResponse(pluginResp, providerResp)
	outcome, pe := f.runPreResponseGated(ctx, dto.policies, dto.plan, dto.request, pluginResp)
	if pe != nil {
		return clientErrorResult(dto.request, pe), pe
	}
	native := dto.request.IsBedrockNative()
	// A native Bedrock answer is relayed as AWS sent it: a plugin that changed
	// it is refused below with an error of its own.
	var errorCode errcode.Code
	if !native {
		errorCode = responseErrorCode(outcome, providerResp)
	}
	if native && nativeResponseChanged(providerResp, pluginResp) {
		errorResponse := providerResp.StatusCode >= http.StatusMultipleChoices &&
			len(dto.request.NativeMask.Sources(policydomain.StagePreResponse)) > 0
		if !errorResponse && pluginResp.StatusCode != providerResp.StatusCode {
			pe := appplugins.WithBlockDirection(nativeModified(nativeResponseModified), appplugins.BlockDirectionOutput)
			return pluginErrorResult(pe), pe
		}
		maskResponse := f.masker.MaskResponseWhy
		if errorResponse {
			maskResponse = func(_, _ []byte) ([]byte, adapter.MaskCause) {
				return nil, adapter.MaskCauseErrorResponse
			}
		}
		masked, pe := f.carryNativeMask(ctx, policydomain.StagePreResponse, dto.request, providerResp.Body, pluginResp.Body, maskResponse)
		if pe != nil {
			return pluginErrorResult(pe), pe
		}
		pluginResp.Body = masked
		pluginResp.StatusCode = providerResp.StatusCode
	}
	f.firePostResponse(ctx, dto.policies, dto.plan, dto.request, pluginResp)
	f.recordSession(ctx, dto.request, providerResp.ResponseID, dto.backend.Provider(), providerResp.Model, providerResp.StatusCode)
	return applyPlanRateLimitDialect(dto.request, &ForwardResult{
		StatusCode: pluginResp.StatusCode,
		Headers:    pluginResp.Headers,
		Body:       pluginResp.Body,
		Upstream:   native,
		ErrorCode:  errorCode,
	}), nil
}

// responseErrorCode is the code of a response leg the gateway answered: a
// pre_response plugin that stopped it with an error status of its own, or an
// error the gateway built in the provider's place. A rewrite that keeps the
// provider's status and names no code is still the provider's answer.
func responseErrorCode(outcome *appplugins.StageOutcome, providerResp *ProviderResponse) errcode.Code {
	if outcome != nil && outcome.ShortCircuit {
		if outcome.ErrorCode == "" && outcome.StatusCode == providerResp.StatusCode {
			return providerResp.ErrorCode
		}
		return outcome.ShortCircuitErrorCode()
	}
	return providerResp.ErrorCode
}

// refreshRejectedSecret reports whether a call that the upstream answered
// 401 or 403 should be retried with a fresh copy of bk: its credential came
// from a secret reference, the response was not streamed, and re-reading
// the reference found a new value. The refresher limits re-reads per
// reference, so a key that is simply wrong does not hammer the store.
func (f *forwarder) refreshRejectedSecret(ctx context.Context, bk *domain.Registry, resp *ProviderResponse) (*domain.Registry, bool) {
	if f.secrets == nil || resp == nil || resp.Stream != nil || bk.SecretSource() == nil {
		return nil, false
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		return nil, false
	}
	fresh, ok := f.secrets.Refresh(ctx, bk)
	if ok {
		f.logger.Info("upstream rejected a referenced credential that has rotated; retrying once with the new value",
			slog.String("registry_id", bk.ID.String()))
	}
	return fresh, ok && fresh != nil
}
