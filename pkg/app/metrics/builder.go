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

package metrics

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"time"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/bedrocknative"
	"github.com/NeuralTrust/TrustGate/pkg/domain/identity"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	"github.com/NeuralTrust/TrustGate/pkg/domain/routing/latency"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/llmcost"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

const costCurrencyUSD = "USD"

// requestDecoder is the segregated view of the provider-format adapter registry
// the metrics builder needs: decoding a raw request body into its canonical form
// to attribute token usage. Depending on this abstraction keeps the builder off
// the concrete infra registry.
type requestDecoder interface {
	DecodeRequestFor(body []byte, providerFormat adapter.Format) (*adapter.CanonicalRequest, error)
}

type Builder struct {
	adapters requestDecoder
	pricing  appcatalog.PricingResolver
}

func NewBuilder(adapters requestDecoder, pricing appcatalog.PricingResolver) *Builder {
	return &Builder{adapters: adapters, pricing: pricing}
}

func (b *Builder) Build(
	ctx context.Context,
	requestTrace *trace.RequestTrace,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	startTime, endTime time.Time,
) *events.Event {
	meta := trace.Metadata{}
	traceID := ""
	if requestTrace != nil {
		meta = requestTrace.Metadata()
		traceID = requestTrace.TraceID()
	}

	evt := &events.Event{
		SchemaVersion:    events.SchemaVersion,
		Kind:             events.KindLLM,
		TraceID:          traceID,
		GatewayID:        meta.GatewayID,
		GatewayMCPHost:   meta.GatewayMCPHost,
		TenantID:         meta.TenantID,
		Timestamp:        startTime.UTC().Format(time.RFC3339),
		OccurredOn:       startTime.UnixMilli(),
		EndTimestamp:     endTime.UnixMilli(),
		Consumer:         events.Consumer{ID: meta.ConsumerID, Name: meta.ConsumerName},
		SessionID:        meta.SessionID,
		ClientTraceID:    meta.ClientTraceID,
		IP:               meta.IP,
		AuthID:           meta.AuthID,
		AuthKind:         meta.AuthKind,
		AuthGroupID:      meta.AuthGroupID,
		PrincipalSubject: meta.PrincipalSubject,
		PrincipalMethod:  meta.PrincipalMethod,
		PrincipalEmail:   meta.PrincipalEmail,
		EndUser:          endUser(meta.EndUser),
		Retention:        retention(meta, startTime),
	}

	// trustgate_call_agent on the Store's MCP server calls an agent in process:
	// the call is the agent's, as one made on the agent plane is.
	if meta.Kind == events.KindMCP && callsAgent(requestTrace) {
		return b.buildA2A(evt, req, resp, requestTrace, startTime, endTime)
	}
	if meta.Kind == events.KindMCP {
		return b.buildMCP(evt, req, resp, requestTrace, startTime, endTime)
	}
	if meta.Kind == events.KindA2A {
		return b.buildA2A(evt, req, resp, requestTrace, startTime, endTime)
	}

	// Clients that send no identity headers may still name their end user the
	// way the OpenAI API defines it, in the request body. Headers win when both
	// are present: they carry a whole person (email, name, role) rather than one
	// opaque identifier. A personal key already names its owner, so its body
	// cannot name anyone else.
	if evt.EndUser == nil && (req == nil || req.OwnerID == "") {
		if id := requestBodyUser(req); id != "" {
			evt.EndUser = &events.EndUser{ID: id, Source: events.EndUserSourceOpenAIUser}
		}
	}

	served, attempts := b.foldLLMSpans(requestTrace)
	if served != nil {
		evt.TurnID = served.TurnID
	}
	policies := b.foldPluginSpans(requestTrace)
	evt.Attempts = attempts
	evt.PolicyChain = policies.chain
	evt.IsFlagged = policies.flagged
	evt.Security = policies.security

	totalMs := endTime.Sub(startTime).Milliseconds()
	providerMs := providerLatency(attempts, policies)
	routingMs := routingLatency(requestTrace)
	evt.Latency = events.Latency{
		TotalMs:    totalMs,
		PoliciesMs: policies.totalMs,
		RoutingMs:  routingMs,
		GatewayMs:  gatewayLatency(totalMs, providerMs, routingMs, policies),
	}
	// A pre-request refusal has no provider attempt. Leaving the pointer nil
	// omits provider_ms. A real attempt is recorded even when it rounds to 0.
	if len(attempts) > 0 {
		evt.Latency.ProviderMs = &providerMs
	}

	b.fillRequest(evt, req, served)
	evt.Request.ModelDisplayName = modelDisplayName(evt, req, served)
	if evt.Request.ModelDisplayName == "" {
		evt.Request.ModelDisplayName = b.opaqueARNDisplayName(ctx, req, served)
	}
	b.fillResponse(evt, resp, served, totalMs)
	b.fillStatus(evt, resp, served, requestTrace)
	// A response cut mid-stream already answered 200 and its provider attempt
	// succeeded, so neither says the client did not get it whole. A refusal
	// with an error code says so by itself.
	if policies.cut && evt.Status.Code < http.StatusBadRequest {
		evt.Status.Outcome = statusOutcomeBlocked
	}
	b.fillUsageAndCost(ctx, evt, served, req)
	b.fillSavings(ctx, evt, served)
	b.fillSavingSources(ctx, evt, served, req, policies.chain)

	return evt
}

// retention measures the expiry from startTime, the same instant recorded as the
// event's occurredOn, so a trace's expiry and its timestamp can never disagree.
// Returns nil when the gateway carries no stamp — an absent expiry is a signal the
// sink can act on, a zero one is a trace that expired at the epoch.
// maxRequestBodyUserLen bounds the captured identifier, like the header path
// does: it is caller-supplied and becomes a label in telemetry.
const maxRequestBodyUserLen = 256

// requestBodyUser reads the OpenAI API's `user` field — "a unique identifier
// representing your end-user" — from the request body. Unlike the header
// conventions this is a standard rather than one product's idea, so it covers
// the clients people write themselves.
//
// It is read here, in the worker that builds the event, rather than in the
// request path: the body is already buffered and nothing about this may cost a
// request latency. Like everything else on this field it is declared by the
// caller, never verified.
func requestBodyUser(req *infracontext.RequestContext) string {
	if req == nil || len(req.Body) == 0 {
		return ""
	}
	var body struct {
		User string `json:"user"`
	}
	if err := json.Unmarshal(req.Body, &body); err != nil {
		return ""
	}
	user := strings.TrimSpace(body.User)
	if len(user) > maxRequestBodyUserLen {
		return user[:maxRequestBodyUserLen]
	}
	return user
}

// endUser copies the client-declared end user into the event. It is only ever
// read into telemetry: nothing derives the principal, the consumer or any
// policy input from it, because the values are asserted by the caller.
func endUser(in *trace.EndUser) *events.EndUser {
	if in == nil {
		return nil
	}
	return &events.EndUser{
		ID:     in.ID,
		Email:  in.Email,
		Name:   in.Name,
		Role:   in.Role,
		Source: in.Source,
	}
}

func retention(meta trace.Metadata, startTime time.Time) *events.Retention {
	if meta.RetentionWindow <= 0 {
		return nil
	}
	return &events.Retention{
		Plan:      meta.RetentionPlan,
		ExpiresAt: startTime.Add(meta.RetentionWindow).UnixMilli(),
	}
}

func (b *Builder) foldLLMSpans(requestTrace *trace.RequestTrace) (*trace.LLMAttrs, []events.Attempt) {
	if requestTrace == nil {
		return nil, nil
	}
	var attempts []events.Attempt
	for _, span := range requestTrace.Spans() {
		if span.Type != trace.SpanLLM {
			continue
		}
		attrs, ok := span.LLMAttrsCopy()
		if !ok {
			continue
		}
		estimate, estimateMetric := roundedEstimate(attrs.Estimate, attrs.EstimateMetric)
		sentModel := ""
		if attrs.ReportsRouting {
			sentModel = attrs.SentModel
		}
		attempt := events.Attempt{
			RegistryID:     attrs.RegistryID,
			Provider:       attrs.Provider,
			Attempt:        attrs.Attempt,
			Fallback:       attrs.Fallback,
			Pinned:         attrs.Pinned,
			Route:          attrs.Route,
			RouteModel:     attrs.RouteModel,
			Outcome:        attrs.Outcome,
			StatusCode:     span.StatusCode(),
			LatencyMs:      span.Latency().Milliseconds(),
			Selection:      attrs.Selection,
			Estimate:       estimate,
			EstimateMetric: estimateMetric,
			Served:         attrs.Served,
			SentModel:      sentModel,
		}
		stampTier(&attempt, attrs.Tier)
		attempts = append(attempts, attempt)
	}
	served, ok := requestTrace.ServedLLMAttrs()
	if !ok {
		return nil, attempts
	}
	return &served, attempts
}

// stampTier records on an attempt the smart routing tier its route was chosen
// from. An attempt smart routing did not choose carries no tier field.
func stampTier(attempt *events.Attempt, tier routingdomain.TierChoice) {
	if !tier.Chosen() {
		return
	}
	attempt.Tier = tier.Tier
	attempt.TierCount = tier.Tiers
	attempt.TierReason = string(tier.Reason)
	attempt.TierRequested = tier.Requested
	attempt.TierFallback = string(tier.Fallback)
	if tier.Score != nil && !math.IsNaN(*tier.Score) && !math.IsInf(*tier.Score, 0) {
		score := math.Round(*tier.Score*1000) / 1000
		attempt.TierScore = &score
	}
}

// Bounds on the latency estimate an attempt reports, in the metric's units:
// an hour for e2e and ttfb (milliseconds), a minute per output token for tpot.
// Only timeout penalties stacked on a route that keeps timing out reach them.
const (
	maxReportedEstimate         = float64(time.Hour / time.Millisecond)
	maxReportedEstimatePerToken = float64(time.Minute / time.Millisecond)
)

// roundedEstimate keeps an attempt's latency estimate to one decimal place,
// and drops its metric with it when nothing is left, so the two are always
// present or absent together. An estimate that is not a positive number
// within its metric's bound is left out.
func roundedEstimate(value float64, metric string) (float64, string) {
	limit := maxReportedEstimate
	if metric == string(latency.MetricTPOT) {
		limit = maxReportedEstimatePerToken
	}
	if math.IsNaN(value) || value > limit {
		return 0, ""
	}
	rounded := math.Round(value*10) / 10
	if rounded <= 0 {
		return 0, ""
	}
	return rounded, metric
}

// pluginFold aggregates the policy spans of one request. totalMs covers every
// stage; asyncMs is the share the client never waited for; streamedMs is the
// share that elapsed while the response was draining, and so inside the
// provider span rather than beside it. cut says a policy blocked the response
// while it was draining; a block recorded after the client got the response
// does not count, nor does a cut its policy records as anything but a block:
// a guardrail that failed closed, or a rewrite that could not be applied.
type pluginFold struct {
	chain      []events.PolicyEntry
	totalMs    int64
	asyncMs    int64
	streamedMs int64
	flagged    bool
	cut        bool
	security   []string
}

// gatewayLatency is what the gateway itself spent: the wall clock left once the
// provider, route selection and the policies that blocked the response are
// removed. post_response policies are excluded because they run after the
// client got its answer, so counting them would make the remainder negative and
// clamp to zero.
//
// providerMs must already be net of the streamed share — see providerLatency.
func gatewayLatency(totalMs, providerMs, routingMs int64, policies pluginFold) int64 {
	blockingPoliciesMs := policies.totalMs - policies.asyncMs
	return maxInt64(0, totalMs-providerMs-routingMs-blockingPoliciesMs)
}

// routingLatency sums every route selection of the request: the first one and
// any taken again to fail over between attempts.
func routingLatency(requestTrace *trace.RequestTrace) int64 {
	if requestTrace == nil {
		return 0
	}
	var ms int64
	for _, span := range requestTrace.Spans() {
		if span.Type == trace.SpanRouting {
			ms += span.Latency().Milliseconds()
		}
	}
	return ms
}

// providerLatency is the upstream's share of the wall clock, net of the time a
// streaming policy held bytes back.
//
// A policy that inspects a response block by block runs *during* drain, so its
// latency elapses inside the LLM span and the raw attempt sum already contains
// it. Left there it would be counted twice — once in provider_ms and once in
// the blocking share of policies_ms — and the remainder gatewayLatency computes
// would go negative and clamp to zero, which is the whole of the streamed-leg
// reconciliation failure.
//
// Attributing the overlap to the policy rather than to the provider is a
// convention, not a measurement: the two genuinely overlap, because the
// provider keeps generating while the guard decides. It is the useful
// convention because it is the policy that made the bytes late, and because it
// is the only one of the two that an operator can switch off.
func providerLatency(attempts []events.Attempt, policies pluginFold) int64 {
	return maxInt64(0, sumAttemptLatency(attempts)-policies.streamedMs)
}

func (b *Builder) foldPluginSpans(requestTrace *trace.RequestTrace) pluginFold {
	if requestTrace == nil {
		return pluginFold{}
	}
	var chain []events.PolicyEntry
	var pluginsMs int64
	var asyncMs int64
	var streamedMs int64
	anyFlagged := false
	cut := false
	seenLabels := make(map[string]struct{})
	var security []string
	for _, span := range requestTrace.Spans() {
		if span.Type != trace.SpanPlugin {
			continue
		}
		attrs := span.PluginAttrsCopy()
		statusCode := span.StatusCode()
		hasError := span.Error() != ""
		if pluginSpanIsNoOp(attrs, statusCode, hasError) {
			continue
		}
		flagged := pluginEntryFlagged(attrs.Decision, statusCode, hasError)
		latencyMs := span.Latency().Milliseconds()
		pluginsMs += latencyMs
		if attrs.Stage == string(policy.StagePostResponse) {
			asyncMs += latencyMs
		}
		// A streamed leg is always pre_response, so it is blocking and never
		// also async: the two accumulators cannot both take the same span.
		if attrs.Streamed {
			streamedMs += latencyMs
			cut = cut || attrs.Decision == appplugins.SpanDecisionFromOutcome(appplugins.DecisionBlocked)
		}
		if flagged {
			anyFlagged = true
			if attrs.ScoreLabel != "" {
				if _, dup := seenLabels[attrs.ScoreLabel]; !dup {
					seenLabels[attrs.ScoreLabel] = struct{}{}
					security = append(security, attrs.ScoreLabel)
				}
			}
		}
		chain = append(chain, events.PolicyEntry{
			Name:       span.Name,
			Stage:      attrs.Stage,
			Mode:       attrs.Mode,
			Decision:   attrs.Decision,
			LatencyMs:  latencyMs,
			StatusCode: statusCode,
			Error:      hasError,
			Flagged:    flagged,
			Score:      attrs.Score,
			ScoreLabel: attrs.ScoreLabel,
			Extras:     events.SanitizeExtras(attrs.Extras),
		})
	}
	return pluginFold{
		chain:      chain,
		totalMs:    pluginsMs,
		asyncMs:    asyncMs,
		streamedMs: streamedMs,
		flagged:    anyFlagged,
		cut:        cut,
		security:   security,
	}
}

// pluginEntryFlagged reports whether a policy entry flags the request. A plan
// rate limit (rate_limited: TrustGuard refused the call because the tenant
// reached its TrustGuard plan) says nothing about the content, so its 429 and
// error do not flag the request as a detection would.
func pluginEntryFlagged(decision string, statusCode int, hasError bool) bool {
	if decision == "rate_limited" {
		return false
	}
	return hasError || pluginDecisionFlagged(decision) || statusCode >= http.StatusBadRequest
}

func pluginDecisionFlagged(decision string) bool {
	switch decision {
	case "block", "blocked", "reported", "report", "throttle":
		return true
	default:
		return false
	}
}

// pluginSpanIsNoOp reports whether a plugin span carries no observable outcome.
// Plugins that skip a stage (e.g. a request-only guard on the response leg)
// pass through without recording a decision, extras, error or score, so their
// span must not surface as an empty entry in the policy chain.
func pluginSpanIsNoOp(attrs trace.PluginAttrs, statusCode int, hasError bool) bool {
	return attrs.Decision == "" &&
		attrs.Extras == nil &&
		attrs.ScoreLabel == "" &&
		attrs.Score == nil &&
		!hasError &&
		statusCode < http.StatusBadRequest
}

func (b *Builder) buildMCP(
	evt *events.Event,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	requestTrace *trace.RequestTrace,
	startTime, endTime time.Time,
) *events.Event {
	evt.Kind = events.KindMCP
	if requestTrace != nil {
		evt.MCPSessionID = requestTrace.Metadata().MCPSessionID
	}

	mcp, upstreamMs := b.foldMCPSpans(requestTrace)
	if mcp != nil {
		mcp.UpstreamLatencyMs = upstreamMs
		mcp.MetaTool = requestTrace != nil && requestTrace.IsMetaTool()
	}
	evt.MCP = mcp
	if evt.PrincipalEmail == "" && mcp != nil {
		if ref := strings.TrimSpace(mcp.AccountRef); identity.LooksLikeEmail(ref) {
			evt.PrincipalEmail = ref
		}
	}

	policies := b.foldPluginSpans(requestTrace)
	evt.PolicyChain = policies.chain
	evt.IsFlagged = policies.flagged
	evt.Security = policies.security

	totalMs := endTime.Sub(startTime).Milliseconds()
	evt.Latency = events.Latency{
		TotalMs:    totalMs,
		ProviderMs: &upstreamMs,
		PoliciesMs: policies.totalMs,
		GatewayMs:  gatewayLatency(totalMs, upstreamMs, 0, policies),
	}

	b.fillRequest(evt, req, nil)
	evt.Request.Preview = toolCallPreview(mcp, evt.Request.Body)
	b.fillResponse(evt, resp, nil, totalMs)
	b.fillStatus(evt, resp, nil, requestTrace)
	// Prefer the logical MCP outcome over the wire status when they diverge
	// (e.g. historical JSON-RPC denials that rode on HTTP 200).
	if mcp != nil && mcp.UpstreamStatus != 0 {
		evt.Response.StatusCode = mcp.UpstreamStatus
		evt.Status.Code = mcp.UpstreamStatus
		evt.Status.IsTimeout = mcp.UpstreamStatus == http.StatusRequestTimeout ||
			mcp.UpstreamStatus == http.StatusGatewayTimeout
	}
	return evt
}

func (b *Builder) foldMCPSpans(requestTrace *trace.RequestTrace) (*events.MCP, int64) {
	if requestTrace == nil {
		return nil, 0
	}
	var mcp *events.MCP
	var upstreamMs int64
	var calls []events.MCPCall
	for _, span := range requestTrace.Spans() {
		if span.Type != trace.SpanMCP {
			continue
		}
		attrs, ok := span.MCPAttrsCopy()
		if !ok {
			continue
		}
		if attrs.Program != "" {
			// A call a Code Mode program made: it is listed under the
			// program's request, whose own span is the event.
			calls = append(calls, events.MCPCall{
				Tool:           attrs.Tool,
				UpstreamTool:   attrs.UpstreamTool,
				ServerName:     attrs.ServerName,
				RegistryID:     attrs.RegistryID,
				CatalogCode:    attrs.CatalogCode,
				UpstreamStatus: attrs.UpstreamStatus,
				RPCErrorCode:   attrs.RPCErrorCode,
				LatencyMs:      span.Latency().Milliseconds(),
				ToolRisk:       attrs.ToolRisk,
				Decision:       attrs.Decision,
				Error:          errorKind(span.Error()),
			})
			continue
		}
		upstreamMs += span.Latency().Milliseconds()
		mcp = &events.MCP{
			Method:         attrs.Method,
			Operation:      attrs.Operation,
			ServerName:     attrs.ServerName,
			RegistryID:     attrs.RegistryID,
			Host:           attrs.Host,
			CatalogCode:    attrs.CatalogCode,
			Transport:      attrs.Transport,
			Tool:           attrs.Tool,
			UpstreamTool:   attrs.UpstreamTool,
			Prompt:         attrs.Prompt,
			ResourceURI:    attrs.ResourceURI,
			Targets:        attrs.Targets,
			UpstreamStatus: attrs.UpstreamStatus,
			RPCErrorCode:   attrs.RPCErrorCode,
			AccountRef:     attrs.AccountRef,
			PolicyScope:    mcpPolicyScope(attrs.PolicyScope),
			Decision:       attrs.Decision,
			ToolRisk:       attrs.ToolRisk,
			ToolOpenWorld:  attrs.ToolOpenWorld,

			ProgramBytesRead:     attrs.ProgramBytesRead,
			ProgramBytesReturned: attrs.ProgramBytesReturned,
		}
	}
	if mcp != nil && len(calls) > 0 {
		mcp.Calls = calls
	}
	return mcp, upstreamMs
}

func (b *Builder) buildA2A(
	evt *events.Event,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	requestTrace *trace.RequestTrace,
	startTime, endTime time.Time,
) *events.Event {
	evt.Kind = events.KindA2A
	a2a, upstreamMs := foldA2ASpans(requestTrace)
	evt.A2A = a2a
	// Tokens an agent reports go where an LLM call's do, so usage and the
	// dashboards read them the same way.
	if a2a != nil && a2a.InputTokens+a2a.OutputTokens > 0 {
		evt.Usage = &events.Usage{PromptTokens: a2a.InputTokens, CompletionTokens: a2a.OutputTokens, TotalTokens: a2a.InputTokens + a2a.OutputTokens}
	}

	policies := b.foldPluginSpans(requestTrace)
	evt.PolicyChain = policies.chain
	evt.IsFlagged = policies.flagged
	evt.Security = policies.security

	totalMs := endTime.Sub(startTime).Milliseconds()
	evt.Latency = events.Latency{
		TotalMs:    totalMs,
		ProviderMs: &upstreamMs,
		PoliciesMs: policies.totalMs,
		GatewayMs:  gatewayLatency(totalMs, upstreamMs, 0, policies),
	}

	b.fillRequest(evt, req, nil)
	if a2a != nil {
		// The agent is what Activity's Provider names for an agent call,
		// whichever door (application key, playground) it came through.
		evt.Request.Provider = a2a.AgentName
		evt.Request.RegistryID = a2a.RegistryID
	}
	evt.Request.Preview = a2aMessagePreview(evt.Request.Body)
	if message, ok := callAgentMessage(evt.Request.Body); ok {
		evt.Request.Preview = truncatePreview(events.RedactCredentialsInText(message, maxPreviewRunes))
	}
	b.fillResponse(evt, resp, nil, totalMs)
	b.fillStatus(evt, resp, nil, requestTrace)
	if a2a != nil {
		if a2a.Outcome == a2aOutcomeUpstreamTimeout {
			evt.Status.IsTimeout = true
		}
		// A JSON-RPC refusal is answered with HTTP 200, so the status code
		// alone reads it as allowed: a call a policy blocked or the gateway
		// refused (a method outside allowed_methods, invalid params…) is
		// recorded as blocked, with its reason.
		if a2a.Outcome == a2aOutcomeBlocked || a2a.Outcome == a2aOutcomeRefused {
			evt.Status.Outcome = statusOutcomeBlocked
			if evt.Status.Reason == "" {
				evt.Status.Reason = a2a.Reason
			}
		}
	}
	return evt
}

const (
	a2aOutcomeUpstreamTimeout = "upstream_timeout"
	a2aOutcomeBlocked         = "blocked"
	a2aOutcomeRefused         = "refused"
	statusOutcomeBlocked      = "blocked"
)

// callsAgent reports a trace with an A2A span: an agent call, whatever door
// it came through.
func callsAgent(requestTrace *trace.RequestTrace) bool {
	if requestTrace == nil {
		return false
	}
	for _, span := range requestTrace.Spans() {
		if _, ok := span.A2AAttrsCopy(); ok {
			return true
		}
	}
	return false
}

func foldA2ASpans(requestTrace *trace.RequestTrace) (*events.A2A, int64) {
	if requestTrace == nil {
		return nil, 0
	}
	var a2a *events.A2A
	var upstreamMs int64
	for _, span := range requestTrace.Spans() {
		attrs, ok := span.A2AAttrsCopy()
		if !ok {
			continue
		}
		upstreamMs += span.Latency().Milliseconds()
		// events.A2A has the fields of trace.A2AAttrs, so a change to one
		// fails to build until the other follows.
		a2aEvent := events.A2A(attrs)
		a2a = &a2aEvent
	}
	return a2a, upstreamMs
}

func mcpPolicyScope(scope *trace.MCPPolicyScope) *events.MCPPolicyScope {
	if scope == nil {
		return nil
	}
	out := &events.MCPPolicyScope{Evaluated: scope.Evaluated}
	if len(scope.Matched) > 0 {
		out.Matched = append([]string(nil), scope.Matched...)
	}
	for _, skipped := range scope.Skipped {
		out.Skipped = append(out.Skipped, events.MCPSkippedPolicy{
			ID: skipped.ID, Name: skipped.Name, Reason: skipped.Reason,
		})
	}
	return out
}

func (b *Builder) fillRequest(evt *events.Event, req *infracontext.RequestContext, served *trace.LLMAttrs) {
	evt.Request = events.Request{
		Method:         req.Method,
		Path:           req.Path,
		RequestedModel: req.RequestedModel,
		Body:           events.SanitizeBody(req.Body, req.Headers),
		Headers:        events.RedactHeaders(req.Headers),
		BodyOmitted:    req.BodyOmitted,
	}
	if served != nil {
		evt.Request.Provider = served.Provider
		evt.Request.RegistryID = served.RegistryID
		evt.Request.Model = servedModelName(served)
	}
	canonical := b.decodeRequest(req)
	if canonical == nil {
		return
	}
	if evt.Kind == events.KindLLM {
		evt.Request.Preview = promptPreview(canonical)
	}
	if evt.Request.Model == "" {
		evt.Request.Model = canonical.Model
	}
	evt.Request.Temperature = canonical.Temperature
	evt.Request.MaxTokens = canonical.MaxTokens
	evt.Request.Stream = canonical.Stream
}

// servedModelName is the model a served attempt is recorded under: the one the
// provider echoed, else the one the gateway sent, else the one its route
// names. A failed upstream call echoes nothing, and falling through to the
// request body would record the client's routing keyword ("auto", "pool:…")
// instead of the model that was tried.
func servedModelName(served *trace.LLMAttrs) string {
	for _, model := range []string{served.Model, served.SentModel, served.RouteModel} {
		if model != "" {
			return model
		}
	}
	return ""
}

// modelDisplayName looks the model up in the labels of the registry that
// served it, or of the targeted registry when no attempt was recorded. The
// literal model sent upstream wins, so an inference profile ARN keeps its
// label after the provider resolves it to a foundation model. When a
// pre-request plugin rewrote the model (a cost downgrade, an allowlist
// substitute), the requested model is not consulted: its label would name
// traffic another model served.
func modelDisplayName(evt *events.Event, req *infracontext.RequestContext, served *trace.LLMAttrs) string {
	var labels map[string]string
	var sent string
	switch {
	case served != nil:
		labels = served.ServedModelLabels
		sent = served.SentModel
	case req != nil:
		labels = req.RegistryModelLabels
		sent = req.SentModel
	}
	if len(labels) == 0 {
		return ""
	}
	requested := requestedModelRef(evt, served)
	intent, _ := routingdomain.ParseModelRef(requested)
	if sent != "" && sent != requested && sent != intent.Model {
		return registrydomain.ModelDisplayName(labels, sent, evt.Request.Model)
	}
	return registrydomain.ModelDisplayName(labels, sent, requested, intent.Model, evt.Request.Model)
}

// opaqueARNDisplayName names the model behind a Bedrock application inference
// profile or provisioned throughput ARN that no label names. The model is the
// resolver's answer the proxy already recorded on the request for pricing, from
// the resolver's cache: nothing is looked up here, so an ARN that did not
// resolve (a missing IAM permission, a timeout) keeps no name. The span's model
// is not used: a streamed answer overwrites it with whatever model the response
// echoes, resolved or not. The catalog's display name wins over the bare ID.
func (b *Builder) opaqueARNDisplayName(ctx context.Context, req *infracontext.RequestContext, served *trace.LLMAttrs) string {
	if served == nil || req == nil || req.ResolvedModel == "" || req.BedrockNative == nil {
		return ""
	}
	sent := served.SentModel
	if sent != req.BedrockNative.ModelID {
		return ""
	}
	if _, opaque := bedrocknative.ParseOpaqueBedrockARN(sent); !opaque {
		return ""
	}
	model := req.ResolvedModel
	if b.pricing != nil && served.Provider != "" {
		for _, slug := range appcatalog.SlugCandidates(model) {
			if price := b.pricing.Resolve(ctx, served.Provider, slug); price.Found && price.ModelLabel != "" {
				return price.ModelLabel
			}
		}
	}
	return model
}

func (b *Builder) decodeRequest(req *infracontext.RequestContext) *adapter.CanonicalRequest {
	if b.adapters == nil || len(req.Body) == 0 {
		return nil
	}
	format := adapter.Format(req.SourceFormat)
	if format == "" {
		format = adapter.DetectFormat(req.Body)
	}
	canonical, err := b.adapters.DecodeRequestFor(req.Body, format)
	if err != nil {
		return nil
	}
	return canonical
}

func (b *Builder) fillResponse(evt *events.Event, resp *infracontext.ResponseContext, served *trace.LLMAttrs, totalMs int64) {
	evt.Response = events.Response{
		StatusCode: resp.StatusCode,
		LatencyMs:  totalMs,
		Streaming:  resp.Streaming,
		Headers:    events.RedactHeaders(resp.Headers),
	}
	if served != nil {
		evt.Response.FinishReason = served.FinishReason
	}
	if len(resp.Body) > 0 {
		body := events.SanitizeBody(resp.Body, resp.Headers)
		evt.Response.Body = &body
	}
}

func (b *Builder) fillStatus(
	evt *events.Event,
	resp *infracontext.ResponseContext,
	served *trace.LLMAttrs,
	requestTrace *trace.RequestTrace,
) {
	outcome := ""
	if served != nil {
		outcome = served.Outcome
	}
	reason := ""
	if requestTrace != nil {
		reason = requestTrace.StatusReason()
	}
	evt.Status = events.Status{
		Code:      resp.StatusCode,
		IsTimeout: resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusGatewayTimeout,
		Outcome:   outcome,
		Reason:    reason,
	}
}

func (b *Builder) fillUsageAndCost(ctx context.Context, evt *events.Event, served *trace.LLMAttrs, req *infracontext.RequestContext) {
	if served == nil || served.Usage == nil {
		return
	}
	u := served.Usage
	evt.Usage = &events.Usage{
		PromptTokens:            u.InputTokens,
		CompletionTokens:        u.OutputTokens,
		TotalTokens:             u.TotalTokens,
		CachedInputTokens:       u.CachedInputTokens,
		CacheWriteInputTokens:   u.CacheWriteInputTokens,
		CacheWrite1hInputTokens: u.CacheWrite1hInputTokens,
		ToolUseInputTokens:      u.ToolUseInputTokens,
		ReasoningOutputTokens:   u.ReasoningOutputTokens,
	}
	evt.Request.PromptTokens = u.InputTokens
	evt.Response.CompletionTokens = u.OutputTokens

	if served.Provider == "" {
		return
	}
	slugs := pricingSlugs(evt, served)
	rates, found := b.resolveServedRates(ctx, evt, served, req)
	if !found {
		return
	}
	if b.pricing != nil {
		for _, slug := range slugs {
			price := b.pricing.Resolve(ctx, served.Provider, slug)
			if price.Found && price.ModelLabel != "" {
				evt.Request.ModelLabel = price.ModelLabel
				break
			}
		}
	}
	promptUsd, completionUsd := rates.CostUSD(u)
	evt.Cost = &events.Cost{
		PromptUsd:     events.DecimalFloat(promptUsd),
		CompletionUsd: events.DecimalFloat(completionUsd),
		TotalUsd:      events.DecimalFloat(promptUsd + completionUsd),
		Currency:      costCurrencyUSD,
	}
}

func (b *Builder) resolveServedRates(
	ctx context.Context,
	evt *events.Event,
	served *trace.LLMAttrs,
	req *infracontext.RequestContext,
) (llmcost.Rates, bool) {
	return llmcost.Resolve(ctx, b.pricing, nil, servedRates(served, req), served.Provider, pricingSlugs(evt, served)...)
}

func servedRates(served *trace.LLMAttrs, req *infracontext.RequestContext) *llmcost.RegistryRates {
	if served != nil && served.ServedPricing != nil {
		return llmcost.RatesFromDomain(served.ServedPricing)
	}
	if req != nil {
		return llmcost.RatesFromDomain(req.RegistryPricing)
	}
	return nil
}

func (b *Builder) fillSavings(ctx context.Context, evt *events.Event, served *trace.LLMAttrs) {
	if served == nil || served.Usage == nil || evt.Cost == nil {
		return
	}
	if !served.TierApplied || served.Baseline == nil {
		return
	}
	base := served.Baseline
	if base.Provider == "" || base.Model == "" {
		return
	}
	rates, found := llmcost.Resolve(
		ctx, b.pricing, nil, llmcost.RatesFromDomain(base.Pricing), base.Provider, base.Model,
	)
	if !found {
		return
	}
	u := served.Usage
	baselineUsd := float64(u.InputTokens)*rates.Input + float64(u.OutputTokens)*rates.Output
	savings := events.DecimalFloat(baselineUsd - float64(evt.Cost.TotalUsd))
	evt.Cost.SavingsUsd = &savings
}

func pricingSlugs(evt *events.Event, served *trace.LLMAttrs) []string {
	var models []string
	if served != nil {
		models = append(models, served.SentModel, served.Model)
	}
	models = append(models, servedModel(evt, served))
	intent, _ := routingdomain.ParseModelRef(requestedModelRef(evt, served))
	models = append(models, intent.Model)
	return appcatalog.SlugCandidates(models...)
}

func requestedModelRef(evt *events.Event, served *trace.LLMAttrs) string {
	if evt != nil && evt.Request.RequestedModel != "" {
		return evt.Request.RequestedModel
	}
	if served != nil {
		return served.RequestedModel
	}
	return ""
}

func servedModel(evt *events.Event, served *trace.LLMAttrs) string {
	if evt != nil && evt.Request.Model != "" {
		return evt.Request.Model
	}
	if served != nil {
		return served.Model
	}
	return ""
}

func sumAttemptLatency(attempts []events.Attempt) int64 {
	var total int64
	for _, a := range attempts {
		total += a.LatencyMs
	}
	return total
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// errorKind is the part of an error message before its first colon (the
// error's name, for a Code Mode call), so an event names how a call failed
// without carrying what the message quoted.
func errorKind(msg string) string {
	if i := strings.IndexByte(msg, ':'); i >= 0 {
		msg = msg[:i]
	}
	msg = strings.TrimSpace(msg)
	if len(msg) > 64 {
		msg = msg[:64]
	}
	return msg
}
