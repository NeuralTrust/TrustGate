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

package tokenratelimit

import (
	"context"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"time"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	routingdomain "github.com/NeuralTrust/TrustGate/pkg/domain/routing"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/limitper"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/llmcost"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
)

type budgetWindow struct {
	key       string
	legacyKey string
	policyID  string
	measure   string
	max       float64
	windowSec int
	model     string
	label     string
	aggregate bool
	// resetAt is when a calendar window's counter resets; zero for a rolling
	// window, which resets when its counter key expires.
	resetAt time.Time
}

func selectRule(cfg *config, model string) (budgetRule, bool) {
	if len(cfg.Rules) == 0 {
		return budgetRule{}, false
	}
	rules := make(map[string]budgetRule, len(cfg.Rules))
	for _, r := range cfg.Rules {
		rules[r.Model] = r
	}
	return llmcost.BestMatch(rules, model)
}

func aggregateWindowSeconds(cfg *config) int {
	if cfg.Aggregate != nil && cfg.Aggregate.TimeWindow != "" {
		if secs, err := parseWindow(cfg.Aggregate.TimeWindow); err == nil {
			return secs
		}
	}
	return cfg.windowSeconds()
}

func ruleWindowSeconds(cfg *config, r budgetRule) int {
	if r.TimeWindow != "" {
		if secs, err := parseWindow(r.TimeWindow); err == nil {
			return secs
		}
	}
	return cfg.windowSeconds()
}

// budgetClock is when a request arrived, which names its calendar period, and
// the current time, which sets how long that period's counter lives.
type budgetClock struct {
	at  time.Time
	now time.Time
}

func (p *Plugin) clockFor(req *infracontext.RequestContext) budgetClock {
	now := p.now()
	if req != nil && req.ProcessAt != nil && !req.ProcessAt.IsZero() {
		return budgetClock{at: *req.ProcessAt, now: now}
	}
	return budgetClock{at: now, now: now}
}

func windowsFor(cfg *config, base counterBase, model string, clock budgetClock) []budgetWindow {
	var windows []budgetWindow
	if cfg.PerModel {
		if r, ok := selectRule(cfg, model); ok {
			keys, secs, resetAt := periodWindow(base, r.TimeWindow, clock, ruleWindowSeconds(cfg, r))
			windows = append(windows, budgetWindow{
				key:       modelKey(keys.key, r.Model),
				legacyKey: modelKey(keys.legacy, r.Model),
				policyID:  keys.policyID,
				measure:   keys.measure,
				max:       counterMax(cfg, r.Max),
				windowSec: secs,
				model:     r.Model,
				label:     windowLabel(cfg, r.TimeWindow),
				resetAt:   resetAt,
			})
		}
	}
	if cfg.Aggregate != nil {
		keys, secs, resetAt := periodWindow(base, cfg.Aggregate.TimeWindow, clock, aggregateWindowSeconds(cfg))
		windows = append(windows, budgetWindow{
			key:       keys.key,
			legacyKey: keys.legacy,
			policyID:  keys.policyID,
			measure:   keys.measure,
			max:       counterMax(cfg, cfg.Aggregate.Max),
			windowSec: secs,
			label:     windowLabel(cfg, cfg.Aggregate.TimeWindow),
			aggregate: true,
			resetAt:   resetAt,
		})
	}
	return windows
}

func periodWindow(base counterBase, timeWindow string, clock budgetClock, rollingSeconds int) (keys counterBase, ttlSeconds int, resetAt time.Time) {
	period, ttl, ok := calendarPeriod(timeWindow, clock.at, clock.now)
	if !ok {
		base.key = rollingKey(base.key, rollingSeconds)
		return base, rollingSeconds, time.Time{}
	}
	_, end, _, _ := calendarBounds(timeWindow, clock.at)
	base.key = periodKey(base.key, period)
	base.legacy = periodKey(base.legacy, period)
	return base, ttl, end
}

func windowLabel(cfg *config, timeWindow string) string {
	if timeWindow != "" {
		return timeWindow
	}
	return cfg.Window.Unit
}

func counterMax(cfg *config, raw float64) float64 {
	if cfg.Unit == unitDollars {
		scaled := llmcost.MicroUSD(raw)
		if scaled == 0 && raw > 0 {
			scaled = 1
		}
		return float64(scaled)
	}
	return raw
}

func billableInputTokens(cfg *config, usage *adapter.CanonicalUsage) int {
	if usage == nil {
		return 0
	}
	if cfg.CountCacheReads {
		return usage.InputTokens
	}
	return usage.InputTokens - usage.CachedInputTokens
}

func primaryWindowIndex(windows []budgetWindow) int {
	for i := range windows {
		if windows[i].aggregate {
			return i
		}
	}
	return 0
}

// governingWindowIndex is the window with the least left, the one that refuses
// the request first, so the limit a client reads on a 200 is the one a 429
// would name. On a tie the smaller limit wins.
func governingWindowIndex(windows []budgetWindow, consumed []int64) int {
	best := 0
	for i := 1; i < len(windows); i++ {
		left, bestLeft := windows[i].max-float64(consumed[i]), windows[best].max-float64(consumed[best])
		if left < bestLeft || (left == bestLeft && windows[i].max < windows[best].max) {
			best = i
		}
	}
	return best
}

func exceeds(consumed int64, max float64) bool {
	return float64(consumed) >= max
}

func displayLimit(max float64) int {
	return int(math.Round(max))
}

func countedTokens(cfg *config, usage *adapter.CanonicalUsage) int {
	if usage == nil {
		return 0
	}
	discount := 0
	if !cfg.CountCacheReads {
		discount = usage.CachedInputTokens
	}
	switch cfg.Counting {
	case countingInput:
		return usage.InputTokens - discount
	case countingOutput:
		return usage.OutputTokens
	default:
		return usage.TotalTokens - discount
	}
}

// resolveRates prices a call. When the attempt sent a model other than the
// client's (a group member), that model, and what it resolves to, are priced
// through every tier (custom pricing, registry override, catalog) first; the
// request's other names (the client's, the served one) are tried only when it
// has no price, and the model the attempt sent comes last, for an answer that
// names no model (a stream, a Bedrock Converse answer) to a client that named
// none either ("auto", a pool). memberUnpriced reports that the member's own
// model had no price at charge time, including an ARN whose lookup had not
// resolved yet.
func resolveRates(
	ctx context.Context,
	resolver appcatalog.PricingResolver,
	custom map[string]llmcost.CustomPrice,
	overlay *llmcost.RegistryRates,
	provider string,
	req *infracontext.RequestContext,
	models ...string,
) (rates llmcost.Rates, found, memberUnpriced bool) {
	if req != nil && req.UpstreamModel != "" {
		if rates, ok := llmcost.Resolve(ctx, resolver, custom, overlay, provider, req.UpstreamModel, req.ResolvedModel); ok {
			return rates, true, false
		}
		memberUnpriced = true
	}
	if req != nil && req.SentModel != "" {
		models = append(slices.Clip(models), req.SentModel)
	}
	rates, found = llmcost.Resolve(ctx, resolver, custom, overlay, provider, models...)
	return rates, found, memberUnpriced
}

// memberPriced refuses, under a blocking dollar budget, a call whose group
// member sends a model with no price, as the gate refuses the client's own.
func (p *Plugin) memberPriced(ctx context.Context, cfg *config, req *infracontext.RequestContext, model string) error {
	_, _, memberUnpriced := resolveRates(ctx, p.pricing, cfg.CustomPricing, llmcost.RatesFromDomain(req.RegistryPricing), req.Provider, req,
		model, req.RequestedModel, resolvedModel(req))
	if memberUnpriced {
		return modelUnpricedError(req.UpstreamModel)
	}
	return nil
}

func resolvedModel(req *infracontext.RequestContext) string {
	if req == nil {
		return ""
	}
	return req.ResolvedModel
}

// modelFor names the model a request is counted against. A key-partitioned
// or limit_per model policy falls back to the default model of the routed
// registry when the request names none (no model, auto, a pool), so a limit
// cannot be dodged by leaving the model out; every other policy keeps counting
// such a request under the requested ref, as it always has. A limit_per model
// policy keeps the model the request was admitted under.
func modelFor(cfg *config, req *infracontext.RequestContext) string {
	if cfg.hasRuleModel {
		return cfg.ruleModel
	}
	return chargedModel(req, cfg.keyPartitioned() || cfg.Mode() == limitper.Model)
}

// chargedModel is the model a request is counted against. With
// servedDefault, a request that names no model is counted against the default
// model of the routed registry, the one it will be served with.
func chargedModel(req *infracontext.RequestContext, servedDefault bool) string {
	if req == nil {
		return ""
	}
	if m, ok := limitper.ExplicitModel(req); ok {
		return m
	}
	if servedDefault && req.DefaultModel != "" && !namesModel(req.RequestedModel) {
		return req.DefaultModel
	}
	return req.RequestedModel
}

func namesModel(ref string) bool {
	intent, err := routingdomain.ParseModelRef(ref)
	return err == nil && intent.Model != ""
}

func (p *Plugin) budgetGate(
	ctx context.Context,
	cfg *config,
	base counterBase,
	model, scope string,
	req *infracontext.RequestContext,
	mode policy.Mode,
	event *metrics.EventContext,
	capTel *llmcost.Telemetry,
) (*appplugins.Result, error) {
	provider := ""
	if req != nil {
		provider = req.Provider
	}
	clock := p.clockFor(req)
	windows := windowsFor(cfg, base, model, clock)
	if len(windows) == 0 {
		if capTel != nil {
			data := TokenRateLimiterData{
				Stage:    string(policy.StagePreRequest),
				Provider: provider,
				Model:    model,
			}
			applyCostCapTelemetry(&data, capTel)
			setTokenExtras(event, cfg, data)
		}
		return &appplugins.Result{StatusCode: http.StatusOK}, nil
	}

	unpriced := cfg.refusesUnpriced() && !p.priced(ctx, cfg, req, model)
	if unpriced {
		appplugins.SetDecision(event, mode)
		if appplugins.Blocks(mode) {
			data := TokenRateLimiterData{
				Stage:    string(policy.StagePreRequest),
				Provider: provider,
				Model:    model,
				Unit:     unitDollars,
				Unpriced: true,
			}
			applyCostCapTelemetry(&data, capTel)
			setTokenExtras(event, cfg, data)
			return nil, modelUnpricedError(model)
		}
	}
	if cfg.refusesUnpriced() && appplugins.Blocks(mode) && req != nil {
		req.MemberPriceGuards.Add(func(ctx context.Context, r *infracontext.RequestContext) error {
			return p.memberPriced(ctx, cfg, r, model)
		})
	}

	failsClosed := cfg.keyPartitioned() && appplugins.Blocks(mode)
	consumedByWindow := make([]int64, len(windows))
	breachedIdx := -1
	for i := range windows {
		consumed, err := p.readOrSeedCounter(ctx, windows[i], failsClosed)
		if err != nil {
			// The window loop has not yet determined which counter is
			// reported (that only happens once every window's read
			// succeeds), so there is no reportWindow/reportConsumed to carry
			// here — but provider, model and cost-cap telemetry are already
			// known and must not be lost to a bare failure record.
			failData := TokenRateLimiterData{Provider: provider, Model: model, Unpriced: unpriced}
			if windows[i].model != "" {
				failData.Model = windows[i].model
			}
			applyCostCapTelemetry(&failData, capTel)
			if failsClosed && ctx.Err() == nil {
				return nil, failClosed(ctx, cfg, mode, event, failData, "read_counter", err)
			}
			return p.counterUnavailable(ctx, cfg, policy.StagePreRequest, mode, event, failData, "read_counter", err)
		}
		consumedByWindow[i] = consumed
		if breachedIdx == -1 && exceeds(consumed, windows[i].max) {
			breachedIdx = i
		}
	}

	usedByWindow := consumedByWindow
	if breachedIdx == -1 {
		used, refused, err := p.admit(ctx, cfg, base.policyID, windows, consumedByWindow, model, req, mode)
		if err != nil {
			failData := TokenRateLimiterData{Provider: provider, Model: model, Unpriced: unpriced}
			applyCostCapTelemetry(&failData, capTel)
			detail := "reserve_tokens"
			if cfg.Unit == unitDollars {
				detail = "reserve_cost"
			}
			if failsClosed && ctx.Err() == nil {
				return nil, failClosed(ctx, cfg, mode, event, failData, detail, err)
			}
			return p.counterUnavailable(ctx, cfg, policy.StagePreRequest, mode, event, failData, detail, err)
		}
		usedByWindow, breachedIdx = used, refused
	}

	exceeded := breachedIdx != -1
	reportIdx := breachedIdx
	if !exceeded {
		reportIdx = governingWindowIndex(windows, usedByWindow)
	}
	reportWindow := windows[reportIdx]
	reportUsed := usedByWindow[reportIdx]

	headers := p.budgetHeaders(ctx, cfg, reportWindow, reportUsed, scope)

	data := TokenRateLimiterData{
		Stage:           string(policy.StagePreRequest),
		CounterKey:      reportWindow.key,
		Provider:        provider,
		WindowUnit:      cfg.Window.Unit,
		WindowMax:       displayLimit(reportWindow.max),
		TokensConsumed:  int(consumedByWindow[reportIdx]),
		TokensRemaining: tokensRemaining(reportWindow.max, reportUsed),
		Model:           model,
		Unit:            cfg.Unit,
		Unpriced:        unpriced,
	}
	if reportWindow.model != "" {
		data.Model = reportWindow.model
	}
	applyCostCapTelemetry(&data, capTel)

	if !exceeded {
		setTokenExtras(event, cfg, data)
		return &appplugins.Result{StatusCode: http.StatusOK, Headers: headers}, nil
	}

	data.LimitExceeded = true
	setTokenExtras(event, cfg, data)
	appplugins.SetDecision(event, mode)

	// A client retrying after Retry-After must clear every breached window.
	retryAfter := func() int {
		longest := 1
		for i := range windows {
			if i == breachedIdx || exceeds(usedByWindow[i], windows[i].max) {
				longest = max(longest, p.windowReset(ctx, windows[i], clock.now))
			}
		}
		return longest
	}
	return p.handleExceeded(ctx, cfg, reportWindow, scope, model, req, mode, headers, retryAfter)
}

func (p *Plugin) handleExceeded(
	ctx context.Context,
	cfg *config,
	w budgetWindow,
	scope, model string,
	req *infracontext.RequestContext,
	mode policy.Mode,
	headers map[string][]string,
	retryAfter func() int,
) (*appplugins.Result, error) {
	if !appplugins.Blocks(mode) {
		return &appplugins.Result{StatusCode: http.StatusOK, Headers: headers}, nil
	}

	switch cfg.BehaviorOnExceeded {
	case behaviorDowngradeModel:
		if _, body, hdr, ok := llmcost.ApplyDowngrade(ctx, p.catalog, p.live, req, model, cfg.DowngradeTo); ok {
			return &appplugins.Result{StatusCode: http.StatusOK, RequestBody: body, Headers: mergeHeaderValues(headers, hdr)}, nil
		}
		return nil, budgetExceededError(cfg.Unit, scope, w.label, withBudgetMeta(headers, cfg.Unit, scope, w.label), retryAfter())
	default:
		return nil, budgetExceededError(cfg.Unit, scope, w.label, withBudgetMeta(headers, cfg.Unit, scope, w.label), retryAfter())
	}
}

// counterUnavailable turns a counter-store (Redis) failure into a pass-through
// outcome via the shared appplugins.HandleCounterFailure: unlike a budget
// actually exceeded, this always fails open, whatever mode is in play
// (subject to the ctx exception below) — our own infrastructure fails open in
// every mode, including enforce, unlike a third-party guardrail. data is
// whatever the caller already knows (provider, model, cost-cap telemetry);
// this only adds FailureReason/FailureDetail/FailureErrorClass on top of it,
// so that context is not lost the way a bare TokenRateLimiterData would lose
// it.
//
// A ctx the caller itself canceled (or let deadline out) is not a
// counter-store outage — HandleCounterFailure reports that back as a non-nil
// error, and this returns it unchanged: no failed_open, no
// counter_unavailable, no Warn: the caller stopped waiting, Redis did not fail.
func (p *Plugin) counterUnavailable(
	ctx context.Context,
	cfg *config,
	stage policy.Stage,
	mode policy.Mode,
	event *metrics.EventContext,
	data TokenRateLimiterData,
	detail string,
	err error,
) (*appplugins.Result, error) {
	result, ferr := appplugins.HandleCounterFailure(appplugins.CounterFailure{
		Ctx:    ctx,
		Plugin: PluginName,
		Stage:  stage,
		Mode:   mode,
		Detail: detail,
		Err:    err,
		Event:  event,
	})
	if ferr != nil {
		return nil, ferr
	}
	data.Stage = string(stage)
	data.FailureReason = string(appplugins.FailureCounterUnavailable)
	data.FailureDetail = detail
	data.FailureErrorClass = appplugins.CounterErrorClass(err)
	setTokenExtras(event, cfg, data)
	return result, nil
}

func failClosed(
	ctx context.Context,
	cfg *config,
	mode policy.Mode,
	event *metrics.EventContext,
	data TokenRateLimiterData,
	detail string,
	err error,
) *appplugins.PluginError {
	appplugins.LogCounterFailure(appplugins.CounterFailure{
		Ctx:    ctx,
		Plugin: PluginName,
		Stage:  policy.StagePreRequest,
		Mode:   mode,
		Detail: detail,
		Err:    err,
	}, decisionFailedClosed)
	data.Stage = string(policy.StagePreRequest)
	data.FailureReason = string(appplugins.FailureCounterUnavailable)
	data.FailureDetail = detail
	data.FailureErrorClass = appplugins.CounterErrorClass(err)
	setTokenExtras(event, cfg, data)
	appplugins.SetDecisionFromOutcome(event, decisionFailedClosed)
	return budgetUnavailableError()
}

func (p *Plugin) budgetHeaders(ctx context.Context, cfg *config, w budgetWindow, consumed int64, scope string) map[string][]string {
	reset := p.resetSeconds(ctx, w.key, w.windowSec)
	if cfg.Unit == unitDollars {
		return dollarBudgetHeaders(int64(math.Round(w.max)), consumed, scope, w.label, reset)
	}
	limit := displayLimit(w.max)
	remaining := limit - int(consumed)
	if remaining < 0 {
		remaining = 0
	}
	return rateLimitHeaders(limit, remaining, reset)
}

func tokensRemaining(max float64, consumed int64) int {
	r := displayLimit(max) - int(consumed)
	if r < 0 {
		return 0
	}
	return r
}

// accrue charges the windows once the answer is known. It reports through the
// event only: the post-response stage runs after the response has been sent, so
// any header it returned would be written to a snapshot nobody reads.
func (p *Plugin) accrue(
	ctx context.Context,
	cfg *config,
	base counterBase,
	model string,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	mode policy.Mode,
	event *metrics.EventContext,
) (*appplugins.Result, error) {
	if resp == nil {
		return &appplugins.Result{}, nil
	}
	if cfg.Unit == unitDollars {
		return p.accrueDollars(ctx, cfg, base, model, req, resp, mode, event)
	}

	tokens := countedTokens(cfg, p.extractUsage(req, resp))
	if tokens <= 0 {
		return &appplugins.Result{}, nil
	}

	windows := windowsFor(cfg, base, model, p.clockFor(req))
	if len(windows) == 0 {
		return &appplugins.Result{}, nil
	}
	primary := windows[primaryWindowIndex(windows)]

	provider := ""
	if req != nil {
		provider = req.Provider
	}
	var primaryTotal int64
	for _, w := range windows {
		total, err := recordScript.Run(ctx, p.redis, []string{w.key}, int64(tokens), w.windowSec).Int64()
		if err != nil {
			failData := TokenRateLimiterData{Provider: provider, Model: model, TokensActual: tokens}
			return p.counterUnavailable(ctx, cfg, policy.StagePostResponse, mode, event, failData, "record_tokens", err)
		}
		total = p.carryOverFresh(ctx, w, total, int64(tokens))
		if w.key == primary.key {
			primaryTotal = total
		}
	}

	limit := displayLimit(primary.max)
	remaining := limit - int(primaryTotal)
	if remaining < 0 {
		remaining = 0
	}

	setTokenExtras(event, cfg, TokenRateLimiterData{
		Stage:           string(policy.StagePostResponse),
		CounterKey:      primary.key,
		Provider:        provider,
		WindowUnit:      cfg.Window.Unit,
		WindowMax:       limit,
		TokensConsumed:  int(primaryTotal),
		TokensActual:    tokens,
		TokensRemaining: remaining,
		Model:           model,
	})
	return &appplugins.Result{StatusCode: http.StatusOK}, nil
}

func (p *Plugin) accrueDollars(
	ctx context.Context,
	cfg *config,
	base counterBase,
	model string,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	mode policy.Mode,
	event *metrics.EventContext,
) (*appplugins.Result, error) {
	provider, requested := "", ""
	if req != nil {
		provider = req.Provider
		requested = req.RequestedModel
	}

	usage, servedModel := p.extractUsageAndModel(req, resp)

	var overlay *llmcost.RegistryRates
	if req != nil {
		overlay = llmcost.RatesFromDomain(req.RegistryPricing)
	}
	rates, found, memberUnpriced := resolveRates(ctx, p.pricing, cfg.CustomPricing, overlay, provider, req,
		model, servedModel, requested, resolvedModel(req))
	if !found {
		slog.Warn("token_rate_limiter: unpriced model in dollar budget, accruing zero",
			slog.String("provider", provider),
			slog.String("model", model),
			slog.String("served_model", servedModel))
		setTokenExtras(event, cfg, TokenRateLimiterData{
			Stage:    string(policy.StagePostResponse),
			Provider: provider,
			Model:    model,
			Unit:     unitDollars,
			Unpriced: true,
		})
		return &appplugins.Result{}, nil
	}

	if usage == nil {
		return &appplugins.Result{}, nil
	}
	prompt, completion := rates.CostUSD(usage)
	cost := prompt + completion
	micros := llmcost.MicroUSD(cost)
	if micros <= 0 {
		return &appplugins.Result{}, nil
	}

	windows := windowsFor(cfg, base, model, p.clockFor(req))
	if len(windows) == 0 {
		return &appplugins.Result{}, nil
	}
	if memberUnpriced {
		p.unpriced.note(ctx, slog.Default(), PluginName, req, p.now())
	}
	primary := windows[primaryWindowIndex(windows)]

	var primaryTotal int64
	for _, w := range windows {
		total, err := recordScript.Run(ctx, p.redis, []string{w.key}, micros, w.windowSec).Int64()
		if err != nil {
			failData := TokenRateLimiterData{
				Provider:       provider,
				Model:          model,
				Unit:           unitDollars,
				CostMicroUSD:   micros,
				MemberUnpriced: memberUnpriced,
			}
			return p.counterUnavailable(ctx, cfg, policy.StagePostResponse, mode, event, failData, "record_cost", err)
		}
		total = p.carryOverFresh(ctx, w, total, micros)
		if w.key == primary.key {
			primaryTotal = total
		}
	}

	setTokenExtras(event, cfg, TokenRateLimiterData{
		Stage:            string(policy.StagePostResponse),
		CounterKey:       primary.key,
		Provider:         provider,
		Model:            model,
		Unit:             unitDollars,
		CostMicroUSD:     micros,
		ConsumedMicroUSD: primaryTotal,
		MemberUnpriced:   memberUnpriced,
	})
	return &appplugins.Result{StatusCode: http.StatusOK}, nil
}

func (p *Plugin) extractUsage(req *infracontext.RequestContext, resp *infracontext.ResponseContext) *adapter.CanonicalUsage {
	usage, _ := p.extractUsageAndModel(req, resp)
	return usage
}

func (p *Plugin) extractUsageAndModel(req *infracontext.RequestContext, resp *infracontext.ResponseContext) (*adapter.CanonicalUsage, string) {
	if resp == nil {
		return nil, ""
	}
	if resp.StreamAborted {
		return p.abortedStreamUsage(req, resp), ""
	}
	// The usage the provider invoker observed wins on both legs. A native
	// Bedrock InvokeModel answer reports it in headers, and its model-native
	// body may carry none, so for a native call the body is never the source.
	if req != nil && req.Metadata != nil {
		cu, ok := req.Metadata[adapter.MetadataUsageKey].(*adapter.CanonicalUsage)
		if ok && cu != nil {
			return cu, ""
		}
	}
	if req.IsBedrockNative() {
		return nil, ""
	}
	if resp.Streaming {
		return nil, ""
	}

	if len(resp.Body) == 0 || p.registry == nil {
		return nil, ""
	}
	format := responseFormat(req)
	if format == "" {
		return nil, ""
	}
	canonical, err := p.registry.DecodeResponseFor(resp.Body, adapter.Format(format))
	if err != nil || canonical == nil {
		return nil, ""
	}
	return canonical.Usage, canonical.Model
}

func responseFormat(req *infracontext.RequestContext) string {
	if req == nil {
		return ""
	}
	if req.SourceFormat != "" {
		return req.SourceFormat
	}
	return req.Provider
}
