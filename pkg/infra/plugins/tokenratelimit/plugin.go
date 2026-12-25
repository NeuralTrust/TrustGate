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
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"

	appcatalog "github.com/NeuralTrust/TrustGate/pkg/app/catalog"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/limitper"
	"github.com/NeuralTrust/TrustGate/pkg/infra/plugins/llmcost"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const PluginName = "token_rate_limiter"

var _ appplugins.Plugin = (*Plugin)(nil)

type Plugin struct {
	redis    redis.UniversalClient
	registry *adapter.Registry
	pricing  appcatalog.PricingResolver
	catalog  llmcost.ModelCatalog
	live     llmcost.LiveDeployments
	now      func() time.Time
	unpriced *memberUnpricedLog
	newID    func() string
	after    afterFunc
	spawn    func(func())
}

// Option configures a Plugin.
type Option func(*Plugin)

// WithModelCatalog makes a downgrade refuse a target the request's provider
// does not list, instead of sending that provider a model it cannot serve.
func WithModelCatalog(catalog llmcost.ModelCatalog) Option {
	return func(p *Plugin) { p.catalog = catalog }
}

// WithLiveDeployments makes an Azure downgrade refuse a target the registry's
// live listing does not name as a deployment.
func WithLiveDeployments(live llmcost.LiveDeployments) Option {
	return func(p *Plugin) { p.live = live }
}

func New(redisClient redis.UniversalClient, registry *adapter.Registry, pricing appcatalog.PricingResolver, opts ...Option) *Plugin {
	p := &Plugin{
		redis:    redisClient,
		registry: registry,
		pricing:  pricing,
		now:      time.Now,
		unpriced: newMemberUnpricedLog(),
		newID:    uuid.NewString,
		after:    defaultAfterFunc,
		spawn:    func(f func()) { go f() },
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *Plugin) Name() string { return PluginName }

func (p *Plugin) MutatesRequestBody() bool { return true }

func (p *Plugin) MutatesResponseBody() bool { return false }

func (p *Plugin) MutatesMetadata() bool { return false }

// RewritesLocally opts into running ahead of the same-priority rewriters that
// send content to a third party: what this plugin rewrites never leaves the
// gateway.
func (p *Plugin) RewritesLocally() bool { return true }

// ChargesAbortedStreams opts into post_response on a stream the client left
// or the upstream broke: its prompt and what was sent were spent.
func (p *Plugin) ChargesAbortedStreams() bool { return true }

func (p *Plugin) MandatoryStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePostResponse}
}

func (p *Plugin) SupportedStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePostResponse}
}

func (p *Plugin) SupportedProtocols() []appplugins.Protocol {
	return []appplugins.Protocol{appplugins.ProtocolLLM}
}

func (p *Plugin) SupportedModes() []policy.Mode {
	return []policy.Mode{policy.ModeEnforce, policy.ModeObserve}
}

func (p *Plugin) ValidateConfig(settings map[string]any) error {
	_, err := parseConfig(settings)
	return err
}

func (p *Plugin) Execute(ctx context.Context, in appplugins.ExecInput) (*appplugins.Result, error) {
	if in.Stage == policy.StagePostResponse {
		defer reservationFrom(in.Request, in.Config.ID).settle(ctx)
	}
	if in.Request == nil || in.Request.Provider == "" {
		return &appplugins.Result{StatusCode: http.StatusOK}, nil
	}

	cfg, err := parseConfig(in.Config.Settings)
	if err != nil {
		return nil, fmt.Errorf("token_rate_limiter: %w", err)
	}

	dimension, subject, counted, err := counterSubject(cfg, in.Scope)
	if err != nil {
		return nil, fmt.Errorf("token_rate_limiter: %w", err)
	}
	if !counted {
		return &appplugins.Result{StatusCode: http.StatusOK}, nil
	}
	counter := cfg.counterFor(in.Scope, in.Request, in.Config.ID, in.Stage)
	if !counter.Applies {
		return &appplugins.Result{StatusCode: http.StatusOK}, nil
	}
	cfg = cfg.forKey(in.Scope.KeyBudget)
	if !cfg.limits() {
		return &appplugins.Result{StatusCode: http.StatusOK}, nil
	}
	if cfg.Mode() == limitper.Model {
		cfg.ruleModel = admittedRuleModel(cfg, in.Request, "token_rate_limiter.rule_model."+in.Config.ID, in.Stage)
		cfg.hasRuleModel = true
	}
	cfg.partition = cfg.groupBy.Telemetry(in.Request)
	base := newCounterBase(cfg, in.Config.ID, dimension, subject, cfg.groupBy.KeySuffix(in.Request)+counter.Suffix)
	if counter.Dimension != "" {
		dimension = counter.Dimension
	}

	switch in.Stage {
	case policy.StagePreRequest:
		return p.preRequest(ctx, cfg, base, dimension, in.Request, in.Mode, in.Event)
	case policy.StagePostResponse:
		return p.postResponse(ctx, cfg, base, in.Request, in.Response, in.Mode, in.Event)
	default:
		return &appplugins.Result{StatusCode: http.StatusOK}, nil
	}
}

// counterFor narrows the counter to one application or model. api_key is the
// key partition, which counterSubject already resolves. A model counter is fixed
// at pre-request and carried to post-response in the request metadata: a
// downgrade rewrites the body in between, and the spend belongs to the counter
// that admitted the request.
func (c *config) counterFor(scope appplugins.RuntimeScope, req *infracontext.RequestContext, policyID string, stage policy.Stage) limitper.Counter {
	switch c.Mode() {
	case limitper.Application:
		return c.Resolve(scope, nil)
	case limitper.Model:
		model := admittedModel(req, "token_rate_limiter.model."+policyID, stage)
		if model == "" {
			// A request that names no model still spends: it counts against
			// the policy's own counter, so the aggregate and cost cap hold.
			return limitper.Counter{Applies: true}
		}
		return c.Resolve(scope, func() string { return model })
	default:
		return limitper.Counter{Applies: true}
	}
}

func admittedRuleModel(cfg *config, req *infracontext.RequestContext, metaKey string, stage policy.Stage) string {
	if stage == policy.StagePostResponse {
		if m, ok := req.Metadata[metaKey].(string); ok {
			return m
		}
	}
	m := modelFor(cfg, req)
	if stage == policy.StagePreRequest {
		if req.Metadata == nil {
			req.Metadata = map[string]any{}
		}
		req.Metadata[metaKey] = m
	}
	return m
}

func admittedModel(req *infracontext.RequestContext, metaKey string, stage policy.Stage) string {
	if req == nil {
		return ""
	}
	if stage == policy.StagePostResponse {
		if m, ok := req.Metadata[metaKey].(string); ok {
			return m
		}
	}
	m := limitper.RequestModelRef(req)
	if stage == policy.StagePreRequest {
		if req.Metadata == nil {
			req.Metadata = map[string]any{}
		}
		req.Metadata[metaKey] = m
	}
	return m
}

func counterSubject(cfg *config, scope appplugins.RuntimeScope) (dimension, subject string, counted bool, err error) {
	if !cfg.keyPartitioned() {
		dimension, subject, err = scope.Subject()
		return dimension, subject, err == nil, err
	}
	kind, id, ok := scope.Key()
	if !ok {
		return "", "", false, nil
	}
	return partitionKey, kind + ":" + url.QueryEscape(id), true, nil
}

func (p *Plugin) preRequest(
	ctx context.Context,
	cfg *config,
	base counterBase,
	scope string,
	req *infracontext.RequestContext,
	mode policy.Mode,
	event *metrics.EventContext,
) (*appplugins.Result, error) {
	model := modelFor(cfg, req)
	var capTel *llmcost.Telemetry
	var downgradeHeaders map[string][]string
	var downgradeBody []byte
	if cfg.CostCap != nil && cfg.CostCap.Enabled {
		dec := llmcost.Decide(ctx, p.pricing, cfg.CustomPricing, llmcost.RatesFromDomain(req.RegistryPricing), cfg.CostCap, req.Provider,
			model, req.RequestedModel, req.ResolvedModel)
		capTel = llmcost.TelemetryFrom(dec)
		if dec.Kind == llmcost.DecisionViolation {
			appplugins.SetDecision(event, mode)
			if appplugins.Blocks(mode) {
				if cfg.CostCap.BehaviorOnViolation == llmcost.BehaviorDowngrade {
					newModel, body, hdr, ok := llmcost.ApplyDowngrade(ctx, p.catalog, p.live, req, model, cfg.CostCap.DowngradeTo)
					if !ok {
						return nil, llmcost.CostCapError(dec)
					}
					model = newModel
					downgradeBody = body
					downgradeHeaders = hdr
				} else {
					return nil, llmcost.CostCapError(dec)
				}
			}
		}
	}

	res, err := p.budgetGate(ctx, cfg, base, model, scope, req, mode, event, capTel)
	if err != nil {
		return nil, err
	}
	if len(downgradeHeaders) > 0 {
		res.Headers = mergeHeaderValues(res.Headers, downgradeHeaders)
	}
	if downgradeBody != nil && res.RequestBody == nil {
		res.RequestBody = downgradeBody
	}
	return res, nil
}

func (p *Plugin) priced(ctx context.Context, cfg *config, req *infracontext.RequestContext, model string) bool {
	_, found := llmcost.Resolve(ctx, p.pricing, cfg.CustomPricing, llmcost.RatesFromDomain(req.RegistryPricing), req.Provider,
		model, req.RequestedModel, req.ResolvedModel)
	return found
}

func mergeHeaderValues(dst, src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string][]string, len(src))
	}
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (p *Plugin) postResponse(
	ctx context.Context,
	cfg *config,
	base counterBase,
	req *infracontext.RequestContext,
	resp *infracontext.ResponseContext,
	mode policy.Mode,
	event *metrics.EventContext,
) (*appplugins.Result, error) {
	return p.accrue(ctx, cfg, base, modelFor(cfg, req), req, resp, mode, event)
}

// setTokenExtras records data on the event with the group_by counter the
// request was counted in, a withheld header value kept out of its counter key.
func setTokenExtras(event *metrics.EventContext, cfg *config, data TokenRateLimiterData) {
	if event == nil {
		return
	}
	if cfg != nil {
		data.GroupBy = cfg.partition.GroupBy
		data.GroupByHeader = cfg.partition.Header
		data.GroupByClaim = cfg.partition.Claim
		data.GroupByValue = cfg.partition.Value
		data.GroupByValueWithheld = cfg.partition.ValueWithheld
		data.CounterKey = cfg.partition.CounterKey(data.CounterKey)
	}
	event.SetExtras(data)
}

func applyCostCapTelemetry(data *TokenRateLimiterData, t *llmcost.Telemetry) {
	if t == nil {
		return
	}
	data.CostCapViolation = t.Violation
	data.UnknownModel = t.Unknown
	data.InputPricePer1k = t.InputPrice
	data.OutputPricePer1k = t.OutputPrice
	data.MaxInputPer1k = t.MaxInput
	data.MaxOutputPer1k = t.MaxOutput
}

// windowReset is the whole seconds, rounded up and at least 1, until w resets:
// the end of its calendar period, or the expiry of its rolling counter.
func (p *Plugin) windowReset(ctx context.Context, w budgetWindow, now time.Time) int {
	if !w.resetAt.IsZero() {
		return ceilSeconds(w.resetAt.Sub(now), 1)
	}
	return p.retryAfterFromCounter(ctx, w.key, w.windowSec)
}

func (p *Plugin) resetSeconds(ctx context.Context, counterKey string, fallbackSec int) int {
	ttl, err := p.redis.TTL(ctx, counterKey).Result()
	if err == nil && ttl > 0 {
		return int(ttl / time.Second)
	}
	return fallbackSec
}

// retryAfterFromCounter is resetSeconds rounded up to a whole second, minimum 1.
func (p *Plugin) retryAfterFromCounter(ctx context.Context, counterKey string, fallbackSec int) int {
	ttl, err := p.redis.PTTL(ctx, counterKey).Result()
	if err == nil && ttl > 0 {
		return ceilSeconds(ttl, 1)
	}
	return max(fallbackSec, 1)
}

func ceilSeconds(d time.Duration, floor int) int {
	return max(int(math.Ceil(d.Seconds())), floor)
}

func rateLimitHeaders(limit, remaining, resetSeconds int) map[string][]string {
	return map[string][]string{
		"X-Ratelimit-Limit-Tokens":     {strconv.Itoa(limit)},
		"X-Ratelimit-Remaining-Tokens": {strconv.Itoa(remaining)},
		"X-Ratelimit-Reset-Tokens":     {strconv.Itoa(resetSeconds) + "s"},
	}
}
