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

package pertoolratelimit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	"github.com/NeuralTrust/TrustGate/pkg/domain/errcode"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics"
	"github.com/NeuralTrust/TrustGate/pkg/infra/providers/adapter"
	"github.com/redis/go-redis/v9"
)

const PluginName = "per_tool_rate_limiter"

var countOnceScript = redis.NewScript(`
local set = redis.call('SET', KEYS[1], 1, 'NX', 'EX', tonumber(ARGV[1]))
if not set then
    return {}
end
local totals = {}
for i = 2, #KEYS do
    local total = redis.call('INCRBY', KEYS[i], 1)
    if redis.call('TTL', KEYS[i]) == -1 then
        redis.call('EXPIRE', KEYS[i], tonumber(ARGV[i]))
    end
    totals[#totals + 1] = total
end
return totals
`)

var recordWindowsScript = redis.NewScript(`
local totals = {}
for i = 1, #KEYS do
    local total = redis.call('INCRBY', KEYS[i], 1)
    if redis.call('TTL', KEYS[i]) == -1 then
        redis.call('EXPIRE', KEYS[i], tonumber(ARGV[i]))
    end
    totals[#totals + 1] = total
end
return totals
`)

// claimAndRecordScript counts an execution the MCP path observed and claims the
// dedupe slot for it in the same round trip, so countOnceScript finds the slot
// taken when the same execution comes back on the LLM path as a `role: tool`
// message. Unlike countOnceScript it increments whether or not the claim
// succeeds: this path is watching a call it knows really ran, so a caller that
// repeats a tool_call_id must not buy itself an uncounted execution.
var claimAndRecordScript = redis.NewScript(`
redis.call('SET', KEYS[1], 1, 'NX', 'EX', tonumber(ARGV[1]))
local totals = {}
for i = 2, #KEYS do
    local total = redis.call('INCRBY', KEYS[i], 1)
    if redis.call('TTL', KEYS[i]) == -1 then
        redis.call('EXPIRE', KEYS[i], tonumber(ARGV[i]))
    end
    totals[#totals + 1] = total
end
return totals
`)

var _ appplugins.Plugin = (*Plugin)(nil)

type Plugin struct {
	redis    redis.UniversalClient
	registry *adapter.Registry
	now      func() time.Time
}

type Option func(*Plugin)

func WithClock(now func() time.Time) Option {
	return func(p *Plugin) { p.now = now }
}

func New(redisClient redis.UniversalClient, adapters *adapter.Registry, opts ...Option) *Plugin {
	p := &Plugin{
		redis:    redisClient,
		registry: adapters,
		now:      time.Now,
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *Plugin) Name() string { return PluginName }

func (p *Plugin) MutatesRequestBody() bool { return true }

func (p *Plugin) MutatesResponseBody() bool { return true }

func (p *Plugin) MutatesMetadata() bool { return false }

// RewritesLocally opts into running ahead of the same-priority rewriters that
// send content to a third party: what this plugin rewrites never leaves the
// gateway (RUN-1745).
func (p *Plugin) RewritesLocally() bool { return true }

func (p *Plugin) MandatoryStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePreResponse}
}

func (p *Plugin) SupportedStages() []policy.Stage {
	return []policy.Stage{policy.StagePreRequest, policy.StagePreResponse}
}

func (p *Plugin) SupportedProtocols() []appplugins.Protocol {
	return []appplugins.Protocol{appplugins.ProtocolLLM, appplugins.ProtocolMCP}
}

func (p *Plugin) SupportedModes() []policy.Mode {
	return []policy.Mode{policy.ModeEnforce}
}

func (p *Plugin) ValidateConfig(settings map[string]any) error {
	_, err := parseConfig(settings)
	return err
}

// ValidateConfigForProtocol refuses, on MCP, the behaviors that only the LLM
// path can carry out. There the plugin watches a model's conversation and can
// edit it — withdraw the tool before the model sees it, or answer its call with
// an explanation. On MCP the client asked for one tool by name and the gateway
// is the caller, so there is nothing to edit and every behavior collapses into
// the same refusal. Accepting the setting and quietly enforcing something else
// is the failure worth avoiding: the policy would read as one thing on the
// consumer it is attached to and behave as another.
func (p *Plugin) ValidateConfigForProtocol(protocol appplugins.Protocol, settings map[string]any) error {
	if protocol != appplugins.ProtocolMCP {
		return nil
	}
	cfg, err := parseConfig(settings)
	if err != nil {
		return err
	}
	offenders := cfg.rewritingBehaviors()
	if len(offenders) == 0 {
		return nil
	}
	return fmt.Errorf(
		"per_tool_rate_limiter: %s cannot be honoured on MCP, where a refused call is never sent"+
			" and there is no request to rewrite; use %s or attach this policy to an LLM consumer",
		strings.Join(offenders, ", "), behaviorReject,
	)
}

func (p *Plugin) Execute(ctx context.Context, in appplugins.ExecInput) (*appplugins.Result, error) {
	if p.redis == nil {
		return okResult(), nil
	}
	cfg, err := parseConfig(in.Config.Settings)
	if err != nil {
		return nil, fmt.Errorf("per_tool_rate_limiter: %w", err)
	}
	dimension, subject, err := in.Scope.Subject()
	if err != nil {
		return okResult(), nil
	}
	if in.Request != nil && in.Request.MCP {
		switch in.Stage {
		case policy.StagePreRequest:
			return p.mcpPreRequest(ctx, cfg, in, dimension, subject)
		case policy.StagePreResponse:
			return p.mcpPreResponse(ctx, cfg, in, dimension, subject)
		default:
			return okResult(), nil
		}
	}
	if p.registry == nil {
		return okResult(), nil
	}
	switch in.Stage {
	case policy.StagePreRequest:
		return p.preRequest(ctx, cfg, in, dimension, subject)
	case policy.StagePreResponse:
		return p.preResponse(ctx, cfg, in, dimension, subject)
	default:
		return okResult(), nil
	}
}

func (p *Plugin) preRequest(
	ctx context.Context,
	cfg *config,
	in appplugins.ExecInput,
	dimension, subject string,
) (*appplugins.Result, error) {
	if in.Request == nil || len(in.Request.Body) == 0 {
		return okResult(), nil
	}
	format := wireFormat(in.Request)
	if format == "" {
		return okResult(), nil
	}
	canonical, err := p.registry.DecodeRequestFor(in.Request.Body, adapter.Format(format))
	if adapter.IsRequestDecodeError(err) && adapter.IsChatRequest(in.Request.ProxyCapability, adapter.Format(format)) {
		return nil, appplugins.UndecodableRequestError(PluginName)
	}
	if err != nil || canonical == nil {
		return okResult(), nil
	}
	ad, err := p.registry.GetAdapter(adapter.Format(format))
	if err != nil {
		return okResult(), nil
	}
	legacy := legacyFunctionNames(ad, in.Request.Body, canonical)
	executed := executedCalls(ad, in.Request.Body, canonical.Messages)
	declared := append(toolNames(canonical.Tools), legacy...)
	if !anyRuleMatches(cfg.Rules, declared) && !anyRuleMatches(cfg.Rules, executedNames(executed)) {
		reason := skipReasonNoMatchingRule
		if len(declared) == 0 && len(executed) == 0 {
			reason = skipReasonNoTools
		}
		setSkipped(in.Event, policy.StagePreRequest, reason)
	}
	spent, err := p.spentBefore(ctx, cfg, in, dimension, subject, declared)
	if err != nil {
		return p.counterUnavailable(ctx, in, nil, "read", err)
	}
	if err := p.countExecuted(ctx, cfg, in, dimension, subject, executed); err != nil {
		// spentBefore already read one or more tools' windows in this same
		// request; carry that signal along rather than losing it to a bare
		// failure record. See spentTelemetry for why only one tool's data
		// travels when several are already over budget.
		return p.counterUnavailable(ctx, in, p.spentTelemetry(cfg, spent, dimension, subject), "record", err)
	}

	strip := toolStrip{}
	// Gemini and Vertex signal a stream in the URL, never in the body, so the
	// decoded flag alone would read every Gemini stream as buffered and leave
	// inject to a response leg that skips streams (RUN-1745).
	streaming := canonical.Stream || adapter.URLRequestsStream(in.Request.Path, in.Request.Query)
	// A legacy function is withdrawn at the request whatever the behavior:
	// the response rewrite does not model a legacy function_call.
	for _, set := range []struct {
		names  []string
		legacy bool
	}{{toolNames(canonical.Tools), false}, {legacy, true}} {
		for _, tool := range set.names {
			rule, ok := matchRule(cfg.Rules, tool)
			if !ok {
				continue
			}
			behavior := effectiveBehavior(rule, cfg)
			if !set.legacy && !p.enforcedAtRequest(behavior, streaming) {
				continue
			}
			ws := spent[tool]
			if ws == nil {
				continue
			}
			setExtras(in.Event, p.data(policy.StagePreRequest, ws, tool, "", dimension, subject, behavior, true))
			if behavior == behaviorReject {
				return p.reject(ctx, tool, ws, dimension)
			}
			strip.add(tool, set.legacy)
		}
	}
	if strip.empty() {
		return p.forward(in.Request.Body, format, canonical)
	}
	return p.stripTools(in.Request.Body, format, canonical, strip)
}

// toolStrip names the tools a request loses while they are over their
// limits: tools the canonical request models, and legacy Chat functions.
type toolStrip struct {
	tools, legacy map[string]struct{}
}

func (s *toolStrip) add(tool string, legacy bool) {
	set := &s.tools
	if legacy {
		set = &s.legacy
	}
	if *set == nil {
		*set = map[string]struct{}{}
	}
	(*set)[tool] = struct{}{}
}

func (s toolStrip) empty() bool { return len(s.tools) == 0 && len(s.legacy) == 0 }

func toolNames(tools []adapter.CanonicalTool) []string {
	out := make([]string, 0, len(tools))
	for i := range tools {
		if tools[i].Name != "" {
			out = append(out, tools[i].Name)
		}
	}
	return out
}

// legacyFunctionNames returns the names of the legacy Chat functions body
// declares, which canonical does not model.
func legacyFunctionNames(ad adapter.RequestAdapter, body []byte, canonical *adapter.CanonicalRequest) []string {
	unmodelled, _ := adapter.UnmodelledTools(ad, body, canonical)
	var out []string
	for _, u := range unmodelled {
		if u.Kind == adapter.LegacyFunctionKind && u.Name != "" {
			out = append(out, u.Name)
		}
	}
	return out
}

// forward lets a request the limits leave alone through as it came. A body
// adapter.HasAmbiguousKeys reports is re-encoded instead: the tools and
// calls counted are the ones decoded, which the upstream may not read.
func (p *Plugin) forward(body []byte, format string, canonical *adapter.CanonicalRequest) (*appplugins.Result, error) {
	if !adapter.HasAmbiguousKeys(adapter.Format(format), body) {
		return okResult(), nil
	}
	ad, err := p.registry.GetAdapter(adapter.Format(format))
	if err != nil {
		return nil, fmt.Errorf("per_tool_rate_limiter: encode: %w", err)
	}
	encoded, err := ad.EncodeRequest(canonical)
	if err != nil {
		return nil, fmt.Errorf("per_tool_rate_limiter: encode: %w", err)
	}
	return &appplugins.Result{StatusCode: http.StatusOK, RequestBody: encoded}, nil
}

func (p *Plugin) spentBefore(
	ctx context.Context,
	cfg *config,
	in appplugins.ExecInput,
	dimension, subject string,
	tools []string,
) (map[string]*windowState, error) {
	spent := make(map[string]*windowState, len(tools))
	for _, tool := range tools {
		if _, done := spent[tool]; done {
			continue
		}
		rule, ok := matchRule(cfg.Rules, tool)
		if !ok {
			continue
		}
		ws, err := p.overLimit(ctx, in.Config.ID, dimension, subject, tool, rule)
		if err != nil {
			return nil, err
		}
		spent[tool] = ws
	}
	return spent, nil
}

func (p *Plugin) enforcedAtRequest(behavior string, streaming bool) bool {
	switch behavior {
	case behaviorReject, behaviorStrip:
		return true
	case behaviorInject:
		return streaming
	default:
		return false
	}
}

// stripTools removes the tools in strip. Other entries the canonical request
// does not model go too when a modelled tool is removed, as a full re-encode
// would drop them; a legacy function stays unless strip names it.
func (p *Plugin) stripTools(
	originalBody []byte,
	format string,
	canonical *adapter.CanonicalRequest,
	strip toolStrip,
) (*appplugins.Result, error) {
	ad, err := p.registry.GetAdapter(adapter.Format(format))
	if err != nil {
		return nil, fmt.Errorf("per_tool_rate_limiter: strip: %w", err)
	}
	baseline := canonical.Clone()
	canonical.Tools = adapter.FilterTools(canonical.Tools, func(t adapter.CanonicalTool) bool {
		_, drop := strip.tools[t.Name]
		return !drop
	})
	adapter.DropDanglingToolChoice(canonical)
	modelledChanged := len(strip.tools) > 0
	body, err := adapter.GraftChangedFieldsWith(ad, originalBody, baseline, canonical, adapter.GraftOptions{
		KeepUnmodelledTool: func(u adapter.UnmodelledTool) bool {
			if u.Kind == adapter.LegacyFunctionKind {
				_, drop := strip.legacy[u.Name]
				return !drop
			}
			return !modelledChanged
		},
	})
	if err != nil {
		return nil, fmt.Errorf("per_tool_rate_limiter: strip: %w", err)
	}
	return &appplugins.Result{StatusCode: http.StatusOK, RequestBody: body}, nil
}

func (p *Plugin) preResponse(
	ctx context.Context,
	cfg *config,
	in appplugins.ExecInput,
	dimension, subject string,
) (*appplugins.Result, error) {
	if in.Request == nil || in.Response == nil || in.Response.Streaming || len(in.Response.Body) == 0 {
		return okResult(), nil
	}
	format := wireFormat(in.Request)
	if format == "" {
		return okResult(), nil
	}
	canonical, err := p.registry.DecodeResponseFor(in.Response.Body, adapter.Format(format))
	if err != nil || canonical == nil || len(canonical.ToolCalls) == 0 {
		return okResult(), nil
	}

	drop := make(map[int]string)
	for idx := range canonical.ToolCalls {
		tool := canonical.ToolCalls[idx].Name
		if tool == "" {
			continue
		}
		rule, ok := matchRule(cfg.Rules, tool)
		if !ok {
			continue
		}
		if effectiveBehavior(rule, cfg) != behaviorInject {
			continue
		}
		ws, err := p.overLimit(ctx, in.Config.ID, dimension, subject, tool, rule)
		if err != nil {
			return p.counterUnavailable(ctx, in, nil, "read", err)
		}
		if ws == nil {
			continue
		}
		setExtras(in.Event, p.data(policy.StagePreResponse, ws, tool, "", dimension, subject, behaviorInject, true))
		drop[idx] = tool
	}
	if len(drop) == 0 {
		return okResult(), nil
	}
	return p.inject(canonical, format, drop)
}

func (p *Plugin) inject(
	canonical *adapter.CanonicalResponse,
	format string,
	drop map[int]string,
) (*appplugins.Result, error) {
	ad, err := p.registry.GetAdapter(adapter.Format(format))
	if err != nil {
		return nil, fmt.Errorf("per_tool_rate_limiter: inject: %w", err)
	}
	kept := make([]adapter.CanonicalToolCall, 0, len(canonical.ToolCalls))
	for idx := range canonical.ToolCalls {
		tc := canonical.ToolCalls[idx]
		if tool, ok := drop[idx]; ok {
			canonical.Content += fmt.Sprintf(rateLimitTemplate, tool, tc.ID)
			continue
		}
		kept = append(kept, tc)
	}
	canonical.ToolCalls = kept
	if len(canonical.ToolCalls) == 0 {
		canonical.FinishReason = "stop"
	}
	body, err := ad.EncodeResponse(canonical)
	if err != nil {
		return nil, fmt.Errorf("per_tool_rate_limiter: inject: %w", err)
	}
	return &appplugins.Result{StatusCode: http.StatusOK, Body: body, StopUpstream: true}, nil
}

type mcpToolCallBody struct {
	Name string `json:"name"`
}

func mcpToolName(body []byte) string {
	var b mcpToolCallBody
	if err := json.Unmarshal(body, &b); err != nil {
		return ""
	}
	return b.Name
}

// mcpRule resolves the rule for a tools/call. The body carries the exposed
// name, which holds the server prefix, while operators write the upstream's own
// name, so a rule applies when it names either one; walking the rules once in
// order keeps first-match-wins across both spellings. The call is counted and
// refused under the exposed name: it is the canonical name the client called
// and unique per server, so two servers' tools of one name never share a budget.
func mcpRule(rules []ruleConfig, req *infracontext.RequestContext) (string, *ruleConfig, bool) {
	exposed := mcpToolName(req.Body)
	if exposed == "" {
		return "", nil, false
	}
	native := strings.TrimSpace(req.MCPTool)
	for i := range rules {
		if matchToolPattern(rules[i].Tool, exposed) || (native != "" && matchToolPattern(rules[i].Tool, native)) {
			return exposed, &rules[i], true
		}
	}
	return exposed, nil, false
}

func (p *Plugin) mcpPreRequest(
	ctx context.Context,
	cfg *config,
	in appplugins.ExecInput,
	dimension, subject string,
) (*appplugins.Result, error) {
	if in.Request == nil || len(in.Request.Body) == 0 {
		return okResult(), nil
	}
	tool, rule, ok := mcpRule(cfg.Rules, in.Request)
	if tool == "" {
		setSkipped(in.Event, policy.StagePreRequest, skipReasonNoTools)
		return okResult(), nil
	}
	if !ok {
		setSkipped(in.Event, policy.StagePreRequest, skipReasonNoMatchingRule)
		return okResult(), nil
	}
	ws, err := p.overLimit(ctx, in.Config.ID, dimension, subject, tool, rule)
	if err != nil {
		return p.counterUnavailable(ctx, in, nil, "read", err)
	}
	if ws == nil {
		return okResult(), nil
	}
	setExtras(in.Event, p.data(policy.StagePreRequest, ws, tool, "", dimension, subject, effectiveBehavior(rule, cfg), true))
	appplugins.SetDecisionFromOutcome(in.Event, appplugins.DecisionBlocked)
	return p.reject(ctx, tool, ws, dimension)
}

func (p *Plugin) mcpPreResponse(
	ctx context.Context,
	cfg *config,
	in appplugins.ExecInput,
	dimension, subject string,
) (*appplugins.Result, error) {
	if in.Request == nil || len(in.Request.Body) == 0 {
		return okResult(), nil
	}
	tool, rule, ok := mcpRule(cfg.Rules, in.Request)
	if !ok {
		return okResult(), nil
	}
	toolCallID := in.Request.MCPToolCallID
	keys := make([]string, 0, len(rule.Windows)+1)
	args := make([]any, 0, len(rule.Windows)+1)
	script := recordWindowsScript
	if toolCallID != "" {
		script = claimAndRecordScript
		keys = append(keys, dedupeKey(in.Config.ID, dimension, subject, toolCallID))
		args = append(args, int(largestWindow(rule)/time.Second))
	}
	counters := make([]string, 0, len(rule.Windows))
	for i := range rule.Windows {
		key := counterKey(in.Config.ID, dimension, subject, tool, i)
		counters = append(counters, key)
		keys = append(keys, key)
		args = append(args, rule.Windows[i].windowSeconds())
	}
	res, err := script.Run(ctx, p.redis, keys, args...).Result()
	if err != nil {
		return p.counterUnavailable(ctx, in, nil, "record", err)
	}
	totals, ok := res.([]any)
	if !ok {
		return okResult(), nil
	}
	behavior := effectiveBehavior(rule, cfg)
	for i := range rule.Windows {
		if i >= len(totals) {
			break
		}
		total, _ := totals[i].(int64)
		w := rule.Windows[i]
		ws := &windowState{key: counters[i], window: w, total: int(total)}
		setExtras(in.Event, p.data(policy.StagePreResponse, ws, tool, toolCallID, dimension, subject, behavior, int(total) >= w.Max))
	}
	return okResult(), nil
}

func toolCallNames(messages []adapter.CanonicalMessage) map[string]string {
	names := make(map[string]string)
	for i := range messages {
		for j := range messages[i].ToolCalls {
			tc := messages[i].ToolCalls[j]
			if tc.ID == "" || tc.Name == "" {
				continue
			}
			names[tc.ID] = tc.Name
		}
	}
	return names
}

func latestToolCallTurn(messages []adapter.CanonicalMessage) int {
	last := -1
	for i := range messages {
		if len(messages[i].ToolCalls) > 0 {
			last = i
		}
	}
	return last
}

// executedCall is a tool call a request reports the result of.
type executedCall struct {
	id, tool string
}

// executedCalls returns the calls of the latest tool call turn that later
// tool messages answer, and those a legacy function message answers.
func executedCalls(ad adapter.RequestAdapter, body []byte, messages []adapter.CanonicalMessage) []executedCall {
	var out []executedCall
	if turn := latestToolCallTurn(messages); turn >= 0 {
		names := toolCallNames(messages)
		for i := turn + 1; i < len(messages); i++ {
			if messages[i].Role != "tool" || messages[i].ToolCallID == "" {
				continue
			}
			if tool := names[messages[i].ToolCallID]; tool != "" {
				out = append(out, executedCall{id: messages[i].ToolCallID, tool: tool})
			}
		}
	}
	for _, c := range adapter.ExecutedLegacyFunctionCalls(ad, body) {
		out = append(out, executedCall{id: c.ID, tool: c.Name})
	}
	return out
}

func executedNames(calls []executedCall) []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.tool)
	}
	return out
}

func (p *Plugin) countExecuted(
	ctx context.Context,
	cfg *config,
	in appplugins.ExecInput,
	dimension, subject string,
	calls []executedCall,
) error {
	for _, c := range calls {
		rule, ok := matchRule(cfg.Rules, c.tool)
		if !ok {
			continue
		}
		if err := p.recordOnce(ctx, cfg, in, dimension, subject, c.tool, c.id, rule); err != nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) recordOnce(
	ctx context.Context,
	cfg *config,
	in appplugins.ExecInput,
	dimension, subject, tool, toolCallID string,
	rule *ruleConfig,
) error {
	keys := make([]string, 0, len(rule.Windows)+1)
	keys = append(keys, dedupeKey(in.Config.ID, dimension, subject, toolCallID))
	args := make([]any, 0, len(rule.Windows)+1)
	args = append(args, int(largestWindow(rule)/time.Second))
	for i := range rule.Windows {
		keys = append(keys, counterKey(in.Config.ID, dimension, subject, tool, i))
		args = append(args, rule.Windows[i].windowSeconds())
	}
	res, err := countOnceScript.Run(ctx, p.redis, keys, args...).Result()
	if err != nil {
		return err
	}
	totals, ok := res.([]any)
	if !ok || len(totals) == 0 {
		return nil
	}
	behavior := effectiveBehavior(rule, cfg)
	for i := range rule.Windows {
		if i >= len(totals) {
			break
		}
		total, _ := totals[i].(int64)
		w := rule.Windows[i]
		key := counterKey(in.Config.ID, dimension, subject, tool, i)
		ws := &windowState{key: key, window: w, total: int(total)}
		setExtras(in.Event, p.data(policy.StagePreRequest, ws, tool, toolCallID, dimension, subject, behavior, int(total) >= w.Max))
	}
	return nil
}

func (p *Plugin) overLimit(
	ctx context.Context,
	configID, dimension, subject, tool string,
	rule *ruleConfig,
) (*windowState, error) {
	for i := range rule.Windows {
		key := counterKey(configID, dimension, subject, tool, i)
		v, err := p.redis.Get(ctx, key).Int64()
		if err != nil && !errors.Is(err, redis.Nil) {
			return nil, err
		}
		if int(v) >= rule.Windows[i].Max {
			return &windowState{key: key, window: rule.Windows[i], total: int(v)}, nil
		}
	}
	return nil, nil
}

func (p *Plugin) reject(ctx context.Context, tool string, ws *windowState, dimension string) (*appplugins.Result, error) {
	secs := ws.window.windowSeconds()
	reset := p.now().Add(time.Duration(secs) * time.Second)
	if ttl, err := p.redis.TTL(ctx, ws.key).Result(); err == nil && ttl > 0 {
		secs = int((ttl + time.Second - 1) / time.Second)
		reset = p.now().Add(ttl)
	}
	headers := make(map[string][]string)
	setLimitHeaders(headers, dimension, ws.window.Max, int64(ws.total), reset)
	headers["X-RateLimit-Tool"] = []string{tool}
	headers["Retry-After"] = []string{strconv.Itoa(secs)}
	return nil, &appplugins.PluginError{
		StatusCode: http.StatusTooManyRequests,
		Message:    fmt.Sprintf("tool %q rate limit exceeded", tool),
		Headers:    headers,
		ErrorCode:  errcode.ToolRateLimited,
	}
}

// counterUnavailable turns a counter-store (Redis) failure into a pass-through
// outcome via the shared appplugins.HandleCounterFailure: unlike a rejected
// tool call, this always fails open, whatever mode the policy is in — only
// enforce is supported here, but the rule is "our own infrastructure fails
// open", not "enforce fails open" (subject to the ctx exception below).
// There is no throttle/observe-style alternate decision to preserve the way
// rate_limiter has (this plugin only ever runs in enforce), so the decision
// is always failed_open; base, when non-nil, is prior state worth keeping in
// the extras anyway (see spentTelemetry) — this only adds
// FailureReason/FailureDetail/FailureErrorClass on top of it, or of a fresh
// PerToolRateLimiterData when base is nil.
//
// A ctx the caller itself canceled (or let deadline out) is not a
// counter-store outage — HandleCounterFailure reports that back as a non-nil
// error, and this returns it unchanged: no failed_open, no
// counter_unavailable, no Warn, exactly the pre-RUN-1675 behavior.
func (p *Plugin) counterUnavailable(
	ctx context.Context,
	in appplugins.ExecInput,
	base *PerToolRateLimiterData,
	detail string,
	err error,
) (*appplugins.Result, error) {
	result, ferr := appplugins.HandleCounterFailure(appplugins.CounterFailure{
		Ctx:    ctx,
		Plugin: PluginName,
		Stage:  in.Stage,
		Mode:   in.Mode,
		Detail: detail,
		Err:    err,
		Event:  in.Event,
	})
	if ferr != nil {
		return nil, ferr
	}
	data := PerToolRateLimiterData{Stage: string(in.Stage)}
	if base != nil {
		data = *base
	}
	data.FailureReason = string(appplugins.FailureCounterUnavailable)
	data.FailureDetail = detail
	data.FailureErrorClass = appplugins.CounterErrorClass(err)
	setExtras(in.Event, data)
	return result, nil
}

// spentTelemetry returns the telemetry for the first tool spentBefore already
// found over its window, so a countExecuted (record) failure right after it
// does not lose that signal entirely. Only one tool's data can travel — a
// PerToolRateLimiterData models one tool per span — so when several are
// already over budget this surfaces just one of them; that is still strictly
// more informative than the bare failure record a caller would otherwise get,
// even though it cannot represent every exceeded tool at once. Returns nil
// when spent has no tool over its window (spentBefore succeeded clean, or
// found nothing to report).
func (p *Plugin) spentTelemetry(cfg *config, spent map[string]*windowState, dimension, subject string) *PerToolRateLimiterData {
	for tool, ws := range spent {
		if ws == nil {
			continue
		}
		rule, ok := matchRule(cfg.Rules, tool)
		if !ok {
			continue
		}
		data := p.data(policy.StagePreRequest, ws, tool, "", dimension, subject, effectiveBehavior(rule, cfg), true)
		return &data
	}
	return nil
}

func (p *Plugin) data(
	stage policy.Stage,
	ws *windowState,
	tool, toolCallID, dimension, subject, behavior string,
	exceeded bool,
) PerToolRateLimiterData {
	return PerToolRateLimiterData{
		Stage:         string(stage),
		CounterKey:    ws.key,
		Tool:          tool,
		ToolCallID:    toolCallID,
		Dimension:     dimension,
		Subject:       subject,
		WindowMax:     ws.window.Max,
		WindowSeconds: ws.window.windowSeconds(),
		CurrentCount:  ws.total,
		Behavior:      behavior,
		LimitExceeded: exceeded,
	}
}

type windowState struct {
	key    string
	window windowConfig
	total  int
}

// The scripts touch the dedupe key and every window counter of one subject, and
// a cluster-mode Redis runs a script only when all its keys share a slot. Both
// key shapes therefore carry the same {configID:dimension:subject} hash tag:
// one subject stays on one slot, and distinct subjects spread across slots.
func counterKey(configID, dimension, subject, tool string, window int) string {
	return fmt.Sprintf("pertoolrl:{%s:%s:%s}:%s:w%d", configID, dimension, subject, tool, window)
}

func dedupeKey(configID, dimension, subject, toolCallID string) string {
	return fmt.Sprintf("pertoolrl:dedupe:{%s:%s:%s}:%s", configID, dimension, subject, toolCallID)
}

func largestWindow(rule *ruleConfig) time.Duration {
	largest := 0
	for i := range rule.Windows {
		if s := rule.Windows[i].windowSeconds(); s > largest {
			largest = s
		}
	}
	return time.Duration(largest) * time.Second
}

func setLimitHeaders(headers map[string][]string, dimension string, limit int, count int64, reset time.Time) {
	prefix := "X-RateLimit-" + dimension
	remaining := int64(limit) - count
	if remaining < 0 {
		remaining = 0
	}
	headers[prefix+"-Limit"] = []string{strconv.Itoa(limit)}
	headers[prefix+"-Remaining"] = []string{strconv.FormatInt(remaining, 10)}
	headers[prefix+"-Reset"] = []string{strconv.FormatInt(reset.Unix(), 10)}
}

func matchRule(rules []ruleConfig, name string) (*ruleConfig, bool) {
	for i := range rules {
		if matchToolPattern(rules[i].Tool, name) {
			return &rules[i], true
		}
	}
	return nil, false
}

func matchToolPattern(pattern, name string) bool {
	const sentinel = "\x00"
	p := strings.ReplaceAll(pattern, "/", sentinel)
	n := strings.ReplaceAll(name, "/", sentinel)
	ok, err := path.Match(p, n)
	return err == nil && ok
}

func effectiveBehavior(rule *ruleConfig, cfg *config) string {
	if rule.Behavior != "" {
		return rule.Behavior
	}
	return cfg.behaviorDefault()
}

func wireFormat(req *infracontext.RequestContext) string {
	if req == nil {
		return ""
	}
	if req.SourceFormat != "" {
		return req.SourceFormat
	}
	return req.Provider
}

// setSkipped records that the plugin ran on this leg and evaluated nothing.
func setSkipped(event *metrics.EventContext, stage policy.Stage, reason string) {
	if event == nil {
		return
	}
	event.SetExtras(skippedData{Stage: string(stage), Skipped: true, SkipReason: reason})
}

// anyRuleMatches reports whether at least one of names matches a rule.
func anyRuleMatches(rules []ruleConfig, names []string) bool {
	for _, n := range names {
		if _, ok := matchRule(rules, n); ok {
			return true
		}
	}
	return false
}

func setExtras(event *metrics.EventContext, data PerToolRateLimiterData) {
	if event == nil {
		return
	}
	event.SetExtras(data)
}

func okResult() *appplugins.Result {
	return &appplugins.Result{StatusCode: http.StatusOK}
}
