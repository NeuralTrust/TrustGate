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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	appconsumer "github.com/NeuralTrust/TrustGate/pkg/app/consumer"
	appplugins "github.com/NeuralTrust/TrustGate/pkg/app/plugins"
	consumerdomain "github.com/NeuralTrust/TrustGate/pkg/domain/consumer"
	"github.com/NeuralTrust/TrustGate/pkg/domain/policy"
	registrydomain "github.com/NeuralTrust/TrustGate/pkg/domain/registry"
	infracontext "github.com/NeuralTrust/TrustGate/pkg/infra/context"
	"github.com/NeuralTrust/TrustGate/pkg/infra/trace"
)

// CodePolicyBlocked is a server-defined JSON-RPC error code (in the reserved
// -32000..-32099 range) used when the plugin chain or the toolkit refuses a
// call; -32002 and -32003 are already used elsewhere in the MCP handler.
const CodePolicyBlocked int64 = -32001

// CodeRateLimited is returned whenever a denial is a matter of timing rather
// than of permission: the gateway plan throttle (rpc_dispatcher), TrustGuard's
// evaluate 429, and any policy plugin answering 429. Clients act on the two
// codes very differently — -32001 is never worth retrying and this one is worth
// retrying after Retry-After — so the distinction has to follow the status the
// plugin chose, not the plugin's identity.
const CodeRateLimited int64 = -32004

// CodeUnavailable is returned when gateway plan entitlements cannot be resolved
// (unknown tier). Aligns with HTTP 503 on the proxy path.
const CodeUnavailable int64 = -32005

const (
	directionInput  = "input"
	directionOutput = "output"
)

// decisionFailedOpen is the same "failed_open" token every fail-open decision
// uses elsewhere in the gateway (pkg/app/plugins/external_failure.go,
// pkg/infra/plugins/trustguard); kept as its own constant here rather than an
// import, since none of those packages export it.
const decisionFailedOpen = "failed_open"

// PluginRunner runs the resolved plugin chain on the native MCP tools/call
// path, mirroring pkg/app/proxy for the LLM path. It is a thin adapter over the
// shared plugins.Executor: it builds stage contexts from JSON-RPC values and
// maps a plugin block to a JSON-RPC error.
type PluginRunner struct {
	executor appplugins.Executor
	logger   *slog.Logger
}

// IsPolicyBlockedCode reports whether a JSON-RPC error is a policy denial.
func IsPolicyBlockedCode(code int64) bool { return code == CodePolicyBlocked }

// NewPluginRunner accepts the shared executor port; a nil executor makes every
// method a no-op (plugin-free parity with today's MCP path).
func NewPluginRunner(executor appplugins.Executor, logger *slog.Logger) *PluginRunner {
	return &PluginRunner{executor: executor, logger: logger}
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// StageResult is what a plugin stage decided for a tools/call. A plugin may
// rewrite the payload rather than block it — TrustGuard's data-masking does
// exactly that — so the caller has to carry the rewritten value forward instead
// of reusing the one it sent in.
type StageResult struct {
	// Arguments is the effective tool input after the request stage. Empty when
	// no plugin rewrote it.
	Arguments json.RawMessage
	// Result is a payload that stands in for the tool's output: the masked
	// result from the response stage, or a reply a plugin produced itself in the
	// request stage instead of letting the call reach the upstream.
	Result json.RawMessage
}

// replacesPayload reports whether a short-circuit outcome is a plugin supplying
// a payload rather than denying the call. A denial arrives as a PluginError; a
// 2xx short-circuit is a rewrite, which is how the LLM path reads it too — it
// forwards the outcome's status and body as the response.
func replacesPayload(outcome *appplugins.StageOutcome) bool {
	if outcome == nil || !outcome.ShortCircuit {
		return false
	}
	return outcome.StatusCode == 0 || (outcome.StatusCode >= 200 && outcome.StatusCode < 300)
}

// ToolCall is one tools/call as the plugin chain sees it: the name the caller
// used, the upstream binding Composer.Resolve fixed for it, the arguments, and
// the plan PolicyPlans.PlanFor picked for that destination. Registry and Plan
// are optional: without a Registry the request context carries no binding, and
// without a Plan the stage falls back to the consumer's unscoped plan.
type ToolCall struct {
	hints      toolHints
	Exposed    string
	Registry   *registrydomain.Registry
	NativeTool string
	Arguments  json.RawMessage
	Plan       *appplugins.StagePlan
	// ClientToolCallID is the LLM tool_call_id the caller volunteered in
	// params._meta, "" when it sent none.
	ClientToolCallID string
	// DerivedToolCallID is built from host metadata when the caller supplies no usable call ID.
	DerivedToolCallID string
	// SessionID is the conversation the client named, "" when it named none.
	SessionID string
}

// PreRequest runs StagePreRequest over a resolved tools/call. The returned
// StageResult carries the effective tool input — a plugin may have rewritten it
// — or a payload a plugin produced in place of calling the upstream at all. A
// non-nil error is an *RPCError: a policy denied the call and the caller skips
// the upstream dial. Per RUN-832 the call fails open on any non-block error
// (guard unavailable, decode failure): it is logged and the call proceeds.
func (r *PluginRunner) PreRequest(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	call ToolCall,
) (*StageResult, error) {
	if r.executor == nil || rc == nil || rc.Consumer == nil {
		return nil, nil
	}
	reqCtx, err := r.buildRequestContext(ctx, rc, call)
	if err != nil {
		r.logFailOpen(ctx, rc, policy.StagePreRequest, directionInput, err)
		return nil, nil
	}
	in := r.stageInput(rc, call, policy.StagePreRequest)
	in.Request = reqCtx
	outcome, err := r.executor.RunStage(ctx, in)
	if err != nil {
		if pe, ok := appplugins.AsPluginError(err); ok {
			return nil, blockToRPCError(pe)
		}
		r.logFailOpen(ctx, rc, policy.StagePreRequest, directionInput, err)
		return nil, nil
	}
	if outcome != nil && outcome.ShortCircuit {
		if replacesPayload(outcome) {
			// A plugin answered the call itself instead of denying it.
			return &StageResult{Result: outcome.Body}, nil
		}
		return nil, blockToRPCError(&appplugins.PluginError{
			StatusCode: outcome.StatusCode,
			Message:    "request blocked by policy",
			Body:       outcome.Body,
		})
	}
	// A body writer (TrustGuard data-masking) rewrites the request context in
	// place. Read the arguments back out so the upstream receives the masked
	// payload; forwarding the originals would leak exactly what the plugin was
	// asked to redact.
	return &StageResult{Arguments: r.rewrittenArguments(ctx, rc, call.Exposed, call.Arguments, reqCtx.Body)}, nil
}

func (r *PluginRunner) stageInput(rc *appconsumer.RoutableConsumer, call ToolCall, stage policy.Stage) appplugins.StageInput {
	if call.Plan != nil {
		return appplugins.StageInput{Stage: stage, Plan: call.Plan}
	}
	return appplugins.StageInput{Stage: stage, Policies: rc.Policies, Plan: rc.PolicyPlan}
}

// rewrittenArguments extracts the tool arguments a plugin left in the request
// body, or nil when nothing usable changed. The tool name is deliberately not
// honoured: routing is the gateway's decision, not a body writer's.
func (r *PluginRunner) rewrittenArguments(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	name string,
	original json.RawMessage,
	body []byte,
) json.RawMessage {
	if len(body) == 0 {
		return nil
	}
	var params mcpToolCallParams
	if err := json.Unmarshal(body, &params); err != nil {
		r.logFailOpen(ctx, rc, policy.StagePreRequest, directionInput,
			fmt.Errorf("mcp: plugin left an unparseable tools/call body: %w", err))
		return nil
	}
	if params.Name != name && r.logger != nil {
		r.logger.Warn("mcp plugin rewrote the tool name; ignoring the change",
			slog.String("tool", name), slog.String("rewritten", params.Name))
	}
	if bytes.Equal(params.Arguments, original) {
		return nil
	}
	return params.Arguments
}

// PreResponse runs StagePreResponse over the result of a resolved tools/call,
// with the same ToolCall (and so the same plan) PreRequest ran. A StageResult
// with a Result replaces the tool's output (TrustGuard data-masking); nil keeps
// the original. A non-nil error is an *RPCError: the response was blocked and
// the caller discards the result. Per RUN-832 the call fails open on any
// non-block error in this direction too: it is logged and the original result
// is kept.
func (r *PluginRunner) PreResponse(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	call ToolCall,
	result json.RawMessage,
) (*StageResult, error) {
	if r.executor == nil || rc == nil || rc.Consumer == nil {
		return nil, nil
	}
	reqCtx, err := r.buildRequestContext(ctx, rc, call)
	if err != nil {
		r.logFailOpen(ctx, rc, policy.StagePreResponse, directionOutput, err)
		return nil, nil
	}
	in := r.stageInput(rc, call, policy.StagePreResponse)
	in.Request = reqCtx
	in.Response = &infracontext.ResponseContext{
		GatewayID: rc.Consumer.GatewayID.String(),
		Body:      result,
		Streaming: false,
	}
	outcome, err := r.executor.RunStage(ctx, in)
	if err != nil {
		if pe, ok := appplugins.AsPluginError(err); ok {
			return nil, blockToRPCError(pe)
		}
		r.logFailOpen(ctx, rc, policy.StagePreResponse, directionOutput, err)
		return nil, nil
	}
	if outcome != nil && outcome.ShortCircuit {
		// TrustGuard signals a masked result the same way it signals a canned
		// reply: a short-circuit carrying a body. A 2xx one is a rewrite, so the
		// masked payload becomes the tool's output — treating it as a denial
		// failed the call and handed the agent nothing.
		if replacesPayload(outcome) {
			return &StageResult{Result: outcome.Body}, nil
		}
		return nil, blockToRPCError(&appplugins.PluginError{
			StatusCode: outcome.StatusCode,
			Message:    "response blocked by policy",
			Body:       outcome.Body,
		})
	}
	return nil, nil
}

// PreResponseDiscovery runs StagePreResponse over a discovery result (a tool
// listing) but applies only the outcomes that make sense for static server
// metadata. A tool listing is not user data: a threat detector — indirect prompt
// injection or code injection reading a malicious tool description — should be
// able to block it, but a data-masking transform (DLP) must not touch it.
// Redacting example emails baked into a description is pointless and would mangle
// or, when the mask cannot be applied, destroy discovery.
//
// So a genuine denial (a PluginError or a non-2xx short-circuit) stops the
// listing, while a 2xx transform (the masking path) is dropped and the original
// listing is kept. Fails open on any non-block error, like the other stages.
func (r *PluginRunner) PreResponseDiscovery(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	result json.RawMessage,
) error {
	if r.executor == nil || rc == nil || rc.Consumer == nil {
		return nil
	}
	reqCtx := &infracontext.RequestContext{
		GatewayID:         rc.Consumer.GatewayID.String(),
		ConsumerID:        rc.Consumer.ID.String(),
		ConsumerName:      rc.Consumer.Name,
		ConsumerType:      string(rc.Consumer.Type),
		ConsumerAudience:  string(rc.Consumer.AudienceName()),
		ConsumerSynthetic: consumerdomain.IsStoreConsumer(rc.Consumer),
		MCP:               true,
		Body:              []byte(`{}`),
	}
	reqCtx.SetCaller(appconsumer.CallerFromContext(ctx))
	respCtx := &infracontext.ResponseContext{
		GatewayID: rc.Consumer.GatewayID.String(),
		Body:      result,
		Streaming: false,
	}
	outcome, err := r.executor.RunStage(ctx, appplugins.StageInput{
		Stage:    policy.StagePreResponse,
		Policies: rc.Policies,
		Plan:     rc.PolicyPlan,
		Request:  reqCtx,
		Response: respCtx,
	})
	if err != nil {
		if pe, ok := appplugins.AsPluginError(err); ok {
			return blockToRPCError(pe)
		}
		r.logFailOpen(ctx, rc, policy.StagePreResponse, directionOutput, err)
		return nil
	}
	if outcome != nil && outcome.ShortCircuit {
		// A 2xx short-circuit is a data-masking rewrite; discovery is never
		// rewritten, so drop it and keep the original listing. Anything else is a
		// real denial (a threat detector) and stops discovery.
		if replacesPayload(outcome) {
			return nil
		}
		return blockToRPCError(&appplugins.PluginError{
			StatusCode: outcome.StatusCode,
			Message:    "response blocked by policy",
			Body:       outcome.Body,
		})
	}
	return nil
}

// logFailOpen records a guard/plugin failure that the runner deliberately does
// not surface. RUN-832 requires a tools/call to proceed on guard errors in both
// directions; only ids and outcome are logged, never tool payloads.
//
// Per RUN-1675, the log line is no longer the only place this lands: the
// failure is also recorded as decision failed_open on the request's own MCP
// span (trace.SpanFromContext(ctx)) so it is visible on the event, the way
// the LLM plane's plugin spans already record their own fail-open decisions.
// ctx may carry no span (a caller with no HTTP request behind it, e.g. a unit
// test) — SetMCPDecision is skipped, not defaulted, since there is nothing to
// stamp it on.
func (r *PluginRunner) logFailOpen(ctx context.Context, rc *appconsumer.RoutableConsumer, stage policy.Stage, direction string, err error) {
	if span := trace.SpanFromContext(ctx); span != nil {
		span.SetMCPDecision(decisionFailedOpen)
	}
	if r.logger == nil {
		return
	}
	r.logger.Warn("mcp plugin stage failed, failing open",
		slog.String("stage", string(stage)),
		slog.String("direction", direction),
		slog.String("outcome", decisionFailedOpen),
		slog.String("gateway_id", rc.Consumer.GatewayID.String()),
		slog.String("error", err.Error()),
	)
}

// Body keeps the exposed name so plugins see exactly what the caller sent. The
// native binding travels in the scalar fields RegistryID and MCPTool, which no
// body rewrite reaches and which the executor never merges back out of an
// isolated request; the MetadataMCP* keys mirror it for plugins that only read
// metadata, but a plugin can overwrite those, so gating decisions read the
// fields.
//
// Headers starts from the real inbound HTTP request headers (the transport
// tools/call actually arrived on, stashed on ctx by the HTTP handler via
// infracontext.WithInboundHeaders) so a header-keyed setting — Rate Limiter's
// Group by header — partitions MCP the same way it partitions LLM (RUN-1674):
// the LLM plane's own RequestContext.Headers is every header off the real
// request verbatim (pkg/api/handler/http/proxy/proxy_handler.go
// buildRequestContext), with no filtering, so mirroring that here means no
// filtering either. Content-Length is then always overwritten with a
// synthetic value: the real header (when the transport sent one at all)
// describes the outer JSON-RPC envelope's length, not the marshaled
// {name, arguments} body this RequestContext actually carries in Body and
// that request_size_limiter measures — keeping the real value here would
// satisfy the "header present" check with a number that describes a
// different payload, which is not meaningfully true of this synthetic
// request. ctx may be nil (kept accepted for callers without one); a request
// with no stashed headers — nil ctx, or a caller that never went through the
// HTTP handler — simply carries only the synthetic Content-Length, same as
// before this header propagation existed.
func (r *PluginRunner) buildRequestContext(
	ctx context.Context,
	rc *appconsumer.RoutableConsumer,
	call ToolCall,
) (*infracontext.RequestContext, error) {
	body, err := json.Marshal(mcpToolCallParams{Name: call.Exposed, Arguments: call.Arguments})
	if err != nil {
		return nil, fmt.Errorf("mcp: marshal tools/call params: %w", err)
	}
	headers := cloneInboundHeaders(ctx)
	if headers == nil {
		headers = make(map[string][]string, 1)
	}
	headers["Content-Length"] = []string{strconv.Itoa(len(body))}
	reqCtx := &infracontext.RequestContext{
		GatewayID:         rc.Consumer.GatewayID.String(),
		ConsumerID:        rc.Consumer.ID.String(),
		ConsumerName:      rc.Consumer.Name,
		ConsumerType:      string(rc.Consumer.Type),
		ConsumerAudience:  string(rc.Consumer.AudienceName()),
		ConsumerSynthetic: consumerdomain.IsStoreConsumer(rc.Consumer),
		SessionID:         call.SessionID,
		Provider:          "",
		SourceFormat:      "",
		RequestedModel:    "",
		MCP:               true,
		MCPIsToolCall:     true,
		MCPToolCallID:     call.ClientToolCallID,
		Body:              body,
		Headers:           headers,

		MCPDerivedToolCallID: call.DerivedToolCallID,
	}
	reqCtx.SetCaller(appconsumer.CallerFromContext(ctx))
	if call.Registry != nil {
		reqCtx.RegistryID = call.Registry.ID.String()
		reqCtx.MCPServerID = call.Registry.ScopeKey().String()
		server := call.Registry
		if !server.InstanceOf.IsNil() {
			server = nil
			if ctx != nil {
				if data, ok := appconsumer.DataFromContext(ctx); ok {
					server, _ = data.RegistryByID(call.Registry.ScopeKey())
				}
			}
		}
		if server != nil {
			reqCtx.MCPServerName = server.Name
		}
		if call.Registry.MCPTarget != nil {
			reqCtx.MCPServerCode = call.Registry.MCPTarget.Code
		}
		reqCtx.MCPTool = call.NativeTool
		reqCtx.MCPReadOnlyHint = call.hints.ReadOnly
		reqCtx.MCPDestructiveHint = call.hints.Destructive
		reqCtx.Metadata = map[string]interface{}{
			infracontext.MetadataMCPTool:         call.NativeTool,
			infracontext.MetadataMCPRegistryID:   call.Registry.ID.String(),
			infracontext.MetadataMCPRegistryName: call.Registry.Name,
			infracontext.MetadataMCPExposedTool:  call.Exposed,
		}
	}
	return reqCtx, nil
}

// cloneInboundHeaders returns a fresh shallow copy of the headers
// infracontext.WithInboundHeaders stashed on ctx (nil when none were stashed,
// or ctx is nil — a caller with no HTTP request behind it, e.g. a unit test
// building a ToolCall directly). Copying again on top of the clone
// WithInboundHeaders already made keeps buildRequestContext's Content-Length
// override from mutating the map a concurrent stage call sharing the same
// ctx might still be reading; the value slices themselves are never mutated,
// only the map's "Content-Length" entry is replaced wholesale, so sharing
// those is safe.
func cloneInboundHeaders(ctx context.Context) map[string][]string {
	if ctx == nil {
		return nil
	}
	src := infracontext.InboundHeadersFromContext(ctx)
	if len(src) == 0 {
		return nil
	}
	out := make(map[string][]string, len(src)+1)
	for k, v := range src {
		out[k] = v
	}
	return out
}

func blockToRPCError(pe *appplugins.PluginError) *RPCError {
	code := CodePolicyBlocked
	if pe != nil && pe.StatusCode == http.StatusTooManyRequests {
		code = CodeRateLimited
	}
	var headers map[string][]string
	if pe != nil && len(pe.Headers) > 0 {
		headers = pe.Headers
	}
	msg := "request blocked by policy"
	var body json.RawMessage
	if pe != nil {
		if pe.Message != "" {
			msg = pe.Message
		}
		body = pe.Body
	}
	httpStatus := http.StatusForbidden
	if pe != nil && pe.StatusCode != 0 {
		httpStatus = pe.StatusCode
	}
	return &RPCError{
		Code:        code,
		Message:     msg,
		Data:        body,
		HTTPStatus:  httpStatus,
		HTTPHeaders: headers,
	}
}
