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

package otlp

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/NeuralTrust/TrustGate/pkg/infra/metrics/events"
	"github.com/NeuralTrust/TrustGate/pkg/metrics"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	semconv "go.opentelemetry.io/otel/semconv/v1.41.0"
)

// eventName is the OTLP LogRecord routing key downstream consumers key on. It
// follows resource.version.verb: the resource is always trustgate, the version
// tracks the event schema, and the verb is the data class (metadata or raw), so
// a single trace produces trustgate.1.metadata and trustgate.1.raw.
func eventName(schemaVersion int, class metrics.DataClass) string {
	if schemaVersion <= 0 {
		schemaVersion = metrics.SchemaVersion
	}
	return fmt.Sprintf("trustgate.%d.%s", schemaVersion, class)
}

// genAIRequestStreamKey is not part of stable semconv; it is kept local so a
// semconv bump does not silently move it.
const genAIRequestStreamKey = "gen_ai.request.stream"

const (
	attrSchemaVersion        = "trustgate.schema_version"
	attrKind                 = "trustgate.kind"
	attrMCPMethod            = "trustgate.mcp.method"
	attrMCPOperation         = "trustgate.mcp.operation"
	attrMCPServerName        = "trustgate.mcp.server_name"
	attrMCPRegistryID        = "trustgate.mcp.registry_id"
	attrMCPHost              = "trustgate.mcp.host"
	attrMCPCatalogCode       = "trustgate.mcp.catalog_code"
	attrMCPTransport         = "trustgate.mcp.transport"
	attrMCPTool              = "trustgate.mcp.tool"
	attrMCPMetaTool          = "trustgate.mcp.meta_tool"
	attrMCPUpstreamTool      = "trustgate.mcp.upstream_tool"
	attrMCPPrompt            = "trustgate.mcp.prompt"
	attrMCPResourceURI       = "trustgate.mcp.resource_uri"
	attrMCPTargets           = "trustgate.mcp.targets"
	attrMCPUpstreamStatus    = "trustgate.mcp.upstream_status"
	attrMCPUpstreamLatencyMs = "trustgate.mcp.upstream_latency_ms"
	attrMCPRPCErrorCode      = "trustgate.mcp.rpc_error_code"
	attrMCPAccountRef        = "trustgate.mcp.account_ref"
	attrMCPDecision          = "trustgate.mcp.decision"
	attrMCPToolRisk          = "trustgate.mcp.tool_risk"
	attrMCPToolOpenWorld     = "trustgate.mcp.tool_open_world"
	attrMCPProgramCalls      = "trustgate.mcp.program_calls"
	attrMCPProgramTools      = "trustgate.mcp.program_tools"
	attrMCPProgramBytesRead  = "trustgate.mcp.program_bytes_read"
	attrMCPProgramBytesRet   = "trustgate.mcp.program_bytes_returned"

	attrA2AMethod              = "trustgate.a2a.method"
	attrA2ARegistryID          = "trustgate.a2a.registry_id"
	attrA2AAgentName           = "trustgate.a2a.agent_name"
	attrA2AProvider            = "trustgate.a2a.provider"
	attrA2AProtocolVersion     = "trustgate.a2a.protocol_version"
	attrA2ATaskID              = "trustgate.a2a.task_id"
	attrA2AContextID           = "trustgate.a2a.context_id"
	attrA2ATaskState           = "trustgate.a2a.task_state"
	attrA2AUpstreamStatus      = "trustgate.a2a.upstream_status"
	attrA2AOutcome             = "trustgate.a2a.outcome"
	attrA2AReason              = "trustgate.a2a.reason"
	attrA2ABlockedBy           = "trustgate.a2a.blocked_by"
	attrA2AIdentityMode        = "trustgate.a2a.identity_mode"
	attrA2AIdentitySubjectKind = "trustgate.a2a.identity_subject_kind"
	attrA2ARPCErrorCode        = "trustgate.a2a.rpc_error_code"

	attrStatusOutcome        = "trustgate.status.outcome"
	attrStatusReason         = "trustgate.status.reason"
	attrStatusIsTimeout      = "trustgate.status.is_timeout"
	attrTraceID              = "trustgate.trace_id"
	attrGatewayID            = "trustgate.gateway_id"
	attrGatewayMCPHost       = "trustgate.gateway.mcp_host"
	attrTenantID             = "trustgate.tenant_id"
	attrConsumerID           = "trustgate.consumer.id"
	attrConsumerName         = "trustgate.consumer.name"
	attrAuthID               = "trustgate.auth.id"
	attrAuthKind             = "trustgate.auth.kind"
	attrAuthGroupID          = "trustgate.auth.group_id"
	attrPrincipalSubject     = "trustgate.principal.subject"
	attrPrincipalMethod      = "trustgate.principal.method"
	attrPrincipalEmail       = "trustgate.principal.email"
	attrEndUser              = "trustgate.end_user"
	attrEndUserID            = "trustgate.end_user.id"
	attrEndUserEmail         = "trustgate.end_user.email"
	attrEndUserName          = "trustgate.end_user.name"
	attrEndUserRole          = "trustgate.end_user.role"
	attrEndUserSource        = "trustgate.end_user.source"
	attrSessionID            = "trustgate.session_id"
	attrTurnID               = "trustgate.turn_id"
	attrIP                   = "trustgate.ip"
	attrRequestedModel       = "trustgate.requested_model"
	attrModelLabel           = "trustgate.model_label"
	attrModelDisplayName     = "trustgate.model_display_name"
	attrUsageTotalTokens     = "trustgate.usage.total_tokens"
	attrUsageCachedInput     = "trustgate.usage.cached_input_tokens"
	attrUsageCacheWrite      = "trustgate.usage.cache_write_input_tokens"
	attrUsageCacheWrite1h    = "trustgate.usage.cache_write_1h_input_tokens"
	attrUsageToolUseInput    = "trustgate.usage.tool_use_input_tokens"
	attrUsageReasoningOutput = "trustgate.usage.reasoning_output_tokens"
	attrCostTotalUsd         = "trustgate.cost.total_usd"
	attrCostPromptUsd        = "trustgate.cost.prompt_usd"
	attrCostCompletionUsd    = "trustgate.cost.completion_usd"
	attrCostCurrency         = "trustgate.cost.currency"
	attrCostSavingsUsd       = "trustgate.cost.savings_usd"
	attrCostCompressionSaved = "trustgate.cost.compression_savings_usd"
	attrCostCacheSaved       = "trustgate.cost.cache_savings_usd"
	attrLatencyTotalMs       = "trustgate.latency.total_ms"
	attrLatencyProviderMs    = "trustgate.latency.provider_ms"
	attrLatencyPoliciesMs    = "trustgate.latency.policies_ms"
	attrLatencyRoutingMs     = "trustgate.latency.routing_ms"
	attrLatencyGatewayMs     = "trustgate.latency.gateway_ms"
	attrIsFlagged            = "trustgate.is_flagged"
	attrSecurity             = "trustgate.security"
	attrPolicyChain          = "trustgate.policy_chain"
	attrAttempts             = "trustgate.attempts"
	attrAttemptsCount        = "trustgate.attempts.count"
	attrRetentionExpiresAt   = "trustgate.retention.expires_at"
	attrRetentionPlan        = "trustgate.retention.plan"
	attrRequestBody          = "trustgate.request.body"
	attrRequestPreview       = "trustgate.request.preview"
	// Not under trustgate.request.body: consumers split the metadata and raw
	// streams on that key.
	attrRequestBodyOmitted = "trustgate.request_body_omitted"
	attrResponseBody       = "trustgate.response.body"
	// The two correlation attributes are named after their trustgate_raw
	// columns: DataCore's raw view reads trustgate.<column> for any column
	// it has no special case for.
	attrClientTraceID = "trustgate.client_trace_id"
	attrMCPSessionID  = "trustgate.mcp_session_id"
)

// eventToRecord is the single, semconv-pinned (semconv/v1.41.0) mapping from a
// sanitized business Event to an OTLP log record. Standard fields use GenAI/HTTP
// semantic conventions; gateway-specific fields use the trustgate.* namespace.
func eventToRecord(evt *events.Event) otellog.Record {
	var rec otellog.Record
	if evt == nil {
		return rec
	}

	rec.SetEventName(eventName(evt.SchemaVersion, metrics.Metadata))
	if evt.OccurredOn > 0 {
		rec.SetTimestamp(time.UnixMilli(evt.OccurredOn))
	}
	rec.SetObservedTimestamp(time.Now())
	rec.SetSeverity(severityForStatus(evt.Status.Code))

	attrs := make([]attribute.KeyValue, 0, 32)
	appendStr := func(key, value string) {
		if value != "" {
			attrs = append(attrs, attribute.String(key, value))
		}
	}

	appendStr(string(semconv.HTTPRequestMethodKey), evt.Request.Method)
	attrs = append(attrs, attribute.Int(string(semconv.HTTPResponseStatusCodeKey), evt.Response.StatusCode))
	appendStr(string(semconv.URLPathKey), evt.Request.Path)
	appendStr(string(semconv.GenAIProviderNameKey), evt.Request.Provider)
	appendStr(string(semconv.GenAIRequestModelKey), evt.Request.Model)
	if evt.Response.FinishReason != "" {
		attrs = append(attrs, attribute.StringSlice(
			string(semconv.GenAIResponseFinishReasonsKey),
			[]string{evt.Response.FinishReason},
		))
	}
	attrs = append(attrs, attribute.Bool(genAIRequestStreamKey, evt.Request.Stream || evt.Response.Streaming))
	if evt.Usage != nil {
		attrs = append(attrs,
			attribute.Int(string(semconv.GenAIUsageInputTokensKey), evt.Usage.PromptTokens),
			attribute.Int(string(semconv.GenAIUsageOutputTokensKey), evt.Usage.CompletionTokens),
			attribute.Int(attrUsageTotalTokens, evt.Usage.TotalTokens),
		)
		if evt.Usage.CachedInputTokens > 0 {
			attrs = append(attrs, attribute.Int(attrUsageCachedInput, evt.Usage.CachedInputTokens))
		}
		if evt.Usage.CacheWriteInputTokens > 0 {
			attrs = append(attrs, attribute.Int(attrUsageCacheWrite, evt.Usage.CacheWriteInputTokens))
		}
		if evt.Usage.CacheWrite1hInputTokens > 0 {
			attrs = append(attrs, attribute.Int(attrUsageCacheWrite1h, evt.Usage.CacheWrite1hInputTokens))
		}
		if evt.Usage.ToolUseInputTokens > 0 {
			attrs = append(attrs, attribute.Int(attrUsageToolUseInput, evt.Usage.ToolUseInputTokens))
		}
		if evt.Usage.ReasoningOutputTokens > 0 {
			attrs = append(attrs, attribute.Int(attrUsageReasoningOutput, evt.Usage.ReasoningOutputTokens))
		}
	}

	attrs = append(attrs, attribute.Int(attrSchemaVersion, evt.SchemaVersion))
	appendStr(attrKind, evt.Kind)
	if evt.MCP != nil {
		appendStr(attrMCPMethod, evt.MCP.Method)
		appendStr(attrMCPOperation, evt.MCP.Operation)
		appendStr(attrMCPServerName, evt.MCP.ServerName)
		appendStr(attrMCPRegistryID, evt.MCP.RegistryID)
		appendStr(attrMCPHost, evt.MCP.Host)
		appendStr(attrMCPCatalogCode, evt.MCP.CatalogCode)
		appendStr(attrMCPTransport, evt.MCP.Transport)
		appendStr(attrMCPTool, evt.MCP.Tool)
		if evt.MCP.MetaTool {
			attrs = append(attrs, attribute.Bool(attrMCPMetaTool, true))
		}
		appendStr(attrMCPUpstreamTool, evt.MCP.UpstreamTool)
		appendStr(attrMCPPrompt, evt.MCP.Prompt)
		appendStr(attrMCPResourceURI, evt.MCP.ResourceURI)
		if evt.MCP.UpstreamStatus != 0 {
			attrs = append(attrs, attribute.Int(attrMCPUpstreamStatus, evt.MCP.UpstreamStatus))
		}
		if evt.MCP.Targets > 0 {
			attrs = append(attrs, attribute.Int(attrMCPTargets, evt.MCP.Targets))
		}
		if evt.MCP.UpstreamLatencyMs > 0 {
			attrs = append(attrs, attribute.Int64(attrMCPUpstreamLatencyMs, evt.MCP.UpstreamLatencyMs))
		}
		if evt.MCP.RPCErrorCode != 0 {
			attrs = append(attrs, attribute.Int(attrMCPRPCErrorCode, evt.MCP.RPCErrorCode))
		}
		appendStr(attrMCPAccountRef, evt.MCP.AccountRef)
		appendStr(attrMCPDecision, evt.MCP.Decision)
		appendStr(attrMCPToolRisk, evt.MCP.ToolRisk)
		if evt.MCP.ToolOpenWorld != nil {
			attrs = append(attrs, attribute.Bool(attrMCPToolOpenWorld, *evt.MCP.ToolOpenWorld))
		}
		if len(evt.MCP.Calls) > 0 {
			attrs = append(attrs,
				attribute.Int(attrMCPProgramCalls, len(evt.MCP.Calls)),
				attribute.StringSlice(attrMCPProgramTools, programTools(evt.MCP.Calls)))
		}
		if evt.MCP.ProgramBytesReturned > 0 {
			attrs = append(attrs,
				attribute.Int64(attrMCPProgramBytesRead, evt.MCP.ProgramBytesRead),
				attribute.Int64(attrMCPProgramBytesRet, evt.MCP.ProgramBytesReturned))
		}
	}
	if evt.A2A != nil {
		appendStr(attrA2AMethod, evt.A2A.Method)
		appendStr(attrA2ARegistryID, evt.A2A.RegistryID)
		appendStr(attrA2AAgentName, evt.A2A.AgentName)
		appendStr(attrA2AProvider, evt.A2A.Provider)
		appendStr(attrA2AProtocolVersion, evt.A2A.ProtocolVersion)
		appendStr(attrA2ATaskID, evt.A2A.TaskID)
		appendStr(attrA2AContextID, evt.A2A.ContextID)
		appendStr(attrA2ATaskState, evt.A2A.TaskState)
		if evt.A2A.UpstreamStatus != 0 {
			attrs = append(attrs, attribute.Int(attrA2AUpstreamStatus, evt.A2A.UpstreamStatus))
		}
		appendStr(attrA2AOutcome, evt.A2A.Outcome)
		appendStr(attrA2AReason, evt.A2A.Reason)
		appendStr(attrA2ABlockedBy, evt.A2A.BlockedBy)
		appendStr(attrA2AIdentityMode, evt.A2A.IdentityMode)
		appendStr(attrA2AIdentitySubjectKind, evt.A2A.IdentitySubjectKind)
		if evt.A2A.RPCErrorCode != 0 {
			attrs = append(attrs, attribute.Int(attrA2ARPCErrorCode, evt.A2A.RPCErrorCode))
		}
	}
	appendStr(attrTraceID, evt.TraceID)
	appendStr(attrGatewayID, evt.GatewayID)
	appendStr(attrGatewayMCPHost, evt.GatewayMCPHost)
	appendStr(attrTenantID, evt.TenantID)
	appendStr(attrConsumerID, evt.Consumer.ID)
	appendStr(attrConsumerName, evt.Consumer.Name)
	appendStr(attrAuthID, evt.AuthID)
	appendStr(attrAuthKind, evt.AuthKind)
	appendStr(attrAuthGroupID, evt.AuthGroupID)
	appendStr(attrPrincipalSubject, evt.PrincipalSubject)
	appendStr(attrPrincipalMethod, evt.PrincipalMethod)
	appendStr(attrPrincipalEmail, evt.PrincipalEmail)
	if evt.EndUser != nil {
		// The single-identifier attribute the events table has stored since its
		// end-user column was added; the fields below carry the rest of what the
		// client declared.
		appendStr(attrEndUser, evt.EndUser.Identifier())
		appendStr(attrEndUserID, evt.EndUser.ID)
		appendStr(attrEndUserEmail, evt.EndUser.Email)
		appendStr(attrEndUserName, evt.EndUser.Name)
		appendStr(attrEndUserRole, evt.EndUser.Role)
		appendStr(attrEndUserSource, evt.EndUser.Source)
	}
	appendStr(attrSessionID, evt.SessionID)
	appendStr(attrTurnID, evt.TurnID)
	appendStr(attrIP, evt.IP)
	appendStr(attrRequestedModel, evt.Request.RequestedModel)
	appendStr(attrModelLabel, evt.Request.ModelLabel)
	appendStr(attrModelDisplayName, evt.Request.ModelDisplayName)
	if evt.Request.BodyOmitted {
		attrs = append(attrs, attribute.Bool(attrRequestBodyOmitted, true))
	}
	appendStr(attrStatusOutcome, evt.Status.Outcome)
	appendStr(attrStatusReason, evt.Status.Reason)
	if evt.Status.IsTimeout {
		attrs = append(attrs, attribute.Bool(attrStatusIsTimeout, true))
	}
	if evt.Cost != nil {
		attrs = append(attrs,
			attribute.Float64(attrCostTotalUsd, float64(evt.Cost.TotalUsd)),
			attribute.Float64(attrCostPromptUsd, float64(evt.Cost.PromptUsd)),
			attribute.Float64(attrCostCompletionUsd, float64(evt.Cost.CompletionUsd)),
		)
		appendStr(attrCostCurrency, evt.Cost.Currency)
		attrs = appendSaving(attrs, attrCostSavingsUsd, evt.Cost.SavingsUsd)
		attrs = appendSaving(attrs, attrCostCompressionSaved, evt.Cost.CompressionSavingsUsd)
		attrs = appendSaving(attrs, attrCostCacheSaved, evt.Cost.CacheSavingsUsd)
	}
	attrs = append(attrs, attribute.Int64(attrLatencyTotalMs, evt.Latency.TotalMs))
	// Absent and zero are different answers. A pre-request refusal has no
	// provider attempt, so the attribute is omitted. A real attempt that
	// finished in under a millisecond still emits 0.
	if evt.Latency.ProviderMs != nil {
		attrs = append(attrs, attribute.Int64(attrLatencyProviderMs, *evt.Latency.ProviderMs))
	}
	attrs = append(attrs,
		attribute.Int64(attrLatencyPoliciesMs, evt.Latency.PoliciesMs),
		attribute.Int64(attrLatencyRoutingMs, evt.Latency.RoutingMs),
		attribute.Int64(attrLatencyGatewayMs, evt.Latency.GatewayMs),
		attribute.Bool(attrIsFlagged, evt.IsFlagged),
	)
	if len(evt.Security) > 0 {
		attrs = append(attrs, attribute.String(attrSecurity, jsonString(evt.Security)))
	}
	if len(evt.PolicyChain) > 0 {
		if encoded := jsonString(evt.PolicyChain); encoded != "" {
			attrs = append(attrs, attribute.String(attrPolicyChain, encoded))
		}
	}
	if len(evt.Attempts) > 0 {
		if encoded := jsonString(evt.Attempts); encoded != "" {
			attrs = append(attrs, attribute.String(attrAttempts, encoded))
		}
		attrs = append(attrs, attribute.Int(attrAttemptsCount, len(evt.Attempts)))
	}

	attrs = appendRetention(attrs, evt)

	rec.AddAttributes(attrs...)
	return rec
}

func rawEventToRecord(evt *events.Event) otellog.Record {
	var rec otellog.Record
	if evt == nil {
		return rec
	}

	rec.SetEventName(eventName(evt.SchemaVersion, metrics.Raw))
	if evt.OccurredOn > 0 {
		rec.SetTimestamp(time.UnixMilli(evt.OccurredOn))
	}
	rec.SetObservedTimestamp(time.Now())

	attrs := make([]attribute.KeyValue, 0, 8)
	appendStr := func(key, value string) {
		if value != "" {
			attrs = append(attrs, attribute.String(key, value))
		}
	}

	attrs = append(attrs, attribute.Int(attrSchemaVersion, evt.SchemaVersion))
	appendStr(attrTraceID, evt.TraceID)
	appendStr(attrGatewayID, evt.GatewayID)
	appendStr(attrTenantID, evt.TenantID)
	appendStr(attrRequestBody, evt.Request.Body)
	appendStr(attrRequestPreview, evt.Request.Preview)
	if evt.Response.Body != nil {
		appendStr(attrResponseBody, *evt.Response.Body)
	}
	appendStr(attrClientTraceID, evt.ClientTraceID)
	appendStr(attrMCPSessionID, evt.MCPSessionID)
	attrs = appendRetention(attrs, evt)

	rec.AddAttributes(attrs...)
	return rec
}

// appendRetention adds the plan-derived expiry the storage layer keys its TTL on.
// Nothing is added when the gateway carries no stamp, so the sink falls back to its
// own policy rather than inheriting an expiry nobody set.
func appendRetention(attrs []attribute.KeyValue, evt *events.Event) []attribute.KeyValue {
	if evt.Retention == nil || evt.Retention.ExpiresAt <= 0 {
		return attrs
	}
	attrs = append(attrs, attribute.Int64(attrRetentionExpiresAt, evt.Retention.ExpiresAt))
	if evt.Retention.Plan != "" {
		attrs = append(attrs, attribute.String(attrRetentionPlan, evt.Retention.Plan))
	}
	return attrs
}

func severityForStatus(code int) otellog.Severity {
	switch {
	case code >= 500:
		return otellog.SeverityError
	case code >= 400:
		return otellog.SeverityWarn
	default:
		return otellog.SeverityInfo
	}
}

func jsonString(v interface{}) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(data)
}

// maxProgramTools bounds trustgate.mcp.program_tools.
const maxProgramTools = 50

// programTools are the distinct tools a Code Mode program called, in the
// order it first called them.
func programTools(calls []events.MCPCall) []string {
	seen := make(map[string]struct{}, len(calls))
	out := make([]string, 0, len(calls))
	for _, call := range calls {
		if _, dup := seen[call.Tool]; dup || call.Tool == "" {
			continue
		}
		if len(out) == maxProgramTools {
			break
		}
		seen[call.Tool] = struct{}{}
		out = append(out, call.Tool)
	}
	return out
}

func appendSaving(attrs []attribute.KeyValue, key string, value *events.DecimalFloat) []attribute.KeyValue {
	if value == nil {
		return attrs
	}
	return append(attrs, attribute.Float64(key, float64(*value)))
}
