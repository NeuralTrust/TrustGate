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

package events

const SchemaVersion = 3

const (
	KindLLM = "llm"
	KindMCP = "mcp"
	KindA2A = "a2a"
)

type Event struct {
	SchemaVersion int    `json:"schema_version"`
	Kind          string `json:"kind"`
	TraceID       string `json:"trace_id"`
	GatewayID     string `json:"gateway_id"`
	// GatewayMCPHost is the host the gateway's MCP plane is published on, the
	// same on every plane's events; empty when it cannot be computed.
	GatewayMCPHost   string `json:"gateway_mcp_host,omitempty"`
	TenantID         string `json:"tenant_id,omitempty"`
	AuthID           string `json:"auth_id,omitempty"`
	PrincipalSubject string `json:"principal_subject,omitempty"`
	PrincipalMethod  string `json:"principal_method,omitempty"`
	PrincipalEmail   string `json:"principal_email,omitempty"`

	// AuthKind is "personal" for a key a user owns, their personal key or a
	// group key, and "application" for any other api key; absent for any
	// other credential.
	AuthKind string `json:"auth_kind,omitempty"`
	// AuthGroupID is the directory group a group key is held for, which the
	// request's spend is attributed to; absent on every other auth.
	AuthGroupID string `json:"auth_group_id,omitempty"`

	Timestamp    string `json:"timestamp"`
	OccurredOn   int64  `json:"occurred_on"`
	EndTimestamp int64  `json:"end_timestamp"`

	Retention *Retention `json:"retention,omitempty"`

	Consumer  Consumer `json:"consumer"`
	SessionID string   `json:"session_id,omitempty"`
	TurnID    string   `json:"turn_id,omitempty"`
	IP        string   `json:"ip,omitempty"`

	// ClientTraceID is the trace-id field of the client's W3C traceparent and
	// MCPSessionID the Mcp-Session-Id of an MCP request. Both are raw-only:
	// MetadataView strips them, so they reach only the raw sinks.
	ClientTraceID string `json:"client_trace_id,omitempty"`
	MCPSessionID  string `json:"mcp_session_id,omitempty"`

	Status    Status   `json:"status"`
	IsFlagged bool     `json:"is_flagged"`
	Security  []string `json:"security,omitempty"`

	Request  Request  `json:"request"`
	Response Response `json:"response"`
	Usage    *Usage   `json:"usage,omitempty"`
	Cost     *Cost    `json:"cost,omitempty"`
	Latency  Latency  `json:"latency"`

	Attempts    []Attempt     `json:"attempts,omitempty"`
	PolicyChain []PolicyEntry `json:"policy_chain,omitempty"`

	MCP *MCP `json:"mcp,omitempty"`
	A2A *A2A `json:"a2a,omitempty"`

	EndUser *EndUser `json:"end_user,omitempty"`
}

// EndUser is the person a client application declared it was serving, read from
// the headers that application forwards (Open WebUI and the like). It is
// telemetry only: unlike Principal*, it is asserted by whoever holds the
// credential rather than verified by the gateway, so it attributes a request
// without ever deciding anything about it. Source names the convention the
// values came from, so a reader can weigh them.
// Sources an end user can be declared through. They travel with the values so a
// reader can weigh an attribution: a header a customer set deliberately, a
// front-end's own convention, or the OpenAI API's `user` field.
const (
	EndUserSourceTrustGate  = "trustgate"
	EndUserSourceOpenWebUI  = "open_webui"
	EndUserSourceOpenAIUser = "openai_user"
	// EndUserSourceNeuralTrust is the X-NeuralTrust-End-User header, which the
	// gateway validates and also uses to pick an end user's own MCP connections.
	EndUserSourceNeuralTrust = "neuraltrust"
)

type EndUser struct {
	ID     string `json:"id,omitempty"`
	Email  string `json:"email,omitempty"`
	Name   string `json:"name,omitempty"`
	Role   string `json:"role,omitempty"`
	Source string `json:"source,omitempty"`
}

// Identifier is the one value that stands for this end user where only one
// fits. The id comes first because it is what a client keeps stable across a
// person's renames; the email and name are fallbacks for a client that sends
// no id at all.
func (e *EndUser) Identifier() string {
	if e == nil {
		return ""
	}
	switch {
	case e.ID != "":
		return e.ID
	case e.Email != "":
		return e.Email
	default:
		return e.Name
	}
}

// Retention is when this trace stops being the storage layer's problem, derived
// from the plan stamped on the gateway. Absent when the gateway carries no stamp:
// the sink then applies its own fallback instead of being handed a guess.
type Retention struct {
	Plan      string `json:"plan,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
}

type MCP struct {
	Method     string `json:"method"`
	Operation  string `json:"operation,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	// RegistryID is the upstream registry. During the Store stand-in window,
	// before the snapshot carries the registry a first install just created,
	// it is the installation id; catalog_code still names the server.
	RegistryID  string `json:"registry_id,omitempty"`
	Host        string `json:"host,omitempty"`
	CatalogCode string `json:"catalog_code,omitempty"`
	Transport   string `json:"transport,omitempty"`
	Tool        string `json:"tool,omitempty"`
	// MetaTool marks a tools/call the gateway answered with its own tool, such as
	// trustgate_search, rather than one a registered server runs. Absent otherwise.
	MetaTool          bool   `json:"meta_tool,omitempty"`
	UpstreamTool      string `json:"upstream_tool,omitempty"`
	Prompt            string `json:"prompt,omitempty"`
	ResourceURI       string `json:"resource_uri,omitempty"`
	Targets           int    `json:"targets,omitempty"`
	UpstreamStatus    int    `json:"upstream_status,omitempty"`
	UpstreamLatencyMs int64  `json:"upstream_latency_ms,omitempty"`
	RPCErrorCode      int    `json:"rpc_error_code,omitempty"`
	AccountRef        string `json:"account_ref,omitempty"`

	PolicyScope *MCPPolicyScope `json:"policy_scope,omitempty"`
	// Decision is the tools/call-level outcome PluginRunner recorded directly
	// on the MCP span — currently only "failed_open", when a plugin stage
	// failed on a non-block error and the call proceeded uninspected. Empty
	// when nothing at that level failed; a per-plugin decision still lives on
	// its own PolicyChain entry.
	Decision string `json:"decision,omitempty"`
	// ToolRisk is the called tool's declared risk class (read_only, additive
	// or destructive) and ToolOpenWorld its open-world hint, both from the MCP
	// annotations its server publishes. Empty and nil when the tool declares
	// no hint: the server's claim, advisory only.
	ToolRisk      string `json:"tool_risk,omitempty"`
	ToolOpenWorld *bool  `json:"tool_open_world,omitempty"`
	// Calls are the tool calls a Code Mode program made, for a
	// trustgate_query or trustgate_execute request: one per call, in the
	// order they started. The request's own fields describe the program.
	Calls []MCPCall `json:"calls,omitempty"`
	// ProgramBytesRead is what a Code Mode program's calls handed it, and
	// ProgramBytesReturned what it handed back to the client: the program
	// read the first instead of the model, which read only the second.
	ProgramBytesRead     int64 `json:"program_bytes_read,omitempty"`
	ProgramBytesReturned int64 `json:"program_bytes_returned,omitempty"`
}

// MCPCall is one tool call a Code Mode program made.
type MCPCall struct {
	Tool           string `json:"tool"`
	UpstreamTool   string `json:"upstream_tool,omitempty"`
	ServerName     string `json:"server_name,omitempty"`
	RegistryID     string `json:"registry_id,omitempty"`
	CatalogCode    string `json:"catalog_code,omitempty"`
	UpstreamStatus int    `json:"upstream_status,omitempty"`
	RPCErrorCode   int    `json:"rpc_error_code,omitempty"`
	LatencyMs      int64  `json:"latency_ms,omitempty"`
	ToolRisk       string `json:"tool_risk,omitempty"`
	Decision       string `json:"decision,omitempty"`
	Error          string `json:"error,omitempty"`
}

// A2A describes an A2A call on the agent plane. Outcome is ok, blocked,
// refused, not_found, upstream_error or upstream_timeout; Reason is the
// gateway's reason for it (not_owner, policy_blocked, mask_unsupported, the
// -32092 reasons). Provider is where the agent is hosted (generic,
// bedrock_agentcore, azure_foundry, vertex_agent_engine). IdentityMode is the
// registry's identity mode (none, static, client_credentials, delegation,
// obo, token_exchange, or the cloud credential aws_sigv4, azure_entra,
// gcp_oauth) and
// IdentitySubjectKind is user or app. Neither the token nor the subject is
// recorded here.
type A2A struct {
	Method              string `json:"method"`
	RegistryID          string `json:"registry_id,omitempty"`
	AgentName           string `json:"agent_name,omitempty"`
	Provider            string `json:"provider,omitempty"`
	ProtocolVersion     string `json:"protocol_version,omitempty"`
	TaskID              string `json:"task_id,omitempty"`
	ContextID           string `json:"context_id,omitempty"`
	TaskState           string `json:"task_state,omitempty"`
	UpstreamStatus      int    `json:"upstream_status,omitempty"`
	Outcome             string `json:"outcome,omitempty"`
	Reason              string `json:"reason,omitempty"`
	BlockedBy           string `json:"blocked_by,omitempty"`
	IdentityMode        string `json:"identity_mode,omitempty"`
	IdentitySubjectKind string `json:"identity_subject_kind,omitempty"`
	RPCErrorCode        int    `json:"rpc_error_code,omitempty"`
	InputTokens         int    `json:"input_tokens,omitempty"`
	OutputTokens        int    `json:"output_tokens,omitempty"`
}

// MCPPolicyScope tells which scoped policies of the consumer applied to a
// tools/call. Evaluated counts the scoped policies considered; Matched holds
// the ids of those that entered the plan and Skipped the ones left out with
// the reason. PolicyChain keeps listing only the plugins that ran, so a policy
// in Skipped never appears there.
type MCPPolicyScope struct {
	Evaluated int                `json:"evaluated"`
	Matched   []string           `json:"matched,omitempty"`
	Skipped   []MCPSkippedPolicy `json:"skipped,omitempty"`
}

// MCPSkippedPolicy is a scoped policy that did not run on the call. Reason is
// destination, principal or except.
type MCPSkippedPolicy struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Reason string `json:"reason"`
}

type Consumer struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type Status struct {
	Code      int    `json:"code"`
	IsTimeout bool   `json:"is_timeout"`
	Outcome   string `json:"outcome,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type Request struct {
	Method         string `json:"method,omitempty"`
	Path           string `json:"path,omitempty"`
	Provider       string `json:"provider,omitempty"`
	RegistryID     string `json:"registry_id,omitempty"`
	Model          string `json:"model,omitempty"`
	RequestedModel string `json:"requested_model,omitempty"`
	ModelLabel     string `json:"model_label,omitempty"`
	// ModelDisplayName is the name the serving registry's model_labels give the
	// model, such as a readable name for a Bedrock inference profile ARN.
	ModelDisplayName string              `json:"model_display_name,omitempty"`
	Temperature      *float64            `json:"temperature,omitempty"`
	MaxTokens        int                 `json:"max_tokens,omitempty"`
	Stream           bool                `json:"stream"`
	PromptTokens     int                 `json:"prompt_tokens,omitempty"`
	Body             string              `json:"body,omitempty"`
	Headers          map[string][]string `json:"headers,omitempty"`

	// Preview is the start of the prompt (LLM) or the tool and its first
	// argument (MCP). It is body content, so like Body it is exported only on
	// the raw record and cleared from the metadata view.
	Preview string `json:"preview,omitempty"`

	// BodyOmitted is set when the request had a body too large to carry, so
	// Body, Preview and what is read from them are absent although the
	// request had them.
	BodyOmitted bool `json:"body_omitted,omitempty"`
}

type Response struct {
	StatusCode       int                 `json:"status_code"`
	LatencyMs        int64               `json:"latency_ms"`
	CompletionTokens int                 `json:"completion_tokens,omitempty"`
	FinishReason     string              `json:"finish_reason,omitempty"`
	Streaming        bool                `json:"streaming"`
	Body             *string             `json:"body"`
	Headers          map[string][]string `json:"headers,omitempty"`
}

type Usage struct {
	PromptTokens            int `json:"prompt_tokens"`
	CompletionTokens        int `json:"completion_tokens"`
	TotalTokens             int `json:"total_tokens"`
	CachedInputTokens       int `json:"cached_input_tokens,omitempty"`
	CacheWriteInputTokens   int `json:"cache_write_input_tokens,omitempty"`
	CacheWrite1hInputTokens int `json:"cache_write_1h_input_tokens,omitempty"`
	ToolUseInputTokens      int `json:"tool_use_input_tokens,omitempty"`
	ReasoningOutputTokens   int `json:"reasoning_output_tokens,omitempty"`
}

// Cost is what the request cost, plus what each optimising policy saved on it.
// SavingsUsd is smart routing's figure; CompressionSavingsUsd and
// CacheSavingsUsd are prompt compression's and the cache's. Each saving is nil
// when its source made no decision on the request, so absent and zero stay
// different answers.
type Cost struct {
	PromptUsd             DecimalFloat  `json:"prompt_usd"`
	CompletionUsd         DecimalFloat  `json:"completion_usd"`
	TotalUsd              DecimalFloat  `json:"total_usd"`
	SavingsUsd            *DecimalFloat `json:"savings_usd,omitempty"`
	CompressionSavingsUsd *DecimalFloat `json:"compression_savings_usd,omitempty"`
	CacheSavingsUsd       *DecimalFloat `json:"cache_savings_usd,omitempty"`
	Currency              string        `json:"currency"`
}

// Latency splits the request wall clock into the stages that can be acted on:
// the provider, the policy chain, route selection and the gateway itself.
// PoliciesMs covers every stage the chain ran, including post_response, which
// executes after the response was already sent. GatewayMs discounts that
// asynchronous share, so the stages reconcile as
// TotalMs = ProviderMs + blocking policies + RoutingMs + GatewayMs,
// reading a nil ProviderMs as zero. The per-stage split is not duplicated
// here: it is derivable from PolicyChain, where every entry carries its Stage
// and LatencyMs.
//
// ProviderMs is nil when the request made no provider attempt, so a
// pre-request refusal omits provider_ms. A real attempt is always set,
// including zero for a call that finished in under a millisecond.
type Latency struct {
	TotalMs    int64  `json:"total_ms"`
	ProviderMs *int64 `json:"provider_ms,omitempty"`
	PoliciesMs int64  `json:"policies_ms"`
	RoutingMs  int64  `json:"routing_ms"`
	GatewayMs  int64  `json:"gateway_ms"`
}

type Attempt struct {
	RegistryID string `json:"registry_id,omitempty"`
	Provider   string `json:"provider,omitempty"`
	Attempt    int    `json:"attempt"`
	Fallback   bool   `json:"fallback"`
	Pinned     bool   `json:"pinned"`
	Route      string `json:"route,omitempty"`
	// RouteModel is the model pinned by the load balancer route this attempt
	// used. It is empty when the route deferred to the registry default, and it
	// is what tells two attempts on the same registry apart.
	RouteModel string `json:"route_model,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	StatusCode int    `json:"status_code"`
	LatencyMs  int64  `json:"latency_ms"`
	// Selection is why the load balancer sent this attempt to its route, set
	// only for a strategy that explains its choices (lowest-latency): fastest,
	// exploration, warmup, half_open (the probe sent to a route the circuit
	// breaker ejected), retry or last_resort. The set may grow; readers show an
	// unknown value as it is. A consumer-fallback attempt has
	// none, since Fallback already says why.
	Selection string `json:"selection,omitempty"`
	// Estimate is the chosen route's latency average when the balancer picked
	// it, exploration included, in the units of EstimateMetric, to one decimal
	// place. It and EstimateMetric are present together: both are omitted for a
	// route with no data, a retry, a last resort and an average that rounds to
	// zero.
	Estimate float64 `json:"estimate,omitempty"`
	// EstimateMetric is the metric Estimate measures: e2e and ttfb are in
	// milliseconds, tpot in milliseconds per output token.
	EstimateMetric string `json:"estimate_metric,omitempty"`
	// Served marks the one attempt whose upstream answer the client got, on a
	// lowest-latency pool. No attempt carries it when the client got an answer
	// the gateway made itself, or none.
	Served bool `json:"served,omitempty"`
	// SentModel is the model this attempt sent upstream, on a lowest-latency
	// pool: the pinned or chained model, the pool route's model, a group
	// member's own identifier, or the client's when the route deferred to it.
	// It is empty when the attempt failed before any answer came back.
	SentModel string `json:"sent_model,omitempty"`
	// Tier is the smart routing tier this attempt's route was chosen from,
	// counted from 1 for the tier with the lowest min_score, and TierCount the
	// number of tiers. They are set only on an attempt smart routing chose,
	// with TierReason: score, session, escalation or fallback. TierScore is
	// the difficulty score when this choice computed one, to three decimals.
	// TierRequested is the tier the decision asked for when none of its routes
	// was available and a higher tier served. TierFallback says why no tier
	// could be decided.
	Tier          int      `json:"tier,omitempty"`
	TierCount     int      `json:"tier_count,omitempty"`
	TierReason    string   `json:"tier_reason,omitempty"`
	TierScore     *float64 `json:"tier_score,omitempty"`
	TierRequested int      `json:"tier_requested,omitempty"`
	TierFallback  string   `json:"tier_fallback,omitempty"`
}

type PolicyEntry struct {
	Name  string `json:"name"`
	Stage string `json:"stage,omitempty"`
	// Mode is the mode the policy ran in: enforce, observe or throttle. An
	// observe policy only records what it would have done, so its decision
	// is observe whenever it found something and absent otherwise.
	Mode       string      `json:"mode,omitempty"`
	Decision   string      `json:"decision,omitempty"`
	LatencyMs  int64       `json:"latency_ms"`
	StatusCode int         `json:"status_code,omitempty"`
	Error      bool        `json:"error"`
	Flagged    bool        `json:"flagged"`
	Score      *float64    `json:"score,omitempty"`
	ScoreLabel string      `json:"score_label,omitempty"`
	Extras     interface{} `json:"extras,omitempty"`
}
