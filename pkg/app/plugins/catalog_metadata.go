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

package plugins

// Product categories used to group policies in the catalog. The taxonomy lives
// here so it stays isolated from plugin execution code and can evolve without
// touching the plugin implementations.
const (
	groupTrafficControl   = "Traffic Control"
	groupQuota            = "Quota"
	groupRouting          = "Routing"
	groupPromptManagement = "Prompt Management"
	groupToolGovernance   = "Tool Governance"
	groupGuardrails       = "Guardrails"
	groupOther            = "Other"
)

// groupOrder fixes the order groups appear in the catalog response.
var groupOrder = []string{
	groupTrafficControl,
	groupQuota,
	groupRouting,
	groupPromptManagement,
	groupToolGovernance,
	groupGuardrails,
	groupOther,
}

// hiddenCatalogSlugs stay registered and executable but are excluded from the catalog.
var hiddenCatalogSlugs = map[string]struct{}{
	"model_allowlist": {},
	"tool_allowlist":  {},
}

// retiredCatalogSlugs are no longer offered but still run the policies that already name them,
// so they stay in their group when policies are listed by category. trustguard serves every
// organisation: TrustGuard answers it with the engine the organisation is on.
var retiredCatalogSlugs = map[string]struct{}{
	"trustguard_v2": {},
}

// RetiredCatalogSlugs returns, by catalog group, the slugs the catalog no longer offers but whose
// policies still run.
func RetiredCatalogSlugs() map[string][]string {
	out := make(map[string][]string, len(retiredCatalogSlugs))
	for slug := range retiredCatalogSlugs {
		group := groupOther
		if meta, ok := pluginCatalogMeta[slug]; ok && meta.group != "" {
			group = meta.group
		}
		out[group] = append(out[group], slug)
	}
	return out
}

// catalogMeta is the curated, UI-facing metadata for a plugin slug. Stage data
// is intentionally excluded; it is read from the plugin implementations so the
// catalog cannot drift from the executor's behaviour.
type catalogMeta struct {
	name        string
	group       string
	description string
	schema      SettingsSchema
}

// limitPerFields is the "Limit per" setting the rate limiter and the LLM budget
// share. group is offered only where the plugin counts per group.
func limitPerFields(counter string, group bool) []Field {
	options := []EnumOption{
		{Value: "shared", Label: "Shared across all applications"},
		{Value: "application", Label: "Application"},
		{Value: "api_key", Label: "API key"},
	}
	groupText := ""
	appliesTo := "Whether application limiting covers all applications or only the ones in selected."
	if group {
		options = append(options, EnumOption{Value: "group", Label: "Group"})
		groupText = " group one per group of the group key (a request without a group counts toward its application),"
		appliesTo = "Whether application or group limiting covers all of them or only the ones in selected. A request without a group is never filtered by group selection: it counts toward its application."
	}
	appliesTo += " A request outside the selection is not limited by this policy."
	options = append(options,
		EnumOption{Value: "model", Label: "Model"},
		EnumOption{Value: "header", Label: "Header (legacy)"},
	)
	return []Field{
		{
			Key:   "limit_per",
			Label: "Limit Per",
			Type:  FieldTypeEnum,
			Description: "What each " + counter + " counter belongs to. Absent is shared: one counter for the whole policy scope. application is one per application, api_key one per API key," +
				groupText + " model one per model, and header one per value of group_by_header. api_key does not limit requests without a key, and application and group do not limit requests without an application.",
			Enum:    options,
			Default: "shared",
		},
		{
			Key:         "applies_to",
			Label:       "Applies To",
			Type:        FieldTypeEnum,
			Description: appliesTo,
			Enum:        []EnumOption{{Value: "all", Label: "All"}, {Value: "selected", Label: "Selected"}},
		},
		{
			Key:         "selected",
			Label:       "Selected",
			Type:        FieldTypeArray,
			Description: "Application ids, or group ids with limit_per group, that applies_to selected limits. Required and non-empty with applies_to selected.",
			Item:        &Field{Key: "id", Label: "ID", Type: FieldTypeString},
		},
		{
			Key:         "models",
			Label:       "Only For Models",
			Type:        FieldTypeArray,
			Description: "With limit_per model, limit only the models matching one of these patterns (* is a wildcard, e.g. @openai/gpt-6-luna or gpt-5*). A model is counted per provider that serves it: gpt-6-luna through OpenAI and through Azure are two counters, whether or not the request names the provider. A pattern with @provider/ matches that provider only; one without matches the model on any provider. Empty limits every model; a request whose model does not match is not limited by this policy, and one that names none is counted under the route's default model (on the LLM Budget, without a default it counts against the policy's own counter).",
			Item:        &Field{Key: "model", Label: "Model", Type: FieldTypeString},
		},
	}
}

// pluginCatalogMeta maps each built-in plugin slug to its catalog metadata and
// settings schema. Schemas are hand-authored from each plugin's config struct
// because those structs are private, use mapstructure tags, and carry semantic
// validation that reflection cannot express.
var pluginCatalogMeta = map[string]catalogMeta{
	// Throttle's name promises more than it does: the delay is capped and the
	// request is then admitted, so the description says so.
	"rate_limiter": {
		name:  "Rate Limiter",
		group: groupTrafficControl,
		description: "Applies to LLM and native MCP traffic. Limit request volume with a sliding window. Counts gateway-wide for global or MCP-wide policies, otherwise per consumer, with an optional header-based partition. " +
			"Enforce rejects requests over the limit. Throttle delays each one by up to " + MaxThrottleDelay.String() +
			" and then lets it through, so it smooths bursts but does not cap the rate. " +
			"Max Parallel Requests also caps the requests in progress at once, shared across gateway replicas. " +
			"If the counter store is unavailable, requests are allowed through and the event records decision failed_open.",
		schema: SettingsSchema{
			Fields: append([]Field{
				{
					Key:         "limit",
					Label:       "Max Requests",
					Type:        FieldTypeInteger,
					Description: "Maximum number of requests allowed within the window.",
					Required:    true,
				},
				{
					Key:         "window",
					Label:       "Window",
					Type:        FieldTypeDuration,
					Description: "Sliding window duration, one second or longer (e.g. 1s, 1m, 1h).",
					Required:    true,
				},
				{
					Key:         "max_parallel",
					Label:       "Max Parallel Requests",
					Type:        FieldTypeInteger,
					Description: "Optional. Maximum number of requests in progress at once, open streams included, counted across gateway replicas per the same limit per as Max Requests. A request over it is rejected with 429 and no Retry-After header, in Enforce and Throttle; Observe only reports it. A slot is freed when the response ends or, if a gateway pod stops, after two minutes; a heartbeat keeps a slot for at most one hour. Empty or 0 means no limit.",
				},
				{
					Key:         "retry_after",
					Label:       "Retry After",
					Type:        FieldTypeString,
					Description: "Value sent in the Retry-After header, in seconds, when the limit is exceeded. Defaults to the window. Set to reset to send the seconds until the counter admits a request again.",
				},
				{
					Key:   "group_by",
					Label: "Group By",
					Type:  FieldTypeEnum,
					Description: "Optional split of the limit within the policy scope, so each caller gets its own budget: subject (the verified caller: a token's subject, a personal key's owner, the end user an application's key or certificate names in the end-user header, or else the application key or certificate itself), claim (a verified token claim, named in group_by_claim) or header (a request header, named in group_by_header; the client controls it). " +
						"When empty the limit is counted per gateway (global) or per consumer. A request with no value for the partition counts against that shared counter.",
					Enum: enumOptions(GroupBySubject, GroupByClaim, GroupByHeader),
				},
				{
					Key:         "group_by_claim",
					Label:       "Group By Claim",
					Type:        FieldTypeString,
					Description: "With group_by claim, the verified token claim whose value partitions the limit (e.g. oid, email). A string, number or boolean claim; an array or object counts against the shared counter.",
				},
				{
					Key:   "group_by_header",
					Label: "Group By Header",
					Type:  FieldTypeString,
					Description: "With group_by header (or alone, the older spelling), the request header whose value sub-partitions the limit within the policy scope (e.g. X-User-Id). The caller writes it, so a client can escape the limit by changing it; prefer subject or claim for limits per person. " +
						"On native MCP tools/call traffic this reads the same transport request headers as an LLM call, so it partitions MCP the same way; when the header is absent from the request the limit falls back to the shared scope counter, on both planes alike.",
				},
			}, limitPerFields("request", true)...),
		},
	},
	"request_size_limiter": {
		name:        "Request Size Limiter",
		group:       groupTrafficControl,
		description: "Applies to LLM and native MCP traffic. Reject requests whose body exceeds configured byte or character limits, and optionally require a Content-Length header before the request continues.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "allowed_payload_size",
					Label:       "Allowed Payload Size",
					Type:        FieldTypeInteger,
					Description: "Maximum payload size expressed in the selected size unit.",
					Required:    true,
					Default:     10,
				},
				{
					Key:         "size_unit",
					Label:       "Size Unit",
					Type:        FieldTypeEnum,
					Description: "Unit used to interpret the allowed payload size.",
					Enum:        enumOptions("bytes", "kilobytes", "megabytes"),
					Default:     "megabytes",
				},
				{
					Key:         "max_chars_per_request",
					Label:       "Max Characters Per Request",
					Type:        FieldTypeInteger,
					Description: "Maximum number of UTF-8 characters allowed in the request body. Leave it out to use the default; zero is not a valid ceiling.",
					Default:     100000,
				},
				{
					Key:         "require_content_length",
					Label:       "Require Content-Length",
					Type:        FieldTypeBoolean,
					Description: "Reject requests that do not declare a Content-Length header. Native MCP tools/call traffic has no such header of its own: the gateway derives it from the tool call's actual payload size, so this setting never refuses an MCP call for lacking one.",
					Default:     false,
				},
			},
		},
	},
	"token_rate_limiter": {
		name:  "LLM Budget",
		group: groupQuota,
		description: "Cap LLM spend with token or dollar budgets over time windows, as one aggregate counter or per-model rules. Global applies gateway-wide; otherwise per consumer. Partition key counts per API key instead. " +
			"Without a partition, if the counter store is unavailable, requests are allowed through and the event records decision failed_open.",
		schema: SettingsSchema{
			Fields: append([]Field{
				{
					Key:         "unit",
					Label:       "Unit",
					Type:        FieldTypeEnum,
					Description: "Whether budgets count provider tokens or USD cost.",
					Enum:        enumOptions("tokens", "dollars"),
					Default:     "tokens",
				},
				{
					Key:         "counting",
					Label:       "Counting",
					Type:        FieldTypeEnum,
					Description: "Which usage figure accrues against the budget.",
					Enum:        enumOptions("total", "input", "output"),
					Default:     "total",
				},
				{
					Key:         "rules",
					Label:       "Per-Model Rules",
					Type:        FieldTypeArray,
					Description: "Per-model budgets. The most specific pattern wins, with an exact model preferred over a wildcard.",
					Item: &Field{
						Key:   "rule",
						Label: "Rule",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "model",
								Label:       "Model",
								Type:        FieldTypeString,
								Description: "Model slug or wildcard pattern (e.g. claude-opus-*).",
								Required:    true,
							},
							{
								Key:         "max",
								Label:       "Max",
								Type:        FieldTypeNumber,
								Description: "Budget ceiling in tokens or USD, matching the selected unit.",
								Required:    true,
							},
							{
								Key:         "time_window",
								Label:       "Time Window",
								Type:        FieldTypeString,
								Description: "Window duration such as 30s, 30m, 1h, or 1d, one second or longer. calendar_month and calendar_day reset at the start of each UTC month or day, and cannot be split by a request header (group_by_header).",
							},
						},
					},
				},
				{
					Key:         "aggregate",
					Label:       "Aggregate Budget",
					Type:        FieldTypeObject,
					Description: "Single budget counter for the whole scope, used when per-model rules are not set. Optional with key_budgets, where a personal key's own budget replaces it.",
					Fields: []Field{
						{
							Key:         "max",
							Label:       "Max",
							Type:        FieldTypeNumber,
							Description: "Budget ceiling in tokens or USD, matching the selected unit.",
							Required:    true,
						},
						{
							Key:         "time_window",
							Label:       "Time Window",
							Type:        FieldTypeString,
							Description: "Window duration such as 30s, 30m, 1h, or 1d, one second or longer. calendar_month and calendar_day reset at the start of each UTC month or day, and cannot be split by a request header (group_by_header).",
						},
					},
				},
				{
					Key:         "behavior_on_exceeded",
					Label:       "Behavior On Exceeded",
					Type:        FieldTypeEnum,
					Description: "Action taken when a budget is exceeded under enforce mode.",
					Enum:        enumOptions("reject", "downgrade_model"),
					Default:     "reject",
				},
				{
					Key:         "downgrade_to",
					Label:       "Downgrade To",
					Type:        FieldTypeString,
					Description: "Target model used when behavior is downgrade_model. Must be on the same provider.",
				},
				{
					Key:         "count_cache_reads",
					Label:       "Count Cache Reads",
					Type:        FieldTypeBoolean,
					Description: "Include Anthropic cache-read input tokens in counted and costed usage.",
					Default:     false,
				},
				{
					Key:         "custom_pricing",
					Label:       "Custom Pricing",
					Type:        FieldTypeMap,
					Description: "Per-token USD rates keyed by model slug or wildcard pattern, consulted before registry pricing and the models.dev catalog. Used for dollar budgets. Not allowed with partition key.",
					Value: &Field{
						Key:   "price",
						Label: "Price",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "input",
								Label:       "Input",
								Type:        FieldTypeNumber,
								Description: "Input price in USD per token.",
							},
							{
								Key:         "output",
								Label:       "Output",
								Type:        FieldTypeNumber,
								Description: "Output price in USD per token.",
							},
						},
					},
				},
				{
					Key:         "group_by",
					Label:       "Group By",
					Type:        FieldTypeEnum,
					Description: "Optional split of the budget within the policy scope, so each caller gets its own: subject (the verified caller: a token's subject, a personal key's owner, the end user an application's key or certificate names, or else the application key or certificate itself), claim (a verified token claim, named in group_by_claim) or header (a request header, named in group_by_header; the client controls it). When empty the budget is counted per gateway (global) or per consumer, and so is a request with no value for the partition. Not allowed with partition key.",
					Enum:        enumOptions(GroupBySubject, GroupByClaim, GroupByHeader),
				},
				{
					Key:         "group_by_claim",
					Label:       "Group By Claim",
					Type:        FieldTypeString,
					Description: "With group_by claim, the verified token claim whose value partitions the budget (e.g. oid).",
				},
				{
					Key:         "group_by_header",
					Label:       "Group By Header",
					Type:        FieldTypeString,
					Description: "With group_by header (or alone, the older spelling), the request header whose value sub-partitions the budget within the policy scope (e.g. X-User-Id). When empty, the budget is counted per gateway (global) or per consumer. Not allowed with partition key.",
				},
				{
					Key:   "partition",
					Label: "Partition",
					Type:  FieldTypeEnum,
					Description: "Set to key to count the budget per API key: per owner when the key has one, so rotating or re-creating it keeps the spend, otherwise per key. Requests without an API key pass uncounted. " +
						"In enforce mode a key budget fails closed: 503 budget_unavailable when the counter store is unavailable, and 403 model_unpriced on a dollar budget for a model with no catalog or registry price. " +
						"Not allowed with custom_pricing, group_by, group_by_header or behavior_on_exceeded downgrade_model.",
					Enum: enumOptions("key"),
				},
				{
					Key:         "key_budgets",
					Label:       "Key Budgets",
					Type:        FieldTypeBoolean,
					Description: "With partition key, hold each personal key to the budget it carries (set by the console per user) instead of aggregate, when the budget counts in this policy's unit; aggregate then becomes optional, and a key without a budget in this unit is held to aggregate or, without one, not counted. Only a policy with key_budgets reads key budgets.",
				},
			}, limitPerFields("budget", false)...),
		},
	},
	"per_tool_rate_limiter": {
		name:  "Per-Tool Rate Limiter",
		group: groupTrafficControl,
		description: "Enforce limits per real tool execution across LLM and native MCP traffic, with fixed windows. Applies gateway-wide for global or MCP-wide policies, otherwise per consumer. " +
			"If the counter store is unavailable, both the LLM leg and the MCP leg allow the request through and the event records decision failed_open.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "rules",
					Label:       "Rules",
					Type:        FieldTypeArray,
					Description: "Ordered list of per-tool rules. The first rule whose tool pattern matches a tool call wins.",
					Required:    true,
					Item: &Field{
						Key:   "rule",
						Label: "Rule",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "tool",
								Label:       "Tool",
								Type:        FieldTypeString,
								Description: "Glob pattern matched against the tool call name (e.g. execute_code*). On MCP it matches the upstream's own tool name or the name the gateway exposes.",
								Required:    true,
							},
							{
								Key:         "windows",
								Label:       "Windows",
								Type:        FieldTypeArray,
								Description: "One or more fixed windows enforced for the matched tool.",
								Required:    true,
								Item: &Field{
									Key:   "window",
									Label: "Window",
									Type:  FieldTypeObject,
									Fields: []Field{
										{
											Key:         "duration",
											Label:       "Duration",
											Type:        FieldTypeDuration,
											Description: "Window duration (e.g. 1m, 1h).",
											Required:    true,
										},
										{
											Key:         "max",
											Label:       "Max Calls",
											Type:        FieldTypeInteger,
											Description: "Maximum number of tool calls allowed within the window.",
											Required:    true,
										},
									},
								},
							},
							{
								Key:         "behavior",
								Label:       "Behavior",
								Type:        FieldTypeEnum,
								Description: "Action when a window is exceeded. reject_response and strip_tool_from_request act on the next request (PreRequest); inject_error_result rewrites the response (PreResponse). Defaults to the policy-level default behavior. LLM consumers only: on MCP the gateway is the tool caller, so there is no request to rewrite and only reject_response can be attached.",
								Enum:        enumOptions("reject_response", "inject_error_result", "strip_tool_from_request"),
							},
						},
					},
				},
				{
					Key:         "behavior_default",
					Label:       "Default Behavior",
					Type:        FieldTypeEnum,
					Description: "Behavior applied to rules without an explicit behavior and to tools matched by a catch-all rule. LLM consumers only: on MCP a policy can only be attached with reject_response.",
					Enum:        enumOptions("reject_response", "inject_error_result", "strip_tool_from_request"),
					Default:     "reject_response",
				},
			},
		},
	},
	"semantic_cache": {
		name:        "Semantic Cache",
		group:       groupRouting,
		description: "Serve cached responses for exact or semantically similar requests. Configure match mode, cache scope, and the vector store used for similarity lookup.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "mode",
					Label:       "Mode",
					Type:        FieldTypeEnum,
					Description: "Match strategy: exact (normalized text equality), semantic (embedding similarity), or both.",
					Enum:        enumOptions("exact", "semantic", "both"),
					Default:     "semantic",
				},
				{
					Key:         "scope",
					Label:       "Scope",
					Type:        FieldTypeEnum,
					Description: "Cache partition scope: consumer isolates entries per consumer, global shares them gateway-wide.",
					Enum:        enumOptions("consumer", "global"),
					Default:     "consumer",
				},
				{
					Key:         "vector_store",
					Label:       "Vector Store",
					Type:        FieldTypeEnum,
					Description: "Backing store for cached embeddings and responses.",
					Enum:        enumOptions("redis", "pgvector", "in_memory"),
					Default:     "redis",
				},
				{
					Key:         "similarity_threshold",
					Label:       "Similarity Threshold",
					Type:        FieldTypeNumber,
					Description: "Cosine similarity threshold in (0, 1] required to serve a cache hit.",
					Default:     0.85,
				},
				{
					Key:         "ttl_seconds",
					Label:       "TTL (seconds)",
					Type:        FieldTypeInteger,
					Description: "How long cached responses remain valid, in seconds. Takes precedence over the legacy ttl duration.",
				},
				{
					Key:         "embedding_provider",
					Label:       "Embedding Provider",
					Type:        FieldTypeString,
					Description: "Embedding provider used to vectorize requests.",
				},
				{
					Key:         "embedding_model",
					Label:       "Embedding Model",
					Type:        FieldTypeString,
					Description: "Embedding model name.",
				},
				{
					Key:         "cache_only_on_status",
					Label:       "Cache Only On Status",
					Type:        FieldTypeArray,
					Description: "HTTP status codes whose responses may be cached. Empty allows any 2xx.",
					Default:     []int{200},
					Item:        &Field{Key: "status", Label: "Status", Type: FieldTypeInteger},
				},
				{
					Key:         "bypass_header",
					Label:       "Bypass Header",
					Type:        FieldTypeString,
					Description: "Request header whose presence bypasses cache lookup and store.",
					Default:     "X-Cache-Bypass",
				},
				{
					Key:         "skip_if_tools_present",
					Label:       "Skip If Tools Present",
					Type:        FieldTypeBoolean,
					Description: "Skip caching when the request carries tool definitions or the response contains tool calls.",
					Default:     true,
				},
				{
					Key:   "skip_if_streaming",
					Label: "Skip If Streaming",
					Type:  FieldTypeBoolean,
					Description: "Skip caching for streaming requests and responses. " +
						"Turning this off lets a cache hit answer a request that asked for a " +
						"stream with a single non-streamed body.",
					Default: true,
				},
				{
					Key:         "ttl",
					Label:       "TTL",
					Type:        FieldTypeDuration,
					Description: "Legacy duration for how long cached responses remain valid (e.g. 24h). Superseded by ttl_seconds.",
					Default:     "24h",
				},
				{
					Key:   "embedding",
					Label: "Embedding",
					Type:  FieldTypeObject,
					Fields: []Field{
						{
							Key:         "provider",
							Label:       "Provider",
							Type:        FieldTypeString,
							Description: "Embedding provider used to vectorize requests.",
							Default:     "openai",
						},
						{
							Key:         "model",
							Label:       "Model",
							Type:        FieldTypeString,
							Description: "Embedding model name.",
							Default:     "text-embedding-ada-002",
						},
						{
							Key:         "api_key",
							Label:       "API Key",
							Type:        FieldTypeString,
							Description: "Credential for the embedding provider.",
						},
					},
				},
			},
		},
	},
	"model_allowlist": {
		name:        "Model Allowlist",
		group:       groupRouting,
		description: "Restrict which models a consumer or gateway may call, matching names with glob patterns. Reject disallowed models with a 403 or transparently substitute them.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "allowed_models",
					Label:       "Allowed Models",
					Type:        FieldTypeArray,
					Description: "Model name patterns permitted. Use * as a wildcard (e.g. gpt-5*).",
					Required:    true,
					Item:        &Field{Key: "model", Label: "Model", Type: FieldTypeString},
				},
				{
					Key:         "behavior_on_disallowed",
					Label:       "Behavior On Disallowed",
					Type:        FieldTypeEnum,
					Description: "Action taken when a requested model is not in the allowlist.",
					Enum:        enumOptions("reject", "substitute"),
					Default:     "reject",
				},
				{
					Key:         "substitute_with",
					Label:       "Substitute With",
					Type:        FieldTypeString,
					Description: "Model written back when behavior is substitute. Must match the allowlist.",
				},
				{
					Key:         "default_model",
					Label:       "Default Model",
					Type:        FieldTypeString,
					Description: "Model injected when the request omits one. Must match the allowlist.",
				},
			},
		},
	},
	"tool_allowlist": {
		name:        "Tool Allowlist",
		group:       groupRouting,
		description: "Control which tools a request may use with allow and deny glob patterns; deny wins. LLM requests have their tools list filtered, with a choice of what to do when nothing is left; on MCP a denied tools/call is refused before it reaches the upstream.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "allow_tools",
					Label:       "Allow Tools",
					Type:        FieldTypeArray,
					Description: "Glob patterns; if set, only matching tools pass.",
					Item:        &Field{Key: "pattern", Label: "Pattern", Type: FieldTypeString},
				},
				{
					Key:         "deny_tools",
					Label:       "Deny Tools",
					Type:        FieldTypeArray,
					Description: "Glob patterns removed after allow_tools (deny overrides allow).",
					Item:        &Field{Key: "pattern", Label: "Pattern", Type: FieldTypeString},
				},
				{
					Key:         "on_empty_after_filter",
					Label:       "On Empty After Filter",
					Type:        FieldTypeEnum,
					Description: "Behavior when filtering removes every tool from an LLM request. Not applicable to MCP, where a tools/call is either allowed or refused.",
					Enum:        enumOptions("reject", "pass_through_empty", "strip_tools_field"),
					Default:     "reject",
				},
				{
					Key:         "scope",
					Label:       "Scope",
					Type:        FieldTypeEnum,
					Description: "Informational; effective scope derives from the policy's gateway-wide placement (global or MCP-wide).",
					Enum:        enumOptions("consumer", "global"),
				},
			},
		},
	},
	"prompt_template": {
		name:        "Prompt Template",
		group:       groupPromptManagement,
		description: "Inject context-bound system prompts (Mode A) and/or render client-referenced named, versioned templates (Mode B) into the request before it reaches the model.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "template_engine",
					Label:       "Template Engine",
					Type:        FieldTypeEnum,
					Description: "Placeholder rendering engine. Only mustache is supported in v1.",
					Enum:        enumOptions("mustache"),
					Default:     "mustache",
				},
				{
					Key:         "context_variables",
					Label:       "Context Variables",
					Type:        FieldTypeMap,
					Description: "Named gateway-side variables resolved from the inbound request and substituted into templates.",
					Value: &Field{
						Key:   "var",
						Label: "Variable",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "source",
								Label:       "Source",
								Type:        FieldTypeEnum,
								Description: "Where the variable value is read from.",
								Enum:        enumOptions("header", "jwt_claim"),
								Required:    true,
							},
							{
								Key:         "name",
								Label:       "Name",
								Type:        FieldTypeString,
								Description: "Header name or JWT claim name to read.",
								Required:    true,
							},
						},
					},
				},
				{
					Key:         "inject_templates",
					Label:       "Inject Templates",
					Type:        FieldTypeArray,
					Description: "Mode A: system prompts rendered from context variables and injected into the request.",
					Item: &Field{
						Key:   "tmpl",
						Label: "Template",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "id",
								Label:       "ID",
								Type:        FieldTypeString,
								Description: "Unique identifier for the injected template.",
								Required:    true,
							},
							{
								Key:         "position",
								Label:       "Position",
								Type:        FieldTypeEnum,
								Description: "Where the rendered content is injected. Only system is supported in v1.",
								Enum:        enumOptions("system"),
								Default:     "system",
							},
							{
								Key:         "role",
								Label:       "Role",
								Type:        FieldTypeString,
								Description: "Role used when inserting the rendered content. OpenAI-compatible and Cohere: any role is prepended as a message. Anthropic: system goes to the top-level system field; user and assistant are prepended; other roles are not applied. OpenAI Responses: system goes to instructions; user, assistant and developer are prepended as input items; other roles are not applied. Bedrock: system goes to the system blocks; user is prepended; other roles are not applied. Gemini: system goes to systemInstruction; user is prepended; other roles, including assistant, are not applied. Roles a format cannot carry (for example developer on Anthropic, assistant on Gemini or Bedrock) are forwarded without the injection and recorded as unapplied.",
								Default:     "system",
							},
							{
								Key:         "content",
								Label:       "Content",
								Type:        FieldTypeString,
								Description: "Template body with {{variable}} placeholders.",
								Required:    true,
							},
							{
								Key:         "on_existing_system",
								Label:       "On Existing System",
								Type:        FieldTypeEnum,
								Description: "How to combine with an existing system prompt. Merge appends the rendered content to the existing system prompt (as a new text block or part on Anthropic block lists, Bedrock and Gemini, and after a blank line in strings such as Responses instructions); replace leaves only the rendered content. A Mode B template's system text is merged into the system prompt on Anthropic, Gemini, OpenAI Responses and Bedrock; if the request's own system field cannot be read, the request is rejected with 400 unsupported_request_shape. Bedrock replace drops existing guardContent and cachePoint system blocks, and on Bedrock a blank rendered injection is not applied. On OpenAI-compatible, Cohere and Mistral the rendered messages replace the whole conversation, including the client's system message. On Anthropic with no system prompt, one is created as a plain string.",
								Enum:        enumOptions("merge", "replace"),
								Default:     "merge",
							},
						},
					},
				},
				{
					Key:         "named_templates",
					Label:       "Named Templates",
					Type:        FieldTypeArray,
					Description: "Mode B: named, versioned templates referenced by clients via {template://name@label}.",
					Item: &Field{
						Key:   "nt",
						Label: "Named Template",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "name",
								Label:       "Name",
								Type:        FieldTypeString,
								Description: "Template name referenced by clients.",
								Required:    true,
							},
							{
								Key:         "versions",
								Label:       "Versions",
								Type:        FieldTypeArray,
								Description: "Versions of this template, each addressable by labels.",
								Item: &Field{
									Key:   "v",
									Label: "Version",
									Type:  FieldTypeObject,
									Fields: []Field{
										{
											Key:         "labels",
											Label:       "Labels",
											Type:        FieldTypeArray,
											Description: "Labels that resolve to this version (e.g. stable). At least one is required to address the version.",
											Item:        &Field{Key: "label", Label: "Label", Type: FieldTypeString},
											Required:    true,
										},
										{
											Key:         "content",
											Label:       "Content",
											Type:        FieldTypeString,
											Description: "Template body rendered into the request messages fragment.",
											Required:    true,
										},
										{
											Key:         "required_variables",
											Label:       "Required Variables",
											Type:        FieldTypeMap,
											Description: "Client variables validated against this version before rendering.",
											Value: &Field{
												Key:   "rv",
												Label: "Required Variable",
												Type:  FieldTypeObject,
												Fields: []Field{
													{
														Key:         "type",
														Label:       "Type",
														Type:        FieldTypeEnum,
														Description: "Expected scalar type of the client value.",
														Enum:        enumOptions("string", "number", "boolean"),
													},
													{
														Key:         "enum",
														Label:       "Enum",
														Type:        FieldTypeArray,
														Description: "Allowed values for the client variable.",
														Item:        &Field{Key: "opt", Label: "Option", Type: FieldTypeString},
													},
													{
														Key:         "max_length",
														Label:       "Max Length",
														Type:        FieldTypeInteger,
														Description: "Maximum string length allowed for the client value.",
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
				{
					Key:         "allow_untemplated_requests",
					Label:       "Allow Untemplated Requests",
					Type:        FieldTypeBoolean,
					Description: "When false and named templates are configured, reject requests without a template reference. In enforce mode, requests in a non-chat format (embeddings, files, images, audio, rerank) are rejected too, since they cannot carry a reference it can read. Separately, whenever templates are configured, a chat request whose body the policy cannot edit (unreadable or ambiguous fields, or a system field it cannot merge into) is rejected with 400 unsupported_request_shape regardless of this setting. Observe mode never rejects.",
					Default:     true,
				},
				{
					Key:         "on_missing_context_variable",
					Label:       "On Missing Context Variable",
					Type:        FieldTypeEnum,
					Description: "Behavior when a context variable cannot be resolved.",
					Enum:        enumOptions("error", "empty_string", "skip_injection"),
					Default:     "error",
				},
				{
					Key:         "on_missing_client_variable",
					Label:       "On Missing Client Variable",
					Type:        FieldTypeEnum,
					Description: "Behavior when a non-required client variable is absent.",
					Enum:        enumOptions("error", "empty_string"),
					Default:     "error",
				},
				{
					Key:         "default_label",
					Label:       "Default Label",
					Type:        FieldTypeString,
					Description: "Label used when a template reference omits @label.",
				},
				{
					Key:         "escape_json_control_chars",
					Label:       "Escape JSON Control Chars",
					Type:        FieldTypeBoolean,
					Description: "Strip raw C0 control bytes from substituted values before insertion.",
					Default:     true,
				},
				{
					Key:         "apply_on_native_bedrock",
					Label:       "Apply On Native Bedrock Routes",
					Type:        FieldTypeBoolean,
					Description: "Also apply the templates to native Bedrock Runtime calls (/model/{id}/converse, converse-stream, invoke, invoke-with-response-stream). Only the system and messages fields are edited; every other field is relayed as sent. InvokeModel bodies in a model-native prompt shape (Llama, Mistral, Titan, Cohere) cannot be edited: in enforce mode they are rejected, in observe mode recorded as skipped. Templates with per-request variables change a cached prompt prefix. When off, the policy is skipped on native calls.",
					Default:     false,
				},
			},
		},
	},
	"prompt_compression": {
		name:        "Prompt Compression",
		group:       groupPromptManagement,
		description: "Shrink the request prompt before the model: minify JSON, strip ANSI escapes, and collapse whitespace. Deterministic and fail-open to keep prompt caches stable. Runs with fixed defaults; there is nothing to configure.",
		// No operator-facing fields. The transforms are safe on every prompt and the
		// thresholds (256-byte minimum, 1 MiB body cap, every role) are the ones that
		// keep provider prompt caches stable, so exposing them only invited settings
		// that made the policy worse. The plugin still honours explicit settings sent
		// over the API; the console has nothing to render.
		schema: SettingsSchema{},
	},
	"tool_injection": {
		name:        "Tool Injection",
		group:       groupToolGovernance,
		description: "Inject operator-authored tools into the request before the model runs. Name collisions follow the on_conflict policy; this is governance, not an access gate.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "inject_tools",
					Label:       "Inject Tools",
					Type:        FieldTypeArray,
					Description: "Operator-authored tools appended to the request. Name collisions are resolved by the on_conflict policy.",
					Required:    true,
					Item: &Field{
						Key:   "inject",
						Label: "Inject",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "type",
								Label:       "Type",
								Type:        FieldTypeEnum,
								Description: "Tool kind. Only function tools are supported.",
								Enum:        enumOptions("function"),
								Default:     "function",
							},
							{
								Key:         "function",
								Label:       "Function",
								Type:        FieldTypeObject,
								Description: "Function tool definition to inject.",
								Fields: []Field{
									{
										Key:         "name",
										Label:       "Name",
										Type:        FieldTypeString,
										Description: "Injected tool name.",
										Required:    true,
									},
									{
										Key:         "description",
										Label:       "Description",
										Type:        FieldTypeString,
										Description: "Injected tool description.",
									},
									{
										Key:         "parameters",
										Label:       "Parameters",
										Type:        FieldTypeObject,
										Description: "Injected tool parameter schema. Free-form JSON; edited as a raw object.",
									},
								},
							},
						},
					},
				},
				{
					Key:         "on_conflict",
					Label:       "On Conflict",
					Type:        FieldTypeEnum,
					Description: "Resolution when an injected tool name collides with a surviving or already-injected tool.",
					Enum:        enumOptions("gateway_wins", "client_wins", "reject"),
					Default:     "gateway_wins",
				},
				{
					Key:         "scope",
					Label:       "Scope",
					Type:        FieldTypeEnum,
					Description: "Informational; effective scope derives from the policy's gateway-wide placement (global or MCP-wide).",
					Enum:        enumOptions("consumer", "global"),
				},
			},
		},
	},
	"trustguard": {
		name:        "TrustGuard",
		group:       groupGuardrails,
		description: "Inspect request or response content with TrustGuard, block flagged material, and apply data-masking. With failure_mode open (default), if TrustGuard is unavailable, slow or rejects the credentials, the request goes through uninspected and the event records failed_open; with closed it is blocked in enforce and only recorded in observe. Content it cannot inspect is blocked in enforce and only recorded in observe. Streamed responses are always inspected block by block when the direction includes the response.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "direction",
					Label:       "Direction",
					Type:        FieldTypeEnum,
					Description: "Which legs to inspect: the request, the response, or both.",
					Enum:        enumOptions("request", "response", "request_response"),
					// Matches the plugin's own defaultDirection. The two used to
					// disagree — the catalog prefilled "request" — so a guardrail
					// policy created through the console inspected the request leg
					// only, leaving every response-side detector off with nothing
					// saying so.
					Default: "request_response",
				},
				{
					Key:         "collector_id",
					Label:       "Collector ID",
					Type:        FieldTypeString,
					Description: "TrustGuard collector UUID bound to this gateway policy.",
					Required:    true,
				},
				{
					Key:         "failure_mode",
					Label:       "Failure mode",
					Type:        FieldTypeEnum,
					Description: "What happens when TrustGuard cannot evaluate a request: open lets it through, closed blocks it (enforce) or records it (observe).",
					Enum:        enumOptions("open", "closed"),
					Default:     "open",
				},
			},
		},
	},
	"trustguard_v2": {
		name:        "TrustGuard v2",
		group:       groupGuardrails,
		description: "Inspect request or response content with TrustGuard v2 (asset-based controls and exceptions), block flagged material, and apply data-masking. With failure_mode open (default), if TrustGuard is unavailable, slow or rejects the credentials, the request goes through uninspected and the event records failed_open; with closed it is blocked in enforce and only recorded in observe. Content it cannot inspect is blocked in enforce and only recorded in observe. Streamed responses are always inspected block by block when the direction includes the response.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "direction",
					Label:       "Direction",
					Type:        FieldTypeEnum,
					Description: "Which legs to inspect: the request, the response, or both.",
					Enum:        enumOptions("request", "response", "request_response"),
					// Matches the plugin's own defaultDirection. The two used to
					// disagree — the catalog prefilled "request" — so a guardrail
					// policy created through the console inspected the request leg
					// only, leaving every response-side detector off with nothing
					// saying so.
					Default: "request_response",
				},
				{
					Key:         "collector_id",
					Label:       "Integration ID",
					Type:        FieldTypeString,
					Description: "Optional TrustGuard v2 integration UUID. Left empty, TrustGuard resolves the integration from the gateway.",
				},
				{
					Key:         "failure_mode",
					Label:       "Failure mode",
					Type:        FieldTypeEnum,
					Description: "What happens when TrustGuard cannot evaluate a request: open lets it through, closed blocks it (enforce) or records it (observe).",
					Enum:        enumOptions("open", "closed"),
					Default:     "open",
				},
			},
		},
	},
	"openai_moderation": {
		name:        "OpenAI Moderation",
		group:       groupGuardrails,
		description: "Screen request or response text with the OpenAI Moderations API and block content that crosses category thresholds. Long content is split and every part is screened. If OpenAI is unavailable, slow, rejects the credentials or is rate limited by other traffic, the request goes through and the event records failed_open. Content it cannot screen is blocked in enforce and only recorded in observe. Text-only.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "api_key",
					Label:       "API Key",
					Type:        FieldTypeString,
					Description: "OpenAI credential sent as a Bearer token to the Moderations API.",
					Required:    true,
				},
				{
					Key:   "model",
					Label: "Model",
					Type:  FieldTypeString,
					Description: "Moderations model: omni-moderation-latest or omni-moderation-2024-09-26. " +
						"OpenAI has retired text-moderation-latest and text-moderation-stable. An unrecognised " +
						"model already stored keeps loading (logged as a warning), but a new write must use a " +
						"recognised one.",
					Default: "omni-moderation-latest",
				},
				{
					Key:         "stages",
					Label:       "Stages",
					Type:        FieldTypeArray,
					Description: "Legs to inspect.",
					Item: &Field{
						Key:   "stage",
						Label: "Stage",
						Type:  FieldTypeEnum,
						Enum:  enumOptions("pre_request", "pre_response"),
					},
				},
				{
					Key:   "categories",
					Label: "Categories",
					Type:  FieldTypeArray,
					Description: "Allow-list of categories to evaluate. Empty evaluates all categories returned " +
						"by OpenAI. Valid keys: harassment, harassment/threatening, hate, hate/threatening, " +
						"illicit, illicit/violent, self-harm, self-harm/intent, self-harm/instructions, " +
						"sexual, sexual/minors, violence, violence/graphic. An unknown key is rejected on a " +
						"new write; an already-stored one keeps working.",
					Item: &Field{
						Key:   "category",
						Label: "Category",
						Type:  FieldTypeString,
					},
				},
				{
					Key:   "thresholds",
					Label: "Thresholds",
					Type:  FieldTypeMap,
					Description: "Per-category score threshold (0..1). A score at or above the threshold blocks. " +
						"Valid keys: harassment, harassment/threatening, hate, hate/threatening, illicit, " +
						"illicit/violent, self-harm, self-harm/intent, self-harm/instructions, sexual, " +
						"sexual/minors, violence, violence/graphic. An unknown key is rejected on a new write, " +
						"but an already-stored one keeps working unchanged.",
					Value: &Field{
						Key:   "threshold",
						Label: "Threshold",
						Type:  FieldTypeNumber,
					},
				},
				{
					Key:         "block_on_flagged",
					Label:       "Block On Flagged",
					Type:        FieldTypeBoolean,
					Description: "Block any category OpenAI marks flagged, even without a configured threshold. When neither this nor thresholds is set, it defaults to true so the policy acts on the flagged verdict.",
					Default:     false,
				},
				{
					Key:   "action",
					Label: "Action",
					Type:  FieldTypeObject,
					Fields: []Field{
						{
							Key:         "message",
							Label:       "Message",
							Type:        FieldTypeString,
							Description: `Optional; returned to the caller when the guardrail blocks. Defaults to "This content violates our usage policy." when empty.`,
						},
					},
				},
			},
		},
	},
	"azure_content_safety": {
		name:        "Azure Content Safety",
		group:       groupGuardrails,
		description: "Screen request text with Azure AI Content Safety and block categories whose severity meets the configured threshold. Long conversations are split and every part is screened. If Azure is unavailable, slow, misconfigured or rate limited by other traffic, the request goes through and the event records failed_open. Content it cannot screen is blocked in enforce and only recorded in observe.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "api_key",
					Label:       "API Key",
					Type:        FieldTypeString,
					Description: "Azure Content Safety subscription key sent as the Ocp-Apim-Subscription-Key header.",
					Required:    true,
				},
				{
					Key:         "endpoint",
					Label:       "Endpoint",
					Type:        FieldTypeString,
					Description: "Absolute Analyze Text endpoint URL for the Azure Content Safety resource, including its api-version query parameter.",
					Required:    true,
				},
				{
					Key:         "output_type",
					Label:       "Output Type",
					Type:        FieldTypeEnum,
					Description: "Severity scale returned by Azure: four levels (0/2/4/6) or eight levels (0-7).",
					Enum:        enumOptions("FourSeverityLevels", "EightSeverityLevels"),
					Default:     "FourSeverityLevels",
				},
				{
					Key:         "categories",
					Label:       "Categories",
					Type:        FieldTypeArray,
					Description: "Harm categories sent to Azure for analysis. Defaults to all four when empty.",
					Item: &Field{
						Key:   "category",
						Label: "Category",
						Type:  FieldTypeEnum,
						Enum:  enumOptions("Hate", "Violence", "SelfHarm", "Sexual"),
					},
				},
				{
					Key:         "category_severity",
					Label:       "Category Severity",
					Type:        FieldTypeMap,
					Description: "Per-category severity thresholds. A category breaches when its returned severity meets or exceeds its threshold. Only categories listed here are enforced.",
					Required:    true,
					KeyOptions:  []string{"Hate", "Violence", "SelfHarm", "Sexual"},
					Value:       &Field{Key: "severity", Label: "Severity", Type: FieldTypeInteger},
				},
				{
					Key:         "message",
					Label:       "Block Message",
					Type:        FieldTypeString,
					Description: `Optional; returned to the caller when the guardrail blocks. Defaults to "This content violates our usage policy." when empty.`,
				},
			},
		},
	},
	"alinia": {
		name:        "Alinia",
		group:       groupGuardrails,
		description: "Screen the user message (request stage) or the assistant answer with the user question as context (response stage) with Alinia's moderation API, using a detection configuration saved in Alinia. A flagged verdict is blocked in enforce and only recorded in observe. The request stage screens only the newest user message, not the system prompt, earlier turns or tool results. Set a separate response detection configuration to apply different criteria to the answer. Long answers are split and every part is screened, and streamed responses are inspected block by block. With failure_mode open (default), if Alinia is unavailable, slow, rate limited or rejects the key or configuration, the request goes through and the event records failed_open; with closed it is blocked in enforce and only recorded in observe. Content Alinia refuses for its size is blocked in enforce and only recorded in observe.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "api_key",
					Label:       "API Key",
					Type:        FieldTypeString,
					Description: "Alinia API key, sent as a Bearer token. Changing the endpoint requires re-entering it.",
					Required:    true,
				},
				{
					Key:         "endpoint",
					Label:       "Endpoint",
					Type:        FieldTypeString,
					Description: "Alinia moderation endpoint (https). Defaults to https://eu.api.alinia.ai/v1/chat/moderations when empty.",
					Default:     "https://eu.api.alinia.ai/v1/chat/moderations",
				},
				{
					Key:         "detection_config_id",
					Label:       "Detection Configuration ID",
					Type:        FieldTypeString,
					Description: "UUID of the detection configuration saved in Alinia that defines which guardrails run and their thresholds. Used on every stage the policy runs on, unless a response detection configuration is set.",
					Required:    true,
				},
				{
					Key:         "response_detection_config_id",
					Label:       "Response Detection Configuration ID",
					Type:        FieldTypeString,
					Description: "Optional; UUID of the detection configuration saved in Alinia used on the response stage instead of the one above, to apply different criteria to the answer.",
				},
				{
					Key:         "failure_mode",
					Label:       "Failure mode",
					Type:        FieldTypeEnum,
					Description: "What happens when Alinia cannot evaluate a request: open lets it through, closed blocks it (enforce) or records it (observe).",
					Enum:        enumOptions("open", "closed"),
					Default:     "open",
				},
				{
					Key:         "message",
					Label:       "Block Message",
					Type:        FieldTypeString,
					Description: `Optional; returned to the caller when the guardrail blocks, alongside the policy name and the flagged categories. Defaults to "This content violates our usage policy." when empty.`,
				},
			},
		},
	},
	"bedrock_guardrail": {
		name:        "AWS Bedrock Guardrail",
		group:       groupGuardrails,
		description: "Apply an AWS Bedrock guardrail to prompts and/or responses, blocking flagged content or anonymizing PII in place. Long content is split and every part is screened. If AWS is unavailable, slow, rejects the credentials or is rate limited by other traffic, the request goes through and the event records failed_open. Content it cannot inspect is blocked in enforce and only recorded in observe. Streamed responses are always inspected block by block.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "guardrail_id",
					Label:       "Guardrail ID",
					Type:        FieldTypeString,
					Description: "AWS Bedrock guardrail identifier: the lowercase alphanumeric ID, or the full guardrail ARN (arn:aws:bedrock:<region>:<account>:guardrail/<id>).",
					Required:    true,
				},
				{
					Key:         "version",
					Label:       "Version",
					Type:        FieldTypeString,
					Description: "Guardrail version: DRAFT, or a version number from 1 to 99999999. Defaults to DRAFT.",
					Default:     "DRAFT",
				},
				{
					Key:         "pii_action",
					Label:       "PII Action",
					Type:        FieldTypeEnum,
					Description: "How TrustGate reacts when the sensitive-information policy fires: block the call or anonymize the matched spans in place.",
					Enum:        enumOptions("block", "anonymize"),
					Default:     "block",
				},
				{
					Key:         "message",
					Label:       "Block Message",
					Type:        FieldTypeString,
					Description: `Optional; returned to the caller when the guardrail blocks, alongside the matched policy and name. Defaults to "This content violates our usage policy." when empty.`,
				},
				{
					Key:      "credentials",
					Label:    "AWS Credentials",
					Type:     FieldTypeObject,
					Required: true,
					Fields: []Field{
						{
							Key:         "aws_region",
							Label:       "AWS Region",
							Type:        FieldTypeString,
							Description: "AWS region hosting the guardrail.",
							Default:     "us-east-1",
						},
						{
							Key:         "use_role",
							Label:       "Use IAM Role",
							Type:        FieldTypeBoolean,
							Description: "Assume an IAM role via STS. On EKS, omit access keys and use the pod IRSA identity as the base.",
							Default:     false,
						},
						{
							Key:         "role_arn",
							Label:       "Role ARN",
							Type:        FieldTypeString,
							Description: "Required when Use IAM Role is enabled.",
						},
						{
							Key:         "session_name",
							Label:       "Session Name",
							Type:        FieldTypeString,
							Description: "STS assume-role session name: 2 to 64 characters from letters, digits and + = , . @ _ -.",
							Default:     "BedrockClientSession",
						},
						{
							Key:         "access_key_id",
							Label:       "Access Key ID",
							Type:        FieldTypeString,
							Description: "Optional when Use IAM Role is enabled (IRSA / default chain). Required for static-key auth.",
						},
						{
							Key:         "secret_access_key",
							Label:       "Secret Access Key",
							Type:        FieldTypeString,
							Description: "Optional when Use IAM Role is enabled (IRSA / default chain). Required for static-key auth.",
						},
						{
							Key:         "session_token",
							Label:       "Session Token",
							Type:        FieldTypeString,
							Description: "Optional temporary-credential session token.",
						},
					},
				},
			},
		},
	},
	"google_model_armor": {
		name:        "Google Model Armor",
		group:       groupGuardrails,
		description: "Run a Google Cloud Model Armor template against prompts and/or responses. A single sanitize call returns orthogonal findings (sensitive data, responsible AI, prompt injection/jailbreak, malicious URIs, CSAM); block_on picks which ones reject the call. If Model Armor is unavailable or rejects the credentials, failure_mode decides: open (default) lets the request through and records failed_open, closed blocks it in enforce and records it in observe. If it does not answer within the time limit, timeout_failure_mode decides the same way, and follows failure_mode when left empty. Under closed, every filter in block_on must be enabled in the template, or every request is blocked. Content it cannot inspect is blocked in enforce and only recorded in observe. Streamed responses are always inspected block by block, each block within a fixed 2-second limit.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "project",
					Label:       "Project",
					Type:        FieldTypeString,
					Description: "GCP project ID that owns the Model Armor template.",
					Required:    true,
				},
				{
					Key:         "location",
					Label:       "Location",
					Type:        FieldTypeString,
					Description: "Model Armor is regional; this names the template's region (e.g. us-central1) and picks the regional API host.",
					Required:    true,
				},
				{
					Key:         "template",
					Label:       "Template ID",
					Type:        FieldTypeString,
					Description: "Model Armor template identifier to evaluate against.",
					Required:    true,
				},
				{
					Key:         "block_on",
					Label:       "Block On",
					Type:        FieldTypeArray,
					Description: "Filters that reject the call when they return MATCH_FOUND. Defaults to all five when left empty. A filter listed here that the template does not enable gives no verdict: with failure_mode closed, every request is then blocked.",
					Item: &Field{
						Key:   "filter",
						Label: "Filter",
						Type:  FieldTypeEnum,
						Enum:  enumOptions("sdp", "rai", "pi_and_jailbreak", "malicious_uris", "csam"),
					},
				},
				{
					Key:         "sdp_action",
					Label:       "SDP Action",
					Type:        FieldTypeEnum,
					Description: "How TrustGate reacts when the sensitive-data-protection filter fires: block the call, or reinject the de-identified text Model Armor itself returned. Only applies when sdp is in Block On.",
					Enum:        enumOptions("block", "anonymize"),
					Default:     "block",
				},
				{
					Key:         "message",
					Label:       "Block Message",
					Type:        FieldTypeString,
					Description: `Optional; returned to the caller when the guardrail blocks, alongside the filter that fired. Defaults to "This content violates our usage policy." when empty.`,
				},
				{
					Key:         "failure_mode",
					Label:       "Failure mode",
					Type:        FieldTypeEnum,
					Description: "What happens when Model Armor cannot evaluate a request (unreachable, credentials refused, a filter that gave no verdict): open lets it through, closed blocks it (enforce) or records it (observe). With closed, a wrong service account key, or a block_on filter the template does not enable, blocks every request. A timeout follows timeout_failure_mode.",
					Enum:        enumOptions("open", "closed"),
					Default:     "open",
				},
				{
					Key:         "timeout_failure_mode",
					Label:       "When it's too slow",
					Type:        FieldTypeEnum,
					Description: "What happens when Model Armor does not answer within the time limit: open lets the request through, closed blocks it (enforce) or records it (observe). Empty follows failure_mode. A streamed block that takes longer than 2 seconds follows it too.",
					Enum:        enumOptions("open", "closed"),
				},
				{
					Key:         "timeout_seconds",
					Label:       "Time limit in seconds",
					Type:        FieldTypeInteger,
					Description: "How long one call to Model Armor may take, sign-in included, from 1 to 60. Empty uses the gateway default (15 seconds unless the gateway sets MODEL_ARMOR_TIMEOUT). It applies to non-streamed requests and responses; a streamed block keeps its 2-second limit.",
				},
			},
		},
	},
	"regex_replace": {
		name:        "Regex Replace",
		group:       groupGuardrails,
		description: "Rewrite the request prompt or LLM response with ordered RE2 regex rules that chain, each seeing the previous output. Whether a response streams is decided by the client request; a streamed response is always rewritten block by block when the rule targets the response, and this cannot be turned off.",
		schema: SettingsSchema{
			Fields: []Field{
				{
					Key:         "target",
					Label:       "Target",
					Type:        FieldTypeEnum,
					Description: "Which leg to rewrite. A single instance rewrites the request prompt or the LLM response, not both.",
					Required:    true,
					Enum:        enumOptions("request", "response"),
				},
				{
					Key:         "rules",
					Label:       "Rules",
					Type:        FieldTypeArray,
					Description: "Ordered replacement rules. Each rule's output feeds the next.",
					Required:    true,
					Item: &Field{
						Key:   "rule",
						Label: "Rule",
						Type:  FieldTypeObject,
						Fields: []Field{
							{
								Key:         "pattern",
								Label:       "Pattern",
								Type:        FieldTypeString,
								Description: "RE2 regular expression. Backreferences and lookaround are not supported.",
								Required:    true,
							},
							{
								Key:         "replacement",
								Label:       "Replacement",
								Type:        FieldTypeString,
								Description: "Replacement text. Use $1 or ${name} to reference capture groups. Empty removes the match.",
							},
							{
								Key:         "case_insensitive",
								Label:       "Case Insensitive",
								Type:        FieldTypeBoolean,
								Description: "Match without regard to letter case ((?i)).",
								Default:     false,
							},
							{
								Key:         "multiline",
								Label:       "Multiline",
								Type:        FieldTypeBoolean,
								Description: "^ and $ match at line boundaries ((?m)).",
								Default:     false,
							},
						},
					},
				},
			},
		},
	},
}
