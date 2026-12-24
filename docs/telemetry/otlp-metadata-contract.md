# OTLP metadata export contract

**Schema:** `events.Event` (`trustgate.schema_version`)

TrustGate emits one OTLP **log record** per completed gateway request. This contract describes the **metadata** data class (`evt.MetadataView()`): no bodies. Bodies travel on the [raw stream](#raw-stream).

## Invariants

| Rule | Detail |
|------|--------|
| Event name | `trustgate.<version>.<verb>`: `<version>` is the **event** schema version (`events.SchemaVersion`, currently 3), `<verb>` the data class. One trace emits `.metadata` and `.raw`. Downstream routing keys on it |
| Log body | Always empty |
| Bodies | Metadata class: never. Raw class: see [Raw stream](#raw-stream) |
| Policy chain | `policy_chain[]` on the Event is JSON-encoded in `trustgate.policy_chain` (evidence never included). Each entry carries `mode`, the mode the policy ran in (`enforce`, `observe` or `throttle`; omitted when unknown). An `observe` policy records `decision: observe` only when it found something it would have acted on; one that found nothing has no decision, so count Observe matches on the decision and Observe policies on the mode |
| Policy scope | `mcp.policy_scope` on the Event (MCP `tools/call` resolved against an upstream only; not flattened to an OTLP attribute): `evaluated` counts the consumer's scoped policies, `matched[]` the ids that entered the plan, `skipped[]` those left out with a `reason` (`destination`, `principal`, `except`). Unscoped policies never appear; absent on discovery, prompts, resources, meta-tools and consumers without scoped plans |
| `is_flagged` | Emitted as `trustgate.is_flagged` (bool). True when a plugin blocked, reported, throttled or failed, or the response was 4xx/5xx. A `rate_limited` decision (plan quota refusal) is not a flag; count those via `policy_chain[]` |
| Retention | `trustgate.retention.expires_at` on **both** classes, or neither. Absent means no stamped plan retention; the sink applies its own fallback |

## HTTP semconv

| Attribute | Event field |
|-----------|-------------|
| `http.request.method` | `request.method` |
| `http.response.status_code` | `response.status_code` (for MCP, aligned with `trustgate.mcp.upstream_status` / gateway denial outcome) |
| `url.path` | `request.path` |

## GenAI semconv

| Attribute | Event field |
|-----------|-------------|
| `gen_ai.provider.name` | `request.provider` |
| `gen_ai.request.model` | `request.model` |
| `gen_ai.response.finish_reasons` | `response.finish_reason` (when set) |
| `gen_ai.request.stream` | `request.stream` OR `response.streaming` |
| `gen_ai.usage.input_tokens` | `usage.prompt_tokens` (when usage present) |
| `gen_ai.usage.output_tokens` | `usage.completion_tokens` (when usage present) |

### Which attempt the request fields describe

A request can make several provider attempts: retries, failover across a pool,
the consumer's fallback. The request-level LLM fields describe the served
attempt, the one whose answer the client got: `gen_ai.provider.name`,
`gen_ai.request.model`, `gen_ai.response.finish_reasons`, `gen_ai.usage.*`,
`trustgate.turn_id`, `trustgate.model_label`, `trustgate.model_display_name`,
`trustgate.status.outcome`,
`trustgate.usage.*`, `trustgate.cost.*` and the event's `request.registry_id`.
That is the last attempt, except when a later attempt on another member of the
same lowest-latency equivalence group missed or refused its model and the
gateway relayed the earlier attempt's answer; then these fields describe that
earlier attempt, which is not the last entry of `trustgate.attempts`.

`trustgate.status.outcome` has one exception: it is `blocked` when a guardrail
policy cut a streamed response the client was already receiving. The attempt
keeps its own outcome in `trustgate.attempts`, so measure provider success
there.

## `trustgate.*` attributes

| Attribute | Source |
|-----------|--------|
| `trustgate.schema_version` | `schema_version` |
| `trustgate.kind` | `kind` (`llm`, `mcp` or `a2a`) |
| `trustgate.trace_id` | `trace_id` |
| `trustgate.gateway_id` | `gateway_id` |
| `trustgate.gateway.mcp_host` | `gateway_mcp_host`: host the gateway's MCP plane is published on, `<gateway slug>.<MCP_BASE_DOMAIN>`, lowercase, no scheme or port; the gateway that served the request (`X-AG-Gateway-Slug` wins over Host), never the client-sent host. LLM and MCP requests; omitted when the gateway is unresolved or `MCP_BASE_DOMAIN` is unset. Not `trustgate.mcp.host` |
| `trustgate.tenant_id` | `tenant_id` |
| `trustgate.consumer.id` | `consumer.id` |
| `trustgate.consumer.name` | `consumer.name` |
| `trustgate.auth.id` | `auth_id`: id of the auth that authenticated an LLM proxy request (`/<slug>/v1/*` and `/store/v1/*`, where it is the personal key). Omitted when unresolved; MCP records do not carry it |
| `trustgate.auth.kind` | `auth_kind`: kind of api key: `personal` for a key a user owns (`/store/v1/*` and the MCP Store: personal or group key), `application` for any other api key. MCP records carry it too (without `trustgate.auth.id`). Omitted for non-api-key credentials (OAuth2/OIDC, mTLS, the playground), and on LLM records wherever `trustgate.auth.id` is |
| `trustgate.auth.group_id` | `auth_group_id`: id of the directory group a group key is held for; the request's spend is attributed to it. LLM and MCP records. Omitted for the owner's personal key, application keys and other credentials, so "no attribute" is the no-group bucket of `personal` traffic |
| `trustgate.principal.subject` | `principal_subject` (inbound identity: OIDC `sub`, the API key name for an application key, or the key owner for a personal key) |
| `trustgate.principal.method` | `principal_method`: how the caller authenticated (`api_key`, `personal_key`, `external_jwt`, `oauth`, `introspection`, `mtls`, `playground` for a playground token). Omitted when the request was not authenticated |
| `trustgate.principal.email` | `principal_email` (display identity: inbound JWT `email` / `upn` / email-shaped `preferred_username`, or the unique vault `account_ref` when that is an email) |
| `trustgate.end_user` | The one value standing for the end user: `end_user.id`, else `.email`, else `.name`. Only when the request declared an end user (headers a client application forwards, or the OpenAI `user` field) and one is non-empty. Asserted by the credential holder, not verified: it attributes a request and never decides anything |
| `trustgate.end_user.id` | `end_user.id` (omitted when empty or when no end user was declared) |
| `trustgate.end_user.email` | `end_user.email` (same conditions) |
| `trustgate.end_user.name` | `end_user.name` (same conditions) |
| `trustgate.end_user.role` | `end_user.role` (same conditions) |
| `trustgate.end_user.source` | `end_user.source`: the convention the values came from, `trustgate`, `open_webui`, `openai_user` or `neuraltrust` (the `X-NeuralTrust-End-User` header). Same conditions |
| `trustgate.session_id` | `session_id`: conversation id (see [Sessions](../reference.md#sessions)). Omitted when the request belongs to no conversation (a non-Responses request whose id the gateway generated; an MCP request other than a `tools/call`; a `tools/call` whose client names none or that the rate limit refuses) and when `session_config.enabled` is `false`. Normally chosen by the client, not verified: it groups a conversation and never decides anything. Count sessions on distinct non-empty values |
| `trustgate.turn_id` | `turn_id` |
| `trustgate.ip` | `ip` |
| `trustgate.requested_model` | `request.requested_model` |
| `trustgate.model_label` | `request.model_label` |
| `trustgate.request_body_omitted` | `request.body_omitted`: `true` when the request had a body too large to carry (see [Events without a body](#events-without-a-body)); omitted otherwise |
| `trustgate.model_display_name` | `request.model_display_name`: display name from the serving registry's `model_labels`, looked up by the model sent upstream, then the requested model, then the served model (e.g. a readable name for a Bedrock application inference profile ARN). Omitted when no label matches |
| `trustgate.status.outcome` | `status.outcome`: the served attempt's, or `blocked` when a guardrail policy cut the streamed response |
| `trustgate.status.reason` | `status.reason` (when set) |
| `trustgate.status.is_timeout` | `status.is_timeout` (omitted when false) |
| `trustgate.usage.total_tokens` | `usage.total_tokens` |
| `trustgate.usage.cached_input_tokens` | `usage.cached_input_tokens` (when > 0) |
| `trustgate.usage.cache_write_input_tokens` | `usage.cache_write_input_tokens` (when > 0; input tokens written to the provider's prompt cache) |
| `trustgate.usage.cache_write_1h_input_tokens` | `usage.cache_write_1h_input_tokens` (when > 0; the cache-write tokens kept for the one-hour cache lifetime) |
| `trustgate.usage.tool_use_input_tokens` | `usage.tool_use_input_tokens` (when > 0; input tokens the provider counts for tool use) |
| `trustgate.usage.reasoning_output_tokens` | `usage.reasoning_output_tokens` (when > 0) |
| `trustgate.cost.total_usd` | `cost.total_usd` (when cost present; registry pricing + catalog; `0` on a served cache hit, which carries no usage group) |
| `trustgate.cost.prompt_usd` | `cost.prompt_usd` (when cost present) |
| `trustgate.cost.completion_usd` | `cost.completion_usd` (when cost present) |
| `trustgate.cost.currency` | `cost.currency` (when cost present) |
| `trustgate.cost.savings_usd` | `cost.savings_usd`: smart routing's saving (when its tier table chose the route) |
| `trustgate.cost.compression_savings_usd` | `cost.compression_savings_usd`: prompt compression's saving (when the policy ran in enforce on a priced request; `0` when it saved nothing) |
| `trustgate.cost.cache_savings_usd` | `cost.cache_savings_usd`: the cache's saving (the avoided call on a served hit; `0` on an enforced miss) |
| `trustgate.latency.total_ms` | `latency.total_ms` |
| `trustgate.latency.provider_ms` | `latency.provider_ms` (omitted when the request made no provider attempt; `0` is a real attempt under 1ms) |
| `trustgate.latency.policies_ms` | `latency.policies_ms` |
| `trustgate.latency.routing_ms` | `latency.routing_ms`: route selection time, summed over every selection incl. failover re-selections. Always emitted; `0` when none was timed |
| `trustgate.latency.gateway_ms` | `latency.gateway_ms` |
| `trustgate.is_flagged` | `is_flagged` (bool) |
| `trustgate.security` | `security[]` as JSON string, an array of strings (when non-empty) |
| `trustgate.policy_chain` | `policy_chain[]` as JSON string (when non-empty) |
| `trustgate.attempts` | `attempts[]` as JSON string (when non-empty). Only on a lowest-latency pool, each attempt may also carry: `selection` (why its route was chosen: `fastest`, `exploration`, `warmup`, `half_open` (the circuit breaker's probe), `retry`, `last_resort`; an open set); `estimate` with `estimate_metric` (the chosen route's average when the balancer picked it, exploration included, to 0.1: `e2e` and `ttfb` in ms, `tpot` in ms per output token); `served: true` on the one attempt whose upstream answer the client got (none when the gateway answered itself, including a stream blocked at its head); and `sent_model`, the model the attempt sent upstream (empty when it failed before any answer). Attempts of every other algorithm carry none of these fields. An attempt whose route smart routing chose carries the tier instead (see [Smart routing tier](#smart-routing-tier)): `tier`, `tier_count`, `tier_reason`, and when they apply `tier_score`, `tier_requested` and `tier_fallback`. |
| `trustgate.attempts.count` | `len(attempts)` (when non-empty) |
| `trustgate.mcp.method` | `mcp.method` (JSON-RPC method, e.g. `tools/call`) |
| `trustgate.mcp.operation` | `mcp.operation` (`tool`, `discovery`, `prompt`, `resource`, `initialize`) |
| `trustgate.mcp.server_name` | `mcp.server_name` (federated MCP registry name the call was routed to) |
| `trustgate.mcp.registry_id` | `mcp.registry_id`. During the Store stand-in window (a first install's registry not yet in the snapshot) this is the installation id, not the persisted registry id; `trustgate.mcp.catalog_code` still names the server |
| `trustgate.mcp.host` | `mcp.host`: the upstream MCP server's host (not the gateway's; see `trustgate.gateway.mcp_host`) |
| `trustgate.mcp.catalog_code` | `mcp.catalog_code` |
| `trustgate.mcp.transport` | `mcp.transport` |
| `trustgate.mcp.tool` | `mcp.tool` (exposed tool name as the client called it) |
| `trustgate.mcp.meta_tool` | `mcp.meta_tool` (bool; `true` when the gateway answered with its own tool, such as `trustgate_search`, not a registered server's. Omitted otherwise, including a `trustgate_call` that ran a server's tool) |
| `trustgate.mcp.upstream_tool` | `mcp.upstream_tool` (upstream tool name when it differs) |
| `trustgate.mcp.prompt` | `mcp.prompt` |
| `trustgate.mcp.resource_uri` | `mcp.resource_uri` |
| `trustgate.mcp.targets` | `mcp.targets` |
| `trustgate.mcp.upstream_status` | `mcp.upstream_status` |
| `trustgate.mcp.upstream_latency_ms` | `mcp.upstream_latency_ms` |
| `trustgate.mcp.rpc_error_code` | `mcp.rpc_error_code` (an upstream error using one of the gateway's own codes -32001, -32003, -32004 or -32005 is relayed and recorded as -32000, the sent code travelling in `data.upstream_code`; an upstream failure itself (unreachable, installed but not serving, OAuth client rejected by the provider) is -32603, the code the caller receives; 0 on a failed call is an unclassified gateway error) |
| `trustgate.mcp.account_ref` | `mcp.account_ref` (connected upstream account, typically the vaulted OAuth email) |
| `trustgate.mcp.decision` | `mcp.decision` (call-level outcome; only `failed_open` today: a plugin stage failed on a non-block error and the call proceeded uninspected. Omitted otherwise; per-plugin decisions live in `policy_chain[]`) |
| `trustgate.mcp.tool_risk` | `mcp.tool_risk` (tools/call only: risk from the server-declared MCP annotations: `read_only` when `readOnlyHint` is true, else `destructive` unless `destructiveHint` is false (protocol default), else `additive`. Omitted when the tool declares none of the four hints (never guessed). Advisory: the server's own claim) |
| `trustgate.mcp.tool_open_world` | `mcp.tool_open_world` (bool; `openWorldHint`, `true` by default once any hint is declared. Omitted with `tool_risk`) |
| `trustgate.mcp.program_calls` | `len(mcp.calls)` (int; Code Mode `trustgate_execute` only: tool calls the program made) |
| `trustgate.mcp.program_bytes_read` | `mcp.program_bytes_read` (int; Code Mode only: bytes its calls handed the program, each result as seen or the error's message and data) |
| `trustgate.mcp.program_bytes_returned` | `mcp.program_bytes_returned` (int; Code Mode only: bytes of text the client got back, the result and logs or why it failed. Set on every program that ran when greater than zero) |
| `trustgate.mcp.program_tools` | distinct `mcp.calls[].tool` in first-call order (string array, max 50). The per-call list (`server_name`, `registry_id`, `catalog_code`, `upstream_status`, `rpc_error_code`, `latency_ms`, `tool_risk`, `decision`, `error` name only) is `mcp.calls[]` on the Event, not flattened |
| `trustgate.a2a.method` | `a2a.method` (A2A JSON-RPC method as sent, e.g. `message/send` or `SendMessage`). `trustgate.a2a.*` appear only on `kind = a2a` records |
| `trustgate.a2a.registry_id` | `a2a.registry_id` (the A2A registry the call went to) |
| `trustgate.a2a.agent_name` | `a2a.agent_name` (the registry's name) |
| `trustgate.a2a.provider` | `a2a.provider` (where the agent is hosted: `generic`, `bedrock_agentcore`, `azure_foundry` or `vertex_agent_engine`) |
| `trustgate.a2a.protocol_version` | `a2a.protocol_version` (`0.3` or `1.0`, the version the registry is pinned to) |
| `trustgate.a2a.task_id` | `a2a.task_id` (the task the call named or the agent answered with; omitted when none) |
| `trustgate.a2a.context_id` | `a2a.context_id` (likewise for the context) |
| `trustgate.a2a.task_state` | `a2a.task_state` (the last task state the agent reported, as the version writes it; omitted when unknown) |
| `trustgate.a2a.upstream_status` | `a2a.upstream_status` (int; the agent's HTTP status; omitted when the call never reached the agent) |
| `trustgate.a2a.outcome` | `a2a.outcome`: `ok`, `blocked` (policy or rate limit), `refused` (method, parameters or identity refused before the agent), `not_found` (task or context the caller does not own), `upstream_error` (agent error, invalid or oversize answer, or the gateway could not complete the call), `upstream_timeout` (no answer in time, or a silent stream). A stream closed at its maximum duration is `ok` with reason `stream_max_duration` |
| `trustgate.a2a.reason` | `a2a.reason`: the `error.data.reason` of a gateway error (`policy_blocked`, `mask_unsupported`, `identity_required`, `identity_exchange_failed`, `signing_key_unavailable`, `ownership_unavailable`, `ownership_conflict`, `invalid_upstream_response`, `response_too_large`, …), `rate_limited`, or caller-invisible `not_owner` / `not_registered` (behind a `TaskNotFound`) and `ownership_write_failed` (delivered answer whose owner could not be recorded) |
| `trustgate.a2a.blocked_by` | `a2a.blocked_by` (the plugin that blocked; omitted otherwise) |
| `trustgate.a2a.identity_mode` | `a2a.identity_mode` (`none`, `static`, `client_credentials`, `delegation`, `obo`, `token_exchange`, or for auth mode `cloud` the credential: `aws_sigv4`, `azure_entra`, `gcp_oauth`; the token itself is never recorded) |
| `trustgate.a2a.identity_subject_kind` | `a2a.identity_subject_kind` (`user` or `app`) |
| `trustgate.a2a.rpc_error_code` | `a2a.rpc_error_code` (int; the JSON-RPC error code the caller received, the gateway's or the agent's; omitted on success) |
| `trustgate.retention.expires_at` | `retention.expires_at` (epoch millis, int64; only when the gateway carries a stamped plan retention) |
| `trustgate.retention.plan` | `retention.plan` (the plan label the window came from; omitted when empty) |

### Latency semantics

The latency attributes split the request wall clock into separately actionable parts:

| Attribute | Meaning |
|-----------|---------|
| `total_ms` | Wall clock from gateway accept until the response was written. |
| `provider_ms` | Upstream provider time, summed across attempts (retries and fallbacks included), **net of time a streaming policy held bytes back during drain** (below). Omitted when no provider attempt was made; a missing value reads as zero below, `0` means a real attempt under a millisecond. |
| `policies_ms` | Policy chain time across **every** stage: `pre_request`, `pre_response`, `post_response`. |
| `routing_ms` | Route selection, summed over every selection, including re-selections to fail over between attempts. |
| `gateway_ms` | Gateway overhead: adapter translation, serialization and whatever remains of the wall clock. |

`post_response` policies run after the client has its response, so `gateway_ms` discounts that asynchronous share:

```
gateway_ms  = max(0, total_ms - provider_ms - routing_ms - blocking_policies_ms)
total_ms    = provider_ms + routing_ms + blocking_policies_ms + gateway_ms   # unless gateway_ms was clamped to 0
```

`blocking_policies_ms` is the `pre_request` + `pre_response` share of `policies_ms`.

#### The streamed response leg is blocking

A policy that inspects a streamed response block by block runs **during stream drain** and holds bytes the client waits for, so it is client-visible latency. It is folded into `blocking_policies_ms`: its policy-chain entry carries `stage: pre_response` and a `latency_ms` set explicitly to the time **that policy** spent deciding while bytes were held (not the span's wall clock; see [Policy chain extras](policy-chain-extras.md#added_latency_ms-vs-guard_latency_ms_total)). The hold elapses inside the provider span, so it is deducted from `provider_ms` to avoid double counting:

```
provider_ms = max(0, sum(attempt latencies) - streamed_policies_ms)
```

`streamed_policies_ms` is the part of `policies_ms` from per-block policies. This is **a convention, not a measurement** (the provider keeps generating while the guard decides); it is attributed to the policy because that is what made the bytes late and what an operator can switch off. Consequences:

- On a streamed request `provider_ms` is **lower** than the upstream wall clock by exactly the guard's hold (add back the `pre_response` entries of `trustgate.policy_chain` for raw upstream time), so it shows as a gap against a provider-side latency metric.
- `policies_ms` grows when per-block inspection is enabled: a real change in what the client waited for.
- N streaming policies each carry their own share; they sum to one hold, and so does the `provider_ms` deduction.

The deduction applies to the LLM proxy path only; an MCP `tools/call` has no stream drain, so its `provider_ms` is the upstream sum.

The per-stage split has no attribute; derive it from `trustgate.policy_chain` (`stage`, `latency_ms`). To chart what the client waited for, subtract the `post_response` entries' `latency_ms` from `policies_ms`.

### Policy chain extras

The values a policy records in `extras`, `failure_reason`, `failure_class`, `degraded_reason`, `fallback_reason` and `skip_reason` are in [Policy chain extras](policy-chain-extras.md).

### Savings semantics

Three attributes say what TrustGate saved on a request, one per source:
`trustgate.cost.savings_usd` (smart routing), `trustgate.cost.compression_savings_usd`
(prompt compression) and `trustgate.cost.cache_savings_usd` (the cache). They ride
inside the cost group, are nullable, and **absent and zero are different answers**:
absent means the source made no decision on the request, `0` means it decided and
saved nothing. Count "in use" on the presence of the attribute, never on its value.
What the request would have cost without TrustGate is
`cost.total_usd + savings_usd + compression_savings_usd + cache_savings_usd`, reading
an absent saving as zero.

The sources never claim the same dollar twice. Routing chooses the model first, and
compression saves tokens at that model's price. Routing's figure is computed on the
tokens the provider billed, which compression already reduced, so the tokens
compression removed are priced at the served model's rate and the difference to the
top tier's rate on those tokens is claimed by neither source: the sum is an
underestimate. On a served cache hit there is no upstream call, so neither routing
nor compression report anything and the whole avoided call belongs to the cache.

All three figures are **modelled estimates, not measurements**. Label them as such
wherever they are shown.

| Request | `savings_usd` | `compression_savings_usd` | `cache_savings_usd` |
|---|---|---|---|
| Source not configured on the request | absent | absent | absent |
| Policy in observe mode | n/a | absent | absent |
| Unpriced request (no cost group) | absent | absent | absent |
| Tier table chose the top tier | `0` | — | — |
| Compression enforced and rewrote the prompt | — | computed | — |
| Compression enforced and saved nothing (`no_change`, `skipped_*`, content did not shrink) | — | `0` | — |
| Cache enforced, request reached the provider (miss, skip, bypass) | — | — | `0` |
| Cache served the response | absent | absent | computed |
| Cache served the response, but its usage could not be read or priced | absent | absent | absent (no cost group) |

#### Smart routing

`trustgate.cost.savings_usd` is what smart routing avoided spending on this request: the request's token counts repriced at the **highest configured tier**, minus the actual cost. The baseline total is not emitted separately (it is `cost.total_usd + cost.savings_usd`).

```
savings_usd = (prompt_tokens * top_tier_input_rate + completion_tokens * top_tier_output_rate) - cost.total_usd
```

- `prompt_tokens` is the whole prompt, cache reads and writes included. The served leg prices its cached share at cache rates; the baseline leg prices the whole prompt at the plain input rate (a route never taken has no warm cache), so the figure is biased **upward** (roughly an order of magnitude on a mostly-cache-hit, prompt-dominated request, marginal on an output-dominated one). Reasoning-output tokens use the plain output rate on both legs.
- "Highest tier" is the tier with the greatest `min_score`, ordered by threshold, not price. A ladder with an expensive model at a low threshold yields a **negative** `savings_usd`, left unclamped so the misconfiguration stays visible.
- Emitted only when the tier table itself chose the route. Smart routing falls back to the strongest available tier when it cannot decide one (the scorer is unconfigured, the score or the conversation store is unavailable; the attempt says so with `tier_reason: fallback`), and a choice with a single tier left available is forced, not chosen; those requests emit nothing. A baseline model with no resolvable price also emits nothing. A request served by the top tier emits exactly `0`; absent and zero differ. A request naming a model explicitly bypasses the load balancer, so smart routing never runs.
- Both legs use the same price resolution (registry overrides, then catalog rates x `1 - discount`, the baseline using its own registry's overlay); plugin-level custom pricing is not consulted.
- It is a **modelled counterfactual** (a premium model tokenizes and stops differently): label it an estimate. Cost-cap model downgrades are not covered.

#### Smart routing tier

Every attempt whose route smart routing chose says which tier it came from and why, in `trustgate.attempts`. The served attempt's entry (see [Which attempt the request fields describe](#which-attempt-the-request-fields-describe)) is the request's tier. An attempt smart routing did not choose (another algorithm, a pinned model, a request with no route left) carries none of these fields; records written before they existed lack them, so read them as optional.

| Field | Content |
|---|---|
| `tier` | Position of the route's tier in the tier table ordered by `min_score`, from `1` for the lowest. With three tiers, `1` is the lowest-cost tier and `3` the most capable |
| `tier_count` | Number of tiers in the table (2 or 3) |
| `tier_reason` | `score`: the request's difficulty score maps to this tier (a request outside a conversation, or the turn that starts a conversation or restarts one gone cold). `session`: the conversation's committed tier, kept while it stays warm; the turn was not scored, or was scored and did not raise it. `escalation`: one tier above the conversation's commitment, because a new user turn scored higher and the policy allows one upgrade. `fallback`: no tier could be decided, so the strongest available tier at or above the conversation's commitment served |
| `tier_score` | The difficulty score in `[0, 1]`, to three decimals, when this choice computed one (`score`, and `session` or `escalation` on a scored turn). `0` is a score; absent means none was computed |
| `tier_requested` | The tier the decision asked for when none of its routes was available (a failed attempt excluded it, or its registry is missing) and a higher tier served. Absent when the decided tier served |
| `tier_fallback` | With `fallback`: `scorer_unavailable` (no scorer configured), `score_unavailable` (the scorer failed or answered outside `[0, 1]`), `input_unavailable` (no latest user input to score), `state_unavailable` (the conversation store could not be read or written), `invalid_scope` (the conversation key could not be built), `request_unavailable` |

A failover re-selection is a new choice and records its own tier and reason, so a request can show a `score` attempt followed by a `session` attempt one tier up with `tier_requested`. A retry on the same route keeps the attempt's tier. `trustgate.cost.savings_usd` is emitted only when the served choice was not `fallback` and more than one tier had an available route.

#### Compression

`trustgate.cost.compression_savings_usd` prices the input tokens prompt compression
removed. The provider reports the compressed prompt, so the plugin measures the prompt
text on the canonical request before and after its transforms (system prompt, every
message's content, every tool call's arguments and the tool definitions; never the
encoded JSON body, whose framing and escaping are not tokens) and records them as
`content_chars_in` / `content_chars_out` on its policy-chain entry. Characters are
Unicode code points, and a run of whitespace counts as one, since it tokenizes as
roughly one token: without that, padding the plugin strips would read as a saving many
times the billed prompt. When several compression policies run on one request, the
saving spans the content before the first enforced rewrite and after the last.

```
saved_input_tokens      = round(prompt_tokens * (content_chars_in - content_chars_out) / content_chars_out)
compression_savings_usd = saved_input_tokens * served_input_rate
```

`prompt_tokens` is what the provider billed. The rate is the served model's plain
input rate, through the same ladder as `cost` (registry overrides, then catalog ×
`1 - discount`; plugin custom pricing is not consulted). Characters stand in for
tokens at the same ratio, so the figure assumes the removed text tokenizes like the
text that stayed, whitespace runs aside. Two biases are not modelled: the removed tokens are priced at the
plain input rate although some of them might have been provider cache reads, and a
rewrite can change a cache prefix. The value is never negative.

#### Cache

`trustgate.cost.cache_savings_usd` on a served hit is what the call the cache avoided
would have cost. Routing chooses the route before the cache runs, so the cache prices
the hit itself: it reads the usage block of the cached body (stored as the client
received it, so the client's format is tried first, then the provider's) and prices it
with the chosen route's provider and registry pricing, through the same ladder as
`cost` (registry overrides, then catalog × `1 - discount`). The model is the one the
cached body names, which is the model that produced the answer, then the resolved and
route default models; the model the client requested is consulted only when the body
names none, since on a hit no upstream validates it. The cache records
that figure on its policy-chain entry as `avoided_usd`. The event carries a cost group
with `total_usd`, `prompt_usd` and `completion_usd` at `0` (the hit cost nothing
upstream) plus the saving, and no usage group, since no tokens were consumed. A cached
body without usage (a stream, a body that does not decode) or a model with no price
yields no cost group, as before. The price is today's rate on today's route, not the
rate the original call paid.

## Raw stream

The raw data class carries the bodies plus join keys (`trace_id`, `gateway_id`, `tenant_id`, `occurred_on`, `client_trace_id`, `mcp_session_id`), routed to any exporter under `exporters.raw[]`:

- **PostgreSQL** `trustgate_data`: one row of 17 columns (below).
- **OTLP** (an `otlp` exporter under `raw`): `trustgate.request.body` / `trustgate.response.body` / `trustgate.request.preview` + join keys.

The raw OTLP record emits only `trustgate.schema_version`, `trustgate.trace_id`, `trustgate.gateway_id`, `trustgate.tenant_id`, `trustgate.request.body`, `trustgate.request.preview`, `trustgate.response.body`, `trustgate.client_trace_id`, `trustgate.mcp_session_id` and the retention pair (no policy chain). Empty attributes are omitted; `occurred_on` is the record's timestamp. Two exist only on raw:

| Attribute | Content |
|-----------|---------|
| `trustgate.client_trace_id` | The trace-id field of the client's W3C `traceparent`, when sent |
| `trustgate.mcp_session_id` | The `Mcp-Session-Id` of an MCP request |

The PostgreSQL exporter inserts these 17 columns, in order: `trace_id`, `gateway_id`, `tenant_id`, `occurred_on`, `schema_version`, `request_body`, `response_body`, `client_trace_id`, `mcp_session_id`, `gateway_mcp_host`, `url_path`, `consumer_id`, `consumer_name`, `principal_method`, `key_kind`, `http_status`, `mcp_meta_tool`. The `schema_version` column is the storage schema version (`metrics.SchemaVersion`, currently 5), not the event schema version (`events.SchemaVersion`, currently 3) that names the OTLP event and fills `trustgate.schema_version`. The last eight columns are request metadata kept so raw rows filter without a join.

`trustgate.request.preview` is what the Activity list shows in its Request column: the last user turn for LLM traffic; for an MCP `tools/call`, the tool and its first string argument (`search_issues(login bug)`, credential-named arguments skipped). JSON in a prompt or argument gets the body's credential redaction (`{"api_key":"[REDACTED]"}`) before the cut; whitespace is collapsed and it is cut at 200 characters with a trailing `…`. It is body content, so it travels on the raw record only and is absent whenever the body is.

### Events without a body

An event still goes out when its request body is over 8 MiB, but without that body (`agentgateway.telemetry.omitted_bodies` counts each), and its metadata record carries `trustgate.request_body_omitted=true`, which tells it apart from a request that had no body. The event's other fields are kept, but the ones read from the left-out body are absent: `trustgate.request.body`, `trustgate.request.preview`, the end user taken from the OpenAI `user` field (header-declared end users are kept), the request's temperature, max tokens and stream flag, and, when no upstream attempt was made, `gen_ai.request.model`. `trustgate.requested_model` is kept, unless it is over 1 KiB. Response bodies are carried as before.

### Retention

`retention.expires_at` is `occurred_on + retention_days` of the plan stamped on the gateway (`entitlements.retention_days`, set by the control plane); derived from `occurred_on`.

- **Absent, never zero.** A gateway with no stamp emits no retention attribute (a `0` would read as expired at the epoch); the sink's fallback decides.
- **`0` means unlimited**, as for `quota_per_month` and `max_instances`. The gateway resolves it to a concrete window (`UnlimitedRetentionWindow`, 10 years, since a 32-bit-seconds TTL column tops out in 2106) before computing the expiry, so every exporter agrees.

## Severity

| `status.code` | OTLP severity |
|---------------|---------------|
| &lt; 400 | Info |
| 4xx | Warn |
| 5xx | Error |

## Examples

Representative records per sink: [`examples/`](./examples/README.md). Out of scope: ingestion into a downstream store (collector / data plane).

## Traffic labels event

Gateways with `traffic_labeling.enabled` emit one extra record per labeled chat request of a consumer holding label sets, after the request, through the gateway's `otlp` exporters (default and per gateway, metadata class only), correlated with the request's records by trace id. One result per evaluated label set; a set with no applicable label still has its result with `label` `""`, so unlabeled traffic can be counted per set.

| Rule | Detail |
|---|---|
| Event name | `trustgate.<version>.traffic_labels`. Downstream routing keys on it |
| Prompt | **Never emitted**, nor anything derived from it (text, hash, length, system prompt, classifier answer) |
| Namespace | Every attribute is under `trustgate.label.*`, except the retention pair |
| Tenant | `trustgate.label.tenant_id`, **not** `trustgate.tenant_id`, so the labeling is not counted as another request |
| Exporters | Only `otlp`. Postgres exporters never receive it |
| Timestamp | When the request was labeled; `trustgate.label.requested_on` is when it arrived |

| Attribute | Content |
|---|---|
| `trustgate.label.schema_version` | Version of this payload (int); `2` carries `results`. Not the `<version>` of the event name |
| `trustgate.label.trace_id` | Trace id of the request, to join with its metadata and raw records |
| `trustgate.label.gateway_id` | Gateway id |
| `trustgate.label.consumer_id` | Consumer whose label sets were evaluated |
| `trustgate.label.tenant_id` | Tenant id |
| `trustgate.label.requested_on` | Unix ms when the request arrived (int) |
| `trustgate.label.results` | JSON `[{"label_set_id","label_set_name","label"}]`, one entry per evaluated label set in the consumer's order. `label` is the catalog spelling, `""` when none applies |
| `trustgate.label.results.count` | Number of evaluated label sets (int) |
| `trustgate.label.registry_id` | Registry that ran the classification |
| `trustgate.label.model` | Model that ran the classification |
| `trustgate.label.catalog_hash` | Order-independent hash of the evaluated label sets: ids, names, instructions, label names and descriptions |
| `trustgate.label.usage.input_tokens` / `trustgate.label.usage.output_tokens` | Classifier token usage (int); `0` when the provider reports none or the result was cached |
| `trustgate.label.latency_ms` | Classifier call latency in ms (int); `0` for a cached result |
| `trustgate.retention.expires_at` / `trustgate.retention.plan` | Same expiry as the request event, counted from when the request arrived |
