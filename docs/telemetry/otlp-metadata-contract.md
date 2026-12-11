# OTLP metadata export contract

**Schema:** `events.Event` (`trustgate.schema_version`)

TrustGate emits one OTLP **log record** per completed gateway request. This contract describes
the **metadata** data class: input is `evt.MetadataView()`, so request/response **bodies are not
exported**. Raw bodies are written to PostgreSQL `trustgate_data` via the `postgres` exporter,
and — when an `otlp` exporter is declared under `exporters.raw[]` — also emitted on OTLP as
`trustgate.request.body` / `trustgate.response.body`. See the raw stream section below.

## Invariants

| Rule | Detail |
|------|--------|
| Event name | `trustgate.<version>.<verb>` (`resource.version.verb`): resource `trustgate`, version = event schema version, verb = data class. One trace emits `trustgate.<version>.metadata` and `trustgate.<version>.raw`. Downstream routing keys on it. |
| Log body | Always empty |
| Bodies (metadata class) | Not emitted (no `trustgate.request.body` / `trustgate.response.body`) |
| Bodies (raw class) | Emitted as `trustgate.request.body` / `trustgate.response.body` when an `otlp` exporter is declared under `exporters.raw[]` |
| Policy chain | `policy_chain[]` on the Event is JSON-encoded in `trustgate.policy_chain` (evidence never included) |
| Policy scope | `mcp.policy_scope` on the Event (MCP `tools/call` resolved against an upstream only) records how the consumer's scoped policies applied: `evaluated` counts them, `matched[]` lists the ids that entered the plan and `skipped[]` the ones left out with a `reason` (`destination`, `principal`, `except`). Unscoped policies never appear; `policy_chain[]` keeps listing only the plugins that ran. Absent on discovery, prompts, resources, meta-tools and on consumers without scoped plans. Not flattened to an OTLP attribute |
| `is_flagged` | Emitted as `trustgate.is_flagged` (bool). True when a plugin blocked, reported or throttled, failed, or answered 4xx/5xx. A `rate_limited` decision (a plan quota refusal) is not a flag, so count those through `policy_chain[]` |
| Retention | `trustgate.retention.expires_at` on **both** classes, or on neither. Absent means the gateway has no stamped plan retention — the sink applies its own fallback |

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

## `trustgate.*` attributes

| Attribute | Source |
|-----------|--------|
| `trustgate.schema_version` | `schema_version` |
| `trustgate.kind` | `kind` (`llm`, `mcp` or `a2a`) |
| `trustgate.trace_id` | `trace_id` |
| `trustgate.gateway_id` | `gateway_id` |
| `trustgate.gateway.mcp_host` | `gateway_mcp_host`: the host the gateway's MCP plane is published on, `<gateway slug>.<MCP_BASE_DOMAIN>`, lowercase, with no scheme or port. It names the gateway that served the request (the `X-AG-Gateway-Slug` header wins over the Host), never the host the client sent. Emitted on LLM and MCP requests; omitted when the gateway is not resolved or `MCP_BASE_DOMAIN` is unset. Not to be confused with `trustgate.mcp.host`, the upstream server's host |
| `trustgate.tenant_id` | `tenant_id` |
| `trustgate.consumer.id` | `consumer.id` |
| `trustgate.consumer.name` | `consumer.name` |
| `trustgate.auth.id` | `auth_id`: the id of the auth that authenticated an LLM proxy request (`/<slug>/v1/*` and `/store/v1/*`, where it is the personal key). Omitted when no auth id was resolved; MCP records do not carry it |
| `trustgate.auth.kind` | `auth_kind`: what kind of api key `trustgate.auth.id` is. `personal` for a key a user owns (`/store/v1/*`: their personal key or a group key), `application` for any other api key. MCP records carry it too, with the same values (`personal` for a personal or group key on the MCP Store, `application` for an application key), although they do not carry `trustgate.auth.id`. Omitted for a credential that is not an api key (OAuth2/OIDC, mTLS, the playground), and on LLM records wherever `trustgate.auth.id` is |
| `trustgate.auth.group_id` | `auth_group_id`: the id of the directory group a group key is held for, which the request's spend is attributed to. Set on LLM and MCP records alike. Omitted for the owner's personal key, for application keys and for every other credential, so "no attribute" is the personal (no group) bucket of `personal` traffic |
| `trustgate.principal.subject` | `principal_subject` (inbound identity: OIDC `sub`, the API key name for an application key, or the key owner for a personal key) |
| `trustgate.principal.method` | `principal_method`: how the caller authenticated (`api_key`, `personal_key`, `external_jwt`, `oauth`, `introspection`, `mtls`, `playground` for a playground token). Omitted when the request was not authenticated |
| `trustgate.principal.email` | `principal_email` (display identity: inbound JWT `email` / `upn` / email-shaped `preferred_username`, or the unique vault `account_ref` when that is an email) |
| `trustgate.end_user` | The one value that stands for the end user: `end_user.id`, else `end_user.email`, else `end_user.name`. Emitted only when the request declared an end user (headers a client application forwards, or the OpenAI `user` field) and one of the three is non-empty. It is asserted by whoever holds the credential, not verified by the gateway: it attributes a request and never decides anything about it |
| `trustgate.end_user.id` | `end_user.id` (omitted when empty or when no end user was declared) |
| `trustgate.end_user.email` | `end_user.email` (same conditions) |
| `trustgate.end_user.name` | `end_user.name` (same conditions) |
| `trustgate.end_user.role` | `end_user.role` (same conditions) |
| `trustgate.end_user.source` | `end_user.source`: the convention the values came from, `trustgate`, `open_webui`, `openai_user` or `neuraltrust` (the `X-NeuralTrust-End-User` header). Same conditions |
| `trustgate.session_id` | `session_id`: the conversation id resolved by the session middleware (see [Sessions](../reference.md#sessions)). Omitted when the request belongs to no conversation, i.e. a non-Responses request whose id the gateway generated; count sessions on distinct non-empty values |
| `trustgate.turn_id` | `turn_id` |
| `trustgate.ip` | `ip` |
| `trustgate.requested_model` | `request.requested_model` |
| `trustgate.model_label` | `request.model_label` |
| `trustgate.model_display_name` | `request.model_display_name`: the display name the serving registry's `model_labels` give the model, looked up by the model sent upstream, then the model the client requested, then the served model (e.g. a readable name for a Bedrock application inference profile ARN). Omitted when no label matches; show the model id then |
| `trustgate.status.outcome` | `status.outcome` |
| `trustgate.status.reason` | `status.reason` (when set) |
| `trustgate.status.is_timeout` | `status.is_timeout` (omitted when false) |
| `trustgate.usage.total_tokens` | `usage.total_tokens` |
| `trustgate.usage.cached_input_tokens` | `usage.cached_input_tokens` (when > 0) |
| `trustgate.usage.cache_write_input_tokens` | `usage.cache_write_input_tokens` (when > 0; input tokens written to the provider's prompt cache) |
| `trustgate.usage.cache_write_1h_input_tokens` | `usage.cache_write_1h_input_tokens` (when > 0; the cache-write tokens kept for the one-hour cache lifetime) |
| `trustgate.usage.tool_use_input_tokens` | `usage.tool_use_input_tokens` (when > 0; input tokens the provider counts for tool use) |
| `trustgate.usage.reasoning_output_tokens` | `usage.reasoning_output_tokens` (when > 0) |
| `trustgate.cost.total_usd` | `cost.total_usd` (when cost present; registry pricing + catalog) |
| `trustgate.cost.prompt_usd` | `cost.prompt_usd` (when cost present) |
| `trustgate.cost.completion_usd` | `cost.completion_usd` (when cost present) |
| `trustgate.cost.currency` | `cost.currency` (when cost present) |
| `trustgate.cost.savings_usd` | `cost.savings_usd` (when smart routing's tier table chose the route) |
| `trustgate.latency.total_ms` | `latency.total_ms` |
| `trustgate.latency.provider_ms` | `latency.provider_ms` (omitted when the request made no provider attempt; `0` is a real attempt under 1ms) |
| `trustgate.latency.policies_ms` | `latency.policies_ms` |
| `trustgate.latency.routing_ms` | `latency.routing_ms`: time spent selecting a route, summed over every route selection of the request, including those taken again to fail over between attempts. Always emitted; `0` when no route selection was timed |
| `trustgate.latency.gateway_ms` | `latency.gateway_ms` |
| `trustgate.is_flagged` | `is_flagged` (bool) |
| `trustgate.security` | `security[]` as JSON string, an array of strings (when non-empty) |
| `trustgate.policy_chain` | `policy_chain[]` as JSON string (when non-empty) |
| `trustgate.attempts` | `attempts[]` as JSON string (when non-empty) |
| `trustgate.attempts.count` | `len(attempts)` (when non-empty) |
| `trustgate.mcp.method` | `mcp.method` (JSON-RPC method, e.g. `tools/call`) |
| `trustgate.mcp.operation` | `mcp.operation` (`tool`, `discovery`, `prompt`, `resource`, `initialize`) |
| `trustgate.mcp.server_name` | `mcp.server_name` (federated MCP registry name the call was routed to) |
| `trustgate.mcp.registry_id` | `mcp.registry_id`. During the Store stand-in window — the registry a first install just created is not in the snapshot yet — this is the installation id, not the persisted registry id. `trustgate.mcp.catalog_code` still names the server, so the row joins to the real registry once the snapshot arrives |
| `trustgate.mcp.host` | `mcp.host`: the upstream MCP server's host (not the gateway's; see `trustgate.gateway.mcp_host`) |
| `trustgate.mcp.catalog_code` | `mcp.catalog_code` |
| `trustgate.mcp.transport` | `mcp.transport` |
| `trustgate.mcp.tool` | `mcp.tool` (exposed tool name as the client called it) |
| `trustgate.mcp.meta_tool` | `mcp.meta_tool` (bool; `true` when the gateway answered the call with its own tool, such as `trustgate_search`, rather than a registered server's. Omitted otherwise, including a `trustgate_call` that ran a server's tool) |
| `trustgate.mcp.upstream_tool` | `mcp.upstream_tool` (upstream tool name when it differs) |
| `trustgate.mcp.prompt` | `mcp.prompt` |
| `trustgate.mcp.resource_uri` | `mcp.resource_uri` |
| `trustgate.mcp.targets` | `mcp.targets` |
| `trustgate.mcp.upstream_status` | `mcp.upstream_status` |
| `trustgate.mcp.upstream_latency_ms` | `mcp.upstream_latency_ms` |
| `trustgate.mcp.rpc_error_code` | `mcp.rpc_error_code` (an upstream server's error under one of the gateway's own codes, -32001, -32003, -32004 or -32005, is relayed and recorded as -32000; the code it sent travels in the error's `data.upstream_code`. A failure of the upstream server itself (unreachable, installed but not serving, or its OAuth client rejected by the provider) is recorded as -32603, the code the caller receives. 0 on a failed call means an error the gateway did not classify, its own catch-all) |
| `trustgate.mcp.account_ref` | `mcp.account_ref` (connected upstream account for this call, typically the OAuth email stored in the vault) |
| `trustgate.mcp.decision` | `mcp.decision` (call-level outcome; only `failed_open` today, when a plugin stage failed on a non-block error and the call proceeded uninspected. Omitted when nothing at that level failed — a per-plugin decision still lives in `policy_chain[]`) |
| `trustgate.mcp.tool_risk` | `mcp.tool_risk` (tools/call only: the called tool's risk from the MCP annotations its server declares — `read_only` when `readOnlyHint` is true, else `destructive` unless `destructiveHint` is false (the protocol default), else `additive`. Omitted when the tool declares none of the four hints: unannotated tools are never guessed. Advisory, the server's own claim) |
| `trustgate.mcp.tool_open_world` | `mcp.tool_open_world` (bool; the tool's `openWorldHint`, `true` by default once any hint is declared. Omitted with `tool_risk`) |
| `trustgate.mcp.program_calls` | `len(mcp.calls)` (int; a Code Mode `trustgate_execute` request only: the tool calls its program made. Omitted on every other request) |
| `trustgate.mcp.program_bytes_read` | `mcp.program_bytes_read` (int; a Code Mode program's request only: the bytes its calls handed the program, each call's result as the program saw it or its error's message and data. Omitted on every other request) |
| `trustgate.mcp.program_bytes_returned` | `mcp.program_bytes_returned` (int; a Code Mode program's request only: the bytes of the text the client got back, the program's result and logs, or why it failed. Set on every program that ran, with or without calls, when it is greater than zero) |
| `trustgate.mcp.program_tools` | the distinct `mcp.calls[].tool`, in the order the program first called them (string array, at most 50). The full list, one entry per call with `server_name`, `registry_id`, `catalog_code`, `upstream_status`, `rpc_error_code`, `latency_ms`, `tool_risk`, `decision` and `error` (the error's name only), is `mcp.calls[]` on the Event; not flattened further |
| `trustgate.a2a.method` | `a2a.method` (A2A JSON-RPC method as the caller sent it, e.g. `message/send` or `SendMessage`). The `trustgate.a2a.*` attributes appear only on `kind = a2a` records |
| `trustgate.a2a.registry_id` | `a2a.registry_id` (the A2A registry the call went to) |
| `trustgate.a2a.agent_name` | `a2a.agent_name` (the registry's name) |
| `trustgate.a2a.provider` | `a2a.provider` (where the agent is hosted: `generic`, `bedrock_agentcore`, `azure_foundry` or `vertex_agent_engine`) |
| `trustgate.a2a.protocol_version` | `a2a.protocol_version` (`0.3` or `1.0`, the version the registry is pinned to) |
| `trustgate.a2a.task_id` | `a2a.task_id` (the task the call named or the agent answered with; omitted when none) |
| `trustgate.a2a.context_id` | `a2a.context_id` (likewise for the context) |
| `trustgate.a2a.task_state` | `a2a.task_state` (the last task state the agent reported, as the version writes it; omitted when unknown) |
| `trustgate.a2a.upstream_status` | `a2a.upstream_status` (int; the agent's HTTP status; omitted when the call never reached the agent) |
| `trustgate.a2a.outcome` | `a2a.outcome`: `ok`, `blocked` (a policy or a rate limit), `refused` (method, parameters or identity refused before the agent), `not_found` (a task or context the caller does not own), `upstream_error` (the agent answered an error, an invalid or oversize answer, or the gateway could not complete the call) or `upstream_timeout` (no answer in time, or a stream left silent). A stream the gateway closed at its maximum duration is `ok` with reason `stream_max_duration` |
| `trustgate.a2a.reason` | `a2a.reason`: the `error.data.reason` of a gateway error (`policy_blocked`, `mask_unsupported`, `identity_required`, `identity_exchange_failed`, `signing_key_unavailable`, `ownership_unavailable`, `ownership_conflict`, `invalid_upstream_response`, `response_too_large`, …), `rate_limited`, or what the caller never sees: `not_owner` and `not_registered` behind a `TaskNotFound`, and `ownership_write_failed` on a delivered answer whose owner could not be recorded |
| `trustgate.a2a.blocked_by` | `a2a.blocked_by` (the plugin that blocked; omitted otherwise) |
| `trustgate.a2a.identity_mode` | `a2a.identity_mode` (`none`, `static`, `client_credentials`, `delegation`, `obo`, `token_exchange`, or for auth mode `cloud` the credential: `aws_sigv4`, `azure_entra`, `gcp_oauth`; the token itself is never recorded) |
| `trustgate.a2a.identity_subject_kind` | `a2a.identity_subject_kind` (`user` or `app`) |
| `trustgate.a2a.rpc_error_code` | `a2a.rpc_error_code` (int; the JSON-RPC error code the caller received, the gateway's or the agent's; omitted on success) |
| `trustgate.retention.expires_at` | `retention.expires_at` (epoch millis, int64; only when the gateway carries a stamped plan retention) |
| `trustgate.retention.plan` | `retention.plan` (the plan label the window came from; omitted when empty) |

### Latency semantics

The latency attributes split the request wall clock into attributes that can be acted on
separately (four stages plus the total):

| Attribute | Meaning |
|-----------|---------|
| `total_ms` | Wall clock from the moment the gateway accepted the request until the response was written. |
| `provider_ms` | Time spent in the upstream provider, summed across attempts (retries and fallbacks included), **net of any time a streaming policy held bytes back during drain** — see below. Omitted when the request made no provider attempt. A missing value reads as zero in the reconciliation below; `0` means a real attempt finished in under a millisecond. |
| `policies_ms` | Time spent in the policy chain across **every** stage: `pre_request`, `pre_response` and `post_response`. |
| `routing_ms` | Route selection, summed over every selection of the request, including those taken again to fail over between attempts. |
| `gateway_ms` | The gateway's own overhead: adapter translation, serialization and whatever else is left of the wall clock once the other stages are removed. |

`post_response` policies run after the client already received its response, so the client
never waited for them. `gateway_ms` therefore discounts that asynchronous share:

```
gateway_ms  = max(0, total_ms - provider_ms - routing_ms - blocking_policies_ms)
total_ms    = provider_ms + routing_ms + blocking_policies_ms + gateway_ms
```

The second line holds whenever `gateway_ms` was not clamped to zero.

where `blocking_policies_ms` is the `pre_request` + `pre_response` share of `policies_ms`.
Discounting the async part is what makes the attribute usable: it is routinely larger than
the gateway's own overhead, so counting it drives the remainder negative and flattens
`gateway_ms` to zero on most requests.

#### The streamed response leg is blocking

A policy that inspects a streamed response block by block runs **during stream drain**,
after the `pre_response` stage has already returned. It holds bytes the client is waiting
for, so it is client-visible latency, and the split above has no third bucket for it: it
is neither a stage that ran before the response nor an asynchronous pass that ran after.

It is resolved into `blocking_policies_ms`, not into a bucket of its own. The policy-chain
entry for a streamed leg carries `stage: pre_response`, which the fold already counts as
blocking, and the entry's `latency_ms` is set explicitly to the time **that policy** spent
deciding while bytes were held — **not** to the span's wall clock. The distinction
matters: a stream span opens on the first block and ends when the stream does, so its
default wall clock would be the whole drain, provider generation included, and
`policies_ms` on a streamed request would come out at roughly the whole request.

**The overlap is resolved out of `provider_ms`, so the reconciliation holds on a streamed
leg too.** The block loop runs *during* drain, so the hold elapses inside the provider
span and the raw attempt sum contains it. Left there it would be counted twice — once as
provider time and once in `blocking_policies_ms` — the remainder would go negative and
`gateway_ms` would clamp to zero on every streamed request with per-block inspection
enabled. `provider_ms` is therefore reported net of the streamed share:

```
provider_ms = max(0, sum(attempt latencies) - streamed_policies_ms)
```

where `streamed_policies_ms` is the part of `policies_ms` contributed by policies that
inspected the response block by block.

Be clear about what this is: **a convention, not a measurement.** The provider keeps
generating while the guard decides, so the two really do overlap, and no split of that
overlap is the "true" one. Attributing it to the policy is the useful choice, because the
policy is what made the bytes late and it is the only one of the two an operator can
switch off. The consequence is that on a streamed request `provider_ms` is **lower** than
the upstream call's wall clock by exactly the guard's hold. To chart raw upstream time on
a streamed leg, add back the `pre_response` entries of `trustgate.policy_chain`.

Four consequences for anyone charting this:

- `provider_ms` is not the upstream span's wall clock on a streamed request. Comparing it
  against a provider-side latency metric will show the guard's hold as a gap.
- `policies_ms` on a streamed request grows when per-block inspection is enabled. That is
  a real change in what the client waited for, not an accounting artefact.
- The per-entry `latency_ms` of a streamed leg is **not** `ended_at - started_at`. Do not
  reconstruct it from span timestamps: a stream span opens on the first block and ends
  when the stream does, so its wall clock is the whole drain. Each streaming policy sets
  its own figure explicitly when the stream closes.
- Each streaming policy is charged its own share, so the sum over a chain of N streaming
  policies is one hold, not N. The figure a policy reports is what that policy cost, never
  what the chain around it cost — and so the deduction from `provider_ms` is one hold too.

The deduction applies to the LLM proxy path only. An MCP `tools/call` has no stream drain
for a policy to run inside, so its `provider_ms` is the upstream sum unchanged.

The per-stage split is deliberately **not** duplicated into its own attribute — it is
derivable from `trustgate.policy_chain`, where each entry already carries `stage` and
`latency_ms`. To chart the full policy cost use `policies_ms`; to chart what the client
actually waited for, sum `latency_ms` over the `post_response` entries of
`trustgate.policy_chain` and subtract that sum from `policies_ms`. A SQL consumer that keeps
the record in a downstream events table does this with its own JSON functions over the
stored `policy_chain` and `latency` values.

### Policy chain extras

The values a policy records in `extras`, `failure_reason`, `failure_class`, `degraded_reason`, `fallback_reason` and `skip_reason` (streamed response inspection, external guardrail failures, native Amazon Bedrock Runtime calls, counter-store failures, policies that had nothing to evaluate and TrustGuard failures) are in [Policy chain extras](policy-chain-extras.md).

### Savings semantics

`trustgate.cost.savings_usd` is what smart routing avoided spending on this
request: the request's own token counts repriced at the **highest configured
tier**, minus what the request actually cost. It rides inside the cost group
rather than a group of its own, so a single column carries it.

```
savings_usd = (prompt_tokens * top_tier_input_rate + completion_tokens * top_tier_output_rate) - cost.total_usd

# prompt_tokens is the whole prompt, cache reads and writes included. The two
# legs are asymmetric by design: the served leg prices its cached share at the
# cache rates, the baseline leg does not. See below.
```

The baseline total is not emitted separately — it is `cost.total_usd + cost.savings_usd`.

"Highest tier" is the tier with the greatest `min_score` — the one a maximal
complexity score selects. It orders by threshold, not by price: a misconfigured
ladder that puts an expensive model at a low threshold yields a **negative**
`savings_usd`, which is left unclamped so the misconfiguration stays visible.

The attribute is emitted only when the tier table itself chose the route. Smart
routing silently falls back to round-robin whenever the scorer is unconfigured,
the score is unavailable, or the mapped tier has no available candidate — those
requests emit nothing rather
than crediting a decision smart routing never made. A baseline whose model has no
resolvable price likewise emits nothing, because a zero would be
indistinguishable from "the top tier was already served". A request that *was*
served by the top tier emits `savings_usd` exactly `0`. Absent and zero are
therefore different answers, which is why the field is nullable.

Both legs are priced through the same resolution ladder — registry overrides,
then catalog rates × `1 - discount` — with the baseline using its own registry's
overlay, which is not necessarily the served registry's. Plugin-level custom
pricing is deliberately not consulted for either leg, so the event's cost and
savings always describe registry and catalog rates.

The figure is a **modelled counterfactual, not a measurement**. It reprices the
served model's tokens, but a premium model tokenizes differently and stops at a
different completion length.

The two legs price cached tokens differently, and this is the assumption that
moves the number most. The served leg bills its cached share at the cache read
and write rates; the baseline leg prices the entire prompt at the plain input
rate. A route that was never taken has no warm cache to read from, so charging
the counterfactual a cache discount would credit it a saving it could not have
earned. The figure is therefore biased **upward** by an assumption that is
defensible but not neutral. The size of that bias is exactly the cached share
repriced from the plain input rate down to the baseline's cache read rate, so it
depends on the token mix: on a prompt-dominated request that is mostly a cache
hit it is worth roughly an order of magnitude, and on an output-dominated request
it is marginal. Reasoning-output tokens remain priced at the plain output rate
on both legs. Treat the whole figure as an estimate, and label it as one wherever
it is shown. Cost-cap model downgrades are
a separate mechanism and are not covered by this attribute.

The sink-1 example carries no `trustgate.cost.savings_usd`: its record is a
request that named `gpt-4o` explicitly, and naming a model bypasses the load
balancer entirely, so smart routing never runs for it.

## Raw stream

The raw data class carries the request/response bodies plus join keys. It is routed to any
exporter declared under `exporters.raw[]`:

| Sink | Content |
|------|---------|
| PostgreSQL `trustgate_data` | One row of 17 columns: the bodies, the join keys and a few metadata columns (below) |
| OTLP (`otlp` under `raw`) | `trustgate.request.body` / `trustgate.response.body` / `trustgate.request.preview` + join keys (below) |
| Join keys | `trace_id`, `gateway_id`, `tenant_id`, `occurred_on`, plus `client_trace_id` and `mcp_session_id` |

The raw OTLP record emits `trustgate.schema_version`, `trustgate.trace_id`,
`trustgate.gateway_id`, `trustgate.tenant_id`, `trustgate.request.body`,
`trustgate.request.preview`, `trustgate.response.body`, `trustgate.client_trace_id`,
`trustgate.mcp_session_id`, and the retention pair: no other metadata attributes, no policy
chain. Each attribute is omitted when its value is empty, and `occurred_on` is the record's
timestamp. Two of them exist only on the raw class (the metadata view strips them):

| Attribute | Content |
|-----------|---------|
| `trustgate.client_trace_id` | The trace-id field of the client's W3C `traceparent`, when the client sent one |
| `trustgate.mcp_session_id` | The `Mcp-Session-Id` of an MCP request |

The PostgreSQL exporter inserts these 17 columns, in this order: `trace_id`, `gateway_id`,
`tenant_id`, `occurred_on`, `schema_version`, `request_body`, `response_body`,
`client_trace_id`, `mcp_session_id`, `gateway_mcp_host`, `url_path`, `consumer_id`,
`consumer_name`, `principal_method`, `key_kind`, `http_status`, `mcp_meta_tool`. The
`schema_version` column carries the storage schema version (`metrics.SchemaVersion`, currently
5), which is not the event schema version (`events.SchemaVersion`, currently 3) that names the
OTLP event and fills `trustgate.schema_version`. The last eight columns are request metadata
kept beside the bodies so a reader can filter raw rows without joining.

`trustgate.request.preview` is what the Activity list shows in its Request column: for
LLM traffic the last user turn, for an MCP `tools/call` the tool and its first string
argument (`search_issues(login bug)`, credential-named arguments skipped). A prompt or
argument that holds JSON gets the same credential redaction as the body
(`{"api_key":"[REDACTED]"}`) before it is cut. Whitespace is collapsed and it is cut at
200 characters with a trailing `…`. It is body content, so it
travels on the raw record only and is absent whenever the body is. Raw bodies land in their own table, which needs its own expiry to key a
TTL on, so retention is deliberately not treated as metadata-only.

### Retention

`retention.expires_at` is `occurred_on + retention_days` of the plan stamped on the
gateway (`entitlements.retention_days`, set by the control plane). It is derived from
`occurred_on` rather than from wall-clock time at export, so a record's expiry can never
disagree with its own timestamp.

Two properties downstream storage can rely on:

- **Absent, never zero.** A gateway with no stamp emits no retention attribute at all. A
  `0` would read as "expired at the epoch", so the attribute is dropped instead and the
  sink's fallback decides.
- **`0` means unlimited**, the same sentinel `quota_per_month` and `max_instances` use.
  It is resolved to a concrete window (`UnlimitedRetentionWindow`, 10 years) before the
  expiry is computed, because a TTL needs a real date to compare against. That resolution
  happens in the gateway, not in the sink, so every exporter agrees on it — and it is
  bounded rather than far-future because a TTL column stored as unsigned 32-bit seconds tops
  out in 2106.

## Severity

| `status.code` | OTLP severity |
|---------------|---------------|
| &lt; 400 | Info |
| 4xx | Warn |
| 5xx | Error |

## Examples

Per-sink example records: [`examples/`](./examples/). These are schema-accurate
representative records, not a live capture:

- [`sink-1-metadata-otlp.json`](./examples/sink-1-metadata-otlp.json) — OpenAI chat completion flagged by a TrustGuard policy
- [`sink-2-raw-otlp.json`](./examples/sink-2-raw-otlp.json) — raw body class
- [`sink-3-mcp-metadata-otlp.json`](./examples/sink-3-mcp-metadata-otlp.json) — MCP `tools/call` with request identity, server, and tool

## Out of scope

- Ingestion of the OTLP records into a downstream store (collector / data plane)

## Traffic labels event

Gateways with `traffic_labeling.enabled` emit one extra record per labeled chat
request of a consumer that holds label sets, after the request itself, through
the gateway's `otlp` exporters (default and per gateway, metadata class only).
It is correlated with the request's `trustgate.<version>.metadata` and
`trustgate.<version>.raw` records by trace id. The record has one result per
label set the request was evaluated against; a set none of whose labels
applies still has its result, with `label` `""`, so unlabeled traffic can be
counted per set.

| Rule | Detail |
|---|---|
| Event name | `trustgate.<version>.traffic_labels`. Downstream routing keys on it |
| Prompt | **Never emitted**, nor anything derived from it: not the text, its hash or its length, nor the system prompt or the classifier's answer |
| Namespace | Every attribute is under `trustgate.label.*`, except the retention pair |
| Tenant | Sent as `trustgate.label.tenant_id`, **not** `trustgate.tenant_id`: a consumer that treats any record carrying `trustgate.tenant_id` as a request would count the labeling as one more request |
| Exporters | Only `otlp`. Postgres exporters never receive it: they key rows on the trace id |
| Timestamp | When the request was labeled. `trustgate.label.requested_on` is when it arrived |

| Attribute | Content |
|---|---|
| `trustgate.label.schema_version` | Version of this payload (int). `2`: the version that carries `results`. It is not the `<version>` of the event name |
| `trustgate.label.trace_id` | Trace id of the request, to join with its metadata and raw records |
| `trustgate.label.gateway_id` | Gateway id |
| `trustgate.label.consumer_id` | Consumer whose label sets were evaluated |
| `trustgate.label.tenant_id` | Tenant id |
| `trustgate.label.requested_on` | Unix ms when the request arrived (int) |
| `trustgate.label.results` | JSON `[{"label_set_id","label_set_name","label"}]`, one entry per evaluated label set in the consumer's order. `label` is the label name as spelled in the catalog, `""` when none applies |
| `trustgate.label.results.count` | Number of evaluated label sets (int) |
| `trustgate.label.registry_id` | Registry that ran the classification |
| `trustgate.label.model` | Model that ran the classification |
| `trustgate.label.catalog_hash` | Order-independent hash of the evaluated label sets: ids, names, instructions, label names and descriptions |
| `trustgate.label.usage.input_tokens` / `trustgate.label.usage.output_tokens` | Classifier token usage (int). `0` when the provider reports none or the result came from the cache |
| `trustgate.label.latency_ms` | Classifier call latency in ms (int). `0` for a cached result |
| `trustgate.retention.expires_at` / `trustgate.retention.plan` | Same expiry as the request event, counted from when the request arrived |
