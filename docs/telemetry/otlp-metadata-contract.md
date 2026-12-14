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
| Policy scope | `mcp.policy_scope` on the Event (MCP `tools/call` resolved against an upstream only) records how the consumer's scoped policies applied: `evaluated` counts them, `matched[]` lists the ids that entered the plan and `skipped[]` the ones left out with a `reason` (`destination`, `principal`, `except`). Unscoped policies never appear; `policy_chain[]` keeps listing only the plugins that ran. Absent on discovery, prompts, resources, meta-tools and on consumers without scoped plans. Not flattened to an OTLP attribute yet |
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
| `trustgate.auth.id` | `auth_id`: the id of the auth that authenticated an LLM proxy request (`/<slug>/v1/*` and `/store/v1/*`, where it is the personal key). Omitted when no auth id was resolved; MCP records do not carry it yet |
| `trustgate.auth.kind` | `auth_kind`: what kind of api key `trustgate.auth.id` is. `personal` for a key a user owns (`/store/v1/*`: their personal key or a group key), `application` for any other api key. MCP records carry it too, with the same values (`personal` for a personal or group key on the MCP Store, `application` for an application key), although they do not carry `trustgate.auth.id` yet. Omitted for a credential that is not an api key (OAuth2/OIDC, mTLS, the playground), and on LLM records wherever `trustgate.auth.id` is |
| `trustgate.auth.group_id` | `auth_group_id`: the directory group (the console's `DirectoryGroup` id) a group key is held for, which the request's spend is attributed to. Set on LLM and MCP records alike. Omitted for the owner's personal key, for application keys and for every other credential, so "no attribute" is the personal (no group) bucket of `personal` traffic |
| `trustgate.principal.subject` | `principal_subject` (inbound identity: OIDC `sub`, the API key name for an application key, or the key owner for a personal key) |
| `trustgate.principal.method` | `principal_method`: how the caller authenticated (`api_key`, `personal_key`, `external_jwt`, `oauth`, `introspection`, `mtls`, `playground` for a console playground token, and the legacy `jwt` on events written before it was split). Omitted when the request was not authenticated |
| `trustgate.principal.email` | `principal_email` (display identity: inbound JWT `email` / `upn` / email-shaped `preferred_username`, or the unique vault `account_ref` when that is an email) |
| `trustgate.session_id` | `session_id`: the conversation id resolved by the session middleware (see [sessions](../sessions.md)). Omitted when the request belongs to no conversation, i.e. a non-Responses request whose id the gateway generated; count sessions on distinct non-empty values |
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
| `trustgate.latency.gateway_ms` | `latency.gateway_ms` |
| `trustgate.is_flagged` | `is_flagged` (bool) |
| `trustgate.security` | `security[]` string array (when non-empty) |
| `trustgate.policy_chain` | `policy_chain[]` as JSON string (when non-empty) |
| `trustgate.attempts` | `attempts[]` as JSON string (when non-empty). Only on a lowest-latency pool, each attempt may also carry: `selection` (why its route was chosen: `fastest`, `exploration`, `warmup`, `half_open` (the circuit breaker's probe), `retry`, `last_resort`; an open set); `estimate` with `estimate_metric` (the chosen route's average when the balancer picked it, exploration included, to 0.1: `e2e` and `ttfb` in ms, `tpot` in ms per output token); `served: true` on the one attempt whose upstream answer the client got (none when the gateway answered itself, including a stream blocked at its head); and `sent_model`, the model the attempt sent upstream (empty when it failed before any answer). Attempts of every other algorithm carry none of these fields. |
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
| `trustgate.mcp.program_bytes_returned` | `mcp.program_bytes_returned` (int; a Code Mode program's request only: the bytes of the text the client got back, the program's result and logs, or why it failed. Set on every program that ran, with or without calls) |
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

The four latency attributes split the request wall clock into stages that can be acted on
separately:

| Attribute | Meaning |
|-----------|---------|
| `total_ms` | Wall clock from the moment the gateway accepted the request until the response was written. |
| `provider_ms` | Time spent in the upstream provider, summed across attempts (retries and fallbacks included), **net of any time a streaming policy held bytes back during drain** — see below. Omitted when the request made no provider attempt. A missing value reads as zero in the reconciliation below; `0` means a real attempt finished in under a millisecond. |
| `policies_ms` | Time spent in the policy chain across **every** stage: `pre_request`, `pre_response` and `post_response`. |
| `gateway_ms` | The gateway's own overhead: routing, adapter translation, serialization. |

`post_response` policies run after the client already received its response, so the client
never waited for them. `gateway_ms` therefore discounts that asynchronous share:

```
gateway_ms  = max(0, total_ms - provider_ms - blocking_policies_ms)
total_ms    = provider_ms + blocking_policies_ms + gateway_ms
```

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
actually waited for, subtract the `post_response` entries of the policy chain:

```sql
SELECT
  JSONExtractInt(latency, 'policies_ms') AS policies_ms,
  arraySum(arrayMap(
    p -> if(JSONExtractString(p, 'stage') = 'post_response', JSONExtractInt(p, 'latency_ms'), 0),
    JSONExtractArrayRaw(policy_chain)
  )) AS policies_async_ms
FROM trustgate_events
```

### Streamed response inspection

A policy that inspects a streamed response per block emits **one** policy-chain entry for
the whole stream, not one per block. Its `extras` carry a `streaming` object, written once
when the stream ends because span extras are replaced rather than merged — a per-block
write would leave only the last block's account of a response that took several.

Several streaming policies can inspect the same response, and each gets its own entry. The
**Scope** column says whether a key answers for that policy or for the response as a
whole. A per-stream key repeats, byte for byte, on every entry of the same stream: sum a
per-policy key across entries, never a per-stream one.

| Key | Scope | Meaning |
|-----|-------|---------|
| `streaming.enabled` | stream | The leg ran with per-block inspection. Always `true` when the object is present |
| `streaming.stream_id` | stream | Correlates the evaluate calls of this response leg. Derived from the trace id; distinct from `session_id`, which spans the conversation |
| `streaming.evals_total` | stream | Blocks handed to the chain |
| `streaming.chunked_blocks` | policy | Additive, absent when none. Blocks larger than the entry's window that were screened in chunks of it (at most 8 per block, four in flight); a block that would need more is cut in a mode that blocks, as `input_too_large` / `chunk_limit`, and is not counted. `trustguard` is not split: it bounds its own payload and is sent the block whole (a block above 65,536 bytes is `stream_block_too_large`). Only the chunk that reaches the end of the block is final, and the chunks share the block's position in the stream. The chunks are read through the same rules as a buffered evaluation (below) |
| `streaming.guard_calls` | stream | Blocks that came back with a verdict. `evals_total - guard_calls` is the number that failed |
| `streaming.guard_latency_ms_total` | policy | Time this policy spent deciding, summed over the stream's blocks. This is the value the entry's own `latency_ms` carries |
| `streaming.guard_latency_ms_max` | stream | The slowest single block, measured across the chain |
| `streaming.added_latency_ms` | stream | How long held text waited before reaching the client, summed over blocks. **Not** a policy's own cost and **not** gateway overhead — see below |
| `streaming.final_pass` | stream | A block covering the end of the response was inspected. `false` means the tail went uninspected on this leg |
| `streaming.cut_at_eval` | policy | The block at which the stream stopped, on the policy the stop is attributable to. `0` on every policy that did not cut, which is every observe-mode policy |
| `streaming.cut_offset_chars` | policy | Characters the client had **already received** when the cut landed. Not what the provider had produced — this is the exposure the cut did not prevent, and the number `min_chars_between_evals` sets |
| `streaming.degraded_reason` | stream | Why one block was released without the verdict the policy asked for |
| `streaming.fallback_reason` | stream | Why per-block inspection stopped for the rest of the stream |

Every key is emitted even when zero. Once the object is present a zero is an answer — "no
cut", "no degradation" — and dropping it would make an absent key ambiguous with a leg
that never reported.

Since RUN-1745:

- **Only policies that take part in per-block inspection get an entry.** Since RUN-1661
  every policy of a streaming-capable plugin that acts on the response takes part: the
  request decides whether the response streams, and `streaming.enabled` does not opt a
  policy out: a stored `streaming.enabled` (`false` or `true`) is accepted and has no
  effect, and a write that newly sets it to `false` is rejected (422 `validation_failed`).
  The guarantee holds per data-plane version (see RUN-1661 below). A policy that does not act on the
  response is not walked per block, so it writes no streamed entry with no decision. Its
  settings failing to parse cannot fail the blocks of a stream other policies inspect.
- **A cut on a failure is the failing policy's.** When a block's call fails and
  the stream resolves it as `fail_closed`, `cut_at_eval` lands on the policy whose call
  failed, not on a policy that masked the same block. Only a rewriter that asks for it
  (`regex_replace` by default) can cause that cut: since RUN-1813 no guardrail has a
  `fail_closed` option. A mask that could not be applied is still the masking policy's cut.
- **A masked stream says so.** An enforcing policy whose mask reached the client reports
  the same decision as its buffered leg: `transformed` (`trustguard`) or `anonymized`
  (`bedrock_guardrail`, `google_model_armor`); it used to read `allowed`.
  `regex_replace` in observe mode reports `observed`, not `rewritten`.
- **Per-response metrics are recorded once per plugin.** The policy that reports the
  stream is chosen per plugin (the one that cut, else the first in the chain), so
  `trustguard_stream_*` is written whenever a TrustGuard policy inspected the stream, even
  when another plugin cut it or came first.

#### `added_latency_ms` and `guard_latency_ms_total` are different quantities

They are not two views of one number and neither bounds the other. Only
`guard_latency_ms_total` is what the policy chain cost, and it is the one the entry's
`latency_ms` carries; `added_latency_ms` answers a different question and belongs on no
latency ledger.

`added_latency_ms` is charged from the moment the oldest unreleased event arrived to the
moment a flush released it, summed over the blocks that released something. Between those
two moments the gateway is still pulling from the provider, so each term is **block fill
plus the verdict's round trip** — and block fill is the provider generating the rest of
the block. It is therefore a sum of per-block worst cases, not a delay added to the
request: within a block only the first event waits the whole term and the last waits
almost nothing.

Two consequences:

- **Do not add it to `gateway_ms`, and do not treat it as gateway overhead.** Most of it
  is provider time already counted in `provider_ms`; adding it back is the
  double-subtraction the per-entry `latency_ms` exists to prevent.
- **`added_latency_ms` can be `0` against a real hold.** It is charged only where a flush
  released something, so a head-of-stream block that released nothing, a mid-stream cut
  whose last verdict released nothing, and a client that disconnected all report `0` with
  a non-zero round trip behind them. A zero here means "nothing was ever handed over after
  waiting", not "nothing waited".

New tokens. `degraded` is per block and recoverable; `fallback` retires inspection for the
rest of the stream; `skip_reason` says the leg never inspected anything at all:

| Token | Field | Meaning |
|-------|-------|---------|
| `accumulation_cap` | `degraded_reason` | The payload crossed its size cap and the block was inspected against a tail window rather than the whole prefix. It fires by design above each plugin's window (`trustguard` 64 KiB, `alinia` 10,000 bytes, `google_model_armor` 56 KiB (57,344 bytes, which leaves room for the 8 KiB correlation prompt under the provider's 65,536-token limit), `openai_moderation` 32 KiB, `bedrock_guardrail` 8 KiB) |
| `guard_timeout` | `degraded_reason` | A block's verdict did not arrive within the guard timeout and the held text was released uninspected |
| `guard_error` | `degraded_reason` | A block's call failed for another reason (the provider rejected it, a transport error) and the held text was released uninspected. Before RUN-1745 these read `guard_timeout` |
| `tool_input_uninspected` | `degraded_reason` | A native Amazon Bedrock stream released a tool call without its input having been read by the policies as a text of its own: the call outgrew the hold (the configured hold, `BEDROCK_NATIVE_TOOL_HOLD`, 30 seconds by default, or the bytes the guard keeps), the stream ended before it closed, another frame sat inside it, its start had already been released, or its model family's tool calls are not understood. The call is not cut. It stays the reason of the stream when a later `accumulation_cap`, `guard_timeout` or `guard_error` would have replaced it |
| `segmentation_unavailable` | `fallback_reason` | Consecutive failures retired per-block inspection. The buffered `post_response` pass still audits the whole response |
| `client_disconnected` | `fallback_reason` | The client stopped reading. Inspection stops; no further calls are issued |
| `entry_retired` | `fallback_reason` | Published on **one** entry's span: that policy failed on consecutive blocks and stopped being called for the rest of the stream. The other policies keep inspecting every block, so it is the entry's own reason, not the stream's (see [External guardrail failures](#external-guardrail-failures)) |
| `provider_not_streaming` | `skip_reason` | The leg ran with per-block inspection and no block ever closed. Emitted with `skipped: true`, so it is distinguishable from a stream inspected and found clean. The token names the common cause but not the only one: a response that did stream and was wholly opaque — no assistant text, reasoning or tool call to close a block on — reports it too |
| `inspected_as_stream` | `skip_reason` | The `pre_response` leg of a streamed LLM response whose policy inspects it block by block. The leg runs with headers only and hands the response to the stream guard, which writes its own entry. Emitted with `skipped: true`, but it is not a coverage gap: the response is inspected block by block. Only `trustguard` audits it again on `post_response`, and only when the final block was not evaluated in full; the other streaming-capable plugins have no `post_response` stage |
| `streaming_stage_mismatch` | `skip_reason` | The leg does not handle this response mode: a streamed `pre_response` whose policy does not inspect the response per block (and every MCP streamed leg), or a buffered `post_response`. Another leg handles the response |
| `no_inspectable_output` | `skip_reason` | A buffered `pre_response` leg whose upstream answered with a non-2xx status (an error envelope, an error page from a proxy in front of it, a throttle): it carries no completion. Emitted by `bedrock_guardrail`, `google_model_armor`, `openai_moderation` and `trustguard` with `skipped: true`. Not a coverage gap: there was no model output to inspect. These two tokens are the ones the console already labels for every plugin; no route- or status-specific token exists |
| `undecodable_response` | `skip_reason` | A 2xx buffered response whose body no adapter reads as a completion, such as the audio bytes of a speech route. Emitted by `bedrock_guardrail`, `google_model_armor`, `openai_moderation` and `trustguard` with `skipped: true`. A coverage gap only when the body was a completion in a shape no adapter reads; binary media is not |
| `no_inspectable_input` | `skip_reason` | A request with no text for the guardrail to judge: an empty body, or a route that carries no chat (image generation, audio and file routes), whose body is not chat JSON. Emitted by `alinia`, `azure_content_safety`, `bedrock_guardrail`, `google_model_armor`, `openai_moderation` and `trustguard` with `skipped: true`. Not a failure and not counted as one; the route is outside what these plugins inspect. A malformed body on a chat route is still `decode_failed` |
| `empty_response_body` | `skip_reason` | A buffered response leg that arrived with no body, so there was nothing to send to the guard |
| `stream_cut` | `skip_reason` | The `post_response` leg of a stream the stream guard cut mid-way. What was delivered ends on the cut terminator and nothing after the cut reached the client; the guard's own entry already reports `blocked`, so the truncated body is not inspected again. Emitted with `skipped: true`, but it is not a coverage gap. A stream that degrades or whose client disconnects without a cut keeps its `post_response` audit unless its final block was inspected in full (`stream_final_inspected`) |
| `stream_final_inspected` | `skip_reason` | The `post_response` leg of a stream whose final block the stream guard already evaluated in full under the same policy entry: every entry answered and the call carried the whole accumulated text. The drained body is that text, so it is not evaluated again (a second pass only duplicated the output row). Emitted with `skipped: true`, but it is not a coverage gap. A stream whose final block was not evaluated in full (degraded, failed call, accumulation cap) keeps its `post_response` audit |

**A cut is not always a verdict.** When the stream's `on_error` is `fail_closed`, a call that
fails outright stops the stream too, and that stop is reported the way a verdict's is:
`cut_at_eval` names the block and the decision is `blocked`, on every policy that could
have blocked. Nothing in `degraded_reason` marks it — fail_closed does not degrade, it
stops — so the tell is `guard_calls` short of `evals_total` on a leg with a cut. Read
`cut_at_eval` as "the block at which the stream stopped", not "the block whose verdict
stopped it". Since RUN-1813 a failed call cuts the stream in two cases: a rewriter that asks
for it (`regex_replace`, whose stream leg fails closed by default), and a guardrail whose
failure depends on the content of the block (see *External guardrail failures*), which is
recorded `failed_closed` on the policy that authored the cut. A guardrail whose provider is
unavailable still fails open.

#### What can reach the client before a verdict

Per-block inspection holds text; it does not recall it. Each block is held until the
policies' verdicts on it return, and each call carries the prefix produced so far (bounded
as below), so text a verdict refuses is not released — except in the cases listed below.
What a cut cannot do is take back what earlier verdicts already cleared: when it lands, the
client has read `streaming.cut_offset_chars` characters. That number, not any setting, is
the exposure a given response had.

The settings decide how much is held at a time, which is what a verdict can still stop:

- **Head.** Nothing is written until the head has a verdict. The head closes on
  `head_chars` of inspectable text (400 by default), on the terminal event, or on the
  held-bytes ceiling (1 MiB), and an open tool call extends it. A block at the head ends the
  stream as a block after it does, before any of the text is written: an HTTP 200 that
  carries only the events that open the message, then the cut, with `cut_at_eval` 1 and
  `cut_offset_chars` 0. A refusal that is not a verdict on the content (the guard could not
  be consulted, a guardrail that could not inspect the text and found nothing, a mask the
  stream cannot apply, a guard's plan limit) is still an HTTP status with no byte sent.
- **Blocks.** After the head, a block closes on the terminal event; on the first event
  that arrives once `max_hold_ms` has passed since the block opened (800 ms by default;
  500 ms for `openai_moderation` and `regex_replace`); once it carries
  `min_chars_between_evals` (2048 by default; 1024 for `openai_moderation`); or once it
  holds 1 MiB. There is no timer: the gate is checked as events arrive. An open native
  tool call keeps the block open past `max_hold_ms`.
- **Payload.** The prefix a call carries is bounded by each plugin's window, which a
  `max_accumulated_bytes` setting can lower but never raise: `trustguard` 64 KiB,
  `google_model_armor` 56 KiB, `openai_moderation` 32 KiB, `alinia` 10,000 bytes,
  `bedrock_guardrail` 8 KiB, `regex_replace` 256 KiB. The stream runs on the largest window any participant asks for
  and reports `degraded_reason: accumulation_cap` once it is crossed; a policy with a
  smaller window is narrowed to its own on every block without that reason being reported,
  so beside a `trustguard` policy a `bedrock_guardrail` one sees only the most recent 8 KiB.
  A block whose own new text is larger than a policy's window is screened in chunks of that
  window (`streaming.chunked_blocks`); a block that would need more than 8 chunks is cut in a
  mode that blocks. `trustguard` is never split: a block above its 64 KiB window is refused
  as `stream_block_too_large`.

Larger blocks keep more text held while the guard decides, so less of a passage that only
reads as refusable as a whole — a value split across two blocks, an answer whose first part
looks benign — is already out when the verdict lands. The cost is latency the client sees
(`streaming.added_latency_ms`). Smaller blocks (`min_chars_between_evals` down to 256,
`max_hold_ms` down to 50 ms) release text sooner and make more calls per response
(`streaming.evals_total`, `streaming.guard_calls`), which is engine cost, and they leave
more of such a passage delivered before it is refused. A short, fast response gets a head
block and a final block and no verdict in between: everything after the head is held
until the final verdict. The bounds are declared in `pkg/infra/plugins/pluginutil/streaming.go`
and mirrored by `pkg/infra/plugins/trustguard/config.go`.

Text leaves without the verdict a policy asked for in these cases:

- **A guardrail's call fails on a block for its provider's availability** (timeout,
  provider error, throttle). The failure is absorbed: the entry records
  `decision: failed_open` with `failure_reason`, the block is released on the other
  policies' verdicts, and after three consecutive failures that policy is retired for the
  rest of the stream (`fallback_reason: entry_retired` on its entry) while the others keep
  inspecting. A throttle, and an `input` failure, never count toward retiring it. No
  `degraded_reason` is written for it. A head whose call fails this way is released the same
  way. An `input` failure is not absorbed: it cuts the stream in a mode that blocks (see
  above).
- **The guard itself resolves a failure as `fail_open`** — an error the chain hands back
  from a policy that asked for `fail_closed` (`regex_replace`) on a stream whose resolved
  `on_error` is `fail_open` because a guardrail takes part. Then the block is released with
  `degraded_reason` `guard_timeout` or `guard_error`, and three such failures in a row retire
  per-block inspection for the rest of the stream (`fallback_reason:
  segmentation_unavailable`): what follows is released block by block without any call.
  Only `trustguard` policies audit it afterwards, on their buffered `post_response` pass; the
  other streaming-capable plugins have no such pass.
- `accumulation_cap` (`degraded_reason`): from that block on, verdicts cover only the most
  recent `max_accumulated_bytes` of the response, not the whole prefix.
- `tool_input_uninspected` (`degraded_reason`): a native Amazon Bedrock tool call was
  released without its input being read.
- `degraded_reason` holds one reason for the whole stream — the latest, except that
  `tool_input_uninspected` is never replaced — not a count of degraded blocks.
- `client_disconnected` (`fallback_reason`) releases nothing more, because nobody is
  reading.
- A policy cannot opt out of per-block inspection (RUN-1661): every policy that acts on the
  response inspects a streamed one block by block. `skip_reason: streaming_disabled` only
  appears on events from data planes older than this version. A hybrid data plane on an
  older version still honours a stored `streaming.enabled: false` until it is upgraded.

**`status.reason` does not name a stream cut.** It is set on the error path only
(`writeProxyError`), and a block on a stream is never an error response: at the head as
after it, the response is an HTTP 200 whose `status.reason` is empty. On the wire the
response ends with the dialect's content-filter terminator, and on the event the cut is
visible only through `streaming.cut_at_eval` (1 when the block landed on the head).
Charting cuts means reading that field, not `status.reason` or the status code. Only a
refusal at the head that is not a block (above) carries a reason.

### External guardrail failures

`alinia`, `azure_content_safety`, `bedrock_guardrail`, `google_model_armor` and `openai_moderation`
record a failure to reach a verdict the same way. Every failure has a **class**, and the class
decides what it costs. There is no setting to change that (RUN-1813), except `failure_mode: closed` on `trustguard` (ENG-2547) and `google_model_armor` (ENG-1718), which makes an `availability` failure be refused in Enforce like an `input` one while keeping its class. On `google_model_armor`, a timeout (`transport` / `timeout`) is decided by `timeout_failure_mode` instead, which follows `failure_mode` when it is empty (ENG-3411).
`alinia` takes the same `failure_mode` setting, with the same effect on an `availability` failure.

| `failure_class` | What it depends on | Examples | Enforce or throttle | Observe |
|-----------------|--------------------|----------|---------------------|---------|
| `availability` | The provider, the network, the deployment or the policy's own configuration | The provider is down, a timeout, a 5xx, a 429 on a single call, an exhausted account quota (an OpenAI `insufficient_quota` or `billing_hard_limit_reached`, an Azure "out of call volume quota": `config_invalid`, `provider_quota_exhausted`), missing or rejected credentials (401 or 403), a missing base URL, a stored configuration that cannot be used, a 4xx that names the configuration and not the content (a role that cannot be assumed, a guardrail version or identifier AWS refuses, on `bedrock_guardrail` any 4xx but a `ValidationException` naming the content (a guardrail the called region does not hold among them), a Model Armor resource name, a model or `api-version` the provider does not know: `config_invalid`, `provider_config_rejected`), a provider or format the gateway does not support (`config_invalid`, `unsupported_format`), a Model Armor template that does not enable a `block_on` filter, a URL attachment TrustGuard could not fetch, which is evaluated without it and still recorded as a failure (`verdict_incomplete`, `attachment_not_fetched`) | `failed_open`: the request is forwarded and the chain carries on | `failed_open` |
| `input` | The content of the request itself | A chat body the gateway cannot decode, a request the provider refuses for what it carries (a 4xx that does not name the configuration, and is not credentials or throttling), an input above what the provider can inspect within its documented limits after splitting (`chunk_limit`, `chunk_budget` and `throttled_oversize`, below), a guardrail that judged only part of the text (`coverage_partial`), a Model Armor filter in `block_on` that was skipped, an intervention the plugin cannot explain, a TrustGuard 413 or text above 8 MiB, an anonymize that cannot be applied | `failed_closed`: the request is refused with HTTP 403 and the error type `guardrail_input_uninspectable` (on a native Amazon Bedrock route, an `AccessDeniedException`) | `failed_open`: observe never blocks, the failure is only recorded |

Configuration problems and provider timeouts are classified as `availability`.
What a client could once do to cause a timeout, grow the text of a stream until
the provider exceeded its deadline, no longer applies, because each streamed evaluation sends at
most a bounded tail window (see the streaming window defaults in the MCP policy scope notes).
A non-2xx upstream response is recorded as `no_inspectable_output`. A 2xx response on a non-chat
route, such as a speech route returning audio bytes, can be skipped as `undecodable_response`.
Alinia records a buffered chat completion it cannot decode as `verdict_incomplete` with
`failure_detail: undecodable_response`. This is an availability failure governed by `failure_mode`.
An undecodable request on a route with no chat is skipped as `no_inspectable_input`.

The classification is made in one place, from the `failure_reason` and `failure_detail`
below. A pair it does not name is `availability`, so a reason added later cannot start refusing
traffic by omission. It is the request that is classified, not the provider: a client can steer an
`input` failure (pad a prompt until a filter skips), so letting it through would hand any caller
a way around the guardrail, while no client can cause an `availability` failure.

**How a chunked evaluation is read.** Every guardrail that splits a text, on the buffered legs and on a streamed block, reads its chunks through one precedence: a chunk that blocks wins (the lowest); then, lowest chunk first, a failure that is the content's (`input`), a chunk that never ran or that waited behind the request's own chunks and was cut by the evaluation's budget while no call was slow (`chunk_budget`), a throttle that the request's own calls caused (`throttled_oversize`), and last an availability failure; a mask that a chunk asked for is applied whatever the others came to.

Two invariants decide the time and the throttle. First, **admission with headroom**: before any call a text is evaluated only when its estimate (one reserve per round of parallel calls, the first chunk being a round of its own because it is sent alone, or on `bedrock_guardrail` the chunks' reserves plus the waits the region's quota adds) is at most half of the evaluation's budget, so a provider that answers up to twice as slowly as the reserve never runs the budget out; above that it is refused before any call as `chunk_limit` (more chunks than the ceiling the budget admits) or, on `bedrock_guardrail` when the quota's waits are what push it over, `chunk_budget`. After admission, a chunk that was not started (less than a reserve of the budget left, the reserve being capped at a quarter of the budget) or that waited and was cut by the budget is `availability` only when some started chunk's call took longer than twice the reserve (the provider was slow), and `chunk_budget`, `input`, otherwise (the request's own size used the time while every call answered at its usual pace). The first chunk of every guardrail that sends chunks in parallel is sent alone and finishes, with its one retry, before the rest start, so a throttle on it can only come from traffic that is not the request's; and once a call has failed after taking longer than twice the reserve, or on its own timeout, no further chunk is started (the calls in flight run on), so a provider that hangs holds the request for about one call, not for the rounds the text would have taken. Second, **a throttle is the request's own doing** only when the first chunk answered without a throttle and a later chunk of the evaluation was throttled (it waited for a slot, or was sent beside its siblings), after the one retry a first-round chunk gets (the provider's `Retry-After` when it is at most half of the time left, otherwise a 250 ms backoff, never longer than the call's reserve and never counted as the provider's time, which is that of the longest single attempt); when the first chunk, which no sibling can have preceded, or the only chunk, is itself throttled after its retry, the provider is being throttled by traffic that is not the request's and every throttle of the evaluation is `availability`, as is every throttle on `bedrock_guardrail` (its calls are spaced under the provider's quota, so only other traffic causes one). A client that left (a cancelled context) is never `input`; a deadline that passed follows the budget rule. The overlap is 4,096 bytes except on Azure (2,000 UTF-16 units), so a secret (a PEM key, a service-account JSON of about 3.5 KB) lies whole in one chunk on every guardrail but Azure, where only a secret of up to 2,000 units does. Two things are not covered: a custom pattern longer than the overlap, and a context that a cut separates by more than the overlap.

Two limits of the chunked evaluation are known. First, **the lead-alone guarantee holds within one evaluation**: a throttle that the same request's earlier provider calls caused (a previous block of the stream, or the `pre_request` evaluation before `pre_response`) is read as other traffic and fails open, like any single-call throttle. Second, **in every mode a call that fails slow or times out stops the evaluation**, so in Observe the chunks not yet started are not screened.

On a streamed block the same rules hold with the block's own bounds: its pieces are bounded by a deadline of one piece timeout per round of pieces (the first piece is sent alone and is a round), at most four timeouts, and a piece cut by it follows the time rule above (a call is slow when it took more than half of the piece timeout). A throttled piece of the first round is sent once more after a short backoff, as on the buffered legs. `bedrock_guardrail` sends the pieces one at a time and spaces them with the buffered leg's spacer, one for each block, so the block's own pieces are spaced and a throttle on one is attributed to traffic outside the block: `availability`, and not retried. `trustguard` is not split; a streamed block above 65,536 bytes is refused before any call with the failure reason `stream_block_too_large` (`input_too_large` / `chunk_limit`), and since the gateway does not split what the upstream sends in one server-sent event, a single upstream event of more than 64 KiB cuts a TrustGuard stream in Enforce.

A mask that cannot be applied over a finding the provider confirmed is the one `input` failure
that is not `failed_closed`: a finding exists, so it is refused as the policy's own block and
recorded `decision: blocked`, `degraded: true`, with the reason in `degraded_reason` (below).

**Changed in RUN-1813.** `on_error` (and, on the stream leg, `streaming.on_error` and
`streaming.guard_timeout`) used to let a policy opt into `fail_closed`. The settings were
removed: a policy that still stores them keeps loading and the keys are ignored. A migration
deletes them from stored policies and the policy API drops them on create and update. The contract is additive, so nothing that shipped is renamed or
retyped. `decision: failed_closed` occurs again for these four plugins, for an `input` failure in
a mode that blocks and for nothing else, together with the new refusal `guardrail_input_uninspectable`
(HTTP 403). The HTTP 502 `guardrail_unavailable` refusal of an unavailable provider still cannot
occur, and neither can a stream cut resolved on a provider that failed. Events written before the
change still carry them. A guardrail's stream leg runs under the default guard timeout of its
plugin.

Their `extras` carry these keys:

| Key | Meaning |
|-----|---------|
| `failure_reason` | `transport` (the call failed or returned non-2xx), `verdict_incomplete` (the provider answered without covering what the policy asked for), `config_invalid` (the stored settings or credentials could not be used, or the provider refused the configuration), `decode_failed` (a chat body the gateway could not read), `input_too_large` (the provider refused the content of the call; the detail says how) |
| `failure_detail` | Optional. What was incomplete or refused: `filter_not_executed` (a Model Armor filter was skipped, or an Alinia custom guardrail could not be scored), `filter_not_in_template` (the template does not enable it), `invocation_partial` (Model Armor ran only some filters, every `block_on` filter among them: `availability`), `intervention_unparsed` (Bedrock intervened and no policy type the plugin reads explains it), `anonymize_no_output`, `anonymize_unsupported_format` or `anonymize_encode_failed` (a mask that could not be applied), `provider_rejected_input` (a 4xx the provider answers for the content; on `bedrock_guardrail` only a `ValidationException` that names a content member), `throttled` (the provider's rate limit answered: HTTP 429 on every guardrail, and on `bedrock_guardrail` also `ThrottlingException` and `ServiceQuotaExceededException`: `availability` when the first chunk, or the only chunk, is throttled (after one retry on the parallel guardrails), which makes every throttle of that evaluation `availability` too, and `input` as `throttled_oversize` on a later chunk only when the first chunk answered without a throttle, except on `bedrock_guardrail`, whose calls are spaced under the quota and whose throttle is always `availability`. A Bedrock call of at most 8 KiB is retried up to three attempts with exponential backoff inside its deadline and within a per-credential retry budget, and a retry the deadline leaves no time for does not spend that budget; a longer call is sent once. On a stream a throttled block does not count toward retiring the entry, and later blocks of a throttled stream are not retried. The SDK still retries a 5xx or a connection error), `chunk_limit` (the content splits into more chunks than the guardrail evaluates within half of its budget: refused before any call, `input`; for a TrustGuard stream block above one evaluate the reason is `stream_block_too_large`), `chunk_budget` (a chunk that was never sent for lack of time, or that waited behind the request's own earlier chunks and was cut by the evaluation's budget, while no call took longer than twice the reserve: the request's size used the time: `input`; on `bedrock_guardrail` also a request whose spacing and calls exceed half of the budget, refused before any call. When a provider was slow, a call ended on its own timeout or the client left, the failure is `availability` instead), `throttled_oversize` (a rate limit that survived the retry on a chunk other than the first of an evaluation of several chunks whose first chunk answered without a throttle, on every guardrail but `bedrock_guardrail`: the request's own calls are plausibly part of the quota that throttled it, and the provider's quota is not visible to the gateway: `input`), `timeout` (`google_model_armor` and `alinia`: reason `transport`, `availability`. On `google_model_armor` the call, its token minting included, did not answer within the policy's `timeout_seconds` or the gateway default, Model Armor answered 504, a streamed block ran past its 2 s limit, or a chunk was never sent because earlier calls were slow and the budget ran out. On `alinia` a call did not answer within its 10 s, a streamed block ran past its 2 s limit, or Alinia answered 504, or 503 and still did after the one retry. Other guardrails record a timeout as a bare `transport`), `provider_quota_exhausted` (an account out of credit or at its billing limit, which no request changes: reason `config_invalid`, `availability`, never `throttled`), `attachment_not_fetched` (TrustGuard: an attachment sent as a URL that could not be fetched, so the rest of the request was evaluated without it: reason `verdict_incomplete`, `availability`, recorded beside `attachments_not_fetched`), `answer_too_large` (a 2xx answer above the size the gateway reads for that call, on any call and not only a mask: 1 MiB, or for TrustGuard twice the payload sent plus 64 KiB; a provider answering with more than it was sent is read as `input`), `payload_too_large` (TrustGuard only: a 413, or buffered text above 8 MiB, counted unescaped with attachments excluded and refused before the call), `coverage_partial` (Bedrock guarded fewer characters than it was sent: `input`), `provider_config_rejected` (a 4xx that names the configuration, and on `bedrock_guardrail` every 4xx that does not name the content: `availability`), `unsupported_format` (a provider or format the gateway does not support), or the category the provider left unanswered |
| `chunk_count` | `alinia`, `azure_content_safety`, `openai_moderation`, `bedrock_guardrail` and `google_model_armor`, additive. How many provider calls the content was split into; set only when it was more than one. The whole content is screened, with none of it left out |
| `failure_class` | `availability` or `input` (above). Present on every failure, so one query separates "the provider is down" from "the client padded the input" across all of these plugins without knowing their reasons |
| `failure_mode` | `trustguard`, `google_model_armor` and `alinia`, additive. `closed` on a failure recorded by a policy whose `failure_mode` setting is `closed`; absent otherwise (open, the default), so open events are unchanged. On `google_model_armor` a `timeout` failure carries the stamp of `timeout_failure_mode` instead, so a policy that blocks outages and lets slow answers through records a timeout without it. It is not a class: `failure_class` stays the real one (`availability` for a TrustGuard or Model Armor outage), and `failure_mode: closed` with `decision: failed_closed` says an availability failure was refused in Enforce because the policy asked for it. In observe the same failure is `failed_open` and only recorded. A closed policy whose settings do not parse is read leniently for this key and is `config_invalid` / `availability` |
| `earlier_failure_detail` | `google_model_armor` only, additive. The `failure_detail` the call had already recorded (a filter gap such as `filter_not_in_template`) when a mask that could not be applied took `failure_detail`, which stays the detail the class is read from |
| `failure_policies` | `bedrock_guardrail` only. With `failure_detail: intervention_unparsed`, the policy assessments AWS returned that the plugin does not read (for example `automated_reasoning_policy`) |

How each provider's answer is classified. A provider error is read from its status and error
type plus the structured fields of its envelope (the target, the `param`, the `code` and the
field violations). Message text is read only where a row below says so: the Bedrock guardrail
member path and the Model Armor resource prefix.

| Provider | `input` | `availability` |
|----------|---------|----------------|
| `bedrock_guardrail` | An `ApplyGuardrail` client error (4xx) that is not one of the others, a `ValidationException` above all; a response whose `guardrailCoverage.textCharacters.guarded` is below `total` or that reports a `total` and no `guarded` count, unless a finding on the guarded part decides. A buffered text is split into chunks of at most 24,000 bytes (24 text units, which fits the smallest documented per-call burst of 25) with 4,096 bytes of overlap, at most 10 chunks (about 203 KB of text, about 50,000 tokens, the same in every region), inside a 30 s evaluation budget that is separate from the 15 s a single call may take, so a provider that hangs fails open after about one call; half of the budget, 15 s, is what is admitted at 1.5 s a chunk; more than 10 is refused before any call as `input_too_large` / `chunk_limit`. The chunks are sent one at a time and spaced per request at the region's documented quota floor (50 text units a second with a burst of 200 in `us-east-1` and `us-west-2`, 25 and 25 elsewhere): the first burst goes at once, then each chunk waits for its units. There is no state shared between requests. Each call is reserved 1.5 s and the quota refills while it runs (25 units a second give 37 in 1.5 s against 24 a chunk), so the estimate is 1.5 s per chunk and the ceiling is 10 chunks in `us-east-1`, `us-west-2` and every other region alike; a request whose estimate exceeds half of the budget is refused before any call as `input_too_large` / `chunk_budget`. Once a request is admitted, a chunk that the budget cuts or that has too little time to start is `availability` only when some call took longer than 3 s, and `chunk_budget` otherwise. A chunk judged only in part, or whose intervention nothing explains, is `input`. Because the request's own calls stay under the floor, any throttle that still comes back, on one chunk or several, is other traffic and is availability; this is why `bedrock_guardrail` differs from the other guardrails, where a throttle on a chunk other than the first is `throttled_oversize`. On a stream the pieces of a block larger than the window are sent one at a time, spaced by one spacer per block, and a block is held for at most 8 s (four 2 s guard timeouts). Only the last user message (or the whole response) is sent | Anything the credential chain raises (an STS `AssumeRole` `ValidationError` for a malformed `role_arn` or `session_name` reaches the caller wrapped by the `ApplyGuardrail` call, and is told apart from it), credentials (`AccessDeniedException`, `UnrecognizedClientException`, `ExpiredTokenException` and the signature errors, which AWS answers with a 400 or a 403), a `ValidationException` whose every violation names `guardrailIdentifier` or `guardrailVersion` and echoes the value the policy configures (configuration; a violation of any other member, the content above all, keeps it `input`), throttling and the account's quota (`ThrottlingException`, `ServiceQuotaExceededException`, always, whatever its message says), `ResourceNotFoundException` (the guardrail the policy names is not there: configuration), a timeout and every 5xx. The exact error AWS returns for an oversize text is not documented, so the class is read from the error type, the status and, for the guardrail reference only, the members a `ValidationException` names and the values it echoes for them. `guardrail_id`, `version`, `role_arn` and `session_name` are validated when the policy is written |
| `google_model_armor` | A 400 or 413 about the content; a de-identify answer above 1 MiB (`answer_too_large`); a filter selected in `block_on` that ends `EXECUTION_SKIPPED` (above its token limit), which is also what a `PARTIAL` invocation blocks on. A buffered text is split into chunks of at most 57,344 bytes (which with the 8 KiB correlation prompt a response carries stays within the 65,536-token limit of the prompt injection, Responsible AI and CSAM filters) with 4,096 bytes of overlap, at most 16 chunks (about 856,000 bytes, about 210,000 tokens), four in flight, inside the evaluation's budget (the gateway default `MODEL_ARMOR_TIMEOUT`, or a longer `timeout_seconds`), of which half is what the ceiling keeps in hand (16 at the default 15 s; a shorter `timeout_seconds` caps each call and does not lower the ceiling); more than the ceiling is refused before any call as `input_too_large` / `chunk_limit`. An `EXECUTION_SKIPPED` filter on any chunk is `input`, and a throttle on a chunk other than the first, after the one retry, when the first chunk answered without one, is `input` (`throttled_oversize`). The masks of several chunks are mapped back onto the original, and where chunks overlap the union of their spans is masked | A 400 whose `google.rpc.BadRequest` field violation names the resource (`name`, `parent`) or whose message opens by calling the resource name, location or template invalid (configuration); `FAILURE`; a filter the template does not enable (`filter_not_in_template`); `EXECUTION_STATE_UNSPECIFIED` and any other state that is not a skip (`filter_state_unspecified`); a `PARTIAL` invocation in which every `block_on` filter ran; credentials, throttling and 5xx |
| `azure_content_safety` | A 400 in the `{"error":{"code","message","target"}}` envelope that does not name the call's configuration, a 413. The whole conversation (the system prompt, every message including tool results, and the arguments of tool calls) is split into chunks of at most 10,000 UTF-16 code units (the limit is documented as "10K characters" and what a character is, is not, so the cap holds under any reading) with 2,000 units of overlap, at most 57 chunks (about 458,000 UTF-16 units, about 115,000 tokens), four in flight, inside a 30 s evaluation budget that is separate from the 10 s a single call may take, so a provider that hangs fails open after about one call; half of the budget, 15 s, is what is admitted at 1 s a round; more than 57 is refused before any call as `input_too_large` / `chunk_limit`. A category missing from any chunk is `availability`. Azure's own 400 for an oversize text stays `input`. A 429 is retried once on a first-round chunk; one that persists on a chunk other than the first, when the first chunk answered without a throttle, is `input` (`throttled_oversize`), so the free tier (F0, 5 requests a second) does not support complete coverage of long conversations: they are refused in a mode that blocks; a persistent 429 on the first chunk or on a single-chunk conversation is `availability`, with every other throttle of that conversation; a spent call volume quota is configuration (`provider_quota_exhausted`) | A 400 whose target is `api-version`, `categories` or `outputType`, or whose code names the api-version; 401, 403, 408, 429 and 5xx; the endpoint must carry an `api-version` when it is written or changed |
| `openai_moderation` | A 400 or 413 that does not name the model or the key; a buffered text is split into requests of at most 32,768 bytes (the API documents no input limit; this is the size the stream leg sends) with 4,096 bytes of overlap, one text per request, at most 25 requests (about 721,000 bytes, about 180,000 tokens), four in flight, inside a 30 s evaluation budget that is separate from the call's own timeout (15 s by default), so a provider that hangs fails open after about one call; half of the budget, 15 s, is what is admitted at 2 s a round; more than the ceiling is refused before any call as `input_too_large` / `chunk_limit`. A rate-limit 429 is retried once on a first-round request; one that persists on a request other than the first, when the first request answered without a throttle, is `input` (`throttled_oversize`), and a persistent 429 on the first request or on a single-request text is `availability`, with every other throttle of that evaluation; a 429 whose `code` is `insufficient_quota` or `billing_hard_limit_reached` is configuration (`config_invalid` / `provider_quota_exhausted`) | A 400 whose `param` is `model`, or whose `code` is `model_not_found`, `invalid_model` or `invalid_api_key`; 401, 403, 408, a 429 on the first request, an exhausted quota and 5xx |
| `alinia` | A 413 (the text does not fit the model) or a 422 (a message above 10,000 characters, more than 100 messages, an empty list); a 400 on an answer sent without its question, because the request carried no user text (`provider_rejected_input`); an answer that flagged nothing while a custom guardrail could not be scored (`verdict_incomplete` / `filter_not_executed`), never recorded as allowed. One policy evaluates every stage it runs on with `detection_config_id`, or the response with `response_detection_config_id` when that is set (the span's `detection_config_id` names the one used). At `pre_request` only the newest user message is evaluated (the system prompt, earlier turns and tool results are not; a newest user message without text is skipped as `no_inspectable_input`, never replaced by an older one); at `pre_response` the last user message is sent as context (its last 2,000 UTF-16 units, so the context and the answer fit a guard's context window together) and the answer as the evaluated message. An evaluated text above one message is split into chunks of at most 10,000 UTF-16 code units with 2,000 units of overlap, each sent with the same context, at most 25 chunks (about 202,000 units, about 50,000 tokens), four in flight, inside a 30 s evaluation budget separate from the 10 s a single call may take; half of the budget, 15 s, is what is admitted at 2 s a round; more than 25 is refused before any call as `input_too_large` / `chunk_limit`. The evaluation is flagged when any chunk's `result.flagged` is; `recommendation.action` is recorded and never decides. A 429 or a 503 is retried once (honouring `Retry-After` within the budget). `failure_mode: closed` also refuses every `availability` failure in a mode that blocks | A 400 on a call that carried the user question (the conversation cannot satisfy the detection configuration), 401 (key), 403 (moderations not enabled), 404 (configuration unknown to the key's organization) and a redirect (the endpoint is not the API's; it is never followed), recorded as `config_invalid` / `provider_config_rejected`; a 429 that persists (`throttled`), a 504, or a 503 that persists (`timeout`), a 502 and every other 5xx; an answer above 256 KiB (a bare `transport`); a response with an absent or null `result.flagged` (`verdict_incomplete`) |
| `trustguard` | 413, buffered text above 8 MiB (unescaped, attachments excluded; refused locally before the call as `payload_too_large`; a streamed block above the 65,536-byte evaluate window, refused before any call as `stream_block_too_large`), a 400 `invalid attachment` that persists after the URL attachments are left out (an attachment sent as data that TrustGuard could not decode), an answer above twice the payload sent plus 64 KiB, and at least 1 MiB (`response_too_large`), an unreadable payload, a transform that cannot be applied (below) | Everything else, a 400 with any other body included; a URL attachment TrustGuard could not fetch (the text is evaluated without it, `verdict_incomplete`, `attachment_not_fetched`) |

A streamed response leg classifies the same way. A failure of the `availability` class
records `failed_open` and releases the held text; an `input` failure in a mode that blocks cuts
the stream, which is recorded `failed_closed` on the policy that authored the cut (`blocked` and
`degraded` for a mask over a finding), at the head and after it; at the head, a failure that
found nothing is refused with HTTP 403 `guardrail_input_uninspectable` instead. In observe it records
`failed_open`. An `input` failure is not counted toward retiring a policy for the rest of the
stream (below): a client padding a stream must not be able to switch its inspection off.

**Changed in RUN-1786.** `google_model_armor` and `openai_moderation` inspected a streamed
response by default: a policy with no `streaming` block was on, and `streaming.enabled: false`
was the opt-out (the trace then marked it `skipped` with `skip_reason: streaming_disabled`).
`bedrock_guardrail` stayed **opt-in** (`streaming.enabled: true`) until RUN-1661: every block
resends its window to ApplyGuardrail, whose on-demand quota is per account and region (25 text
units per second in most non-US regions), and a Bedrock policy with no `streaming` block
recorded `skipped` / `streaming_disabled` on a streamed response. For all three, an
`availability` failure on the stream leg fails **open** once it takes part, as the buffered leg
does since RUN-1792: a provider error or timeout on a block releases the held text and does not
cut the stream. Since RUN-1813 that is not configurable.

**Changed in RUN-1661.** Whether a response is inspected as a stream is decided by the
request alone (`"stream": true`, or a provider's streaming endpoint), and no policy setting
turns it off. A stored `streaming.enabled` (`false` or `true`) is accepted and has no effect;
a write that newly sets it to `false` is rejected (422 `validation_failed`), and duplicating a
policy drops a stored `false`. `bedrock_guardrail` inspects streamed responses like the others.
The guarantee holds per data-plane version: a hybrid data plane on an older version still
honours a stored `streaming.enabled: false` until it is upgraded.

Every block of a streamed response calls ApplyGuardrail, so its per-account, per-region quota
is shared with the policy's buffered calls. Each block sends at most 8 KiB and its pieces are
spaced under the region's quota, so a throttle comes from other traffic, concurrent streams
included. A throttled block is retried within its 2 s deadline (not when an earlier block of
the same stream was already throttled), then released as `availability` (`failed_open`), and a
throttle never retires the entry. Fewer calls per response come from a slower cadence
(`head_chars`, `min_chars_between_evals`, `max_hold_ms`), but the stream runs on one cadence:
that of the first participating policy, in chain order, that owns stream options. Chain order
is ascending `priority`, then the more specific scope, then slug and id; `regex_replace` never
owns them while another participant does. Raising these settings on a Bedrock policy changes
the stream only when that policy comes first in that order.

When the stream leg has several participants the stream still runs on one head gate and one
cadence (the first participant that owns them), but two options are not taken from it:
`on_error` is `fail_open` whenever a guardrail takes part, and
`max_accumulated_bytes` is the largest any participant asks for, and each policy is then
narrowed to its own window on every block. `on_error` is also resolved per policy:
a failing policy that fails open is recorded `failed_open` and the chain carries on
with the next policy on the same block, so a failing policy neither cuts the
stream nor stops the policies behind it from inspecting. A cut resolved on a failed call
(a rewriter that asks for `fail_closed`, such as `regex_replace`, or a guardrail's `input`
failure) is labelled `failed_closed` on the failing policy (RUN-1710; it used to read `blocked`), at the
head (an HTTP 403, unless the failure carries a finding, which is cut) and after it. Only the policy whose own call failed carries it: the other
policies on the stream do not, and a cut that is a block verdict, or a mask that could not be
applied, stays `blocked`.

When a policy's own provider call failed on at least one block and the stream was not cut,
its `decision` is `failed_open`, in enforce and in observe alike. The count is per policy:
two policies of one plugin on the same stream, one with a bad key, label only the bad one.
Cancellation (a client that left) is not a failure. The `decision` of a stream leg is, in
order of precedence: a cut that resolved this policy's own failed call as fail_closed
(`failed_closed`: a guardrail's `input` failure, or a rewriter's), any other cut (`blocked`), a mask
(`anonymized`), a finding (`reported`), a failed block (`failed_open`), otherwise `allowed`; a positive finding is never hidden behind
a missing inspection. `streaming.degraded_reason` is a different, chain-wide signal and is
not what the decision is read from: it is one value for the whole stream, overwritten by a
later size degrade, and the failure of an observe policy, or of an enforcing guardrail,
never reaches it (the chain absorbs it per policy).

**Streamed failures carry their reason (RUN-1710).** `bedrock_guardrail`, `google_model_armor`
and `openai_moderation` write `failure_reason`, `failure_detail` and `failure_class` (the same vocabulary and keys
as the buffered leg, above) on the stream entry's `extras`, once, when the stream closes. They
are present whenever the policy's own call failed on at least one block, whatever the final
`decision`: a stream whose first block failed and which was later cut by a finding still says
`decision: blocked` with the failure's `failure_reason`. With several failed blocks the **first
failure that carries a reason** is kept; later failures, which are usually the same outage
repeating, do not overwrite it. The failure that authored a cut is the exception: it replaces an
earlier one, since the entry's span is about the cut. A failure of a plugin that does not use the shared vocabulary
carries no reason and is not tracked, so a later one that does carry a reason is the first kept. If the closing call itself fails, the entry still gets a decision (`failed_open`) and, when a
reason is known, a minimal `extras` of `decision`, `failure_reason`, `failure_class` and `failure_detail`. The
keys are additive: nothing that shipped is renamed or retyped.
`alinia` records them the same way.

A policy absorbed this way whose provider fails on three blocks in a row is not called again
for the rest of that stream: its span keeps `failed_open` and carries
`streaming.fallback_reason: entry_retired`, and the other policies keep inspecting every
block. A retired policy is not retried for the rest of that stream, and from then on it
lowers `streaming.guard_calls` on every later block (each is a block without its verdict).
`streaming.guard_calls` counts only the blocks that got every verdict, so an absorbed
failure leaves it short of `evals_total`. Only `availability` failures count toward the three: an
`input` failure says nothing about the provider.

**Changed in RUN-1792.** An enforce-mode failure used to record `failed_closed` and refuse the
request with HTTP 502 (`guardrail_unavailable`); an `availability` failure now records `failed_open` and forwards it,
exactly as observe always did. This replaces the RUN-1672 fail-closed rule. When a usable
mask is available (Model Armor `sdp_action: anonymize` with a `block_on` filter the template does
not enable), it is still applied: the decision is `anonymized` and the event also carries
`failure_reason: verdict_incomplete` with `failure_detail: filter_not_in_template`. A filter that
was skipped for the content's size does not keep the mask: the other filters did not judge this
content, so a mode that blocks refuses it (`failed_closed`).

A mask the gateway cannot apply blocks, in a mode that blocks. When Model Armor or Bedrock flags
sensitive data in an anonymize configuration but the masked text cannot be written back
(no masked output, a format that cannot be re-encoded, or an encode failure), forwarding the
original would send the data the policy ruled out, so the request is refused with the policy's
own block (HTTP 403 `guardrail_blocked`, or `model_armor_blocked`) and a stream is cut. The entry records `decision: blocked`, `degraded: true` and
`degraded_reason` set to `anonymize_no_output`, `anonymize_unsupported_format` or
`anonymize_encode_failed`, with `failure_reason: verdict_incomplete`, the same value in
`failure_detail`, and `failure_class: input`. Observe applies no mask, so it never reaches this.

**Changed in RUN-1672.** `azure_content_safety` no longer emits the `failed_open` boolean,
and its observe-mode failures used to say `failed_closed`. `google_model_armor`'s
`failure_reason` used to carry `filter_not_in_template` / `filter_not_executed`; those
values now travel in `failure_detail`, next to `failure_reason: verdict_incomplete`.
`openai_moderation`'s enforce failures used to say `unavailable`.

### Native Amazon Bedrock Runtime calls (`native_bedrock_passthrough`)

A call to a native Bedrock Runtime route (`/{slug}/model/{modelId}/converse`, `converse-stream`,
`invoke`, `invoke-with-response-stream`) is relayed as the client sent it, so policies cannot
rewrite it the way they rewrite a translated one. Three outcomes are recorded in
`policy_chain[]`, all under the entry name **`native_bedrock_passthrough`** (one constant,
`appplugins.BedrockNativePassthrough`):

| Entry | When | `decision` | Extras |
|-------|------|------------|--------|
| A plugin that did not run | `prompt_template`, `tool_injection`, `prompt_compression` and `semantic_cache`, which transform the request and have nowhere to write on a relayed call | none (`skipped: true`) | `stage`, `skipped: true`, `skip_reason: native_bedrock_passthrough` |
| A mask that could not be applied | A masking policy (`regex_replace`, `trustguard`, `bedrock_guardrail`, `google_model_armor`) changed the text a call carries and the change could not be carried onto the client's bytes safely. The original would carry what the policy asked to mask, so the call is blocked with HTTP 403 (`AccessDeniedException`) and the error type `native_bedrock_passthrough`, and a stream ends with the stream's `validationException` frame (RUN-1813). An AWS error response counts: its body typically echoes the input | `block` | `decision: blocked`, `stage` (`pre_request` or `pre_response`), `mode`, `failure_reason: mask_not_applicable:<cause>`, `failure_class: input`, `failure_detail: anonymize_no_output`, `degraded: true`, `degraded_reason: <cause>`, `streamed: true` on a stream |
| A refusal | A policy that does not mask rewrote the call (a tool filter, a per-tool limit that strips a tool, a model downgrade). The call is blocked with HTTP 403 (`AccessDeniedException`) and the error type `native_bedrock_passthrough`. On a stream the stream ends like a block verdict | the policy's own (`block`) | the error of the block |

`failure_reason` is `mask_not_applicable:` followed by one of these causes, which are additive
tokens:

| Cause | Meaning |
|-------|---------|
| `decode_failed` | The original body or the policy's could not be read |
| `not_a_text_replacement` | The policy added text, or changed something that is not text |
| `short_value_place_unknown` | A value under three characters whose place in the call could not be established |
| `signed_block` | The mask would edit a signed thinking or reasoning block |
| `patch_failed` | The substitutions could not be written into the original bytes |
| `outside_read_strings` | Something outside the text the policies read would have changed |
| `shape_mismatch` | The masked call does not read as the policy's own result |
| `leak_remaining` | Text the policy removed would remain somewhere in the result (a key, a number, a signed block) |
| `error_response` | The response is an AWS error, which is never masked |
| `reasoning_not_maskable` | A stream window holds model reasoning |
| `tool_call_not_held` | A stream window holds a tool call the guard could not hold whole, or of a family whose tool calls are not understood |
| `already_released_text` | The mask reaches text the client has already read |
| `already_released_input` | The removed text is in tool input or reasoning that was already released |
| `glued_plumbing_text` | The removed text runs across stream frames and one of them holds text that no delta of the model wrote, only a field the view adds |
| `no_inspected_window` | The verdict does not name a window of the held text |
| `tool_input_not_maskable` | The mask is not a replacement inside a string of the tool input, or the input is not valid JSON or does not read back exactly |
| `tool_frames_not_rewritable` | The held frames of a tool call cannot be rewritten |

A blocked entry is written once per kind of cause on a request, or on a stream. Observe applies
no transform, so a mask that cannot be applied never arises from an observe policy.

**Changed in RUN-1813.** `on_mask_failure` (`pass` or `block`) was a setting of the policies that
mask. It was removed: a mask that cannot be applied always blocks, in a mode that blocks, a policy that still
stores the key keeps loading and the key is ignored; a migration deletes it from stored policies and the policy API drops it on write. The
entry's `decision` for a mask that could not be applied is `blocked`; the `failure_reason` values are unchanged.

### Counter-store (rate-limit / budget) failures

`rate_limiter`, `per_tool_rate_limiter` and `token_rate_limiter` all read and write a
counter in Redis on every call. An outage here is
**TrustGate's own infrastructure**, not a third party the operator asked to gate traffic:
the product rule is that our own infrastructure fails open, in every mode, enforce
included. The external guardrails above follow the same rule, so no mode-dependent branch
exists for either, apart from the `partition: key` exception below:

| Mode | `decision` | Request |
|------|------------|---------|
| enforce, throttle or observe | `failed_open` | Forwarded; the chain carries on |

This applies to both legs of the counter: a failed read (the limit/budget could not be
checked) and a failed record/accrue (the check passed but the write-back failed) both
fail open the same way — a successful read that only fails to persist must not turn into
a refusal.

**Exception: `token_rate_limiter` with `partition: key`.** A failed read in enforce records
`failed_closed` and refuses the request with HTTP 503, error type `budget_unavailable`.
Observe keeps `failed_open`, a failed accrual after the response still fails open, and every
other partition and plugin keeps the table above.

**Exception: carrying a counter of the previous key layout (until 2027-02-01).**
`token_rate_limiter` carries a counter written before its keys named the measure into its
new key once. A Redis error during that carry on the read before a request fails closed like
a failed read on a `partition: key` policy in enforce. Anywhere else it records no
`failed_open` decision and no `counter_unavailable` extras: it only logs the warning
`token_rate_limiter: legacy counter not carried over` with `stage` and `error_class`, and the
counter goes on without the carried total.

**Exception: a canceled or timed-out request is not an outage.** When the request itself
was already canceled or past its deadline (a client disconnect, an upstream timeout
unwinding the chain), the counter-store call failing is a symptom of that, not evidence our
infrastructure is down. That case emits no `failed_open` decision, no `counter_unavailable`
extras and no warning: the plugin's error simply propagates as it would have without this
behavior.

Their `extras` carry the same two keys the external guardrails use, a third that says what
the counter store answered, and whatever the call already knew before it failed:

| Key | Meaning |
|-----|---------|
| `failure_reason` | Always `counter_unavailable` |
| `failure_detail` | Which counter operation failed: `read` / `record` (`rate_limiter`, `per_tool_rate_limiter`), plus `acquire` for `rate_limiter`'s `max_parallel` slot, or `read_counter` / `record_tokens` / `record_cost` (`token_rate_limiter`) |
| `failure_error_class` | What kind of failure it was, from a closed set. A Redis error reply gives its code in lowercase: `readonly` (a replica), `oom`, `misconf`, `noperm`, `noauth`, `wrongpass`, `loading`, `busy`, `masterdown`, `execabort`, `noscript`, `wrongtype`, `moved`, `ask`, `clusterdown`, `crossslot`, `tryagain`, `noreplicas` or `err`; any other code gives `redis_other`. Otherwise `timeout`, `connection` or `unknown`. Never the error text itself |

`failure_error_class` is what tells a counter store that refuses writes apart from one that is
down, including on a hybrid data plane whose logs are not collected centrally. A Redis that answers reads
but refuses writes (a replica, `maxmemory` reached under `noeviction`, a failing bgsave)
refuses `rate_limiter`'s MULTI/EXEC write as each command is queued and answers EXEC with a
bare `EXECABORT`. The class, and the logged error, carry the refused command's code
(`readonly`, `oom`, `misconf`), not `execabort`. The `counter store call failed` warning
carries the same value as `error_class`. On Redis older than 7, a write refused inside a Lua
script (`token_rate_limiter`, `per_tool_rate_limiter`) comes back as a generic script error,
so those two report `err` there instead of the refused command's code.

For example, `rate_limiter`'s extras keep `rate_limit_exceeded`, `current_count` and
`limit` from the read that already succeeded, and `token_rate_limiter`'s keep `provider`,
`model` and any cost-cap fields — a record failure never wipes out what the read (or the
request itself) already established.

With `max_parallel` set, `rate_limiter`'s extras also carry `max_parallel` (the cap),
`current_parallel` (requests in progress for the same counter, this one included when it got a
slot) and `parallel_exceeded` (`true` when the request went over the cap: refused in Enforce
and Throttle, let through in Observe). All three are omitted when `max_parallel` is not set or
the check did not run.

### Ran but had nothing to evaluate (`per_tool_rate_limiter`)

A `policy_chain[]` entry normally exists only when the plugin recorded something: the builder
drops a span with no decision, extras, score or error. `per_tool_rate_limiter` on a
`pre_request` leg whose request declares no tools, or none matching a rule, used to record
nothing, so the entry vanished and looked the same as a policy that was never attached. It now
records the same `skipped` / `skip_reason` keys `trustguard` uses (additive, only on these entries):

| Key | Meaning |
|-----|---------|
| `stage` | `pre_request` |
| `skipped` | Always `true` |
| `skip_reason` | `no_tools` (no tool declared, no tool result to count, or an MCP call with no tool name) or `no_matching_rule` (tools present, none matches a rule) |

The entry carries **no `decision`**, so it is neither allowed nor blocked and is never `flagged`.
This is opt-in per plugin: every other plugin that runs and records nothing is still dropped
from the chain. It does not distinguish "not evaluated" from "not attached to this consumer";
that needs the consumer's policy set and is not carried by the event.

**Decision precedence when a window was already found exceeded.** `rate_limiter` runs in
throttle or observe when its read already finds the window over budget (enforce would have
refused the request outright, before any record is attempted). If the record that follows
then fails, the `throttle` / `observe` decision from that exceeded read wins over
`failed_open`: the exceeded signal is what those modes exist to report, and
`failure_reason: counter_unavailable` still travels in the same extras to say the
write-back failed on top of it. A read that was not already exceeded keeps `failed_open`.

As a second layer, any policy running in a non-blocking mode (observe) that fails with an
error of its own — from any plugin, not just this family, whenever that plugin did not
already fail itself open — is also forwarded rather than surfaced as a gateway error, the
same way a streamed response already handles an observe-mode inspection failure.

**New in RUN-1675.**

### TrustGuard failures

`trustguard` classifies a failure like the providers above (`failure_class`, `availability` or
`input`), so a TrustGuard outage never cuts the client's request but content it cannot inspect
does. There is no setting to change that (RUN-1813). A TrustGuard block (a finding) and a 429 rate
limit are the guard's answers, not failures, and always block.

| `decision` | Request |
|------------|---------|
| `failed_open` | An `availability` failure in any mode, or an `input` failure in observe: forwarded uninspected; the chain carries on |
| `failed_closed` | An `input` failure in enforce or throttle: refused with HTTP 403 `guardrail_input_uninspectable`; a stream is cut |
| `blocked` | A transform TrustGuard confirmed that could not be applied, in enforce or throttle: refused with the finding's own block (`trustguard_blocked`), `degraded: true`, `failure_reason: transform_failed` |

**Changed in RUN-1813.** `on_error`, `on_timeout`, `timeout`, `streaming.on_error` and
`streaming.guard_timeout` were removed. A stored policy keeps loading, the keys are ignored and
deleted from stored policies by a migration and dropped by the policy API on write. Every call
is bounded by the deployment-wide `TRUSTGUARD_TIMEOUT`; a streamed block waits for the
shorter of that and the 2 second stream guard timeout. The
contract is additive, so the vocabulary is unchanged. `decision: failed_closed` and
`extras.failed_closed: true` occur only for an `input` failure in a mode that blocks, buffered
and streamed. What can no longer occur is the HTTP 502, 503 and 504 refusals
(`trustguard_unauthorized`, `trustguard_unavailable`, `trustguard_error`): an availability
failure is never refused. A mask that could not be applied is recorded `blocked` and `degraded`,
refused with the finding's own block, not `failed_closed`. Events written before the change still
carry the refusals.

An attachment TrustGuard cannot resolve is never sent, because it would turn the whole evaluate
into a 400 before any detector ran. The resolver takes exactly one of `data` (standard base64) or
`url` (`http` or `https`); a `file_id`, a `gs://` or `s3://` URI, a data URL that is not base64
and a part with no content are left out. The text beside them is still inspected, and
`extras.attachments_not_inspected` (additive, absent when nothing was left out) counts the
attachments that were not. A request whose only content is such an attachment is recorded as
skipped (`skip_reason: no_inspectable_input`) with the same count.

An attachment sent as a URL is fetched by TrustGuard, and TrustGuard answers 400 `invalid attachment`
for every attachment it cannot resolve, a failed fetch included (a CDN that is down, a URL behind
authentication, an address it refuses). The gateway then evaluates the text again once with the
URL attachments left out, keeping the ones sent as data. The ones left out are counted in
`extras.attachments_not_inspected` and in `extras.attachments_not_fetched` (additive, absent when
there were none). A Gemini Files API URI (`generativelanguage.googleapis.com/.../files/...`) needs the
caller's API key, so it is never sent and is counted the same way. The second call has a slice of the
budget of its own: the first call has the whole budget, and the second is made only when at least a quarter of the budget is left, under the same deadline. In every case the call is recorded with `failure_reason:
verdict_incomplete`, `failure_detail: attachment_not_fetched` and `failure_class: availability`, beside
`attachments_not_fetched`, so it alerts; a verdict on the text is applied as any other. A rejection on
the second call comes from an attachment sent as data and is `input`.

`extras.failed_open` (or `extras.failed_closed`) is set to match, `extras.failure_class` says
whose failure it was, and `extras.failure_reason` names the cause. A streamed block waits for the
shorter of the deployment timeout and the stream guard timeout, and each streamed evaluation sends
at most a 64 KiB tail window, so a timeout is not driven by the length of the response. The same token labels `trustguard_evaluate_failures_total{reason}`:

| `failure_reason` | Cause |
|------------------|-------|
| `transport` | The call failed, or returned a non-2xx status other than the ones below. `failure_class: availability` |
| `timeout` | The call did not answer within the deployment-wide `TRUSTGUARD_TIMEOUT` |
| `unauthorized` | `/v1/evaluate` answered 401 (after one token refresh) or 403, or `/v1/token` answered 400, 401 or 403 |
| `entitlements_unavailable` | `/v1/evaluate` answered 503 |
| `credentials_missing` | The gateway has no `TRUSTGUARD_CLIENT_ID` / `TRUSTGUARD_CLIENT_SECRET` |
| `base_url_missing` | The gateway has no `TRUSTGUARD_BASE_URL` |
| `transform_failed` | TrustGuard asked for a mask the gateway could not write back; `degraded_reason` says which step failed (`transform_no_payload`, `transform_unsupported_path`, `transform_encode_failed`). `failure_class: input`: a mode that blocks refuses the call, and a stream is cut (`decision: blocked`). Observe applies no transform and never reaches it |
| `payload_too_large` | `/v1/evaluate` answered 413, or the gateway refused buffered text above 8 MiB (counted unescaped, attachments excluded) before the call: the body is too large for what it carries. `failure_class: input` |
| `stream_block_too_large` | A streamed block above the 65,536-byte evaluate window, refused before any call (detail `chunk_limit`). It replaces `payload_too_large` for this case. `failure_class: input` |
| `response_too_large` | `/v1/evaluate` answered 2xx with a body above what the gateway reads for the call: twice the payload sent plus 64 KiB, and at least 1 MiB. A faithful echo of the payload, attachments included, fits it, so an answer beyond it is not the payload coming back. `failure_class: input` |
| `attachment_rejected` | `/v1/evaluate` answered 400 with the error `invalid attachment` even after the attachments sent as a URL were left out of a second call: an attachment sent as data could not be decoded. A URL TrustGuard could not fetch is not this: the text is evaluated without it (`verdict_incomplete`). `failure_class: input` |
| `verdict_incomplete` | With `failure_detail: attachment_not_fetched`: an attachment sent as a URL that TrustGuard could not fetch, so the text was evaluated without it, or, when too little of the budget was left for that second call, not evaluated. A verdict that comes back is applied; the call is recorded as a failure so it alerts. `failure_class: availability` |
| `config_invalid` | The stored settings could not be parsed. Always `failed_open` |
| `gateway_id_missing` | The request carried no gateway id. Always `failed_open` |
| `payload_unreadable` | The gateway could not read the body. `failure_class: input` |

**Changed in ENG-3214.** The `trustguard` plugin calls TrustGuard's `/v1/token` (with its
`collector_id`) and `/v1/evaluate`. TrustGuard answers each collector with the engine its
organisation is on, v1 until the organisation is cut over to v2, and names it in the
`X-TrustGuard-Engine` response header. `trustguard_evaluations_total{plugin, engine, status_class}`
counts every answer: `plugin` is `trustguard` or `trustguard_v2`, `engine` is `v1` (also an answer
without the header), `v2` or `unknown` (any other value), and `status_class` is the HTTP class (`2xx`, `4xx`,
`5xx`). A failure before any answer (timeout, transport) is only in
`trustguard_evaluate_failures_total`.

On a streamed response leg the plugin resolves a failure itself: it allows the block, so
later policies in the chain still inspect it, and the
closing event carries `decision: failed_open` with the last `failure_reason`. An `input`
failure in a mode that blocks (a 413, a transform that cannot be applied) cuts the stream instead
and the closing event carries `failed_closed` (`blocked` and `degraded` for the transform), with
the failure's `failure_reason` and `failure_class`. After three
failed blocks in a row the policy stops calling TrustGuard for the rest of that stream, and
the closing event also carries `streaming.fallback_reason: segmentation_unavailable`; a failure of
the `input` class does not count toward the three. A block
the guard does answer resets the count. A stream that was cut reports `blocked` even if earlier
blocks failed open; those still count in `trustguard_evaluate_failures_total`. The
`trustguard_stream_evals_total` / `trustguard_stream_responses_total` metrics label such a
stream `outcome="failed_open"`, ranked just below `blocked`; the label reflects the policy
that reports the stream, so on a route with two TrustGuard policies read the other one's span.
Without a stream identity (telemetry disabled, so no trace) nothing is recorded per stream:
each failed block fails open on its own and inspection never retires.

**Changed in RUN-1725.** Rejected or missing credentials, a missing base URL and a 503 used
to always fail closed, and an unappliable mask always blocked; all followed `on_error` from
then on, and since RUN-1813 they are `availability` failures and fail open. A policy that stored `on_timeout:
fail_closed` no longer keeps it. On a stream these failures used to be
reported as `degraded_reason: guard_timeout`; they now appear as `failed_open` on the
closing event.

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

The raw data class carries the request/response bodies plus join keys. It is routed to any
exporter declared under `exporters.raw[]`:

| Sink | Content |
|------|---------|
| PostgreSQL `trustgate_data` | `request_body` + `response_body` only |
| OTLP (`otlp` under `raw`) | `trustgate.request.body` / `trustgate.response.body` / `trustgate.request.preview` + join keys |
| Join keys | `trace_id`, `gateway_id`, `tenant_id`, `occurred_on` |

The raw OTLP record emits `trustgate.schema_version`, `trustgate.trace_id`,
`trustgate.gateway_id`, `trustgate.tenant_id`, `trustgate.request.body`,
`trustgate.request.preview`, `trustgate.response.body`, and the retention pair — no other
metadata attributes, no policy chain.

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
  bounded rather than far-future because ClickHouse `DateTime` is uint32 seconds and tops
  out in 2106. `TrustGuard` pins the same value.

## Severity

| `status.code` | OTLP severity |
|---------------|---------------|
| &lt; 400 | Info |
| 4xx | Warn |
| 5xx | Error |

## Examples

Per-sink example records: [`examples/`](./examples/). These are schema-accurate
representative records, not a live capture:

- [`sink-1-metadata-otlp.json`](./examples/sink-1-metadata-otlp.json) — OpenAI chat completion flagged by a DLP policy
- [`sink-2-raw-otlp.json`](./examples/sink-2-raw-otlp.json) — raw body class
- [`sink-3-mcp-metadata-otlp.json`](./examples/sink-3-mcp-metadata-otlp.json) — MCP `tools/call` with request identity, server, and tool

## Out of scope

- OTLP → ClickHouse ingestion (collector / data-plane)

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
| Tenant | Sent as `trustgate.label.tenant_id`, **not** `trustgate.tenant_id`: the view that fills `trustgate_events` takes any record carrying that key and would count the labeling as one more request |
| Exporters | Only `otlp`. Postgres exporters never receive it: they key rows on the trace id |
| Timestamp | When the request was labeled. `trustgate.label.requested_on` is when it arrived |

| Attribute | Content |
|---|---|
| `trustgate.label.schema_version` | Version of this payload (int). `2` since label sets: the version that carries `results`. It is not the `<version>` of the event name |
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

Version 1 of this payload, which never reached a release, carried
`trustgate.label.matched`, `trustgate.label.matched.count` and
`trustgate.label.evaluated` (single labels, several per request). Version 2
replaces them with `trustgate.label.results` and
`trustgate.label.results.count`; they are no longer emitted. Version 1 records
were stamped with the event name's version (`3`) in
`trustgate.label.schema_version`, so a reader tells them apart by the presence
of `trustgate.label.results`, not by the version alone.
