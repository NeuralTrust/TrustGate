# Policy chain extras

Each `trustgate.policy_chain` entry (see the [OTLP metadata contract](otlp-metadata-contract.md)) has fixed fields plus an `extras` object. A policy that fails or degrades records why in `failure_reason`, `failure_class`, `failure_detail`, `degraded_reason`, `fallback_reason` and `skip_reason`. This page lists those values for streamed response inspection, external guardrails, native Amazon Bedrock Runtime calls, counter stores, policies with nothing to evaluate and TrustGuard.

## Streamed response inspection

A policy that inspects a streamed response per block emits **one** entry for the whole stream, with a `streaming` object in `extras` written once when the stream ends (span extras are replaced, not merged). Several streaming policies can inspect the same response, each with its own entry. A *stream* key repeats on every entry of the stream, so sum *policy* keys across entries, never stream ones.

| Key | Scope | Meaning |
|-----|-------|---------|
| `streaming.enabled` | stream | Per-block inspection ran. Always `true` when the object is present |
| `streaming.stream_id` | stream | Correlates this response leg's evaluate calls. Derived from the trace id; distinct from `session_id` |
| `streaming.evals_total` | stream | Blocks handed to the chain |
| `streaming.chunked_blocks` | policy | Additive, absent when none. Blocks larger than the entry's window screened in chunks of it (at most 8 per block, four in flight); a block needing more is cut in a mode that blocks (`input_too_large` / `chunk_limit`) and not counted. `trustguard` is never split: a block above 65,536 bytes is `stream_block_too_large`. Only the chunk reaching the block's end is final; chunks share the block's stream position and follow the [chunked-evaluation rules](#how-a-chunked-evaluation-is-read) |
| `streaming.guard_calls` | stream | Blocks that got every verdict; `evals_total - guard_calls` failed |
| `streaming.guard_latency_ms_total` | policy | Time this policy spent deciding, summed over blocks; the entry's `latency_ms` |
| `streaming.guard_latency_ms_max` | stream | Slowest single block across the chain |
| `streaming.added_latency_ms` | stream | How long held text waited before reaching the client, summed over blocks. **Not** policy cost nor gateway overhead (below) |
| `streaming.final_pass` | stream | The proxy sent the final block to the policy chain. This can be `true` even if inspection failed. The `post_response` skip reason `stream_final_inspected` confirms that every participating policy evaluated the full response |
| `streaming.cut_at_eval` | policy | Block at which the stream stopped, on the policy the stop is attributable to; `0` on every policy that did not cut (every observe policy). A head refused before any call was made reads `1` with `evals_total` 0 |
| `streaming.cut_offset_chars` | policy | Characters the client had **already received** when the cut landed: the exposure the cut did not prevent (set by `min_chars_between_evals`) |
| `streaming.degraded_reason` | stream | Why one block was released without the requested verdict. One value for the whole stream (latest, except `tool_input_uninspected` is never replaced); a failing observe policy or enforcing guardrail never writes it |
| `streaming.fallback_reason` | stream | Why per-block inspection stopped for the rest of the stream |

Every key is emitted even when zero, so "no cut" differs from a leg that never reported.

Rules:

- **Only policies that take part get an entry.** Every policy of a streaming-capable plugin that acts on the response takes part; the request alone decides whether the response streams (`"stream": true` or a provider streaming endpoint). A stored `streaming.enabled` is accepted and has no effect; a write newly setting it `false` is rejected (422 `validation_failed`). A policy cannot opt out. A policy that does not act on the response writes no streamed entry, and its settings failing to parse cannot fail other policies' blocks.
- **A cut on a failure is the failing policy's.** When a call fails and the stream resolves it `fail_closed`, `cut_at_eval` lands on the policy whose call failed, not one that masked the same block. Only these cut: a rewriter that asks for it (`regex_replace` by default), a guardrail `input` failure, or an `availability` failure of a guardrail with `failure_mode: closed`. Each is recorded `failed_closed` on the policy that authored the cut. A mask that could not be applied is still the masking policy's cut (`blocked`).
- **A cut is not always a verdict.** `fail_closed` leaves nothing in `degraded_reason`; the tell is `guard_calls` short of `evals_total` on a leg with a cut.
- **A masked stream says so.** An enforcing policy whose mask reached the client reports `transformed` (`trustguard`) or `anonymized` (`bedrock_guardrail`, `google_model_armor`). `regex_replace` in observe reports `observed`, not `rewritten`.
- **Per-response metrics are recorded once per plugin**, by the policy that reports the stream (the one that cut, else the first), so `trustguard_stream_*` is written whenever a TrustGuard policy inspected the stream.
- **`status.reason` does not name a cut.** It is set on the error path only; a stream block is never an error response: the response is HTTP 200 with empty `status.reason`, ending with the dialect's content-filter terminator. Chart every cut by `streaming.cut_at_eval` (1 when the block landed on the head); `status.outcome: blocked` names only a cut a guardrail policy recorded as `blocked` (**A response cut mid-stream**, below). Only a head refusal that is not a block carries a reason.

### `added_latency_ms` vs `guard_latency_ms_total`

Different quantities; neither bounds the other. Only `guard_latency_ms_total` is policy-chain cost. `added_latency_ms` runs from when the oldest unreleased event arrived to when a flush released it, summed over blocks that released something (block fill plus verdict round trip: a sum of per-block worst cases, not a request delay).

- Do not add it to `gateway_ms` or treat it as gateway overhead: most of it is provider time already in `provider_ms`.
- It can be `0` against a real hold: a head block that released nothing, a mid-stream cut whose last verdict released nothing, and a client disconnect all report `0`.

### Tokens

`degraded` is per block and recoverable; `fallback` retires inspection for the rest of the stream; `skip_reason` says the leg never inspected anything.

| Token | Field | Meaning |
|-------|-------|---------|
| `accumulation_cap` | `degraded_reason` | Payload crossed its size cap; the block was inspected against a tail window, not the whole prefix. Fires by design above each plugin's window (Payload, below) |
| `guard_timeout` | `degraded_reason` | A block's verdict did not arrive within the guard timeout; held text released uninspected |
| `guard_error` | `degraded_reason` | A block's call failed otherwise (provider rejection, transport); held text released uninspected |
| `tool_input_uninspected` | `degraded_reason` | A native Amazon Bedrock stream released a tool call without the policies reading its input as text: the call outgrew the hold (`BEDROCK_NATIVE_TOOL_HOLD`, 30 s default, or the bytes the guard keeps), the stream ended before it closed, another frame sat inside it, its start was already released, or its model family's tool calls are not understood. Not cut, unless a policy that reads tool calls runs in a mode that blocks: then a call past what the policies can inspect is cut instead of released |
| `segmentation_unavailable` | `fallback_reason` | Consecutive failures retired per-block inspection. The buffered `post_response` pass still audits the whole response |
| `client_disconnected` | `fallback_reason` | Client stopped reading; no further calls |
| `entry_retired` | `fallback_reason` | On **one** entry's span: that policy failed on consecutive blocks and is no longer called for the stream; others keep inspecting |
| `provider_not_streaming` | `skip_reason` | Per-block leg ran and no block ever closed (also a wholly opaque streamed response). `skipped: true` |
| `inspected_as_stream` | `skip_reason` | `pre_response` leg of a streamed LLM response inspected block by block (the stream guard writes its own entry). Not a gap. Only `trustguard` audits again on `post_response`, and only when the final block was not evaluated in full |
| `streaming_stage_mismatch` | `skip_reason` | The leg does not handle this response mode (streamed `pre_response` of a non-per-block policy, any MCP streamed leg, buffered `post_response`); another leg does |
| `no_inspectable_output` | `skip_reason` | Buffered `pre_response` whose upstream answered non-2xx (error envelope, proxy page, throttle). `bedrock_guardrail`, `google_model_armor`, `openai_moderation`, `trustguard`; `skipped: true`, not a gap |
| `undecodable_response` | `skip_reason` | 2xx buffered body no adapter reads as a completion (e.g. speech audio). Same four plugins. A gap only if it was a completion in an unread shape |
| `no_inspectable_input` | `skip_reason` | No text to judge: empty body, or a route with no chat (image generation, audio, files). `alinia`, `azure_content_safety`, `bedrock_guardrail`, `google_model_armor`, `openai_moderation`, `trustguard` (which also inspects a request that has tool calls and no text); `skipped: true`, not a failure. A malformed body on a chat route is `decode_failed` |
| `empty_response_body` | `skip_reason` | Buffered response leg with no body to send |
| `stream_cut` | `skip_reason` | `post_response` leg of a stream the guard cut (its entry already says `blocked`). Not a gap. A degraded or disconnected stream without a cut keeps its audit unless `stream_final_inspected` |
| `stream_final_inspected` | `skip_reason` | `post_response` leg of a stream whose final block the guard already evaluated in full (every entry answered, the call carried the whole accumulated text). Not a gap; a degraded, failed or capped final block keeps its audit |

### What can reach the client before a verdict

Per-block inspection holds text; it does not recall it. Each block is held until the policies' verdicts return and each call carries the prefix so far (bounded), so refused text is not released except in the cases below. A cut cannot take back what earlier verdicts cleared (`streaming.cut_offset_chars`).

- **Head.** Nothing is written until the head has a verdict. It closes on `head_chars` of inspectable text (400 default), the terminal event, or the held-bytes ceiling (1 MiB); an open tool call extends it. A block at the head ends the stream before any text: HTTP 200 with only the message-opening events, then the cut (`cut_at_eval` 1, `cut_offset_chars` 0). A refusal that is not a verdict on the content (guard not consultable, a guardrail that could not inspect and found nothing, an unappliable mask, a plan limit) is an HTTP status with no byte sent.
- **Blocks.** After the head, a block closes on the terminal event; on the first event arriving once `max_hold_ms` has passed since it opened (800 ms default; 500 ms for `openai_moderation` and `regex_replace`); once it carries `min_chars_between_evals` (2048 default; 1024 for `openai_moderation`); or at 1 MiB. There is no timer: the gate is checked as events arrive. An open native tool call keeps the block open past `max_hold_ms`.
- **Payload.** The prefix a call carries is bounded by each plugin's window, which `max_accumulated_bytes` can lower but never raise: `trustguard` 64 KiB, `google_model_armor` 56 KiB (57,344 bytes, leaving room for the 8 KiB correlation prompt under the 65,536-token limit), `openai_moderation` 32 KiB, `alinia` 10,000 bytes, `bedrock_guardrail` 8 KiB, `regex_replace` 256 KiB. The stream runs on the largest window any participant asks for and reports `accumulation_cap` once crossed; a policy with a smaller window is narrowed to its own on every block without that reason. A block whose new text exceeds a policy's window is screened in chunks (`streaming.chunked_blocks`). From an `accumulation_cap` block on, verdicts cover only the latest `max_accumulated_bytes`.

Larger blocks hold more text per verdict at the cost of `added_latency_ms`; smaller ones (`min_chars_between_evals` down to 256, `max_hold_ms` down to 50 ms) release sooner with more calls. A short fast response gets a head and a final block only. Bounds: [`pkg/infra/plugins/pluginutil/streaming.go`](../../pkg/infra/plugins/pluginutil/streaming.go), mirrored by [`pkg/infra/plugins/trustguard/config.go`](../../pkg/infra/plugins/trustguard/config.go).

Text leaves without the requested verdict when:

- **A guardrail call fails on a block for availability** (timeout, provider error, throttle): absorbed. The entry records `failed_open` with `failure_reason`, the block is released on the other policies' verdicts, and after three consecutive failures the policy is retired (`fallback_reason: entry_retired`). A throttle and an `input` failure never count toward retiring; no `degraded_reason` is written; a head whose call fails this way is released the same way. An `input` failure is not absorbed: it cuts the stream in a mode that blocks.
- **The guard resolves a failure as `fail_open`**: an error from a policy that asked `fail_closed` (`regex_replace`) on a stream whose resolved `on_error` is `fail_open` because a guardrail takes part. The block is released with `guard_timeout` or `guard_error`; three in a row retire inspection (`segmentation_unavailable`) and later blocks are released without any call. Only `trustguard` audits afterwards, on `post_response`.
- `accumulation_cap`, `tool_input_uninspected` (above); `client_disconnected` releases nothing more.

## External guardrail failures

`alinia`, `azure_content_safety`, `bedrock_guardrail`, `google_model_armor` and `openai_moderation` record a failure to reach a verdict the same way (`trustguard`: [below](#trustguard-failures)). Every failure has a **class** that decides its cost. The only setting that changes it is `failure_mode: closed` (default `open`) on `trustguard`, `google_model_armor` and `alinia`: an `availability` failure is then refused in a mode that blocks like an `input` one, keeping its class. On `google_model_armor` a timeout (`transport` / `timeout`) is decided by `timeout_failure_mode`, which follows `failure_mode` when empty.

| `failure_class` | Depends on | Examples | Enforce or throttle | Observe |
|-----------------|------------|----------|---------------------|---------|
| `availability` | Provider, network, deployment or the policy's own configuration | Provider down, timeout, 5xx, a 429 on a single call, exhausted account quota (`config_invalid` / `provider_quota_exhausted`), missing or rejected credentials (401/403), missing base URL, unusable stored configuration, a 4xx naming the configuration not the content (`config_invalid` / `provider_config_rejected`; on `bedrock_guardrail` any 4xx except a `ValidationException` naming the content), unsupported provider or format (`config_invalid` / `unsupported_format`), a Model Armor template not enabling a `block_on` filter, a TrustGuard URL attachment it could not fetch (`verdict_incomplete` / `attachment_not_fetched`) | `failed_open`: forwarded, chain carries on (`failed_closed` with `failure_mode: closed`) | `failed_open` |
| `input` | The request's own content | A chat body the gateway cannot decode, a request the provider refuses for what it carries (a 4xx not naming configuration, credentials or throttling), input above what the provider can inspect after splitting (`chunk_limit`, `chunk_budget`, `throttled_oversize`), a guardrail that judged only part of the text (`coverage_partial`), a skipped Model Armor `block_on` filter, an intervention the plugin cannot explain, a TrustGuard 413 or text above 8 MiB, an anonymize that cannot be applied | `failed_closed`: refused with HTTP 403, error type `guardrail_input_uninspectable` (native Amazon Bedrock route: `AccessDeniedException`) | `failed_open`: observe never blocks |

Configuration problems and provider timeouts are `availability`; a client cannot cause a timeout by growing a stream, since each streamed evaluation sends at most a bounded tail window. Alinia records an undecodable buffered chat completion as `verdict_incomplete` / `undecodable_response` (availability, governed by `failure_mode`).

The classification is made in one place from `failure_reason` and `failure_detail`; a pair it does not name is `availability`, so a reason added later cannot start refusing traffic by omission. The request is classified, not the provider: a client can steer an `input` failure (padding a prompt until a filter skips), so letting it through would give any caller a way around the guardrail, while no client can cause an `availability` failure.

`on_error`, `streaming.on_error` and `streaming.guard_timeout` are not settings of these guardrails: a policy still storing them keeps loading and they are ignored. `decision: failed_closed` is recorded only for an `input` failure in a mode that blocks (or `availability` under `failure_mode: closed`), with HTTP 403 `guardrail_input_uninspectable`. An unavailable provider is never refused with HTTP 502 `guardrail_unavailable`. A guardrail's stream leg runs under its plugin's default guard timeout.

### How a chunked evaluation is read

Every guardrail that splits a text, buffered or streamed, reads its chunks with one precedence: a blocking chunk wins (the lowest); then, lowest chunk first, an `input` failure, a chunk that never ran or waited behind the request's own chunks and was cut by the budget while no call was slow (`chunk_budget`), a throttle the request's own calls caused (`throttled_oversize`), and last an availability failure. A mask a chunk asked for is applied whatever the others came to.

- **Admission with headroom.** Before any call, a text is evaluated only when its estimate (one reserve per round of parallel calls, the first chunk being a round of its own since it is sent alone; on `bedrock_guardrail`, the chunks' reserves plus the region quota's waits) is at most half the evaluation's budget. Above that it is refused before any call as `chunk_limit` (more chunks than the budget admits) or, on `bedrock_guardrail` when quota waits push it over, `chunk_budget`. After admission, a chunk not started (less than a reserve left, the reserve capped at a quarter of the budget) or that waited and was cut by the budget is `availability` only when some started chunk's call took longer than twice the reserve (provider slow), else `chunk_budget` (`input`). The first chunk of every parallel-sending guardrail is sent alone and finishes, with its one retry, before the rest start; once a call has failed after taking longer than twice the reserve, or on its own timeout, no further chunk starts (calls in flight run on), so a hung provider holds the request for about one call.
- **A throttle is the request's own doing** only when the first chunk answered without a throttle and a later chunk was throttled (waited for a slot, or sent beside siblings), after the one retry a first-round chunk gets (the provider's `Retry-After` when at most half the time left, else 250 ms backoff, never longer than the call's reserve and never counted as provider time; a retry the deadline leaves no time for does not spend that budget). When the first (or only) chunk is itself throttled after its retry, every throttle of the evaluation is `availability`, as is every throttle on `bedrock_guardrail` (its calls are spaced under the quota). A client that left (cancelled context) is never `input`; a passed deadline follows the budget rule.
- **Overlap** is 4,096 bytes (Azure: 2,000 UTF-16 units), so a secret (a PEM key, a service-account JSON of about 3.5 KB) lies whole in one chunk on every guardrail but Azure, where only one up to 2,000 units does. Not covered: a custom pattern longer than the overlap, a context a cut separates by more than the overlap.
- **Known limits:** the lead-alone guarantee holds within one evaluation (a throttle caused by the same request's earlier calls, such as a previous stream block, reads as other traffic and fails open); a call that fails slow or times out stops the evaluation in every mode, so in Observe the chunks not yet started are not screened.
- **On a streamed block** the same rules hold with the block's bounds: a deadline of one piece timeout per round (the first piece is sent alone and is a round), at most four timeouts; a piece cut by it follows the time rule (slow = more than half the piece timeout). A throttled first-round piece is sent once more after a short backoff. `bedrock_guardrail` sends pieces one at a time with the buffered leg's spacer, one per block, so a throttle is outside traffic: `availability`, not retried. `trustguard` is not split: a streamed block above 65,536 bytes is refused before any call as `stream_block_too_large` (`input_too_large` / `chunk_limit`), and since the gateway does not split a single upstream server-sent event, one above 64 KiB cuts a TrustGuard stream in Enforce.

### Extras keys

| Key | Meaning |
|-----|---------|
| `failure_reason` | `transport` (call failed or non-2xx), `verdict_incomplete` (provider answered without covering what the policy asked), `config_invalid` (settings or credentials unusable, or provider refused the configuration), `decode_failed` (a chat body the gateway could not read), `input_too_large` (provider refused the content; the detail says how) |
| `failure_detail` | Optional. What was incomplete or refused (list below) |
| `failure_class` | `availability` or `input`, on every failure, so one query separates "provider down" from "client padded the input" across plugins |
| `chunk_count` | Additive. `alinia`, `azure_content_safety`, `openai_moderation`, `bedrock_guardrail`, `google_model_armor`. Provider calls the content was split into; set only when more than one. The whole content is screened |
| `failure_mode` | Additive. `trustguard`, `google_model_armor`, `alinia`. `closed` on a failure recorded by a `failure_mode: closed` policy; absent otherwise. On `google_model_armor` a `timeout` failure carries `timeout_failure_mode`'s stamp. Not a class: `failure_class` stays the real one; `closed` + `failed_closed` means an availability failure was refused in Enforce because the policy asked (in observe, `failed_open`). A closed policy whose settings do not parse is `config_invalid` / `availability` |
| `earlier_failure_detail` | `google_model_armor` only, additive. The `failure_detail` already recorded (e.g. `filter_not_in_template`) when an unappliable mask took `failure_detail` |
| `failure_policies` | `bedrock_guardrail` only. With `intervention_unparsed`, the AWS policy assessments the plugin does not read (e.g. `automated_reasoning_policy`) |

`failure_detail` values:

- `filter_not_executed`: a Model Armor filter was skipped, or an Alinia custom guardrail could not be scored.
- `filter_not_in_template`: the template does not enable it.
- `invocation_partial`: Model Armor ran only some filters, every `block_on` filter among them (`availability`).
- `intervention_unparsed`: Bedrock intervened and no policy type the plugin reads explains it.
- `anonymize_no_output`, `anonymize_unsupported_format`, `anonymize_encode_failed`: a mask that could not be applied.
- `provider_rejected_input`: a 4xx the provider answers for the content (on `bedrock_guardrail` only a `ValidationException` naming a content member).
- `throttled`: the provider's rate limit (HTTP 429; on `bedrock_guardrail` also `ThrottlingException` and `ServiceQuotaExceededException`). Class per the throttle rule above. A Bedrock call of at most 8 KiB is retried up to three attempts with exponential backoff inside its deadline and a per-credential retry budget; a longer call is sent once. The SDK still retries a 5xx or connection error.
- `chunk_limit`, `chunk_budget`, `throttled_oversize`: refused or cut for size, all `input` (rules in [How a chunked evaluation is read](#how-a-chunked-evaluation-is-read)); `chunk_budget` is `availability` instead when a provider was slow, a call ended on its own timeout or the client left. On `bedrock_guardrail`, `chunk_budget` also covers a request whose spacing and calls exceed half the budget; `throttled_oversize` is never used. For a TrustGuard stream block above one evaluate: `stream_block_too_large`.
- `timeout`: reason `transport`, `availability`, on `google_model_armor` and `alinia`. Model Armor: no answer within `timeout_seconds` or the gateway default (token minting included), a 504, a streamed block past its 2 s limit, or a chunk never sent because earlier calls were slow. Alinia: no answer within 10 s, a streamed block past 2 s, a 504, or a 503 persisting after the one retry. Other guardrails record a bare `transport`.
- `provider_quota_exhausted`: account out of credit or at its billing limit (OpenAI `insufficient_quota` / `billing_hard_limit_reached`, Azure "out of call volume quota"): reason `config_invalid`, `availability`, never `throttled`.
- `attachment_not_fetched`: TrustGuard, a URL attachment that could not be fetched, so the rest was evaluated without it: reason `verdict_incomplete`, `availability`, beside `attachments_not_fetched`.
- `answer_too_large`: a 2xx answer above what the gateway reads for that call: 1 MiB, or for TrustGuard twice the payload sent plus 64 KiB; a provider answering with more than it was sent is `input`.
- `payload_too_large`: TrustGuard only: a 413, or buffered text above 8 MiB (unescaped, attachments excluded).
- `coverage_partial`: Bedrock guarded fewer characters than sent: `input`.
- `provider_config_rejected`: a 4xx naming the configuration: `availability`.
- `unsupported_format`: a provider or format the gateway does not support.
- Or the category the provider left unanswered.

### Splitting limits per provider

Buffered text is split into chunks; more chunks than the ceiling is refused before any call as `input_too_large` / `chunk_limit`. Four calls run in flight except where noted. "Admitted" is half the evaluation budget (the admission rule above).

| Provider | Chunk size | Overlap | Max chunks | Evaluation budget (single call) | Admitted at |
|----------|-----------|---------|------------|--------------------------------|-------------|
| `bedrock_guardrail` | 24,000 bytes (24 text units) | 4,096 B | 10 (about 203 KB, 50,000 tokens) | 30 s (15 s) | 1.5 s a chunk |
| `google_model_armor` | 57,344 bytes | 4,096 B | 16 (about 856,000 B, 210,000 tokens) | `MODEL_ARMOR_TIMEOUT` default 15 s, or a longer `timeout_seconds` | ceiling keeps half in hand; a shorter `timeout_seconds` caps each call, not the ceiling |
| `azure_content_safety` | 10,000 UTF-16 units (whole conversation: system prompt, every message incl. tool results, tool-call arguments) | 2,000 units | 57 (about 458,000 units, 115,000 tokens) | 30 s (10 s) | 1 s a round |
| `openai_moderation` | 32,768 bytes (one text per request) | 4,096 B | 25 (about 721,000 B, 180,000 tokens) | 30 s (15 s default) | 2 s a round |
| `alinia` | 10,000 UTF-16 units, each sent with the same context | 2,000 units | 25 (about 202,000 units, 50,000 tokens) | 30 s (10 s) | 2 s a round |

- `bedrock_guardrail`: chunks go one at a time, spaced per request at the region's documented quota floor (50 text units/s, burst 200, in `us-east-1` and `us-west-2`; 25 and 25 elsewhere): the first burst at once, then each chunk waits for its units; no state is shared between requests. Each call is reserved 1.5 s, so the ceiling is 10 in every region. An estimate above half the budget is `input_too_large` / `chunk_budget`. A budget-cut chunk is `availability` only when some call took longer than 3 s. On a stream, pieces go one at a time, one spacer per block, and a block is held at most 8 s (four 2 s guard timeouts). Only the last user message (or the whole response) is sent.
- `google_model_armor`: 57,344 bytes plus the 8 KiB response correlation prompt fits the 65,536-token limit of the prompt injection, Responsible AI and CSAM filters. Masks of several chunks are mapped back onto the original; where chunks overlap, the union of spans is masked.
- `azure_content_safety`: Azure's own 400 for an oversize text stays `input`. A category missing from any chunk is `availability`. The F0 free tier (5 requests/s) does not give complete coverage of long conversations (`throttled_oversize`, refused in a mode that blocks).
- `alinia`: one policy evaluates every stage with `detection_config_id`, or the response with `response_detection_config_id` when set (the span's `detection_config_id` names the one used). At `pre_request` only the newest user message is evaluated (not the system prompt, earlier turns or tool results; one without text is skipped as `no_inspectable_input`, never replaced by an older one); at `pre_response` the last user message (its last 2,000 UTF-16 units) is sent as context and the answer as the evaluated message. Flagged when any chunk's `result.flagged` is; `recommendation.action` is recorded and never decides. A 429 or 503 is retried once (honouring `Retry-After` within the budget).
- All but `bedrock_guardrail`: a 429 is retried once on a first-round chunk.

### How each provider's answer is classified

A provider error is read from its status, error type and the structured fields of its envelope (target, `param`, `code`, field violations). Message text is read only where a row says so: the Bedrock guardrail member path and the Model Armor resource prefix.

| Provider | `input` | `availability` |
|----------|---------|----------------|
| `bedrock_guardrail` | An `ApplyGuardrail` 4xx not among the others, a `ValidationException` above all; `guardrailCoverage.textCharacters.guarded` below `total` (or a `total` with no `guarded`) unless a finding on the guarded part decides; a chunk judged only in part or whose intervention nothing explains | Anything the credential chain raises (an STS `AssumeRole` `ValidationError` for a malformed `role_arn` or `session_name`), credentials (`AccessDeniedException`, `UnrecognizedClientException`, `ExpiredTokenException`, signature errors, answered 400 or 403), a `ValidationException` whose every violation names `guardrailIdentifier` or `guardrailVersion` and echoes the configured value (any other member stays `input`), throttling and account quota (`ThrottlingException`, `ServiceQuotaExceededException`, always: the request's calls stay under the floor, so a throttle is other traffic), `ResourceNotFoundException`, a timeout, every 5xx. AWS's oversize-text error is undocumented, so the class is read from error type, status and, for the guardrail reference only, the members a `ValidationException` names and the values it echoes. `guardrail_id`, `version`, `role_arn` and `session_name` are validated when the policy is written |
| `google_model_armor` | A 400 or 413 about the content; a de-identify answer above 1 MiB (`answer_too_large`); a `block_on` filter ending `EXECUTION_SKIPPED` (above its token limit; also what a `PARTIAL` invocation blocks on); `throttled_oversize` | A 400 whose `google.rpc.BadRequest` field violation names the resource (`name`, `parent`) or whose message opens by calling the resource name, location or template invalid; `FAILURE`; a filter the template does not enable (`filter_not_in_template`); `EXECUTION_STATE_UNSPECIFIED` and any other non-skip state (`filter_state_unspecified`); a `PARTIAL` invocation in which every `block_on` filter ran; credentials, throttling, 5xx |
| `azure_content_safety` | A 400 in the `{"error":{"code","message","target"}}` envelope not naming the call's configuration; a 413; `throttled_oversize` | A 400 whose target is `api-version`, `categories` or `outputType`, or whose code names the api-version; 401, 403, 408, 429 (persistent on the first or only chunk, with every other throttle of the conversation), 5xx; a spent call volume quota (`provider_quota_exhausted`). The endpoint must carry an `api-version` when written or changed |
| `openai_moderation` | A 400 or 413 not naming the model or key; `throttled_oversize` | A 400 whose `param` is `model`, or whose `code` is `model_not_found`, `invalid_model` or `invalid_api_key`; 401, 403, 408, a 429 on the first or only request (with every other throttle of the evaluation), 429 `insufficient_quota` / `billing_hard_limit_reached` (`config_invalid` / `provider_quota_exhausted`), 5xx |
| `alinia` | A 413 or 422 (a message above 10,000 characters, more than 100 messages, an empty list); a 400 on an answer sent without its question because the request carried no user text (`provider_rejected_input`); an answer that flagged nothing while a custom guardrail could not be scored (`verdict_incomplete` / `filter_not_executed`), never recorded as allowed | A 400 on a call that carried the user question, 401 (key), 403 (moderations not enabled), 404 (configuration unknown to the key's organization) and a redirect (never followed): `config_invalid` / `provider_config_rejected`; a persisting 429 (`throttled`), a 504 or persisting 503 (`timeout`), a 502 and every other 5xx; an answer above 256 KiB (bare `transport`); absent or null `result.flagged` (`verdict_incomplete`) |
| `trustguard` | 413; buffered text above 8 MiB (`payload_too_large`); a streamed block above 65,536 bytes (`stream_block_too_large`); a 400 `invalid attachment` persisting after URL attachments are left out; an answer above twice the payload sent plus 64 KiB and at least 1 MiB (`response_too_large`); an unreadable payload; a transform that cannot be applied | Everything else, a 400 with any other body included; a URL attachment it could not fetch (`verdict_incomplete`, `attachment_not_fetched`) |

### Streamed legs and decisions

- **Same classification.** An `availability` failure records `failed_open` and releases the held text (under `failure_mode: closed`, treated like `input`). An `input` failure in a mode that blocks cuts the stream, recorded `failed_closed` on the policy that authored the cut (`blocked` and `degraded` for a mask over a finding), at the head and after it; at the head a failure that found nothing is refused with HTTP 403 `guardrail_input_uninspectable` instead (unless it carries a finding, which is cut). In observe: `failed_open`. An `input` failure never counts toward retiring a policy: a client padding a stream must not be able to switch inspection off. For `bedrock_guardrail`, `google_model_armor` and `openai_moderation` a stream `availability` failure fails **open**, as buffered does (`failure_mode: closed` excepted).
- **`bedrock_guardrail` on streams.** Every block calls ApplyGuardrail (quota per account and region, shared with buffered calls); each sends at most 8 KiB, spaced under the quota, so a throttle is other traffic. A throttled block is retried within its 2 s deadline (not when an earlier block of the stream was already throttled), then released as `availability` (`failed_open`); a throttle never retires the entry and later blocks of a throttled stream are not retried.
- **One cadence.** The stream runs on one head gate and cadence (`head_chars`, `min_chars_between_evals`, `max_hold_ms`): the first participating policy, in chain order, that owns stream options (ascending `priority`, then the more specific scope, then slug and id; `regex_replace` never owns them while another participant does). Raising these on a Bedrock policy changes the stream only when it comes first. Two options are not taken from the owner: `on_error` is `fail_open` whenever a guardrail takes part, and `max_accumulated_bytes` is the largest any participant asks for (each policy narrowed to its own window per block).
- **`on_error` is resolved per policy.** A failing policy that fails open is recorded `failed_open` and the chain carries on with the next policy on the same block; it neither cuts the stream nor stops later policies.
- **Decision.** When a policy's own provider call failed on at least one block and the stream was not cut, its `decision` is `failed_open` in enforce and observe alike, counted per policy (cancellation is not a failure). Precedence: a cut resolving this policy's own failed call as fail_closed (`failed_closed`), any other cut (`blocked`), a mask (`anonymized`), a finding (`reported`), a failed block (`failed_open`), else `allowed`; a positive finding is never hidden behind a missing inspection.
- **Streamed failures carry their reason.** `bedrock_guardrail`, `google_model_armor`, `openai_moderation` and `alinia` write `failure_reason`, `failure_detail` and `failure_class` (same vocabulary) on the stream entry's `extras`, once when the stream closes, whenever the policy's own call failed on at least one block, whatever the final `decision`. With several failed blocks the **first failure carrying a reason** is kept; the failure that authored a cut replaces an earlier one. A plugin not using the shared vocabulary carries no reason. If the closing call itself fails, the entry still gets `failed_open` and, when a reason is known, a minimal `extras` (`decision`, `failure_reason`, `failure_class`, `failure_detail`).
- **Retirement.** A policy whose provider fails on three blocks in a row is not called again for the stream: its span keeps `failed_open` with `streaming.fallback_reason: entry_retired`, and `guard_calls` stays short of `evals_total`. Only `availability` failures count.

### Availability with a usable mask, and masks that cannot be applied

An `availability` failure records `failed_open` and forwards in every mode (`failure_mode: closed` excepted). When a usable mask exists (Model Armor `sdp_action: anonymize` with a `block_on` filter the template does not enable), it is still applied: the decision is `anonymized` and the event also carries `failure_reason: verdict_incomplete`, `failure_detail: filter_not_in_template`. A filter skipped for the content's size does not keep the mask (the other filters did not judge this content): a mode that blocks refuses it (`failed_closed`).

A mask the gateway cannot apply blocks in a mode that blocks. When Model Armor or Bedrock flags sensitive data in an anonymize configuration but the masked text cannot be written back (no masked output, a format that cannot be re-encoded, an encode failure), forwarding the original would send what the policy ruled out, so the request is refused with the policy's own block (HTTP 403 `guardrail_blocked` or `model_armor_blocked`) and a stream is cut. The entry records `decision: blocked`, `degraded: true`, `degraded_reason` set to `anonymize_no_output`, `anonymize_unsupported_format` or `anonymize_encode_failed`, `failure_reason: verdict_incomplete`, the same value in `failure_detail`, and `failure_class: input`. Observe applies no mask and never reaches this. This is the one `input` failure that is not `failed_closed`.

## Native Amazon Bedrock Runtime calls (`native_bedrock_passthrough`)

A call to a native Bedrock Runtime route (`/{slug}/model/{modelId}/converse`, `converse-stream`, `invoke`, `invoke-with-response-stream`) is relayed as the client sent it, so policies cannot rewrite it as on a translated call. Three outcomes are recorded in `policy_chain[]` under the entry name **`native_bedrock_passthrough`** (constant `appplugins.BedrockNativePassthrough`):

| Entry | When | `decision` | Extras |
|-------|------|------------|--------|
| A plugin that did not run | `prompt_template`, `tool_injection`, `prompt_compression`, `semantic_cache`: they transform the request and have nowhere to write on a relayed call | none (`skipped: true`) | `stage`, `skipped: true`, `skip_reason: native_bedrock_passthrough` |
| A mask that could not be applied | A masking policy (`regex_replace`, `trustguard`, `bedrock_guardrail`, `google_model_armor`) changed the text and the change could not be carried onto the client's bytes safely. The call is blocked with HTTP 403 (`AccessDeniedException`), error type `native_bedrock_passthrough`; a stream ends with the stream's `validationException` frame. An AWS error response counts (its body typically echoes the input) | `block` | `decision: blocked`, `stage` (`pre_request` or `pre_response`), `mode`, `failure_reason: mask_not_applicable:<cause>`, `failure_class: input`, `failure_detail: anonymize_no_output`, `degraded: true`, `degraded_reason: <cause>`, `streamed: true` on a stream |
| A refusal | A non-masking policy rewrote the call (a tool filter, a per-tool limit stripping a tool, a model downgrade). Blocked with HTTP 403 (`AccessDeniedException`), error type `native_bedrock_passthrough`; a stream ends like a block verdict | the policy's own (`block`) | the error of the block |

`failure_reason` is `mask_not_applicable:` plus one of these additive causes:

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
| `error_response` | The response is an AWS error, never masked |
| `reasoning_not_maskable` | A stream window holds model reasoning |
| `tool_call_not_held` | A stream window holds a tool call the guard could not hold whole, or of a family whose tool calls are not understood |
| `already_released_text` | The mask reaches text the client has already read |
| `already_released_input` | The removed text is in tool input or reasoning already released |
| `glued_plumbing_text` | The removed text runs across stream frames and one holds text no delta of the model wrote, only a field the view adds |
| `no_inspected_window` | The verdict does not name a window of the held text |
| `tool_input_not_maskable` | The mask is not a replacement inside a string of the tool input, or the input is not valid JSON or does not read back exactly |
| `tool_frames_not_rewritable` | The held frames of a tool call cannot be rewritten |

A blocked entry is written once per kind of cause per request or stream; observe never produces one. `on_mask_failure` is not a setting: a mask that cannot be applied always blocks in a mode that blocks, and a policy still storing the key keeps loading with it ignored.

## Budget partition (`token_rate_limiter`)

An LLM Budget whose `group_by` splits its counter (by request header, caller subject or token claim, including `limit_per: header`) says on every entry which counter the request was counted in. Absent on a budget without `group_by`.

| Key | Meaning |
|-----|---------|
| `group_by` | `header`, `subject` or `claim` |
| `group_by_header` | The configured header name, as configured (`header` only). No other request header is ever recorded |
| `group_by_claim` | The configured claim name (`claim` only) |
| `group_by_value` | The value the request was counted under: the header's value, the caller subject or the claim's value, cut at 256 characters with a trailing `…`. Absent when the request carried none and counted against the policy's shared counter |
| `group_by_value_withheld` | `true` when the configured header is a credential header and the request sent it: `authorization`, `proxy-authorization`, `cookie`, `x-api-key` and every header the body redaction replaces, plus any name containing `auth`, `cookie`, `token`, `secret`, `password`, `passwd`, `apikey`, `api-key`, `api_key`, `credential` or `signature`, or ending in `-key` / `_key`. Its value is never recorded, and `counter_key` shows `:hdr:[REDACTED]` in its place |

## Counter-store (rate-limit / budget) failures

`rate_limiter`, `per_tool_rate_limiter` and `token_rate_limiter` read and write a Redis counter on every call. An outage is **TrustGate's own infrastructure**, which fails open in every mode, enforce included: `decision: failed_open`, forwarded, chain carries on (enforce, throttle or observe). This covers a failed read and a failed record/accrue; a read that succeeded but failed to persist never becomes a refusal.

Exceptions:

- **`token_rate_limiter` with `partition: key`.** A failed read in enforce records `failed_closed` and refuses with HTTP 503, error type `budget_unavailable`. Observe keeps `failed_open`, a failed accrual after the response still fails open, and every other partition and plugin fails open.
- **Carrying a counter of the previous key layout (until 2027-02-01).** `token_rate_limiter` carries a counter written before its keys named the measure into its new key once. A Redis error during that carry on the pre-request read fails closed like a failed `partition: key` read in enforce. Anywhere else it records no `failed_open` decision and no `counter_unavailable` extras, only logs the warning `token_rate_limiter: legacy counter not carried over` with `stage` and `error_class`, and the counter goes on without the carried total.
- **A canceled or timed-out request is not an outage.** If the request was already canceled or past its deadline, the failure is a symptom of that: no `failed_open`, no `counter_unavailable` extras, no warning; the plugin's error propagates as it would otherwise.

Extras:

| Key | Meaning |
|-----|---------|
| `failure_reason` | Always `counter_unavailable` |
| `failure_detail` | The failed operation: `read` / `record` (`rate_limiter`, `per_tool_rate_limiter`), plus `acquire` for `rate_limiter`'s `max_parallel` slot, or `read_counter` / `record_tokens` / `record_cost` (`token_rate_limiter`) |
| `failure_error_class` | Kind of failure, from a closed set. A Redis error reply gives its lowercase code: `readonly` (a replica), `oom`, `misconf`, `noperm`, `noauth`, `wrongpass`, `loading`, `busy`, `masterdown`, `execabort`, `noscript`, `wrongtype`, `moved`, `ask`, `clusterdown`, `crossslot`, `tryagain`, `noreplicas` or `err`; any other code `redis_other`. Otherwise `timeout`, `connection` or `unknown`. Never the error text |

`failure_error_class` tells a store that refuses writes (a replica, `maxmemory` under `noeviction`, a failing bgsave) from one that is down, including on a hybrid data plane whose logs are not collected centrally. For `rate_limiter`'s MULTI/EXEC write the class carries the refused command's code (`readonly`, `oom`, `misconf`), not `execabort`. The `counter store call failed` warning carries the same value as `error_class`. On Redis older than 7 a write refused inside a Lua script (`token_rate_limiter`, `per_tool_rate_limiter`) reports `err`.

A record failure never wipes what the read already established: `rate_limiter` keeps `rate_limit_exceeded`, `current_count` and `limit`; `token_rate_limiter` keeps `provider`, `model` and any cost-cap fields. With `max_parallel` set, `rate_limiter` also carries `max_parallel` (the cap), `current_parallel` (requests in progress for the same counter, this one included when it got a slot) and `parallel_exceeded` (`true` when over the cap: refused in Enforce and Throttle, let through in Observe); all omitted when `max_parallel` is unset or the check did not run.

`rate_limiter` in throttle or observe whose read already found the window exceeded and whose record then fails keeps the `throttle` / `observe` decision over `failed_open` (`failure_reason: counter_unavailable` still travels). As a second layer, any observe-mode policy that fails with an error of its own (from a plugin that did not already fail itself open) is forwarded, not surfaced as a gateway error.

## Ran but had nothing to evaluate (`per_tool_rate_limiter`)

A `policy_chain[]` entry normally exists only when the plugin recorded something (the builder drops a span with no decision, extras, score or error). `per_tool_rate_limiter` on a `pre_request` leg whose request declares no tools, or none matching a rule, records `skipped` / `skip_reason` (additive, only on these entries) so it does not look like a policy never attached:

| Key | Meaning |
|-----|---------|
| `stage` | `pre_request` |
| `skipped` | Always `true` |
| `skip_reason` | `no_tools` (no tool declared, no tool result to count, or an MCP call with no tool name) or `no_matching_rule` (tools present, none matches a rule) |

The entry carries **no `decision`** (never allowed, blocked or `flagged`). Opt-in per plugin; every other plugin that records nothing is still dropped. It does not distinguish "not evaluated" from "not attached to this consumer".

## TrustGuard failures

`trustguard` classifies failures like the providers above, so by default an outage never cuts the client's request but content it cannot inspect does. `failure_mode: closed` (default `open`) makes an `availability` failure be refused like an `input` one, keeping the class. A TrustGuard block (a finding) and a 429 rate limit are the guard's answers, not failures, and always block.

| `decision` | Request |
|------------|---------|
| `failed_open` | An `availability` failure in any mode (default `failure_mode: open`), or any failure in observe: forwarded uninspected; the chain carries on |
| `failed_closed` | An `input` failure in enforce or throttle, or an `availability` failure in enforce or throttle with `failure_mode: closed`: HTTP 403 `guardrail_input_uninspectable`; a stream is cut |
| `blocked` | A confirmed transform that could not be applied, in enforce or throttle: the finding's own block (`trustguard_blocked`), `degraded: true`, `failure_reason: transform_failed` |

`on_error`, `on_timeout`, `timeout`, `streaming.on_error` and `streaming.guard_timeout` are not settings: a stored policy keeps loading and they are ignored. Every call is bounded by the deployment-wide `TRUSTGUARD_TIMEOUT`; a streamed block waits for the shorter of that and the 2 s stream guard timeout and sends at most a 64 KiB tail window. `extras.failed_open` / `failed_closed` is set to match; an `availability` failure is never refused with HTTP 502, 503 or 504.

**Attachments.** The resolver takes exactly one of `data` (standard base64) or `url` (`http`/`https`); a `file_id`, a `gs://` or `s3://` URI, a non-base64 data URL and a part with no content are never sent (they would turn the whole evaluate into a 400). The text beside them is still inspected and `extras.attachments_not_inspected` (additive, absent when none) counts those left out; a request whose only content is such an attachment is skipped (`skip_reason: no_inspectable_input`) with the same count. A URL attachment is fetched by TrustGuard, which answers 400 `invalid attachment` for any it cannot resolve (CDN down, URL behind authentication, a refused address): the gateway then evaluates the text once more with URL attachments left out, keeping data ones, counted in `attachments_not_inspected` and `attachments_not_fetched`. A Gemini Files API URI (`generativelanguage.googleapis.com/.../files/...`) needs the caller's API key, so it is never sent and is counted the same way. The first call has the whole budget; the second happens only when at least a quarter of it is left, under the same deadline. It is recorded `failure_reason: verdict_incomplete`, `failure_detail: attachment_not_fetched`, `failure_class: availability`, so it alerts; a verdict on the text applies as any other. A rejection on the second call comes from a data attachment and is `input`.

`extras.failure_class` says whose failure it was and `extras.failure_reason` names the cause. The same token labels `trustguard_evaluate_failures_total{reason}`:

| `failure_reason` | Cause |
|------------------|-------|
| `transport` | The call failed, or returned a non-2xx status other than the ones below. `availability` |
| `timeout` | No answer within `TRUSTGUARD_TIMEOUT` |
| `unauthorized` | `/v1/evaluate` answered 401 (after one token refresh) or 403, or `/v1/token` answered 400, 401 or 403 |
| `entitlements_unavailable` | `/v1/evaluate` answered 503 with `{"error":"rate limit entitlements unavailable"}`; any other 503 (a load balancer or proxy in front of TrustGuard, or another TrustGuard refusal) is `transport` |
| `credentials_missing` | No `TRUSTGUARD_CLIENT_ID` / `TRUSTGUARD_CLIENT_SECRET` on the gateway |
| `base_url_missing` | No `TRUSTGUARD_BASE_URL` on the gateway |
| `transform_failed` | TrustGuard asked for a mask the gateway could not write back; `degraded_reason` says which step (`transform_no_payload`, `transform_unsupported_path`, `transform_encode_failed`). `input`: a mode that blocks refuses the call and cuts a stream (`decision: blocked`). Observe never reaches it |
| `payload_too_large` | `/v1/evaluate` answered 413, or buffered text above 8 MiB (unescaped, attachments excluded) was refused before the call. `input` |
| `stream_block_too_large` | A streamed block above the 65,536-byte evaluate window, refused before any call (detail `chunk_limit`); replaces `payload_too_large` here. `input` |
| `response_too_large` | 2xx body above twice the payload sent plus 64 KiB (at least 1 MiB); a faithful echo, attachments included, fits. `input` |
| `attachment_rejected` | 400 `invalid attachment` even after URL attachments were left out: an attachment sent as data could not be decoded. A URL it could not fetch is `verdict_incomplete`. `input` |
| `verdict_incomplete` | With `failure_detail: attachment_not_fetched`: a URL attachment could not be fetched, so the text was evaluated without it, or, with too little budget for the second call, not evaluated. A returned verdict applies; recorded so it alerts. `availability` |
| `config_invalid` | Stored settings could not be parsed. `failed_open`, except `failed_closed` under `verified_consent` |
| `gateway_id_missing` | The request carried no gateway id. `failed_open`, except `failed_closed` under `verified_consent` |
| `payload_unreadable` | The gateway could not read the body. `input` |
| `tool_call_id_missing` | `verified_consent`: a `tools/call` with no tool call id, sent or derived. No evaluate call. Always `failed_closed` |
| `personal_credential_missing` | `verified_consent`: the caller did not authenticate with an external OAuth JWT. No evaluate call. Always `failed_closed` |
| `consent_not_enforced` | `verified_consent` on a policy in `observe` mode: the call is refused instead of forwarded unverified. No evaluate call. Always `failed_closed` |
| `consent_endpoint_insecure` | `verified_consent`: `TRUSTGUARD_BASE_URL` is not HTTPS (plain HTTP only to a loopback host) or carries credentials, a query or a fragment. No evaluate call. Always `failed_closed` |
| `consent_not_verified` | `verified_consent`: `/v2/evaluate` answered 2xx without `consent_verified: true`, or in shadow. Always `failed_closed` |

The plugin calls TrustGuard's `/v1/token` (with its `collector_id`) and `/v1/evaluate`; a `tools/call` on a policy with `verified_consent` goes to `/v2/evaluate` instead, without following redirects. Answer counting by `X-TrustGuard-Engine` is in [Operational metrics](operational-metrics.md#trustguard-policy).

**Streamed decision.** The stream records one decision, its strongest action: a cut (`blocked`), a mask (`transformed`), a finding that changed nothing for the client (`reported`), else `allowed`. When the client leaves mid-stream TrustGuard still inspects what was left, so a block it answers then, or a mask that cannot be applied, is `reported`: nothing was left to cut. It is the decision, score and score label a buffered response records for the same answer, except for a TrustGuard plan limit (429): it refuses a buffered response as `rate_limited` and cuts a stream already under way as `blocked`. `findings_count` counts the distinct findings that left the text as it was, so one that cut or was masked is not in it.

**Repeated tool calls (Runaway execution).** TrustGuard counts them in what one evaluate carries, so what it can stop depends on the leg:

- *Request.* It reads the history the client sends, with the id of every tool call and tool result. A request that sends only the new turn (`previous_response_id`) carries no history to count. Gemini calls without an id are sent as the function name, then `name_2`, `name_3`: unique in one request only. In the OpenAI Responses API only `function_call` and `custom_tool_call` items are sent, not the built-in ones such as `local_shell_call` and `mcp_call`. A tool result the client reported as failed carries `is_error: true`, so TrustGuard can stop a call that keeps failing sooner: Anthropic's `is_error`, Bedrock's `status: error` and a non-empty `error` in Gemini's `response`. OpenAI's and Cohere's dialects cannot report it, so there every repeated call has the normal limit. A policy that rewrites the request before TrustGuard, such as `regex_replace`, drops the mark of Anthropic and Bedrock and, on native Bedrock routes, the `added_by` mark described next, so a repeated call may not be stopped. Running TrustGuard first keeps both marks, but TrustGuard then receives the text before that policy rewrites it. On native Amazon Bedrock routes the strings no message holds (tool descriptions, reasoning, documents) are sent as one more `user` message with `added_by: "gateway"`, so TrustGuard inspects them without taking them for something the user wrote. The mark is absent when a block the gateway does not model (`guardContent`, `searchResult`) or an image or document comes after the last tool calls, since its text may be the user's answer. The message then counts as the user's, so a repeated call may not be stopped. The model never receives that message.
- *Buffered response.* The tool calls of the response travel in one evaluate, and a block is a 403. In the OpenAI Responses API only `function_call` items are read: `custom_tool_call` and the built-in ones are not counted.
- *Streamed response.* The status is already 200 when the calls arrive, so a block cuts the stream and is never a 403. A policy that blocks sends each block's calls once and does not repeat the ones already released, so identical parallel calls that fall in different blocks are not counted together.

A finding with `not_executed: true` (in `findings[]`, additive, absent when false) is a control that did not run, not a detection. When it carries no `outcome` it never gives the block its reason or the event its score label. TrustGuard also refuses content a control could not inspect, or a failure under a closed failure mode, with such a finding and an `outcome` (such as `guard_payload_too_large` or `guard_failed_closed`): it gives the reason and the label unless a control that ran took the same action. Its `evidence.reason` is an internal code and never reaches the client.

The primary finding is the one whose `outcome.action` is the response's `status`, by confidence, so a control in Monitor does not name a block another control made. When Runaway execution blocks together with another control, the client gets its reason and code, and the score label is still the primary finding's.

It fails open like every other control: with `failure_mode: open` a repeated call goes through while TrustGuard is unreachable. Set `failure_mode: closed` on a policy in enforce where stopping it must be guaranteed: every request TrustGuard cannot evaluate is then refused with 403, not only the repeated ones.

**A response cut mid-stream.** The client already has a 200 and the provider attempt succeeded, so the event's `status.outcome` is `blocked` when a guardrail policy recorded the cut as `blocked`. That includes a cut the gateway makes over a tool call too large or malformed to inspect, recorded on the enforcing policies, or only on those that masked the last inspected block. The attempt keeps its own outcome. A cut recorded `failed_closed` (content that could not be inspected) or `rewrite_unapplied` (`regex_replace`, which is not a guardrail) keeps the attempt's outcome, as does a refusal sent with its own error code.

**Streamed response leg.** The plugin resolves a failure itself: it allows the block so later policies still inspect it (with `failure_mode: closed` an `availability` failure cuts like `input`), and the closing event carries `failed_open` with the last `failure_reason`. A finding TrustGuard only reported (a control in Monitor, or any finding of a policy in observe) keeps `decision: reported` over it, with `failed_open: true` and the `failure_reason` beside it. An `input` failure in a mode that blocks (a 413, an unappliable transform) cuts instead: `failed_closed` (`blocked` and `degraded` for the transform) with its `failure_reason` and `failure_class`. After three failed blocks in a row the policy stops calling TrustGuard for the stream (`streaming.fallback_reason: segmentation_unavailable`); an `input` failure does not count and an answered block resets the count. A cut stream reports `blocked` even if earlier blocks failed open (still counted in `trustguard_evaluate_failures_total`). `trustguard_stream_evals_total` / `trustguard_stream_responses_total` label a failed-open stream `outcome="failed_open"`, ranked just below `blocked`; on a route with two TrustGuard policies read the other one's span. Without a stream identity (telemetry disabled, so no trace) nothing is recorded per stream: each failed block fails open on its own and inspection never retires.
