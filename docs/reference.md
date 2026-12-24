# Endpoints, providers and policies

Back to the [README](../README.md).

## Endpoints

Every path is relative to the application slug, `/{application}/...`.

| Path | Dialect |
|---|---|
| `/v1/chat/completions` | OpenAI Chat Completions |
| `/v1/responses` | OpenAI Responses |
| `/v1/messages` | Anthropic Messages |
| `/v2/chat` | Cohere Chat v2 |
| `/v1beta/models/{model}:generateContent`, `:streamGenerateContent` | Gemini (also the Vertex AI paths) |
| `/model/{model}/converse`, `/converse-stream`, `/invoke`, `/invoke-with-response-stream` | Native Bedrock Runtime |
| `/v1/embeddings`, Gemini `:embedContent` / `:batchEmbedContents`, Vertex `:predict` | Embeddings |
| `/v1/rerank` | Rerank |
| `/v1/images/generations`, `/edits`, `/variations` | Images |
| `/v1/audio/speech`, `/v1/audio/transcriptions` | Audio |
| `/v1/files` | Files |
| `/v1/models` | The models this application may call |

Per-dialect detail: [endpoint reference](https://docs.neuraltrust.ai/trustgate/endpoints/chat).

## Model types

Text models (Chat Completions, Responses, Messages, Cohere Chat, Gemini) work
with every provider below. Other types (endpoints in the table above):

| Model type | Providers |
|---|---|
| Text (native Bedrock Runtime) | AWS Bedrock |
| Embeddings | OpenAI, Azure OpenAI / Foundry, AWS Bedrock, Vertex AI, Mistral, Cohere, IBM watsonx.ai, OpenAI-compatible endpoints |
| Reranking | Cohere |
| Images | OpenAI, Azure OpenAI / Foundry, OpenRouter, OpenAI-compatible endpoints |
| Speech (text-to-speech, speech-to-text) | OpenAI, Azure OpenAI / Foundry, Groq, Mistral, OpenRouter, OpenAI-compatible endpoints |
| Files | OpenAI, Azure OpenAI / Foundry, OpenRouter, xAI, Mistral, Anthropic |

## Providers

OpenAI, Anthropic, Azure OpenAI / Foundry, AWS Bedrock, Amazon SageMaker, Google
AI Studio, Vertex AI, Mistral, Groq, DeepSeek, xAI, Cerebras, OpenRouter, Cohere,
Moonshot AI, IBM watsonx.ai, DigitalOcean. Any OpenAI-compatible endpoint (vLLM,
Ollama, LM Studio, …) also works. Per-provider requirements:
[Model providers](https://docs.neuraltrust.ai/trustgate/registry/models).

## Policies

A policy is attached to applications or to all traffic and runs in ordered
stages before and after the request and response, including each streamed chunk.

| Group | Policies |
|---|---|
| Traffic control | Rate Limiter, Request Size Limiter, Per-Tool Rate Limiter |
| Quota | LLM Budget (tokens or dollars, shared or per application, model or API key) |
| Routing | Model Allowlist, Tool Allowlist, Semantic Cache |
| Prompt management | Prompt Template, Prompt Compression |
| Tool governance | Tool Injection |
| Guardrails | TrustGuard, OpenAI Moderation, Azure Content Safety, AWS Bedrock Guardrail, Google Model Armor, Alinia, Regex Replace |

Most policies enforce or observe (a dry run that still records); Per-Tool Rate
Limiter and Tool Injection only enforce, and Rate Limiter can also throttle.
Model Allowlist and Tool Allowlist are not returned by `GET /v1/policies-catalog`.
Reference: [Policies](https://docs.neuraltrust.ai/trustgate/policies/overview).

## MCP policy scope

A policy attached to an MCP consumer runs on every `tools/call` of that
consumer. The optional `mcp_scope` field narrows it, so one policy can cover
"DLP for Finance on Snowflake" instead of one consumer per audience:

| Field | Selects |
|---|---|
| `registry_ids` | Calls to any tool of these registries. |
| `tools[{registry_id, tool}]` | Calls to one tool of one registry, by the upstream's native tool name. |
| `groups` | The caller's group (the IdP `externalId` when the group has one, otherwise its display name). |
| `except_groups` | Callers to remove after a positive `groups` match. |

Destination (`registry_ids`, `tools`) and principal (`groups`) combine with AND
inside one policy; an empty list means "any". Across policies the result is the
union. A policy scoped to one tool replaces the registry-wide policy of the same
slug on that tool only where it applies to the caller; other slugs keep running.
There is no `users` dimension (422). On LLM and A2A consumers destination fields
are rejected (422 on attach) and `groups` does not gate. API-key callers are not
gated by `groups`. Without `mcp_scope` the policy runs consumer-wide.

## Sessions

Every proxied LLM request gets one session id (the conversation id), echoed in
the `X-Session-Id` response header and used by telemetry (`trustgate.session_id`),
the TrustGuard plugin and the session store that threads OpenAI Responses turns
(`previous_response_id`). On by default; `session_config.enabled: false` turns
it off.

The first valid value wins, in this order: the configured header
(`session_config.header_name`, default `X-Session-Id`); well-known client
headers (`X-TG-Session-Id`, `X-OpenWebUI-Chat-Id`, `X-Claude-Code-Session-Id`,
`session_id`, `session-id`, `x-session-affinity`, `Helicone-Session-Id`,
`x-litellm-session-id`, `x-litellm-trace-id`); any `x-<vendor>-session-id`
header; the configured body field (`session_config.body_param_name`); the
Responses `conversation` id; the session recorded for `previous_response_id`
(kept for `SESSION_STORE_TTL`, default 1h); otherwise a generated UUIDv7. Behind
ingress-nginx, `session_id` is dropped unless `enable-underscores-in-headers` is
`"true"`. On APIs other than OpenAI Responses a generated id stands for one
stateless request: it is echoed but hidden from telemetry and the session store.

An MCP `tools/call` carries to TrustGuard, on the request and the response, the
conversation id its client sends, and telemetry records it as
`trustgate.session_id`. The first valid value wins: `params._meta`
`ai.neuraltrust/sessionId`; the `X-Session-Id` header; then the `_meta` keys MCP
clients already send: `openai/session` (ChatGPT), `session_id` inside
`x-codex-turn-metadata` (Codex), `antigravity.google/root_conversation_id` and
`antigravity.google/conversation_id` (Antigravity). For Codex and Antigravity, a
subagent's calls carry the id of the conversation that started it; any other
client must send that id itself. An id is at most 256 letters, digits and
`._:-/+=`; any other value, and an `X-Session-Id` sent more than once, is skipped
and the call goes on. The calls of a Code Mode program carry the id of the
request that ran it. A call to an A2A agent carries the agent's `contextId` to
TrustGuard instead; telemetry still records the client's id.

The client chooses this id, so a TrustGuard limit per session bounds a
conversation, not a user. To bound a person, limit per user. A limit per session
that counted MCP calls per user, because they carried no session, counts per
conversation once the client sends an id.

A client that sends none of these has no session: the gateway never generates one
on MCP. Claude Code and Cursor send none today. `session_config.enabled: false`
turns this off too; the rest of `session_config` does not apply to MCP. A call
the rate limit refuses is recorded without one. `Mcp-Session-Id` names a
connection, not a conversation: it is recorded apart, as
`trustgate.mcp_session_id`.

## Pricing and cost

Prices are USD per token. An LLM registry's `pricing` field sets contract rates:
`overrides` gives absolute per-token rates for exact model slugs or `*` globs
(most specific match wins); `discount` is the fraction off the models.dev list
price (`0.2` is 20% off, not a multiplier), used only when no override matches.
Rates resolve in order: the LLM Budget policy's `custom_pricing` (that policy
only), a registry override, the registry discount on the models.dev price, the
models.dev price, otherwise unpriced (no `cost` on the event). The registry that
served the request applies.

Cached prompt tokens bill at `cache_read` and `cache_write` rates; an unset rate
bills at the plain input rate, an explicit `0` is honoured. TrustGate computes no
invoice: summing `cost.total_usd` over telemetry estimates spend and matches the
provider's invoice only if registry `pricing` matches the rates actually billed.
