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

The [endpoint reference](https://docs.neuraltrust.ai/trustgate/endpoints/chat)
covers what each dialect keeps across providers.

## Model types

Text models (Chat Completions, Responses, Messages, Cohere Chat and Gemini) work with every provider below.
The other types are served by the providers that offer them:

| Model type | Endpoints | Providers |
|---|---|---|
| Text | Chat Completions, Responses, Messages, Cohere Chat, Gemini | All providers |
| Text (native) | Bedrock Runtime (Converse, InvokeModel) | AWS Bedrock |
| Embeddings | `/v1/embeddings`, Gemini `:embedContent` / `:batchEmbedContents`, Vertex `:predict` | OpenAI, Azure OpenAI / Foundry, AWS Bedrock, Vertex AI, Mistral, Cohere, IBM watsonx.ai, OpenAI-compatible endpoints |
| Reranking | `/v1/rerank` | Cohere |
| Images | `/v1/images/generations`, `/edits`, `/variations` | OpenAI, Azure OpenAI / Foundry, OpenRouter, OpenAI-compatible endpoints |
| Speech: text-to-speech | `/v1/audio/speech` | OpenAI, Azure OpenAI / Foundry, Groq, Mistral, OpenRouter, OpenAI-compatible endpoints |
| Speech: speech-to-text | `/v1/audio/transcriptions` | OpenAI, Azure OpenAI / Foundry, Groq, Mistral, OpenRouter, OpenAI-compatible endpoints |
| Files | `/v1/files` | OpenAI, Azure OpenAI / Foundry, OpenRouter, xAI, Mistral, Anthropic |

## Providers

- OpenAI
- Anthropic
- Azure OpenAI / Foundry
- AWS Bedrock
- Amazon SageMaker
- Google AI Studio
- Vertex AI
- Mistral
- Groq
- DeepSeek
- xAI
- Cerebras
- OpenRouter
- Cohere
- Moonshot AI
- IBM watsonx.ai
- DigitalOcean

Any OpenAI-compatible endpoint also works (vLLM, Ollama, LM Studio, …).

What each one needs is in [Model providers](https://docs.neuraltrust.ai/trustgate/registry/models).

## Policies

A policy is attached to applications, or to all traffic, and runs in ordered
stages before and after the request and the response, including on each streamed chunk.

| Group | Policies |
|---|---|
| Traffic control | Rate Limiter, Request Size Limiter, Per-Tool Rate Limiter |
| Quota | LLM Budget (tokens or dollars, shared or per application, model or API key) |
| Routing | Model Allowlist, Tool Allowlist, Semantic Cache |
| Prompt management | Prompt Template, Prompt Compression |
| Tool governance | Tool Injection |
| Guardrails | TrustGuard, OpenAI Moderation, Azure Content Safety, AWS Bedrock Guardrail, Google Model Armor, Alinia, Regex Replace |

Most policies can enforce or observe (a dry run that still records);
Per-Tool Rate Limiter and Tool Injection only enforce, and Rate Limiter can also
throttle. Model Allowlist and Tool Allowlist run like any other policy but are not
returned by `GET /v1/policies-catalog`. Reference:
[Policies](https://docs.neuraltrust.ai/trustgate/policies/overview).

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
union. A policy scoped to one tool replaces the registry-wide policy of the
same slug on that tool only where it applies to the caller; every other slug
keeps running. There is no `users` dimension, and a request that carries one is
rejected with 422. On LLM and A2A consumers the destination fields are never
accepted (422 on attach) and `groups` does not gate. Callers that authenticate
with an API key are not gated by `groups`. Without `mcp_scope` the policy runs
consumer-wide.

## Sessions

Every proxied LLM request gets one session id, treated as the id of the
conversation. It is echoed in the `X-Session-Id` response header and is used by
telemetry (`trustgate.session_id`), the TrustGuard plugin and the session store
that threads OpenAI Responses turns (`previous_response_id`). Sessions are on by
default; `session_config.enabled: false` turns them off.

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

## Pricing and cost

Prices are USD per token. An LLM registry's `pricing` field sets contract
rates: `overrides` gives absolute per-token rates for exact model slugs or `*`
globs (the most specific match wins), and `discount` is the fraction off the
models.dev list price (`0.2` is 20% off, not a multiplier), used only when no
override matches. Rates resolve as: the `custom_pricing` of the LLM Budget
policy (that policy only), a registry override, the registry discount applied
to the models.dev price, the models.dev price, otherwise unpriced (no `cost` on
the event). The registry that served the request is the one that applies.

Cached prompt tokens bill at `cache_read` and `cache_write` rates; an unset
cache rate bills at the plain input rate, and an explicit `0` is honoured.
TrustGate computes no monthly invoice: summing `cost.total_usd` over telemetry
events estimates spend, and matches the provider's invoice only if the
registry `pricing` matches the rates actually billed.
