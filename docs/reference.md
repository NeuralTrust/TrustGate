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
throttle. Reference: [Policies](https://docs.neuraltrust.ai/trustgate/policies/overview).

Traffic labels, which classify requests without blocking them, are a gateway
feature rather than a policy: see [traffic-labels.md](llm-proxy/traffic-labels.md).
