# TrustGate overview

What TrustGate does, its capabilities and defaults. See the [README](../README.md) and the [documentation index](README.md).

## What TrustGate does

Applications, coding agents and autonomous agents call TrustGate instead of
calling providers, tool servers and other agents directly. TrustGate identifies
the caller, decides where the call may go and which policies apply, and records
what happened.

| Traffic | What clients reach through it |
|---|---|
| **LLM** (proxy) | 17 model providers, through the API dialect the client already speaks. |
| **MCP** | Upstream MCP servers and OpenAPI services exposed as tools, aggregated behind one endpoint. |
| **Agents** | Other agents over A2A (0.3 and 1.0), with pinned cards, task ownership and delegated identity. |

All three share one admin API, one identity model, one policy engine and one
telemetry pipeline. Planes, ports and Config Sync:
[architecture](architecture/README.md).

## Capabilities

- **Any client dialect, any provider.** OpenAI Chat Completions and Responses,
  Anthropic Messages, Gemini and Vertex AI, and Cohere Chat are translated to
  whichever provider serves the request, streaming included; native Bedrock
  Runtime calls are forwarded to AWS Bedrock without translation (policies can
  still mask text in them). Claude Code, Codex, the Gemini CLI and stock SDKs
  work by changing the base URL. Endpoints, model types and providers:
  [reference](reference.md).
- **Routing that survives outages.** Single-model routing, fallback chains with
  triggers and an attempt budget, smart routing across two or three ordered
  models that keeps a conversation on one and upgrades the harder turns, and
  load balancing (round-robin, weighted round-robin, least connections, lowest
  latency, random, semantic).
- **Identity built for agents.** One API key per application, external
  identity providers (Okta, Entra ID, any OIDC issuer) with client-id bindings
  and claim rules that keep human user tokens off agent routes, mTLS, personal
  keys, and end users named by the application.
- **Policies on the request path.** Rate limits and LLM budgets per application or per caller, model and tool
  allowlists, guardrails, prompt templates and compression, semantic cache. The
  catalog is in the [reference](reference.md#policies).
- **Observability you can act on.** Per-gateway OTLP export, request traces with
  cost per call, an access log that identifies the authenticated caller, and,
  for raw-class exporters, records that join the client's own W3C trace
  ([configuration](configuration.md#observability)).
- **Runs where your data must live.** One binary that runs each plane as its
  own process, with Postgres and Redis. Data planes can run without a database,
  fed by the control plane over Config Sync.

## Safe by default

| Concern | Default |
|---|---|
| Client headers reaching providers | Allow-list only. A registry lists the ones it forwards (`traceparent`, `tracestate`, …); credentials and gateway headers can never be listed. |
| Provider retries | Off ([`PROVIDER_MAX_RETRIES`](configuration.md#configuration)): each retry is a billable call, and a timeout is never retried on the same backend. |
| A provider that fails mid-stream | The client gets an error event in its own dialect, never a truncated answer that looks complete. |
| Management API | Every `/v1` management call requires a signed admin token; only health, version and API-docs routes are public. Bind address and TLS: [configuration](configuration.md#configuration). |
| Rate limits | Counted per application by default (per gateway for a global policy), or per verified caller when configured; never per a client-controlled header unless configured to. |
