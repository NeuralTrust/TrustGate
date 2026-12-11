# TrustGate documentation

**Start here:** the [NeuralTrust documentation](https://docs.neuraltrust.ai).
TrustGate has its own section, the [TrustGate overview](https://docs.neuraltrust.ai/trustgate/overview),
with the guides and the API reference.

The files in this folder are the engineering documentation maintained with the
code: the architecture, guides for individual features and the API
specifications. Back to the [project README](../README.md).

```text
docs/
  overview.md  faq.md  configuration.md  reference.md  admin-api-walkthrough.md   getting started
  architecture/    how the planes fit together, MCP identity, plan rate limiting
  llm-proxy/       sessions, caching, routing, pricing, traffic labels, the LLM Store
  mcp/             the MCP plane: tools, Code Mode, credentials, OpenAPI, Google Workspace
  policies/        MCP scope and the order plugins run in
  telemetry/       the OTLP record contract, example records and the operational metrics
  a2a.md           the A2A agent plane
  error-codes.md
  openapi.json  swagger.*  docs.go  openapi.go   generated API specifications and their tests
```

## Guides

| File | What it covers |
|---|---|
| [overview.md](overview.md) | What TrustGate does, the three planes, its main capabilities and its safe defaults. |
| [reference.md](reference.md) | Endpoints and API dialects, supported model types, providers and the policy catalog. |
| [configuration.md](configuration.md) | Environment variables and OTLP export. |
| [admin-api-walkthrough.md](admin-api-walkthrough.md) | Create a gateway, a provider and an application with `curl`, and mint an admin token. |
| [faq.md](faq.md) | Frequently asked questions. |

## Architecture

| File | What it covers |
|---|---|
| [architecture/README.md](architecture/README.md) | The planes, how they connect, Config Sync listeners, and the code layout. |
| [architecture/mcp-identity-and-upstream-accounts.md](architecture/mcp-identity-and-upstream-accounts.md) | Who an MCP caller is, which upstream account a call uses, and how Access governs the Store. |
| [architecture/plan-rate-limiting.md](architecture/plan-rate-limiting.md) | The per-tenant plan limiter: in-memory counters, background sync and failure behaviour. |

## LLM proxy

| File | What it covers |
|---|---|
| [llm-proxy/sessions.md](llm-proxy/sessions.md) | How a conversation (session) id is assigned and used. |
| [llm-proxy/prompt-caching.md](llm-proxy/prompt-caching.md) | How TrustGate keeps provider prompt-cache prefixes stable. |
| [llm-proxy/smart-routing.md](llm-proxy/smart-routing.md) | Smart routing: how a conversation stays on one model and when a harder turn is upgraded. |
| [llm-proxy/pricing.md](llm-proxy/pricing.md) | How model prices in a registry are configured and how per-request cost estimates are computed. |
| [error-codes.md](error-codes.md) | The stable error codes on gateway error responses. |
| [llm-proxy/traffic-labels.md](llm-proxy/traffic-labels.md) | Labelling chat requests with a consumer's label sets. |
| [llm-proxy/llm-store.md](llm-proxy/llm-store.md) | The LLM Store: personal and group keys, budgets, `limit_per`, `max_parallel` and the MCP Store's key page. |

## MCP and agents

| File | What it covers |
|---|---|
| [mcp/gateway-tools.md](mcp/gateway-tools.md) | The gateway's own MCP tools: `trustgate_search`, `trustgate_call` and `trustgate_access`. |
| [mcp/code-mode.md](mcp/code-mode.md) | Code Mode and the `trustgate_execute` tool. |
| [mcp/api-key-auth-and-external-credentials.md](mcp/api-key-auth-and-external-credentials.md) | Inbound API-key auth versus the credentials used against external MCP servers. |
| [mcp/testing-guide.md](mcp/testing-guide.md) | Exercising the MCP plane locally. |
| [mcp/openapi.md](mcp/openapi.md) | Exposing an OpenAPI service as MCP tools: versions, authentication, limits and how operations become tools. |
| [mcp/google-workspace-oauth.md](mcp/google-workspace-oauth.md) | Connecting Gmail, Calendar and Drive through Google's MCP servers: OAuth clients, scopes and setup. |
| [a2a.md](a2a.md) | The A2A agent plane. |

## Policies

| File | What it covers |
|---|---|
| [policies/mcp-scope.md](policies/mcp-scope.md) | `mcp_scope`: narrowing a policy to a registry, a tool or a group. |
| [policies/execution-order.md](policies/execution-order.md) | In which order plugins run in a policy chain, how rewrites are handed on and how streamed responses are windowed. |

The policy catalog itself is in [reference.md](reference.md#policies).

## Telemetry and operations

| File | What it covers |
|---|---|
| [telemetry/otlp-metadata-contract.md](telemetry/otlp-metadata-contract.md) | The OTLP record emitted for each request: attributes, latency and savings semantics, the raw stream, severity and the traffic labels event. |
| [telemetry/policy-chain-extras.md](telemetry/policy-chain-extras.md) | The values a policy records in its policy chain entry when it fails, degrades or is skipped. |
| [telemetry/examples/README.md](telemetry/examples/README.md) | Example OTLP records for each export sink. |
| [telemetry/operational-metrics.md](telemetry/operational-metrics.md) | Operational metrics and traces. |

## API specifications

`make docs` regenerates `swagger.json`, `swagger.yaml`, `docs.go` and `openapi.json` from the API annotations in the code; edit the annotations, not those files.

| File | What it is |
|---|---|
| [openapi.json](openapi.json) | OpenAPI 3 specification of the admin API. |
| [swagger.json](swagger.json), [swagger.yaml](swagger.yaml) | The Swagger 2.0 specification it is converted from. |
| `docs.go`, `openapi.go` | Go files that register (`docs.go`, generated by swag) and embed (`openapi.go`) the specifications in the binary. |
| `openapi*_test.go` | Contract tests that read `openapi.json`, so an edit to an API annotation cannot silently drop documented behaviour. |

These files stay at the top of `docs/`: the Makefile writes them there, `openapi.go` embeds `openapi.json` from its own directory, and the Go import path of the package is `.../TrustGate/docs`.
