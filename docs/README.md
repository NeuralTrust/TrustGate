# TrustGate documentation

**Start here:** the [NeuralTrust documentation](https://docs.neuraltrust.ai).
TrustGate has its own section, the [TrustGate overview](https://docs.neuraltrust.ai/trustgate/overview),
with the guides and the API reference.

The files in this folder are the notes that live with the code: how TrustGate is
built, why some features work the way they do, and the generated API
specifications. Back to the [project README](../README.md).

## Guides

| File | What it covers |
|---|---|
| [overview.md](overview.md) | What TrustGate does, the three planes, its main capabilities and its safe defaults. |
| [reference.md](reference.md) | The API dialects and paths, the supported providers and the policy catalog. |
| [configuration.md](configuration.md) | The main environment variables and per-gateway OTLP export. |
| [admin-api-walkthrough.md](admin-api-walkthrough.md) | Creating a gateway, a provider, an application and an API key with `curl`, and minting an admin token. |
| [faq.md](faq.md) | Frequently asked questions. |

## Architecture and design

| File | What it covers |
|---|---|
| [architecture.md](architecture.md) | The planes, how they connect, Config Sync listeners, and the code layout. |
| [consumers-identity-model.md](consumers-identity-model.md) | The consumer and identity model: who a caller is and how that is resolved. |
| [applications-model.md](applications-model.md) | Applications as the unit a team builds, across the LLM and MCP planes. |
| [design/rate-limiting.md](design/rate-limiting.md) | Plan rate limiting: what is counted, where the counters live and how a request is decided. |

## LLM proxy

| File | What it covers |
|---|---|
| [llm-store.md](llm-store.md) | The LLM Store: calling models at `/store/v1/*` with a personal key. |
| [sessions.md](sessions.md) | How a conversation (session) id is assigned and used. |
| [prompt-caching.md](prompt-caching.md) | How TrustGate keeps provider prompt-cache prefixes stable. |
| [sr1.md](sr1.md) | Frozen cold-point smart routing. |
| [pricing.md](pricing.md) | How registry pricing and per-request cost estimates work. |
| [error-codes.md](error-codes.md) | The stable error codes on gateway error responses. |
| [traffic-labels.md](traffic-labels.md) | Labelling chat requests with a consumer's label sets. |

## MCP and agents

| File | What it covers |
|---|---|
| [mcp/gateway-tools.md](mcp/gateway-tools.md) | The gateway's own MCP tools: `trustgate_search`, `trustgate_call` and `trustgate_access`. |
| [mcp/code-mode.md](mcp/code-mode.md) | Code Mode and the `trustgate_execute` tool. |
| [mcp/openapi.md](mcp/openapi.md) | Exposing an OpenAPI service as MCP tools. |
| [mcp/api-key-auth-and-external-credentials.md](mcp/api-key-auth-and-external-credentials.md) | Inbound API-key auth versus the credentials used against external MCP servers. |
| [mcp/google-workspace-oauth.md](mcp/google-workspace-oauth.md) | Connecting to Google Workspace MCP servers with OAuth. |
| [mcp/testing-guide.md](mcp/testing-guide.md) | Exercising the MCP plane locally. |
| [mcp-policy-scope.md](mcp-policy-scope.md) | `mcp_scope`: narrowing a policy to a registry, a tool or a group. |
| [a2a.md](a2a.md) | The A2A agent plane. |

## Telemetry and operations

| File | What it covers |
|---|---|
| [telemetry/otlp-metadata-contract.md](telemetry/otlp-metadata-contract.md) | The OTLP export contract: one log record per completed request. |
| [telemetry/examples/README.md](telemetry/examples/README.md) | Example OTLP records for each export sink. |
| [operational-metrics.md](operational-metrics.md) | Operational metrics and traces. |
| [trustguard-original-request.md](trustguard-original-request.md) | The original-request metadata sent to TrustGuard. |

## API specifications

`make docs` regenerates the Swagger and OpenAPI files, so edit the API annotations in the code, not these files. Go code embeds some of them.

| File | What it is |
|---|---|
| [openapi.json](openapi.json) | OpenAPI 3 specification of the admin API. |
| [swagger.json](swagger.json), [swagger.yaml](swagger.yaml) | The Swagger 2.0 specification it is converted from. |
| [policies.json](policies.json) | The policy catalog: each policy's stages and settings schema. |
| `docs.go`, `openapi.go` | Go files that embed the specifications in the binary. |
