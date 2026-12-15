<h1 align="center">
  <a href="https://neuraltrust.ai"><picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/trustgate-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/trustgate-logo-light.svg">
    <img alt="TrustGate" src="assets/trustgate-logo-neutral.svg" width="600">
  </picture></a>
</h1>

<p align="center">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/NeuralTrust/TrustGate?style=flat-square&color=blue"></a>
  <a href="https://github.com/NeuralTrust/TrustGate/releases"><img alt="Release" src="https://img.shields.io/github/v/release/NeuralTrust/TrustGate?style=flat-square&color=6D28D9"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/NeuralTrust/TrustGate?style=flat-square&logo=go&logoColor=white"></a>
  <a href="https://pkg.go.dev/github.com/NeuralTrust/TrustGate"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/NeuralTrust/TrustGate.svg"></a>
  <a href="https://docs.neuraltrust.ai/trustgate/overview"><img alt="Docs" src="https://img.shields.io/badge/docs-docs.neuraltrust.ai-6D28D9?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://docs.neuraltrust.ai/trustgate/overview">Documentation</a> &nbsp;|&nbsp;
  <a href="#getting-started">Getting started</a> &nbsp;|&nbsp;
  <a href="examples/">Examples</a> &nbsp;|&nbsp;
  <a href="docs/architecture.md">Architecture</a> &nbsp;|&nbsp;
  <a href="https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg">Community</a>
</p>

---

<p align="center">
  <img alt="TrustGate architecture: apps and agents (homegrown agents, developer IDEs, third-party agents, shadow agents) call the TrustGate agent gateway, which has Admin, LLM proxy, MCP and A2A agent planes, and reaches models (GPT, Claude, router, hosted), tools and MCP servers (data, docs, chat, code) and other agents (Vertex AI, Foundry, custom)." src="assets/trustgate-architecture-dark.svg" width="800">
</p>

<br>

TrustGate is an open-source agent gateway, built in Go and maintained by
[NeuralTrust](https://neuraltrust.ai), that secures, governs and connects
applications, AI agents, LLM providers and MCP servers.

## Overview

Applications, coding agents and autonomous agents call TrustGate instead of
calling providers, tool servers and other agents directly. TrustGate identifies
the caller, decides where the call may go and which policies apply, and records
what happened.

| Traffic | Plane | What clients reach through it |
|---|---|---|
| **LLM** | Proxy `:8081` | 17 model providers, through the API dialect the client already speaks. |
| **MCP** | MCP `:8082` | Upstream MCP servers and OpenAPI services exposed as tools, aggregated behind one endpoint. |
| **Agents** | Agent `:8084` | Other agents over A2A (0.3 and 1.0), with pinned cards, task ownership and delegated identity. |

All three share one admin API (`:8080`), one identity model, one policy engine
and one telemetry pipeline.

## Key features

The capabilities follow the order of adoption: connect everything your agents
touch, secure and govern the traffic, then run it in production.

### Connect

- **One endpoint for every model.** 17 model providers behind the API dialect
  your client already speaks (OpenAI, Anthropic, Gemini, Cohere; native Bedrock
  calls reach AWS Bedrock), streaming included. Text, image, speech,
  embeddings and reranking models share the same gateway, identity and policies
  ([model types](docs/reference.md#model-types)).
- **Tools and agents through the same gateway.** Upstream MCP servers and OpenAPI
  services exposed as tools behind one endpoint, and agent-to-agent traffic over
  A2A 0.3 and 1.0, with pinned agent cards and task ownership.

### Secure and govern

- **Secured in both directions.** Guardrails filter content with TrustGuard,
  OpenAI Moderation, Azure Content Safety, AWS Bedrock Guardrail, Google Model
  Armor, Alinia or regex rules, and sensitive data can be masked before it reaches the
  model. Tool allowlists limit what an agent may call.
- **Identity for agents.** One API key per application, external OIDC identity
  providers such as Okta and Entra ID, mTLS, and delegated identity for agents.
- **Governed by policy.** Rate limits and LLM budgets per application, per
  caller or per key group, plus model allowlists.

### Run it in production

- **Reliable under failure.** Fallback chains, smart routing across models and
  load balancing; unhealthy providers are taken out of rotation.
- **Observable.** Per-gateway OTLP export, request traces with cost per call,
  and an access log that identifies the authenticated caller.
- **Yours to run.** Self-hosted and open source: one binary that runs each plane as
  its own process, backed by Postgres and Redis.

#### User tokens

The admin API accepts the console HS256 token and, when enabled, an ES256 user
token (with a `kid`) signed by the auth service and published through a JWKS.
The tenant of an ES256 caller is its `tenant_id` claim, and its `scope` claim
(`gateways`, `llm-store`, `mcp`; `:read`, `:write`, `:admin`) is enforced per
route. The same settings also accept an ES256 service token (`token_use`
`service`, `aud` `<audience>:service`, `sub` `svc:<name>`): with a `tenant_id` it
acts like a user token of that tenant, and without one it needs the
`platform:admin` scope and acts as the platform. Settings:

- `USER_TOKEN_ISSUER`: exact `iss` of the token. Leave empty with the JWKS URL to turn the path off; setting only one of the two fails startup.
- `USER_TOKEN_JWKS_URL`: absolute http(s) URL of the key set.
- `USER_TOKEN_AUDIENCE`: required `aud` of a user token (default `trustgate`); a service token requires `<value>:service`. The same block enables both.

Every bearer token is counted in `auth_tokens_total{alg,result}`, where `alg` is
`ES256`, `HS256` or `other` and `result` is `ok`, `rejected` or `unavailable`.

More detail, and the defaults TrustGate ships with, are in the
[overview](docs/overview.md).

## Getting started

### 1. Run it

```bash
curl -fsSL https://raw.githubusercontent.com/NeuralTrust/TrustGate/main/scripts/install.sh | bash
```

The script clones the repository, seeds `.env` (including `SERVER_SECRET_KEY`),
starts Postgres, Redis and the admin, proxy, MCP and agent planes with Docker Compose, and installs the
`trustgate` CLI when Go is available. From an existing clone, `make up` starts
the same stack.

```bash
curl localhost:8080/healthz   # admin
curl localhost:8081/healthz   # LLM proxy
curl localhost:8082/healthz   # MCP
curl localhost:8084/healthz   # agent (A2A)
```

### 2. Your first request

`first-request.sh` needs `curl`, `jq` and Python 3 with PyJWT (`pip install pyjwt`).

```bash
cd TrustGate   # the repository root (the installer clones into ./TrustGate)
export OPENAI_API_KEY="sk-..."
./examples/curl-first-request/first-request.sh
```

It creates a gateway, registers OpenAI as a provider, creates an application
(a consumer in the Admin API) with an API key, sends a chat completion
through the proxy, and prints the application slug and API key to use below.
The same steps by hand are in the
[Admin API walkthrough](docs/admin-api-walkthrough.md).

### 3. Point your client at it

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8081/<application slug>/v1",  # printed by first-request.sh
    api_key="<application API key>",
    default_headers={"X-AG-Gateway-Slug": "demo"},
)
client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "Hello"}])
```

More clients are in [`examples/`](examples/): the OpenAI SDK in Python and
TypeScript, the Anthropic SDK, a Go client, and Cursor over MCP.

## Supported providers

TrustGate supports 17 model providers, and any OpenAI-compatible endpoint
(vLLM, Ollama, LM Studio and similar).

<table align="center">
  <tr><td align="center">OpenAI</td><td align="center">Anthropic</td><td align="center">Azure OpenAI / Foundry</td></tr>
  <tr><td align="center">AWS Bedrock</td><td align="center">Amazon SageMaker</td><td align="center">Google AI Studio</td></tr>
  <tr><td align="center">Vertex AI</td><td align="center">Mistral</td><td align="center">Groq</td></tr>
  <tr><td align="center">DeepSeek</td><td align="center">xAI</td><td align="center">Cerebras</td></tr>
  <tr><td align="center">OpenRouter</td><td align="center">Cohere</td><td align="center">Moonshot AI</td></tr>
  <tr><td align="center">IBM watsonx.ai</td><td align="center">DigitalOcean</td><td></td></tr>
</table>

Provider configuration is in [Model providers](https://docs.neuraltrust.ai/trustgate/registry/models),
and the full list is in the [provider reference](docs/reference.md#providers).

## Documentation

| Resource | What it covers |
|---|---|
| [NeuralTrust documentation](https://docs.neuraltrust.ai/trustgate/overview) | Guides and the API reference. |
| [Overview](docs/overview.md) | What TrustGate does, its capabilities and safe defaults. |
| [Architecture](docs/architecture.md) | The planes, Config Sync and the code layout. |
| [Reference](docs/reference.md) | Endpoints and API dialects, supported model types, providers and the policy catalog. |
| [Configuration](docs/configuration.md) | Environment variables and OTLP export. |
| [Admin API walkthrough](docs/admin-api-walkthrough.md) | Create a gateway, a provider and an application with `curl`. |
| [FAQ](docs/faq.md) | Common questions. |
| [Examples](examples/) | Runnable clients. |

The [documentation index](docs/README.md) lists the main guides in `docs/`.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[`.github/GOOD_FIRST_ISSUES.md`](.github/GOOD_FIRST_ISSUES.md) for starter tasks.
This project follows a [Code of Conduct](CODE_OF_CONDUCT.md).

## Community and support

For help, see [SUPPORT.md](SUPPORT.md). Questions and discussions are welcome in the
[Slack community](https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg). Bugs and feature requests go to
[GitHub issues](https://github.com/NeuralTrust/TrustGate/issues). Product news is
on the [NeuralTrust blog](https://neuraltrust.ai/blog).

## Releases

Release notes and published releases are on the
[releases page](https://github.com/NeuralTrust/TrustGate/releases).

## Security

Do not report vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md)
to report one privately: email support@neuraltrust.ai or use the
[Support Portal](https://support.neuraltrust.ai).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Funding

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/funding/eic-funded-by-eu-white.png">
  <img src="assets/funding/eic-funded-by-eu.png" alt="European Innovation Council. Funded by the European Union" width="480">
</picture>

Funded by the European Union. Views and opinions expressed are however those of the author(s) only and do not necessarily reflect those of the European Union or the European Innovation Council and SMEs Executive Agency (EISMEA). Neither the European Union nor the granting authority can be held responsible for them.
