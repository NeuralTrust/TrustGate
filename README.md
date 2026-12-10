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
  <a href="https://github.com/NeuralTrust/TrustGate/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/NeuralTrust/TrustGate?style=flat-square&logo=github"></a>
  <a href="https://docs.neuraltrust.ai/trustgate/overview"><img alt="Docs" src="https://img.shields.io/badge/docs-docs.neuraltrust.ai-6D28D9?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://docs.neuraltrust.ai/trustgate/overview">Documentation</a> &nbsp;|&nbsp;
  <a href="#getting-started">Getting Started</a> &nbsp;|&nbsp;
  <a href="examples/">Examples</a> &nbsp;|&nbsp;
  <a href="docs/architecture.md">Architecture</a> &nbsp;|&nbsp;
  <a href="https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg">Community</a>
</p>

---

<br>

<p align="center">
  <img alt="TrustGate architecture: apps and agents (homegrown agents, developer IDEs, third-party agents, shadow agents) call the TrustGate agent gateway, which has Admin, AI, MCP and A2A planes, and reaches models (GPT, Claude, router, hosted), tools and MCP servers (data, docs, chat, code) and other agents (Vertex AI, Foundry, custom)." src="assets/trustgate-architecture-dark.svg" width="800">
</p>

<br>

TrustGate is an open-source agent gateway, built in Go and maintained by
[NeuralTrust](https://neuraltrust.ai), that secures, governs and connects
applications, AI agents, LLM providers, MCP servers and other agents.

## Overview

Applications, coding agents and autonomous agents call TrustGate instead of
calling providers, tool servers and other agents directly. TrustGate decides
who the caller is, where the call may go, which policies apply, and records what
happened.

| Traffic | Plane | What clients reach through it |
|---|---|---|
| **LLM** | Proxy `:8081` | 17 model providers, through the API dialect the client already speaks. |
| **MCP** | MCP `:8082` | Upstream MCP servers and OpenAPI services exposed as tools, aggregated behind one endpoint. |
| **Agents** | Agent `:8084` | Other agents over A2A (0.3 and 1.0), with pinned cards, task ownership and delegated identity. |

All three share one admin API (`:8080`), one identity model, one policy engine
and one telemetry pipeline.

## Key features

Adopting TrustGate follows one path: connect everything your agents touch,
secure the traffic, govern how it is used, keep it reliable, see what happened,
and run it yourself.

- **One endpoint for every model**: 17 model providers behind the API dialect
  your client already speaks (OpenAI, Anthropic, Gemini, Cohere, Bedrock),
  streaming included. Text, image, speech (text-to-speech and speech-to-text),
  embeddings and reranking models go through the same gateway, identity and
  policies; the providers behind each type are in the
  [reference](docs/reference.md#model-types).
- **Tools and agents behind the same door**: upstream MCP servers and OpenAPI
  services exposed as tools behind one endpoint, and agent-to-agent traffic
  over A2A 0.3 and 1.0, with pinned agent cards and task ownership.
- **Secured in both directions**: guardrails filter content with TrustGuard,
  OpenAI Moderation, Azure Content Safety, Bedrock Guardrails, Google Model
  Armor or regex rules, and sensitive data can be masked before it reaches the
  model. Tool allowlists limit what an agent may call.
- **Identity for agents**: one API key per application, external OIDC identity
  providers such as Okta and Entra ID, mTLS, and delegated identity for agents.
- **Governed by policy**: rate limits and LLM budgets per application, per
  caller or per key group, plus model allowlists.
- **Reliable under failure**: fallback chains, smart routing across models and
  load balancing; unhealthy providers are taken out of rotation.
- **Observable**: per-gateway OTLP export, request traces with cost per call,
  and an access log that names the authenticated caller.
- **Yours to run**: self-hosted and open source, one binary per plane, backed by
  Postgres and Redis.

The full list, and the defaults TrustGate ships with, are in the
[overview](docs/overview.md).

## Getting Started

### 1. Run it

```bash
curl -fsSL https://raw.githubusercontent.com/NeuralTrust/TrustGate/main/scripts/install.sh | bash
```

The script clones the repository, seeds `.env` (including `SERVER_SECRET_KEY`)
and starts Postgres, Redis and every plane with Docker Compose. From a clone,
`make up` does the same.

```bash
curl localhost:8080/healthz   # admin
curl localhost:8081/healthz   # LLM proxy
curl localhost:8082/healthz   # MCP
```

### 2. Make your first request

```bash
cd TrustGate   # the directory the installer cloned into; skip if you cloned it yourself
export OPENAI_API_KEY="sk-..."
./examples/curl-first-request/first-request.sh
```

It creates a gateway, registers OpenAI, creates an application with an API key,
and sends a chat completion through the proxy. The same steps by hand are in the
[Admin API walkthrough](docs/admin-api-walkthrough.md).

### 3. Point your client at it

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8081/my-app/v1",
    api_key="<application API key>",
    default_headers={"X-AG-Gateway-Slug": "demo"},
)
client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "Hello"}])
```

More clients are in [`examples/`](examples/): the OpenAI SDK in Python and
TypeScript, the Anthropic SDK, Go, and Cursor over MCP.

## Supported Providers

TrustGate supports 17 model providers, and any OpenAI-compatible endpoint
(vLLM, Ollama, LM Studio and similar).

<table align="center">
  <tr><td align="center">OpenAI</td><td align="center">Anthropic</td><td align="center">Azure OpenAI / Foundry</td></tr>
  <tr><td align="center">AWS Bedrock</td><td align="center">Amazon SageMaker</td><td align="center">Google AI Studio</td></tr>
  <tr><td align="center">Vertex AI</td><td align="center">Mistral</td><td align="center">Groq</td></tr>
  <tr><td align="center">DeepSeek</td><td align="center">xAI</td><td align="center">Cerebras</td></tr>
  <tr><td align="center">OpenRouter</td><td align="center">Cohere</td><td align="center">Moonshot AI</td></tr>
  <tr><td align="center">IBM watsonx.ai</td><td align="center">DigitalOcean</td><td align="center">OpenAI-compatible endpoints</td></tr>
</table>

What each one needs is in [Model providers](https://docs.neuraltrust.ai/trustgate/registry/models),
and the full list is in the [provider reference](docs/reference.md#providers).

## Documentation

| Resource | What it covers |
|---|---|
| [NeuralTrust documentation](https://docs.neuraltrust.ai/trustgate/overview) | Guides and the API reference. |
| [Overview](docs/overview.md) | What TrustGate does, its capabilities and safe defaults. |
| [Architecture](docs/architecture.md) | The planes, config sync and the code layout. |
| [Reference](docs/reference.md) | Endpoints and API dialects, supported model types, providers and the policy catalog. |
| [Configuration](docs/configuration.md) | Environment variables and OTLP export. |
| [Admin API walkthrough](docs/admin-api-walkthrough.md) | Create a gateway, a provider and an application with `curl`. |
| [FAQ](docs/faq.md) | Common questions. |
| [Examples](examples/) | Runnable clients. |
| [Changelog](CHANGELOG.md) | Release notes. |

The [documentation index](docs/README.md) lists everything in `docs/`.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[`.github/GOOD_FIRST_ISSUES.md`](.github/GOOD_FIRST_ISSUES.md) for starter tasks.
This project follows a [Code of Conduct](CODE_OF_CONDUCT.md).

## Community and Support

For help, see [SUPPORT.md](SUPPORT.md). Questions and discussions are welcome in the
[Slack community](https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg). Bugs and feature requests go to
[GitHub issues](https://github.com/NeuralTrust/TrustGate/issues). Product news is
on the [NeuralTrust blog](https://neuraltrust.ai/en/resources/blog).

## Releases

Release notes are in [CHANGELOG.md](CHANGELOG.md), and published releases are on the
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
