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
  <a href="docs/architecture/README.md">Architecture</a> &nbsp;|&nbsp;
  <a href="https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg">Community</a>
</p>

---

<p align="center">
  <img alt="TrustGate architecture: apps and agents (homegrown agents, developer IDEs, third-party agents, shadow agents) call the TrustGate agent gateway, which has Admin, LLM proxy, MCP and A2A agent planes, and reaches models (GPT, Claude, router, hosted), tools and MCP servers (data, docs, chat, code) and other agents (Vertex AI, Foundry, custom)." src="assets/trustgate-architecture-dark.svg" width="800">
</p>

<br>

TrustGate is an open-source agent gateway, built in Go and maintained by
[NeuralTrust](https://neuraltrust.ai), that secures, governs and connects
applications, AI agents, LLM providers and MCP servers. Applications and agents
call it instead of calling providers, tool servers and other agents directly; it
identifies the caller, decides where the call may go and which policies apply,
and records what happened. Planes, ports and defaults: [overview](docs/overview.md)
and [architecture](docs/architecture/README.md).

## Key features

- **One endpoint for every model.** 17 providers plus any OpenAI-compatible
  endpoint (vLLM, Ollama, LM Studio, ...) behind the API dialect your client
  already speaks, streaming included; text, image, speech, embeddings and
  reranking share one gateway ([providers](docs/reference.md#providers),
  [model types](docs/reference.md#model-types)).
- **Tools and agents through the same gateway.** MCP servers and OpenAPI services
  exposed as tools behind one endpoint, and agent-to-agent traffic over A2A.
- **Secured in both directions.** Guardrails, data masking and tool allowlists
  ([policies](docs/reference.md#policies)).
- **Identity for agents.** One API key per application, external OIDC providers
  such as Okta and Entra ID, mTLS, and delegated identity.
- **Governed by policy.** Rate limits and LLM budgets per application, caller or
  key group, plus model allowlists.
- **Reliable and observable.** Fallback chains, smart routing and load balancing;
  per-gateway OTLP export with cost per call.
- **Yours to run.** Self-hosted: one binary that runs each plane as its own
  process, backed by Postgres and Redis.

### User tokens

The admin API accepts the console HS256 token and, when enabled, an ES256 user
token (with a `kid`) signed by the auth service and published through a JWKS.
The tenant of an ES256 caller is its `tenant_id` claim, and its `scope` claim
(`gateways`, `llm-store`, `mcp`; `:read`, `:write`, `:admin`) is enforced per
route; `store:self` covers only the caller's own MCP Store routes
(`/store/principal`). The same settings also accept an ES256 service token (`token_use`
`service`, `aud` `<audience>:service`, `sub` `svc:<name>`): with a `tenant_id` it
acts like a user token of that tenant, and without one it needs the
`platform:admin` scope and acts as the platform. Settings:

- `USER_TOKEN_ISSUER`: exact `iss` of the token. Leave empty with the JWKS URL to turn the path off; setting only one of the two fails startup.
- `USER_TOKEN_JWKS_URL`: absolute http(s) URL of the key set.
- `USER_TOKEN_AUDIENCE`: required `aud` of a user token (default `trustgate`); a service token requires `<value>:service`. The same block enables both.

Every bearer token is counted in `auth_tokens_total{alg,result}`, where `alg` is
`ES256`, `HS256` or `other` and `result` is `ok`, `rejected` or `unavailable`.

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

Each release is also a public container image, for linux/amd64:

```bash
docker pull ghcr.io/neuraltrust/trustgate:<version>   # for example v1.12.1
```

There is no `latest` tag; pick a version from the
[releases page](https://github.com/NeuralTrust/TrustGate/releases). The image runs the LLM proxy
by default. Pass `admin`, `mcp` or `agent` to run another plane. Every plane needs the settings in
[Configuration](docs/configuration.md).

### 2. Your first request

`first-request.sh` needs `curl`, `jq` and Python 3 with PyJWT (`pip install pyjwt`).

```bash
cd TrustGate   # the repository root (the installer clones into ./TrustGate)
export OPENAI_API_KEY="sk-..."
./examples/curl-first-request/first-request.sh
```

It creates a gateway, an OpenAI provider and an application with an API key,
sends a chat completion, and prints the application slug and API key to use
below. The same steps by hand: [Admin API walkthrough](docs/admin-api-walkthrough.md).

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

More clients (OpenAI SDK in Python and TypeScript, Anthropic SDK, Go, Cursor over MCP) are in [`examples/`](examples/).

## Documentation

[NeuralTrust documentation](https://docs.neuraltrust.ai/trustgate/overview) has the guides and the API reference. The engineering docs in `docs/` are indexed in [docs/README.md](docs/README.md); start with the [Admin API walkthrough](docs/admin-api-walkthrough.md), [Configuration](docs/configuration.md), [Reference](docs/reference.md) and the [FAQ](docs/faq.md). Runnable clients are in [`examples/`](examples/).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[`.github/GOOD_FIRST_ISSUES.md`](.github/GOOD_FIRST_ISSUES.md) for starter tasks.
This project follows a [Code of Conduct](CODE_OF_CONDUCT.md).

## Community and support

For help, see [SUPPORT.md](SUPPORT.md). Questions and discussions are welcome in the
[Slack community](https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg). Bugs and feature requests go to
[GitHub issues](https://github.com/NeuralTrust/TrustGate/issues). Product news is
on the [NeuralTrust blog](https://neuraltrust.ai/blog). Release notes are on the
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
