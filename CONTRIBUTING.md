# Contributing to TrustGate

We love your input! Whether it's:

- Reporting a bug
- Discussing the current state of the code
- Submitting a fix
- Proposing new features
- Adding examples
- Improving documentation

## Getting Started

**New to TrustGate?** Check out:
- [`.github/GOOD_FIRST_ISSUES.md`](.github/GOOD_FIRST_ISSUES.md) — Curated starter tasks with clear acceptance criteria
- [`examples/`](examples/) — Runnable examples you can extend

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md).
By participating, you agree to uphold it.

## We Develop with GitHub

We use GitHub to host code, track issues and feature requests, and accept pull requests.

## GitHub Flow

Pull requests are the best way to propose changes. We actively welcome your PRs:

1. Fork the repo and create your branch from `develop`.
2. If you've added code that should be tested, add tests.
3. If you've changed APIs, update the documentation (`make docs`).
4. Ensure the test suite passes (`make test`).
5. Make sure your code lints (`make lint`) and is formatted (`make fmt`).
6. Open the pull request against `develop`.

## Development Setup

```bash
# Clone your fork
git clone https://github.com/YOUR_USERNAME/TrustGate.git
cd TrustGate

# Add the upstream repository and branch from develop (a fork copies only main by default)
git remote add upstream https://github.com/NeuralTrust/TrustGate.git
git fetch upstream develop
git checkout -b feat/my-change upstream/develop

# Create .env from .env.example and generate SERVER_SECRET_KEY
make env

# Boot the local dev infra (Postgres, Redis)
make compose-up

# Run each plane in its own terminal
make run-admin      # admin on :8080
make run-proxy      # proxy on :8081
make run-mcp        # mcp on :8082 (optional)
make run-agent      # agent (A2A) on :8084 (optional)
```

Before pushing, run the main checks CI runs:

```bash
make tools          # install the pinned dev tools (golangci-lint, mockery, swag, addlicense)
make fmt            # gofmt + go vet
make lint           # golangci-lint
make test           # unit tests
make test-race      # unit tests with the race detector
make license-check  # Apache 2.0 headers on source files
```

Install the git hooks (pre-commit framework, see [`.pre-commit-config.yaml`](.pre-commit-config.yaml)) to run linting, formatting checks and unit tests automatically:

```bash
make install-pre-commit
```

Commit subjects follow Conventional Commits and branches are named `<type>/<slug>`, for example `feat/add-routing-rule`. Never commit or push with `--no-verify`: when a hook fails, fix the cause.

## Project Architecture

The planes, how they connect and the full code layout are in [`docs/architecture/README.md`](docs/architecture/README.md).

The codebase follows a **hexagonal architecture**:

```
pkg/domain/     # entities, value objects, port interfaces
pkg/app/        # application services (use cases)
pkg/infra/      # adapters: providers, plugins, database, telemetry
pkg/api/        # HTTP handlers
pkg/server/     # Server wiring
pkg/container/  # dig DI modules
```

Key principles:
- Dependencies point inward (`domain` does not import `app`, `infra` or `api`)
- Dependency injection via [`dig`](https://github.com/uber-go/dig) under `pkg/container/modules/`
- Prefer self-documenting code over comments

## Adding Examples

We especially welcome new examples! Good candidates:
- Language SDKs (Java, Ruby, .NET)
- Framework integrations (LangChain, LlamaIndex, CrewAI)
- Specific provider setups (Bedrock, Azure OpenAI, Vertex AI)

See [`examples/README.md`](examples/README.md) for the existing structure.

## Regenerating Mocks

If you change an interface that has a mock:

```bash
make gen-mocks
```

## Releases and Versioning

Releases follow [Semantic Versioning](https://semver.org/) and are tagged `vMAJOR.MINOR.PATCH`. Contributors do not tag releases:

- A push to `main` that changes the product (anything outside `k8s/` and `.github/`) runs the [Auto Release](.github/workflows/auto-release.yml) workflow, which picks the next version from the commits since the last release, then creates the tag and the GitHub release.
- Publishing a release runs the [Release](.github/workflows/release.yml) workflow.

Release notes and published releases are on the [releases page](https://github.com/NeuralTrust/TrustGate/releases).

## Security

Do not report vulnerabilities in public issues or pull requests; follow [SECURITY.md](SECURITY.md). For questions and help, see [SUPPORT.md](SUPPORT.md).

## License

When you submit code changes, your submissions are understood to be under the same [Apache 2.0 License](LICENSE) that covers the project.

## Report Bugs

We use GitHub issues to track bugs. Report one by [opening a new issue](https://github.com/NeuralTrust/TrustGate/issues/new/choose).

**Great bug reports** include:
- A quick summary
- Steps to reproduce (be specific!)
- Sample code or curl commands if possible
- What you expected vs. what actually happened
- TrustGate version (`curl localhost:8080/__/version`)

## Community

- [Slack](https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg) — Questions, discussions, help
- [GitHub Issues](https://github.com/NeuralTrust/TrustGate/issues) — Bugs and feature requests
- [GitHub Discussions](https://github.com/NeuralTrust/TrustGate/discussions) — Questions and ideas
- [Documentation](https://docs.neuraltrust.ai) — Guides and API reference
