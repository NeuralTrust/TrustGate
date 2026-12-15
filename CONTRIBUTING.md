# Contributing to TrustGate

Bug reports, fixes, feature proposals, examples and docs improvements are all welcome. New to TrustGate? Start with [`.github/GOOD_FIRST_ISSUES.md`](.github/GOOD_FIRST_ISSUES.md) (starter tasks with acceptance criteria) or extend a runnable example in [`examples/`](examples/).

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold it. Contributions are made under the project's [Apache 2.0 License](LICENSE).

## GitHub Flow

Code, issues and pull requests live on GitHub:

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

Planes, Config Sync and the code layout: [`docs/architecture/README.md`](docs/architecture/README.md). The codebase is hexagonal (`domain`, `app`, `infra`, `api`, `server`, `container`): dependencies point inward (`domain` does not import `app`, `infra` or `api`), dependency injection uses [`dig`](https://github.com/uber-go/dig) under `pkg/container/modules/`, and self-documenting code is preferred over comments. Binding conventions for code changes are in [`AGENTS.md`](AGENTS.md).

## Adding Examples

New examples are especially welcome: language SDKs (Java, Ruby, .NET), framework integrations (LangChain, LlamaIndex, CrewAI) and provider setups (Bedrock, Azure OpenAI, Vertex AI). See [`examples/README.md`](examples/README.md).

## Regenerating Mocks

If you change an interface that has a mock:

```bash
make gen-mocks
```

## Releases and Versioning

Releases follow [Semantic Versioning](https://semver.org/) and are tagged `vMAJOR.MINOR.PATCH`. Contributors do not tag releases:

- A push to `main` that changes the product (anything outside `k8s/` and `.github/`) runs the [Auto Release](.github/workflows/auto-release.yml) workflow, which picks the next version from the commits since the last release, then creates the tag and the GitHub release.
- Publishing a release runs the [Release](.github/workflows/release.yml) workflow.

## Security

Do not report vulnerabilities in public issues or pull requests; follow [SECURITY.md](SECURITY.md). For help, see [SUPPORT.md](SUPPORT.md).

## Report Bugs and Get Help

Report bugs by [opening a new issue](https://github.com/NeuralTrust/TrustGate/issues/new/choose) with a short summary, specific steps to reproduce (sample code or curl commands), expected vs actual behavior, and the TrustGate version (`curl localhost:8080/__/version`).

Questions and ideas: [Slack](https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg), [GitHub Discussions](https://github.com/NeuralTrust/TrustGate/discussions), [documentation](https://docs.neuraltrust.ai).
