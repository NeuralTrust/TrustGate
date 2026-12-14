.PHONY: help build run run-admin run-proxy run-mcp run-agent run-all run-proxy-sandbox run-servers env up down logs local-dns test test-race test-cover check-usagesync-contract test-functional test-repositories lint fmt tidy generate proto gen-mocks tools swagger openapi docs license license-check \
        install-pre-commit mcp-catalog-probe \
        docker-build docker-push compose-up compose-down compose-logs

# --- Build metadata injected into the binary via -ldflags ------------------
APP_NAME      := trustgate
VERSION       ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.0.0-dev")
COMMIT        ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
MODULE        := github.com/NeuralTrust/TrustGate
LDFLAGS       := -X $(MODULE)/pkg/version.Version=$(VERSION) \
                 -X $(MODULE)/pkg/version.Commit=$(COMMIT) \
                 -X $(MODULE)/pkg/version.BuildDate=$(BUILD_DATE)

DOCKER_IMAGE  ?= ghcr.io/neuraltrust/trustgate
DOCKER_TAG    ?= $(VERSION)

# Keep in sync with the golangci-lint version pinned in .github/workflows/ci.yml.
# Must be a release whose bundled staticcheck understands this module's go
# directive, and it must be `go install`ed (not a release binary) so it is
# compiled with the same Go toolchain the module targets.
GOLANGCI_LINT_VERSION ?= v2.14.0
# Pinned so the CI drift check regenerates docs/ byte for byte; bump it together
# with a `make docs` commit.
SWAGGER2OPENAPI_VERSION ?= 7.0.8

M := $(shell printf "\033[34;1m▶\033[0m")

help: ## Show this help message
	@echo 'Usage: make [target]'
	@echo ''
	@echo 'Targets:'
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build the trustgate binary into ./bin/
	@$(info $(M) Building $(APP_NAME) $(VERSION) ...)
	@mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/$(APP_NAME) ./cmd/trustgate

run: run-proxy ## Build and run the proxy server (alias for run-proxy)

run-admin: build ## Build and run the admin server
	@$(info $(M) Running $(APP_NAME) admin ...)
	./bin/$(APP_NAME) admin

run-proxy: build ## Build and run the proxy server
	@$(info $(M) Running $(APP_NAME) proxy ...)
	./bin/$(APP_NAME) proxy

run-mcp: build ## Build and run the MCP server
	@$(info $(M) Running $(APP_NAME) mcp ...)
	./bin/$(APP_NAME) mcp

run-agent: build ## Build and run the A2A agent server
	@$(info $(M) Running $(APP_NAME) agent ...)
	./bin/$(APP_NAME) agent

mcp-catalog-probe: ## Probe curated MCP catalog URLs (see docs/mcp/testing-guide.md); add -apply to hide broken_*
	@$(info $(M) Probing MCP catalog ...)
	go run ./cmd/mcp-catalog-probe -catalog seed/mcp-catalog/enterprise-servers.json $(ARGS)

run-all: build ## Build and run admin + proxy together in one process (single-node)
	@$(info $(M) Running $(APP_NAME) admin + proxy ...)
	./bin/$(APP_NAME) run

run-proxy-sandbox: build ## Run the proxy resolving gateways from {slug}.gw.neuraltrust.sandbox (see local-dns)
	@$(info $(M) Running $(APP_NAME) proxy with sandbox base domain ...)
	GATEWAY_BASE_DOMAIN=gw.neuraltrust.sandbox ./bin/$(APP_NAME) proxy

local-dns: ## Point *.gw.neuraltrust.sandbox to 127.0.0.1 via dnsmasq (macOS, requires sudo)
	@$(info $(M) Configuring local sandbox DNS ...)
	./scripts/setup-local-subdomains.sh

run-servers: up ## Alias for 'up': start the full stack + admin & proxy in docker

env: ## Seed .env and generate SERVER_SECRET_KEY if unset
	@./scripts/seed-env.sh

up: env ## Bring up Postgres, Redis and all TrustGate planes in Docker
	@$(info $(M) Bringing up the full TrustGate stack ...)
	docker compose -f docker-compose.yaml -f docker-compose.api.yaml build admin
	docker compose -f docker-compose.yaml -f docker-compose.api.yaml up -d
	@echo ""
	@echo "  TrustGate is up:"
	@echo "    Admin  -> http://localhost:8080  (healthz: /healthz)"
	@echo "    Proxy  -> http://localhost:8081  (healthz: /healthz)"
	@echo "    MCP    -> http://localhost:8082  (healthz: /healthz)"
	@echo "    Agent  -> http://localhost:8084  (healthz: /healthz)"
	@echo "  Tail logs with 'make logs', tear down with 'make down'."

down: ## Tear down the full stack and remove volumes
	@$(info $(M) Tearing down the full TrustGate stack ...)
	docker compose -f docker-compose.yaml -f docker-compose.api.yaml down -v

logs: ## Tail logs from the full stack
	docker compose -f docker-compose.yaml -f docker-compose.api.yaml logs -f --tail=200

test: ## Run unit tests
	@$(info $(M) Running unit tests ...)
	go test -cover -v ./pkg/... ./tools/...
	cd pkg/metrics && go test -cover ./...

test-race: ## Run unit tests with the race detector
	@$(info $(M) Running unit tests with -race ...)
	go test -race ./pkg/...
	cd pkg/metrics && go test -race ./...

test-cover: ## Run unit tests with coverage profile
	@$(info $(M) Running unit tests with coverage ...)
	go test -race -coverprofile=coverage.out -covermode=atomic ./pkg/...
	go tool cover -func=coverage.out | tail -1

test-functional: ## Run functional tests against a real admin server (requires Postgres on localhost:5432)
	@$(info $(M) Running functional tests ...)
	go test -tags functional -v -count=1 -timeout=120s ./tests/functional/...

test-repositories: ## Run repository integration tests (requires PG_TEST_URL pointing at a disposable database)
	@$(info $(M) Running repository integration tests ...)
	go test -tags functional -v -count=1 -p 1 -timeout=120s ./tests/functional/repositories/...

lint: ## Run golangci-lint
	@$(info $(M) Running golangci-lint ...)
	@PATH="$$HOME/go/bin:$$PATH" command -v golangci-lint >/dev/null 2>&1 || { \
	  echo "golangci-lint not found in PATH; run 'make tools' first" >&2; exit 1; \
	}
	@PATH="$$HOME/go/bin:$$PATH" golangci-lint --version 2>/dev/null \
	  | grep -q "$(patsubst v%,%,$(GOLANGCI_LINT_VERSION))" || { \
	  echo "golangci-lint is not $(GOLANGCI_LINT_VERSION); run 'make tools' to install the pinned version" >&2; \
	  echo "  a build compiled with an older Go toolchain cannot load this module's config" >&2; exit 1; \
	}
	@PATH="$$HOME/go/bin:$$PATH" golangci-lint run ./...
	@cd pkg/metrics && PATH="$$HOME/go/bin:$$PATH" golangci-lint run ./...

fmt: ## Run gofmt + go vet
	@$(info $(M) Running gofmt + go vet ...)
	gofmt -s -w .
	go vet ./...

tidy: ## Run go mod tidy
	@$(info $(M) Tidying modules ...)
	go mod tidy

generate: ## Run go generate
	@$(info $(M) Running go generate ...)
	go generate ./...

proto: ## Regenerate protobuf bindings from .proto files via buf
	@$(info $(M) Generating protobuf bindings ...)
	cd pkg/infra/configsnapshot/proto && go run github.com/bufbuild/buf/cmd/buf@v1.50.0 generate
	cd pkg/infra/usagesync/proto && go run github.com/bufbuild/buf/cmd/buf@v1.50.0 generate

check-usagesync-contract: ## Compare the usage.v1 copy with event-schemas (needs access to the private repo)
	@scripts/check-usagesync-contract.sh

tools: ## Install Go dev tools pinned in tools/tools.go
	@$(info $(M) Installing dev tools ...)
	go install github.com/vektra/mockery/v2
	go install github.com/swaggo/swag/cmd/swag
	go install github.com/google/addlicense
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

swagger: ## Generate the Swagger 2.0 spec (docs/swagger.{json,yaml} + docs.go) from handler annotations
	@$(info $(M) Generating Swagger 2.0 spec ...)
	@command -v swag >/dev/null 2>&1 || { \
	  echo "swag not found in PATH; run 'make tools' first" >&2; exit 1; \
	}
	swag init -g cmd/trustgate/main.go --parseDependency --parseInternal --output docs

openapi: swagger ## Convert the Swagger 2.0 spec into an OpenAPI 3 spec (docs/openapi.json)
	@$(info $(M) Converting Swagger 2.0 -> OpenAPI 3 ...)
	@command -v npx >/dev/null 2>&1 || { \
	  echo "npx not found in PATH; install Node.js to convert the spec" >&2; exit 1; \
	}
	npx --yes swagger2openapi@$(SWAGGER2OPENAPI_VERSION) docs/swagger.json -o docs/openapi.json

docs: openapi ## Regenerate all API docs (Swagger 2.0 + OpenAPI 3)

gen-mocks: ## Regenerate all mockery mocks across the codebase
	@$(info $(M) Regenerating mocks ...)
	@command -v mockery >/dev/null 2>&1 || { \
	  echo "mockery not found in PATH; run 'make tools' first" >&2; exit 1; \
	}
	go generate ./...

license: ## Add Apache 2.0 license headers to source files
	@$(info $(M) Adding Apache 2.0 license headers ...)
	@command -v addlicense >/dev/null 2>&1 || { echo "addlicense not found in PATH; run 'make tools' first" >&2; exit 1; }
	addlicense -v -c "NeuralTrust" -y 2026 -l apache -ignore '**/mocks/**' cmd pkg tools

license-check: ## Verify every source file has a license header
	@$(info $(M) Checking license headers ...)
	@command -v addlicense >/dev/null 2>&1 || { echo "addlicense not found in PATH; run 'make tools' first" >&2; exit 1; }
	addlicense -check -c "NeuralTrust" -y 2026 -l apache -ignore '**/mocks/**' cmd pkg tools

install-pre-commit: ## Install the git hooks from .pre-commit-config.yaml
	@$(info $(M) Installing git hooks ...)
	@command -v pre-commit >/dev/null 2>&1 || { echo "pre-commit not found; install it with 'brew install pre-commit' or 'pipx install pre-commit'" >&2; exit 1; }
	pre-commit install -f --install-hooks -t pre-commit -t commit-msg -t pre-push

# GH_TOKEN lets the build fetch private NeuralTrust modules; it is passed as a BuildKit secret.
DOCKER_SECRET_ARGS = $(if $(GH_TOKEN),--secret id=GH_TOKEN$(__comma)env=GH_TOKEN)
__comma := ,

docker-build: ## Build the production docker image
	@$(info $(M) Building docker image $(DOCKER_IMAGE):$(DOCKER_TAG) ...)
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		$(DOCKER_SECRET_ARGS) \
		-t $(DOCKER_IMAGE):$(DOCKER_TAG) \
		-t $(DOCKER_IMAGE):latest \
		.

docker-push: docker-build ## Push the docker image
	@$(info $(M) Pushing $(DOCKER_IMAGE):$(DOCKER_TAG) ...)
	docker push $(DOCKER_IMAGE):$(DOCKER_TAG)
	docker push $(DOCKER_IMAGE):latest

compose-up: ## Start the local dev stack via docker compose
	@$(info $(M) Starting docker compose stack ...)
	docker compose up -d --build

compose-down: ## Stop the local dev stack and remove volumes
	@$(info $(M) Stopping docker compose stack ...)
	docker compose down -v

compose-logs: ## Tail logs from the local dev stack
	docker compose logs -f --tail=200
