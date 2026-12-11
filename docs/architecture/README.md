# Architecture

How TrustGate is put together: the planes it runs as, how a data plane gets its
configuration, and where the code lives. Guides and API reference are in the
[NeuralTrust documentation](https://docs.neuraltrust.ai); the other files in
this folder are listed in the [documentation index](../README.md).

## Planes

Each plane runs as its own process from the same binary, so each scales on its own; `run` combines admin and proxy for a single node:

```bash
./trustgate              # LLM proxy (default)
./trustgate admin        # admin API, Config Sync
./trustgate mcp          # MCP plane
./trustgate agent        # A2A agent plane
./trustgate worker       # traffic-label worker
./trustgate run          # admin + proxy in one process, for a single node
```

```mermaid
flowchart LR
    subgraph Clients["Clients"]
        APP["Apps · SDKs · coding agents"]
        AGENTS["MCP clients · A2A agents"]
    end

    subgraph TG["TrustGate"]
        direction TB
        ADMIN["Admin :8080\ngateways · registries · applications\nidentity · policies · catalog"]
        PROXY["Proxy :8081\nidentity · routing · policies\ntranslation · streaming"]
        MCP["MCP :8082\ntool aggregation · per-user credentials"]
        AGENT["Agent :8084\nA2A · task ownership"]
    end

    subgraph Up["Upstreams"]
        LLM["17 model providers"]
        TOOLS["MCP servers · OpenAPI tools"]
        A2A["A2A agents"]
    end

    GUARD["TrustGuard &\nthird-party guardrails"]
    OTEL["OTLP collectors"]
    PG[("Postgres")]
    RD[("Redis")]

    APP --> PROXY
    AGENTS --> MCP
    AGENTS --> AGENT
    PROXY --> LLM
    MCP --> TOOLS
    AGENT --> A2A
    PROXY -.-> GUARD
    MCP -.-> GUARD
    AGENT -.-> GUARD
    TG -.-> OTEL
    ADMIN -. config .-> PROXY
    ADMIN -. config .-> MCP
    ADMIN -. config .-> AGENT
    ADMIN --- PG
    PROXY --- RD
    MCP --- RD
    AGENT --- RD
```

| Plane | Port | Responsibilities |
|---|---|---|
| **Admin** | `8080` | Gateways, registries, applications, identity providers, policies, catalog. Config Sync to remote data planes. |
| **Proxy** | `8081` | Authentication, routing, policy stages, dialect translation, provider calls, streaming. |
| **MCP** | `8082` | MCP aggregation and the MCP Store, per-user upstream credentials and OAuth. See [mcp/](../mcp/). |
| **Agent** | `8084` | A2A agents behind the gateway (A2A 0.3 and 1.0), with pinned cards, task ownership and delegated identity. See [a2a.md](../a2a.md). |

A **data plane** (proxy, MCP or agent) can run without Postgres. It receives its
configuration from the admin plane over Config Sync and keeps a last-known-good
copy.

## Config Sync listeners

The admin plane serves Config Sync on a private port (`:8083`,
`CONFIG_SYNC_GRPC_LISTEN_ADDR`), which data planes in the same network use for
the full sync on first boot and on reconnect. Setting
`CONFIG_SYNC_GRPC_PUBLIC_LISTEN_ADDR` enables a second, TLS-only listener for
data planes outside that network. The public listener needs
`CONFIG_SYNC_GRPC_TLS_CERT` and `CONFIG_SYNC_GRPC_TLS_KEY`. In the default
`CONFIG_SYNC_GRPC_PUBLIC_MODE=enforce` (the other value is `observe`), it also
needs `CONFIG_SYNC_AUTH_MODE` set to `signed` or `composite`, and every RPC
requires a verified instance token whose `product` claim is `trustgate` and
whose `instance_id` names one gateway. This covers snapshots, fragments, MCP Store
installations and personal keys. The private listener also accepts the shared
Config Sync token and tenant-scoped tokens.

## Repository layout

```text
cmd/trustgate/        single binary: proxy | admin | mcp | agent | worker | run
cmd/mcp-catalog-probe/  probes the catalog's MCP servers and checks their docs links and tool lists
pkg/api/              HTTP handlers, middleware, request resolution
pkg/app/              application services: proxy, routing, plugins, MCP, A2A, auth
pkg/domain/           entities and ports
pkg/infra/            providers, plugins, repositories, database, telemetry, Config Sync
pkg/server/           servers and routers per plane
pkg/config/           environment-variable configuration
pkg/container/        dependency-injection wiring of each plane
pkg/runtimeconfig/    config snapshot read model and Config Sync client for DB-less data planes
pkg/metrics/          storage schema of the telemetry rows
config/               telemetry exporter and collector configuration
seed/                 the MCP server catalog
scripts/              helper scripts: local setup, telemetry checks, plugin catalog
tools/                development tools, including the git hook checks
tests/functional/     end-to-end tests against the real binary
frontend/             a standalone admin dashboard
examples/             runnable client examples
docs/                 guides and API specs (see docs/README.md)
k8s/                  Kubernetes manifests
```
