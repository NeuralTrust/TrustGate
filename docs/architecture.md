# Architecture

How TrustGate is put together: the planes it runs as, how a data plane gets its
configuration, and where the code lives. Guides and API reference are in the
[NeuralTrust documentation](https://docs.neuraltrust.ai); the other files in
this folder are listed in [README.md](README.md).

## Planes

The single binary runs one plane per process, so each scales on its own:

```bash
./trustgate              # LLM proxy (default)
./trustgate admin        # admin API, migrations, config sync
./trustgate mcp          # MCP plane
./trustgate agent        # A2A agent plane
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
        LLM["17 LLM providers"]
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
    TG -.-> OTEL
    ADMIN -. config .-> PROXY
    ADMIN -. config .-> MCP
    ADMIN -. config .-> AGENT
    ADMIN --- PG
    PROXY --- RD
```

| Plane | Port | Responsibilities |
|---|---|---|
| **Admin** | `8080` | Gateways, registries, applications, identity providers, policies, catalog. Database migrations. Config sync to remote data planes. |
| **Proxy** | `8081` | Authentication, routing, policy stages, dialect translation, provider calls, streaming. |
| **MCP** | `8082` | MCP aggregation and the MCP Store, per-user upstream credentials and OAuth. See [mcp/](mcp/). |
| **Agent** | `8084` | A2A agents behind the gateway. See [a2a.md](a2a.md). |

A **data plane** (proxy and MCP) can run without Postgres, receiving its
configuration from the control plane over config sync and keeping a last-known-good
copy.

## Config Sync listeners

The admin plane serves Config Sync on a private port, which data planes in the same network use for the full sync on first boot and on reconnect. Setting `CONFIG_SYNC_GRPC_PUBLIC_LISTEN_ADDR` enables a second TLS listener for data planes outside that network. On the public listener each RPC requires a verified instance token with `product=trustgate` and an `instance_id` that identifies one gateway. This applies to snapshots, fragments, Store installations and personal keys. The private listener keeps accepting shared credentials and legacy tenant scopes.

## Repository layout

```
cmd/trustgate/        single binary: proxy | admin | mcp | agent | run
pkg/api/              HTTP handlers, middleware, request resolution
pkg/app/              application services: proxy, routing, plugins, MCP, A2A, auth
pkg/domain/           entities and ports
pkg/infra/            providers, plugins, persistence, telemetry, config sync
pkg/server/           servers and routers per plane
tests/functional/     end-to-end tests against the real binary
frontend/             a standalone admin dashboard
examples/             runnable client examples
docs/                 API specs and design notes (see docs/README.md)
k8s/                  Kubernetes manifests
```
