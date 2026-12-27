# Architecture

The planes, how a data plane gets its configuration, and where the code lives.
Other docs: [documentation index](../README.md).

## Planes

Each plane is its own process from the same binary and scales on its own:

```bash
./trustgate              # LLM proxy (default)
./trustgate admin        # admin API, Config Sync
./trustgate mcp          # MCP plane
./trustgate agent        # A2A agent plane
./trustgate worker       # traffic-label worker
./trustgate run          # admin + proxy in one process, for a single node
```

Admin pushes config to the proxy, MCP and agent planes and uses Postgres; the
other planes use Redis. Proxy, MCP and agent can call TrustGuard and third-party
guardrails, and every plane exports to OTLP collectors. What each plane fronts:
[overview](../overview.md).

| Plane | Port | Responsibilities |
|---|---|---|
| **Admin** | `8080` | Gateways, registries, applications, identity providers, policies, catalog. Config Sync to remote data planes. |
| **Proxy** | `8081` | Authentication, routing, policy stages, dialect translation, provider calls, streaming. |
| **MCP** | `8082` | MCP aggregation and the MCP Store, per-user upstream credentials and OAuth. See [mcp/](../mcp/). |
| **Agent** | `8084` | A2A agents behind the gateway. See [a2a.md](../a2a.md). |

A **data plane** (proxy, MCP or agent) can run without Postgres: it gets its
configuration from the admin plane over Config Sync and keeps a last-known-good copy.
Turn it on with `CONFIG_SYNC_DATA_PLANE_ENABLED=true`, `CONFIG_SYNC_GRPC_ENDPOINT`
(`host:port` of the admin plane), `CONFIG_SYNC_TOKEN` and `CONFIG_SYNC_LKG_KEY`
(32 bytes, base64: `openssl rand -base64 32`).

## Config Sync listeners

The admin plane serves Config Sync on a private port (`:8083`,
`CONFIG_SYNC_GRPC_LISTEN_ADDR`) for data planes in the same network (full sync on
first boot and reconnect). Setting `CONFIG_SYNC_GRPC_PUBLIC_LISTEN_ADDR` adds a
second, TLS-only listener for data planes outside that network; it needs
`CONFIG_SYNC_GRPC_TLS_CERT` and `CONFIG_SYNC_GRPC_TLS_KEY`. In the default
`CONFIG_SYNC_GRPC_PUBLIC_MODE=enforce` (other value: `observe`) it also needs
`CONFIG_SYNC_AUTH_MODE` set to `signed` or `composite`, and every RPC (snapshots,
fragments, sealing keys, MCP Store installations, personal keys) requires a verified instance
token whose `product` claim is `trustgate` and whose `instance_id` names one
gateway. The private listener also accepts the shared Config Sync token and
tenant-scoped tokens.

With `CONFIG_SYNC_SEALING_KEY` set, the admin plane seals every credential in
the snapshot with a key derived for the gateway that owns it. Each key id has
two roots: the hosted root derives the keys of gateways served by the shared
SaaS planes, the own-plane root those of hybrid and dedicated gateways (and of
any credential whose gateway the snapshot does not carry). A data plane that
sends `accepts_sealed_credentials` fetches its keys with `GetSealingKeys`, and
each answer replaces the keys it held:

| Caller | Keys |
|---|---|
| Shared token, private listener | hosted roots: open every hosted gateway, never a hybrid or dedicated one |
| Shared token, public listener | `PermissionDenied`; its snapshots are served unsealed |
| Gateway-scoped instance token | that gateway's keys of both classes |
| Any other scope | none |

Older data planes get an unsealed copy through `GetSnapshot` and
`Unimplemented` on `GetManifest`, so they lose layered pull while sealing is
on. The sealing key lives only in the admin secret; a data plane that has it
set logs a warning and ignores it.

Rollout and rollback:

- During a key rollout the admin replicas disagree on the snapshot version
  until all of them restart with the same key; restart them together.
- To roll back to an image without sealing, first unset
  `CONFIG_SYNC_SEALING_KEY`, wait for one compile plus
  `CONFIG_SYNC_ADMIN_LKG_PERSIST_INTERVAL`, then roll the image back. Persisted
  admin snapshots that hold sealed values carry a key id an older image
  rejects, so it compiles instead of serving them.
- Rotate by moving the current key to `CONFIG_SYNC_SEALING_KEY_PREVIOUS*` and
  setting a new id; drop the previous key once every data plane has converged.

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
downloads/            Docker Compose files of a data plane without the admin plane
docs/                 guides and API specs
```
