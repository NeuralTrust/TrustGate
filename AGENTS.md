# TrustGate — Agent guide

AI gateway for LLM/MCP/A2A traffic: stateless data planes plus an admin plane,
built in Go on a hexagonal architecture and wired with `uber/dig`. Canonical
orientation for any AI agent or contributor; read it before changing code.

**Instruction priority:** Work gates (`work-gates.mdc`) > user instructions > these conventions.

## What this repository is

TrustGate sits between LLM/agent clients and upstream providers and enforces
policies declared in the control plane. One binary, several servers selected by
`argv[1]` (omitted = `proxy`): `admin` (`:8080`, control-plane CRUD), `proxy`
(`:8081`, LLM data plane), `mcp` (MCP gateway), `agent` (A2A), `worker`, `run`
(admin + proxy, single node). Each production server runs in its **own pod**;
they share the DI graph and config but compose different middleware chains.
Planes, ports and Config Sync listeners: [`docs/architecture/README.md`](docs/architecture/README.md).

## Repo layout

```
cmd/trustgate/   # entrypoint: server selection + DI build + graceful shutdown
pkg/
  api/           # driving adapters: HTTP handlers, middleware, routers
    handler/http/<entity>/request|response/  # one DTO per file, per entity
    handler/http/httpio/  # shared HTTP request-decode + response-encode helpers
  app/           # application core: one use case per file (proxy, consumer, oauth, plugins, ...)
  domain/        # entities, value objects, repository ports — no framework/infra imports
  infra/         # driven adapters: DB repositories, cache, providers, loadbalancer, plugins
  runtimeconfig/ # DB-less snapshot data plane (config sync + snapshot repositories)
  container/     # composition root: dig wrapper + modules/* wiring
  config/        # env-var config
  server/        # server lifecycle + routers
```

Do not read `docs/` unless the code and this guide leave information missing.

## Boot sequence

```
godotenv.Load (.env, /etc/secrets/.env, /etc/secrets/secrets)
plane := argv[1]                          # admin | proxy | mcp | agent | worker | run (default proxy)
dbless := CONFIG_SYNC_DATA_PLANE_ENABLED && plane in {proxy, mcp, agent, worker}
container.New(modules.All(plane, dbless))
if !dbless: migrations + cache event listener
c.Invoke(runAdmin | runProxy | runMCP | runAgent | run)   # one plane (run = admin+proxy)
<-SIGINT/SIGTERM
srv.Shutdown()
```

- Boot failures before the server starts exit via `log.Fatalf`; failures inside
  the server goroutine log via `slog` and `os.Exit(1)`.
- Migrations are in-code Go files (see "Configuration, database, logging") run
  on every non-DB-less boot; there is no `run-migrations` subcommand.

## Hexagonal architecture rules

Dependency direction (never violated):

```
HTTP handlers/middleware (driving) → app use cases → domain ← infra (driven)
container/modules wires everything (composition root)
```

- Handlers are thin: decode request, call an app use case, encode response/error. No business logic.
- `domain` depends on nothing framework-specific; ports (interfaces) live with the core, concrete adapters in `infra`.
- One interface per use case; **accept interfaces, return structs**; small consumer-defined interfaces.
- `dig` resolves by **exact type**: when a use case depends on a segregated interface, register a view provider (e.g. `func(r consumer.Repository) consumer.Reader { return r }`) in `container/modules/*`.
- A `pkg/app/...` file importing `github.com/jackc/pgx` or `fiber` is a bug.
- Do not import `fiber` outside `pkg/api/middleware`, `pkg/api/handler/*`, `pkg/server/*`.

See the `trustgate-hexagonal` skill for patterns.

## Dependency injection

`uber/dig` via the thin `pkg/container` wrapper. `main` calls
`modules.All(plane, dbless)` — **distinct module sets**, never `dig.Decorate` to
swap Postgres repositories (that would still construct the pool).

- **One file per context** under `pkg/container/modules/`. Each exports a
  `Module` function (`func Core(c *container.Container) error`).
- **Named providers** for things that exist in multiple flavours (admin/proxy/mcp
  server, router, transport). Use `dig.Name("admin")` / `name:"admin"` on `dig.In`.
- **Per-server middleware**: `api.go` registers each middleware as a singleton;
  `server_admin.go` / `server_proxy.go` / `server_mcp.go` declare a `*Middlewares`
  `dig.In` and a `*Transport` composer. To add a middleware to one server only,
  edit only that server's module.
- **Test overrides** use `container.WithOverride` (`dig.Decorate`), wrapping
  `func(orig T) T`. Tests pull in only the modules they need, never `modules.All()`.

## App layer and DTO placement

### Use cases — `pkg/app/<entity>/<usecase>.go`

One file per use case (`finder.go`, `creator.go`, `updater.go`, `deleter.go`, …).
No `contracts.go` / `interfaces.go` aggregating several interfaces. Inside each
file, in this order:

1. Package-level sentinel errors.
2. `//go:generate mockery` for the interface.
3. The exported interface (`Finder`, `Creator`, …).
4. The unexported struct + `New<Iface>` constructor returning the interface.
5. The methods.

Mocks **must** be generated by `go generate` into
`pkg/app/<entity>/mocks/<entity>_<usecase>_mock.go`; never hand-write them.
Use cases consume domain repository interfaces, never concrete `pgx` / `fiber` /
HTTP types (see hexagonal rules).

### Request / response DTOs

- Request: `pkg/api/handler/http/<entity>/request/<action>_request.go`
- Response: `pkg/api/handler/http/<entity>/response/<action>_response.go`
- **One DTO per file.** Struct + JSON tags + `Validate()` when needed.
- Shared encode/decode helpers live in `pkg/api/handler/http/httpio/`.
- DTOs may reference domain value types; they must not import infra.

## Configuration, database, logging

- All configuration is **environment variables** via `pkg/config/LoadConfig`.
  Defaults live as `default<Section><Field>` constants; required fields are
  checked in `Config.Validate()`. Adding a var: const → struct field → getter →
  `Validate()` if required → `.env.example`.
- `pgx/v5` + `pgxpool`, wrapped in `database.Connection`. Ping fail-fast at boot
  (`errors.ErrBoot`). For multi-statement writes use `database.WithTx`.
- Migrations: `pkg/infra/database/migrations/<unix_ts>_<snake_name>.go`,
  `RegisterMigration` from `init()`, idempotent up+down in one transaction.
- `log/slog` from `pkg/infra/logger/`. Named attrs (`slog.String("path", …)`),
  never `fmt.Sprintf` into the message. Only `modules.Core` calls
  `slog.SetDefault`. Before the logger exists, use `log.Fatalf`.

## Testing

- `make test-race` (`go test -race ./...`) is the contract; tests live next to
  the code. Prefer behaviour assertions over unexported-field inspection.
- Repository integration tests gate on `PG_TEST_URL` (skipped when unset).
  Functional tests live in `tests/functional/` behind the `functional` build tag
  and need Postgres + Redis. Targets: see Commands.

## Go rules (binding)

- `gofmt` + `goimports`; `make lint` and `make fmt` clean before done.
- `ctx context.Context` is the **first parameter** on I/O/blocking calls — never stored in a struct.
- Errors are values: handle every error; wrap with `%w`; sentinels via `errors.New` + `errors.Is`.
- Every goroutine has an explicit lifecycle (start/stop/join) and honors `ctx.Done()`; no leaks.
- Concurrency-sensitive code is tested with `-race`.
- Config via env vars (`pkg/config`); no hardcoded addrs/timeouts scattered as `os.Getenv`.

## Code comments policy (strict)

Mirrors `go-comments.mdc`, plus the swagger exception. Narrative comments are
forbidden; exported Go doc comments are allowed.

**Allowed only:**
- Doc comments on **exported** identifiers (a full sentence starting with the identifier name).
- One package comment per package.
- Tooling directives: `//go:generate`, `//go:embed`, `//nolint:<linter> // reason`, build tags.
- Rare **"why"** comments for a non-obvious trade-off/workaround (with a ticket ref where possible).
- **Apache 2.0 license headers** (`make license` / `make license-check`).
- **Swagger annotations** on HTTP handlers (`// @Summary`, `// @Router`, `// @Param`, `// @Success`, `// @Failure`, `// @Tags`, `// @Description`, `// @Accept`, `// @Produce`, ...): the source of `docs/swagger.{json,yaml}` and [`docs/openapi.json`](docs/openapi.json). **Never strip them.**

**Forbidden:**
- Narrative comments restating code (`// loop over items`, `// return the result`).
- Judgment/teaching labels (`// Good:`, `// Bad:`, `// Best:`).
- Inline annotations (`// default`, `// zero value`, `// capture loop var`).
- Decorative banners / section dividers (`// ====`, `// ---------`).
- Comments explaining the change being made; commented-out code (delete it — git remembers).
- Doc comments on self-evident unexported identifiers.
- TODO / FIXME / XXX / HACK markers — open a Linear ticket instead.

If a comment wouldn't survive review as adding real value, don't write it. The
`comment-policy` pre-commit hook blocks banner dividers and commented-out code on
added Go lines (license/directives/swagger exempt); `ticket-refs` blocks
issue-tracker keys in code and docs: they belong in branch names, commits and PRs.

## Where do I put …

| New code | Goes in |
|---|---|
| Admin-only HTTP endpoint | `pkg/api/handler/http/<entity>/<name>_handler.go` + wire in the admin router |
| Cross-cutting middleware | `pkg/api/middleware/<name>.go` (implements `Middleware`); provide in `modules.API`, add to the relevant `*Middlewares` |
| Request / response DTO | `pkg/api/handler/http/<entity>/request/` or `…/response/` — one DTO per file |
| Aggregate root | `pkg/domain/<entity>/` — pure Go; repository interfaces in this package |
| Use case | `pkg/app/<entity>/<usecase>.go` — interface + impl + `//go:generate mockery` |
| Repository implementation | `pkg/infra/repository/<entity>/` — implements the domain port; `database.WithTx` for atomic writes |
| DB migration | `pkg/infra/database/migrations/<unix_ts>_<name>.go` |
| Env var | [`pkg/config/config.go`](pkg/config/config.go) + `.env.example` |
| DI module | `pkg/container/modules/<name>.go` — add to `fullModules` / `dataPlaneModules` as appropriate |

## Data-plane policy execution and caching

Invariants for the proxy hot path; diverging has caused real bugs (404s, stale
projections, concurrent-map panics, dead gates).

### Stamp the request target before `pre_request`

`RequestContext.RegistryID` and `RequestContext.Provider` must be set at backend
selection (and re-set on every failover retarget) **before** `pre_request` runs.
Provider-aware plugins (e.g. `token_rate_limiter`) short-circuit when
`req.Provider` is empty, and the provider invoker sets it only during upstream
invocation (too late). Use the single `stampTarget(req, backend)` helper in
`forwarder.go`.

### Parallel plugins never share mutable maps; the executor is the single writer of the body

Batch grouping happens at `StagePlan` build time. The planner sorts each stage's
entries by `priority → slug → id` and greedily forms batches so that every
parallel batch admits **at most one** request-body mutator, **one** response-body
mutator, and **one** metadata mutator. Excess mutators are forced into the next
batch.

A parallel batch runs each plugin on an **isolated clone**; `Headers` and
`Metadata` mutations merge back sequentially after `errgroup.Wait()`. Plugins
MUST treat the context as read-only and return body changes via
`Result.RequestBody` / `Result.Body`. The executor is the **single writer** of
`req.Body` / `resp.Body`.

### Policy chains are precomputed (`StagePlan`), not per-request

The ordered per-stage plugin chain for a consumer's effective policy set is a
cached `StagePlan` inside `RoutableConsumer.PolicyPlan`. The executor must not
resolve, dedup, or sort the chain on every request. When no `post_response`
plugin exists, skip post_response snapshotting, goroutine spawning, and stream
buffering.

### Invalidate every cache whose read projection changed

Mutating a junction (`consumer_registry`, `consumer_auth`, `consumer_policy`)
must invalidate **all** entity caches whose read model reflects that change;
attaching/detaching a policy↔consumer link drops the policy entity cache
(`PolicyTTLName`) because of the `consumer_ids` reverse projection. The admin
plane is a single replica, so in-process `TTLMap.Delete` suffices.

### Cache invalidation is gateway-level

Any update/delete/associate on a consumer, policy, registry, auth or association
invalidates the **whole gateway's** consumer-data aggregate
(`InvalidateGatewayDataEvent` / `InvalidateRegistryCacheEvent`); per-consumer
invalidation is unsafe because path routing and global policies make consumers
interdependent. `create` does **not** publish invalidation.

### Global vs consumer-scoped policy composition

A policy is gateway-wide when its `global` flag is set (via `/global`), not by
attachment. Consumer-scoped policies come first, then globals; a **consumer-scoped
policy overrides a global one with the same slug**. Keep the override keyed on slug.

### Functional proxy routes: path must match the consumer name

A consumer's routing path is derived from its name (`/v1/<name>`). In functional
tests the path you POST to the proxy must match the consumer's name exactly, or
`MatchPath` returns 404.

## DB-less data plane (pull-based config sync)

Data planes (proxy, mcp, agent, worker) can run **without Postgres**, resolving
every `domain.Repository` from an in-memory snapshot pulled from the control
plane. Gated by `CONFIG_SYNC_DATA_PLANE_ENABLED` (default **OFF**); flag-off
planes keep their Postgres-backed finders and TTL caches. Public and private
Config Sync listeners and tokens: [`docs/architecture/README.md`](docs/architecture/README.md).

`main` computes `dbless = config.DBLessDataPlaneEnabled() && isDataPlane(plane)`
and calls `modules.All(plane, dbless)`:

- **Full / control set** (`admin`, `run`, or any flag-off plane): Postgres graph
  (`Core`, `Gateway`, `Registry`, `Consumer`, `Catalog`, `Store`, `Auth`,
  `Policy`, `MCPVaultPostgres`, …) + `ControlConfigSync` (compiler, holder,
  dispatcher, gRPC hub, authed gRPC listener).
- **DB-less DP set** (`(proxy|mcp|agent|worker) && dbless`): `CoreData` (config / logger /
  redis / crypto + snapshot-adapter bindings; `provideNilConnection` for
  `optional:"true"` consumers), `Cache`, `Plugins`, `Proxy`, `MCP` (with
  `MCPVaultRedis`), `ServerProxy` / `ServerMCP` / `ServerAgent`, `ConfigSyncData` (store, codec,
  crypto, gRPC fetcher, LKG, converge `Worker`). `main` skips migrations, cache
  event listener, and catalog sync; `runProxy` / `runMCP` start `Worker.Run`.

**Transport is gRPC**, not HTTP. The control plane serves `ConfigSync`
(`GetSnapshot` bulk transfer + long-lived bidi `Sync` for version notices/acks)
on `CONFIG_SYNC_GRPC_LISTEN_ADDR` (default `:8083`), authenticated with
`CONFIG_SYNC_TOKEN`. The data plane dials `CONFIG_SYNC_GRPC_ENDPOINT`. The
single-blob version is the hex SHA-256 of the deterministic protobuf bytes;
identical config recompiles to the identical version and publishes no new
notice.

**Outbox.** Every admin write commits a marker in `config_snapshot_outbox`
naming the gateway it changed (or the catalog, or `all`). Each admin replica
reads markers through its own cursor and never deletes them; rows leave only
through `CONFIG_SYNC_OUTBOX_RETENTION` / `CONFIG_SYNC_OUTBOX_MAX_ROWS`. A missing
seq is awaited for `CONFIG_SYNC_OUTBOX_GAP_EXPIRY`, then re-read every cycle.

**Compile.** With `CONFIG_SYNC_INCREMENTAL_COMPILE=false` every write triggers a
debounced full compile (`CONFIG_SYNC_RECOMPILE_DEBOUNCE`). With it on, the admin
recompiles only the gateways the markers name, as soon as a write arrives and
with no debounce, and the output is byte-identical to a full compile. Boot, a
restored LKG snapshot, an `all` marker, a cursor reset and the backstop
(`CONFIG_SYNC_RECOMPILE_BACKSTOP`) run a full compile; the backstop also
compares it with the incremental state and counts differences in
`trustgate.configsnapshot.drift`. Turn incremental compile on only after every
admin replica runs a build with the outbox cursor, in a separate deploy: an
older replica still deletes markers its peers need.

**Layered pull.** With incremental compile on, the admin also publishes a
manifest per scope: the ordered SHA-256 digests of fragments (gateways split
into ~64 KiB buckets, plus the shared and catalog fragments). Its version is
`m1:` + the hex SHA-256 of the digests. A data plane with
`CONFIG_SYNC_LAYERED_PULL=true` sends `accepts_layered` in `Hello`, calls
`GetManifest`, fetches only the missing fragments with `GetFragments` (served
only when the caller's own scope manifest names them), verifies each digest and
applies the assembled snapshot only when everything verified. `Unimplemented`
or a fragment that aged out twice falls back to `GetSnapshot` for that call.

**Verify** a rollout with the `published config snapshot` log fields `mode`,
`reason`, `dirty` and `compile`, the `compile_stage_duration` histogram and the
`drift` counter. `encoded_bytes{flavour=scoped,stat=total}` counts bytes served,
not bytes held, so it does not move with these changes.

**Env (flag ON):** data planes do **not** need `DB_*`; `Validate()` requires the
`CONFIG_SYNC_*` set below and **`REDIS_HOST` stays required**. Boot fails fast
(`ErrInvalidConfig`) when token, gRPC endpoint, LKG path/key or poll interval are
missing/invalid.

Encrypted LKG at `CONFIG_SYNC_LKG_PATH` (AES-256-GCM under `CONFIG_SYNC_LKG_KEY`,
base64 → exactly 32 bytes). `/readyz` gates on snapshot presence (`503` until
first converge or LKG restore) and exposes **no** `postgres` dependency on the
DB-less plane.

**Sealed credentials.** With `CONFIG_SYNC_SEALING_KEY` set on the control
plane, every credential in the snapshot (registry, auth, consumer embedding,
gateway exporter and policy plugin credential paths, all from one slot list in
`pkg/app/secretref`) is sealed as `tgsealed1:<kid>:<base64url>` with a key
derived for the gateway that owns it, and the snapshot is marked
`credentials_sealed` when at least one value was sealed. Hosted gateways derive
from the hosted root, hybrid and dedicated ones (and credentials of a gateway
the snapshot lacks) from the own-plane root. Sealing is deterministic, so
versions and fragment digests stay stable. A data plane sends
`accepts_sealed_credentials` in `Hello`, `GetSnapshot` and `GetManifest`,
fetches its keys with `GetSealingKeys` when a snapshot names a key id it lacks
or a decode fails to open, replaces the keys it held with the answer, keeps
them at `CONFIG_SYNC_LKG_PATH` + `.keys` encrypted with `CONFIG_SYNC_LKG_KEY`,
and opens the snapshot once on decode: requests never decrypt, and the LKG
stays sealed. A snapshot it cannot open is refused and the current one kept.
The shared token gets the hosted roots on the private listener only; on the
public listener, and for a data plane without the capability or a scope that
is not a gateway, `GetSnapshot` serves an unsealed copy and `GetManifest`
answers `Unimplemented`. Without the key snapshots are compiled exactly as
before. Rotation, rollout and rollback order:
[`docs/architecture/README.md`](docs/architecture/README.md).

**Vault on Redis (DB-less MCP):** `vaultrepo.NewRedisRepository` instead of
Postgres. Key `vault:{gatewayID}:{principalSub}:{provider}`; `Find` miss →
`vaultdomain.ErrNotFound` (re-consent).

Proto: [`pkg/infra/configsnapshot/proto/snapshot.proto`](pkg/infra/configsnapshot/proto/snapshot.proto) — regenerate with
`make proto`. Never hand-edit generated files.

| Env | Meaning | Default |
|---|---|---|
| `CONFIG_SYNC_DATA_PLANE_ENABLED` | DB-less data-plane master flag | `false` |
| `CONFIG_SYNC_TOKEN` | shared secret (CP authenticates DP) | `""` |
| `CONFIG_SYNC_GRPC_ENDPOINT` | CP gRPC address the DP dials | `""` |
| `CONFIG_SYNC_GRPC_LISTEN_ADDR` | CP gRPC listen address | `:8083` |
| `CONFIG_SYNC_TLS_INSECURE` | skip TLS verify (local dev only) | `false` |
| `CONFIG_SYNC_LKG_PATH` | encrypted LKG file path | `/var/lib/trustgate/snapshot.lkg` |
| `CONFIG_SYNC_LKG_KEY` | AES-256 key, base64 → 32 bytes | `""` |
| `CONFIG_SYNC_SEALING_KEY` / `_ID` | CP: AES-256 key (base64 → 32 bytes) and its id that seal snapshot credentials; unset serves them in clear | `""` |
| `CONFIG_SYNC_SEALING_KEY_PREVIOUS` / `_ID` | CP: the key a rotation replaced, kept for data planes still on it | `""` |
| `CONFIG_SYNC_POLL_INTERVAL` | backstop re-pull interval | `5m` |
| `CONFIG_SYNC_RECOMPILE_DEBOUNCE` | CP recompile debounce (full-compile mode only) | `250ms` |
| `CONFIG_SYNC_OUTBOX_GAP_EXPIRY` | CP: how long the outbox cursor waits for a missing seq | `30s` |
| `CONFIG_SYNC_ADMIN_LKG_PERSIST_INTERVAL` | CP: shortest time between two writes of the persisted snapshot | `30s` |
| `CONFIG_SYNC_INCREMENTAL_COMPILE` | CP: recompile only what admin writes touched, no debounce; publishes layered snapshots | `false` |
| `CONFIG_SYNC_LAYERED_PULL` | DP: pull a manifest plus only the missing fragments | `false` |
| `CONFIG_SYNC_INSTANCE_ID` | fleet-visibility id | `HOSTNAME` |
| `CONFIG_SYNC_HEARTBEAT_INTERVAL` | DP heartbeat on the Sync stream; CP `last_seen` refresh of held streams | `30s` |
| `INSTANCE_REGION` / `INSTANCE_DEPLOYMENT_TYPE` | reported in the DP heartbeat (`saas` \| `self-hosted`) | `""` / `self-hosted` |

**Heartbeat and presence.** Right after `Hello`, and then every
`CONFIG_SYNC_HEARTBEAT_INTERVAL`, the DP sends a `Heartbeat`: build version,
`INSTANCE_REGION`, `INSTANCE_DEPLOYMENT_TYPE`, and the TrustGuard its guardrail
policies call (`TRUSTGUARD_BASE_URL` stripped of userinfo, query and
fragment, plus `TRUSTGUARD_CLIENT_ID`; never the secret). The path is kept, so
never put a secret in it. The CP stores it on `config_sync_connections`, caps
each field, drops a deployment type it does not know, and clears it when the
stream reconnects. On the same interval it
marks every stream it holds connected and refreshes its `last_seen`, so a DP
that predates heartbeats still reads as live while its stream is open, even
after a stale teardown on another replica. A stream's teardown is its last
write: later acks, heartbeats and presence refreshes for it are dropped. `GET /v1/config-sync/connections` returns all of it;
the console derives Connected / Unreachable from `last_seen` and shows a
self-hosted gateway's effective TrustGuard from the heartbeat.

DB-less functional tests: `go test -tags functional -run 'TestDBLessDataPlane|TestDBLessMCPVault' ./tests/functional/...`

## Commands

```bash
make fmt            # gofmt + go vet
make lint           # golangci-lint
make test           # unit tests
make test-race      # unit tests with the race detector
make test-functional    # functional tests (Postgres + Redis)
make test-repositories  # repository integration (PG_TEST_URL)
make generate       # go generate (mocks etc.)
make proto          # buf generate for snapshot proto
make swagger        # regenerate Swagger 2.0 from handler annotations
make docs           # Swagger 2.0 + OpenAPI 3
make install-pre-commit  # install the pre-commit framework hooks (.pre-commit-config.yaml)
```

## Work gates

- Feature branches only. **Never commit/push on `main`/`master`/`develop`.**
- Never commit or push with `--no-verify`; when a hook fails, fix the cause.
  Branch: `type/<ticket>-<slug>` (`feat/`, `fix/`, `chore/`, …); do **not** use
  Linear's `gitBranchName` (it prefixes the author's username).
- **Commit only when the user explicitly asks.** Conventional Commits: `type(scope): subject`.
- PRs include the Linear id (`RUN-###`); one shippable slice per PR (soft cap 400 lines).
- New code paths need tests unless `WIP`/docs-only; run `-race` for concurrency paths.
- Never commit secrets; `.env*` is never read/written/referenced in code.
- Full gate details: `work-gates.mdc`.
