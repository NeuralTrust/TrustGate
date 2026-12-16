# Profile: TrustGate

`NeuralTrust/TrustGate`: AI gateway, hexagonal, `uber/dig`, fiber/fasthttp, pgx,
Redis. **Public repository**: security findings are delivered privately, never
on the PR.

Read the sources from the reviewed tree (they move with `develop`). This file is
an index plus the checks most often broken; the sources win on conflict.

## Sources

| Source | Covers |
|---|---|
| `<tree>/AGENTS.md` (older trees: `.agents/AGENTS.md`) | Layout, hexagonal rules, DI, DTO placement, config, logging, data-plane invariants, DB-less, comments, work gates |
| `<tree>/.agents/skills/telemetry-event-contract/SKILL.md` | Data contract for telemetry and metrics paths (additive-only OTLP attributes) |
| `<tree>/.golangci.yml`, `.github/workflows/ci.yml` | What CI enforces (golangci, gosec high, license headers, functional tests with `-race`) |
| `<tree>/.pre-commit-config.yaml` | Mechanical guards: commit and branch names, issue-tracker keys in content, spec files, comment policy, gitleaks, gosec |

Optional, if present on the host: `~/.cursor/rules/golang.mdc`, `go-comments.mdc`, `work-gates.mdc`, `pr-metadata-validation.mdc`, and the `trustgate-hexagonal` skill (older paths: map `pkg/handlers` to `pkg/api/handler`, `dependency_container` to `pkg/container/modules`).

## Evidence

- The functional suite compiles only under its tag: `go vet -tags functional ./...`. `make test` does not build it.
- Core packages to review first on a large diff: `pkg/app`, `pkg/infra`, `pkg/runtimeconfig`.
- Base `main` is a hotfix or a `develop` to `main` promotion. For a promotion, review the merge result, the config and overlay deltas between environments and the rollback path.

## Rules (axis 3)

Architecture
- `pkg/app` must not import `pgx`, `fiber` or `pkg/infra/*`; `fiber` only in `pkg/api/{middleware,handler}` and `pkg/server`.
- One use case per file in `pkg/app/<entity>/`, in this order: sentinels, `//go:generate mockery`, interface, unexported struct plus `New<Iface>`, methods. No `interfaces.go` aggregates.
- Mocks are generated, never hand-written, at `pkg/app/<entity>/mocks/<entity>_<usecase>_mock.go`.
- DTOs: one per file under `pkg/api/handler/http/<entity>/{request,response}/`; DTOs never import infra.
- DI: one module file per context in `pkg/container/modules/`; segregated interfaces need a view provider; added to the right module set (`fullModules` or `dataPlaneModules`); never `dig.Decorate` to swap Postgres.

Go
- `ctx` first on I/O, never stored; errors wrapped with `%w`; no `_ =` without a reason.
- `log/slog` with named attributes, no `fmt.Sprintf` in messages, no `slog.SetDefault` outside `modules.Core`.
- Config only through `pkg/config` (const default, field, getter, `Validate()`, `.env.example`); no scattered `os.Getenv`.
- Multi-statement writes go through `database.WithTx`.

Comments
- Allowed: doc comments on exported identifiers, package comments, directives, license headers, swagger annotations, a rare "why" written in plain words.
- Forbidden: narrative, banners, commented-out code, TODO/FIXME/XXX/HACK, comments explaining the change, issue-tracker keys in code or docs.
- gosec false positives: inline `#nosec Gxxx -- reason` is the repo convention.

Contracts
- Handler changes keep swagger annotations in sync; an API change carries the `make docs` output in its own commit.
- Telemetry and metrics paths: additive-only attribute keys, keys as constants, contract doc updated; `pkg/metrics` column changes need a version bump and a migration.
- Proto changes are regenerated with `make proto`, never hand-edited.
- A new env var is in `.env.example` and, if required, in `Validate()`.

PR hygiene
- Conventional Commits title; branch `<type>/<slug>`; one shippable slice (soft cap 400 lines). Issue-tracker keys stay out of code and docs.
- Feature work targets `develop`. `main` receives production hotfixes and explicit promotions only.
- New code paths have tests; concurrency paths run under `-race`.
- No `.cursor/`, spec scratch, `.env*` or tool attribution in the PR.

## Hotspots by axis

1 Correctness
- Fiber/fasthttp: `c.Body()`, `c.Params()` and header bytes are reused after the handler returns; anything kept must be copied.
- Streaming (SSE): partial chunks, `[DONE]`, usage only on the last event, flush ordering, provider framing (OpenAI, Anthropic, Bedrock event-stream, Vertex, Azure).
- Proxy: `stampTarget` runs before `pre_request` and on every failover retarget; the executor is the single writer of `req.Body` and `resp.Body`.
- Caches: every mutation invalidates the gateway-level aggregate; junction changes invalidate every projection that reads them; `create` does not publish.
- DB-less parity: a new domain field or repository method exists in the Postgres repo and in the snapshot repo, proto and compiler, or the data plane drops it silently.
- `dig`: a new segregated interface without a view provider fails boot on one plane only (admin, proxy, mcp or dbless).
- Migrations: idempotent up and down in one transaction, timestamp ordering.

2 Concurrency
- Parallel plugin batches: a plugin mutates `req`, `resp`, `Headers` or `Metadata` instead of its isolated clone, or returns body changes outside `Result`.
- `TTLMap` and Redis check-then-act.
- Config sync `Sync` streams and Redis subscriptions not closed on shutdown or reconnect.

4 Edge cases
- Payloads over provider limits (Model Armor, Bedrock), huge tool lists.
- Planes: admin, proxy, mcp and `run`; DB-less on and off; first boot without snapshot or last-known-good.
- A global and a consumer-scoped policy with the same slug.

5 Construction
- Use cases: unexported struct, exported port, `New<Iface>` returning the port. That is the contract; do not ask for a concrete return type.
- Providers in `pkg/container/modules/` must forward options and surface constructor errors to `dig`.

6 Architecture
- `switch provider` and `if slug ==` chains extended instead of the registry; snapshot repository weaker than the Postgres one; logic duplicated from `pkg/common`.

8 Latency
- Worker counts against `DATABASE_MAX_CONNS` and the Redis `PoolSize`; go-redis needs `ContextTimeoutEnabled` to honour `ctx`; synchronous `last_used_at` style writes on the request path.
- Database and Redis capacity is shared across services: count every extra round trip per request.

9 Security
- Tenant comes from the credential; tenant ids are canonicalised (`uuid.Parse` then `String()`) before they key caches, dedup or SQL.
- What `RemoteAddr` is behind the load balancer before any per-IP limit is trusted.
- Redis and Postgres are shared with other services: AUTH, TLS and a mandatory key scope outside local.
