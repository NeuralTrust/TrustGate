# SQL, migrations and HTTP endpoints

Two validators that run when the diff touches their area. Axis 12 owns SQL and
migrations. Axis 13 owns HTTP endpoints. Framework and library coupling belongs
to axis 6 and lives in [architecture-patterns.md](architecture-patterns.md#5-framework-and-library-coupling).

Each returns an explicit outcome (`ok`, `findings`, `not touched`).

## 1. SQL queries

Start with an inventory: every query the diff adds or changes, the table it
reads or writes, and **the index that serves it**. A query with no index named
is not reviewed yet.

Safety
- Values are always bound parameters. Identifiers that vary (table, column, sort key, direction) come from an allowlist in code, never from input.
- Lists use `= ANY($1)`, not string-built `IN (...)`. `LIKE` input has its wildcards escaped.
- Every query on a multi-tenant table filters by tenant, and the tenant comes from the credential.
- SQL lives in driven adapters (repositories). No query strings in use cases or handlers.

Index use
- Each `WHERE`, `JOIN`, `ORDER BY` and `GROUP BY` on a table that is large in production is served by an index. Name it.
- Composite indexes: equality columns first, then the range or sort column. A query that skips the leading column does not use the index.
- What defeats an index: a function or cast on the indexed column (`lower(email)`, `col::text`) without a matching expression index, a type mismatch between parameter and column, a leading wildcard `LIKE` without a trigram index, `OR` across different columns, `NOT IN` and `<>` as the only filter.
- A partial index is used only when the query repeats its predicate. An expression index only when the query repeats the expression exactly.
- JSONB containment and key lookups need a GIN or expression index.
- Evidence: for a new or changed query on a large table, the PR shows `EXPLAIN (ANALYZE, BUFFERS)` or explains why the plan is safe. A sequential scan on a large table on a request path is 🔴.

Shape
- No `SELECT *`: name the columns. No unbounded `SELECT` on a request path: every list has a `LIMIT` with a hard maximum.
- Pagination is keyset (cursor) on large tables, not `OFFSET`, and the sort has a unique tiebreaker.
- `COUNT(*)` over a large table is not on a request path.
- No query inside a loop: one statement with `ANY`, `unnest`, a join or a batch. Bulk writes use `COPY`, multi-row `INSERT` or a batch.
- Upserts: the `ON CONFLICT` target matches a unique index exactly, including a partial index predicate.
- `NULL` semantics are handled: `= NULL` is never true, `NOT IN` with a `NULL` returns nothing, `COUNT(col)` skips nulls, nullable columns scan into pointers or null types.
- Soft-deleted rows are filtered the same way in every query on the table.

Writes and transactions
- A read-modify-write is protected: `SELECT ... FOR UPDATE` (or `FOR NO KEY UPDATE`), an atomic `UPDATE ... SET x = x + 1`, or an optimistic version column. Otherwise two requests lose an update.
- Uniqueness is enforced by a unique constraint, not by "check, then insert" in code.
- Multi-statement writes share one transaction, kept short: no network call or slow work between `BEGIN` and `COMMIT`.
- Locks are taken in the same order on every path. Queue-like tables use `FOR UPDATE SKIP LOCKED`.
- `UPDATE` and `DELETE` have a `WHERE`. A statement that can touch an unbounded number of rows runs in batches.
- Every call passes `ctx`. Rows are closed and `rows.Err()` is checked. Not-found maps to a domain error.

## 2. Migrations and indexes

Indexes
- **The query and its index ship together.** Every new query pattern, foreign key and uniqueness rule in the PR has its index in the PR's migration. Postgres does not index the referencing column of a foreign key: without it, joins and cascading deletes scan the child table.
- **Right index.** B-tree for equality and range, GIN for JSONB, arrays and full text, trigram for `LIKE '%x%'`, BRIN for large append-only time series. Column order follows the queries. `INCLUDE` columns only when an index-only scan matters.
- **Unique where the invariant is unique.** Partial unique indexes for soft delete (`WHERE deleted_at IS NULL`). Multi-tenant uniqueness includes the tenant column.
- **No redundant index.** An index that is a prefix of an existing one, a duplicate under another name, or one that no query in the repo uses. Each index is a cost on every write; a write-hot table gets only the indexes its queries need.
- **Naming** follows the repo's convention and is stable, so `IF NOT EXISTS` and the down migration find it.

Online safety (Postgres)
- Creating an index on a populated table uses `CREATE INDEX CONCURRENTLY`, which cannot run inside a transaction. If the migration tool wraps each file in a transaction, the PR states the table size and the lock time it accepts, or uses the tool's non-transactional mode. A failed concurrent build leaves an invalid index that must be dropped.
- `ADD COLUMN` with a constant default is cheap; with a volatile default it rewrites the table.
- Adding `NOT NULL` to an existing column: add a `CHECK (...) NOT VALID`, validate it, then set `NOT NULL`. Adding a foreign key: `NOT VALID`, then `VALIDATE CONSTRAINT`.
- `ALTER COLUMN TYPE` and most rewrites take an exclusive lock for the whole rewrite. Set `lock_timeout` so a blocked DDL does not queue every query behind it.
- Backfills run in batches, outside the DDL transaction, and can resume.
- Expand, then contract: add the new shape, deploy code that works with both, remove the old shape in a later release. A rename or drop that the previous version still reads breaks the rollout and the rollback.

Hygiene
- Up and down both exist, both are idempotent (`IF EXISTS`, `IF NOT EXISTS`), and down does not destroy data silently.
- Ordering: the new migration sorts after everything already on the base branch. An applied migration is never edited.
- One concern per migration. Schema change and data change are separate.
- Types: `timestamptz`, `uuid` or `bigint` keys, `text` over arbitrary `varchar(n)`, `numeric` for money, explicit `ON DELETE`, explicit defaults.
- Parity: the schema change is reflected in repository code, models, any snapshot or wire format, fixtures and seeds, and a test runs against a real database.

ClickHouse, when the repo uses it
- The `ORDER BY` key matches the filters of the queries; the partition key has low cardinality.
- A materialised view is changed with `MODIFY QUERY`; dropping and recreating it loses the rows that arrive in between.
- `SummingMergeTree` does not sum `Map` columns: use `AggregatingMergeTree` with `sumMap`.
- `FINAL` and mutations (`ALTER ... UPDATE/DELETE`) are expensive: neither belongs on a request path.

## 3. HTTP endpoints

Start with an inventory: every route the diff adds or changes, with method,
path, auth, request DTO, response DTO and the status codes it can return.

Resource design
- Paths are nouns, plural, consistent with the existing routes in casing, id format and version prefix. Nesting expresses ownership only. Actions that are not CRUD follow the repo's existing convention.
- Methods keep their semantics: `GET` is safe, `PUT` and `DELETE` are idempotent, `PATCH` is partial, `POST` creates or triggers.

Status codes
- `201` with the created resource (and `Location`) on create, `204` with no body, `202` for accepted asynchronous work.
- `400` malformed, `422` or the repo's choice for semantic validation, `401` unauthenticated, `403` forbidden, `404` not found, `409` conflict, `413` too large, `415` wrong content type, `429` with `Retry-After`.
- A resource of another tenant answers like a missing one: do not leak existence.
- `5xx` only for server faults. Upstream failures map to `502`, `503` or `504` on purpose. Never `200` with an error body.

Errors
- One error envelope across the API, with a stable machine-readable code and no internals (no driver messages, stack traces or SQL).
- Domain errors are mapped to status codes in one place, not in each handler.

Requests
- A request DTO separate from the domain type. Decoding is strict where the repo expects it; unknown or duplicated fields follow the repo's policy.
- Validation happens at the boundary and reports every invalid field, not only the first.
- Path and query parameters are parsed into types (`uuid`, bounded integers, enums). Defaults are explicit.
- Body size, content type and item counts are limited before decoding.
- Every list endpoint paginates with a default and a hard maximum, a stable sort, and an allowlist for filter and sort fields.
- A `POST` that clients retry accepts an idempotency key or is naturally idempotent.

Responses
- A response DTO separate from domain and persistence types: no internal ids, secrets or storage fields leaking.
- Empty lists are `[]`, not `null`. Timestamps are RFC 3339 in UTC. Large integer ids are strings. Field names follow the API's convention.
- Backward compatibility: removing or renaming a field, changing a type, tightening validation or changing a default is a breaking change and needs a version or a migration path.

Handler structure
- Decode, validate, call one use case, map the error, encode. No business branching, no repository, no transaction, no SQL.
- The request context is passed down; the handler does not create its own background context.
- Middleware order is deliberate: recover, request id, auth and rate limiting before the body is parsed.
- Every new route has authentication and authorisation, or a stated reason to be public.
- Routes are registered in one place. The API description (OpenAPI or swagger annotations) is updated in the same PR.
- Tests cover the status mapping and validation of each new route: success, each 4xx the handler can return, and the not-found and forbidden cases.
