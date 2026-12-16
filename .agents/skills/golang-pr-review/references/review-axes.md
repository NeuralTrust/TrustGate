# Review axes

Each reviewer owns one axis (axes 7 and 8 share a reviewer). Stay in your lane:
if you spot something for another axis, add it with `axis_hint` (an axis number)
and keep going; a defect that axis 5 or 9 owns is not refiled at full length from
axis 6, 7, 8 or 11 unless it has a cost of its own there. Apply
[go-staff-bar.md](go-staff-bar.md) and, when the repo has one, the hotspots for
your axis in `profiles/<repo>.md`.

Every axis ends with the same question: **what did this change need that the
diff does not contain?**

## 1. Correctness

- Read the claim first (title, body, ticket). Does the code do that, all of that, and only that? Unrelated changes in the diff are a finding.
- Wrong branch, inverted condition, swapped arguments, off-by-one, `err` shadowed by `:=` in an inner scope, `err` checked on the wrong variable, missing `return` after writing an error.
- Errors swallowed, returned unwrapped where callers use `errors.Is`, wrapped with `%v` by accident, or compared with `==`.
- Nil: a finder that returns `nil, nil`, a map or pointer read without a check, a typed nil returned as `error` or as an interface.
- Aliasing: `append` onto a shared backing array, a map or slice retained from the caller and mutated later, a struct with a mutex copied by value.
- Loop variable captured by a closure or goroutine: a bug only when `go.mod` is below 1.22.
- `defer` inside a loop, `defer` with arguments evaluated too early, deferred `Close` whose error matters on a write path.
- Numbers and time: integer overflow or narrowing conversions, unsigned underflow, `time.Duration` multiplied by a duration, wall clock used for elapsed time, time zones on day boundaries.
- JSON: `omitempty` on a field where zero is meaningful, `float64` for 64-bit ids, unknown fields silently accepted where strictness is expected, nil versus empty slice in the output.
- HTTP: status and body disagree, response written twice, headers set after the body, handler returns without writing on an error path.
- SQL: `rows.Err()` unchecked, rows or statements not closed, transaction not rolled back on every path, not-found mapped to a 500, multi-statement write outside a transaction.
- Partial failure: a multi-step operation that fails halfway leaves state that the retry cannot repair. Is the operation idempotent?
- Callers: grep every caller of a changed signature or changed behaviour, including other repos when the module is imported elsewhere.
- Producer to consumer: when the change emits a new key or field into telemetry, events, a cache entry or a response, trace it to the record the consumer reads, in every engine or code path that serves it. Allowlists, projections, strippers and copy functions between the producer and the exported record can drop it. A test that reads the producer's own output proves nothing about the exported record.
- Migrations: idempotent up and down, ordering, `NOT NULL` without a default on a populated table, locks taken on a large table.

## 2. Concurrency and lifecycle

- **Thread safety is a contract.** List every type in the diff that more than one goroutine can reach. Anything the DI container builds once (service, use case, repository, client, plugin, cache, middleware) is reached by every request. For each one, every field is immutable after construction, guarded by a lock, or atomic. A per-request value kept in a field of a shared type (current tenant, last error, a reused buffer or `strings.Builder`) is a data race. Say whether the type is safe for concurrent use and check that its callers agree.
- **Safe publication.** State reloaded at runtime (config, snapshots, routing tables) is swapped as a whole through `atomic.Pointer[T]` or under a lock, and never mutated after it is published. A map or slice handed out from under a lock is a copy. An unsynchronised read of an interface, slice, string or map is a race even with a single writer.
- **Know what the standard library guarantees.** Safe to share: `*http.Client`, `*sql.DB` and connection pools, `*slog.Logger`, `*regexp.Regexp`. Not safe: maps, `bytes.Buffer`, `strings.Builder`, `*rand.Rand`, `hash.Hash`, `json.Encoder` and `json.Decoder`, a single connection or transaction. A concurrent map write is a fatal error that `recover` cannot catch.
- Shared mutable state (maps, slices, struct fields) reached from more than one goroutine without a mutex or atomic. Atomics mixed with plain reads of the same field.
- Check-then-act on a cache or store without atomicity. Double-checked locking without the second check under the lock.
- A lock held across I/O, a channel send or a callback. Lock ordering inversions. `RWMutex` read lock upgraded to write.
- Goroutine lifecycle: who starts it, who stops it, who joins it. Loops without `ctx.Done()`, sends on a channel nobody reads after cancellation, `wg.Add` inside the goroutine, `errgroup` without `WithContext` or without `SetLimit` on unbounded fan-out.
- Channels: closed by a receiver, closed twice, `select` with `default` spinning, a buffered channel used as an unbounded queue.
- Context: `WithCancel` or `WithTimeout` without `defer cancel()`, `context.Background()` mid-chain, `ctx` stored in a struct, detached work without `context.WithoutCancel` and its own deadline.
- `sync.Once` that caches a failure forever. `sync.Pool` objects used after `Put`, byte slices retained from pooled buffers.
- Timers: `time.After` in a hot loop, `Ticker` never stopped where the Go version still leaks it, `time.AfterFunc` closures alive after `Close`.
- `resp.Body` not closed or not drained on every path, including errors and aborted streams.
- Unbounded growth: maps keyed by tenant, user, session or trace with no eviction, one goroutine per request waiting on an upstream without a timeout.
- Streams and subscriptions (gRPC, pub/sub, SSE) not closed on shutdown or reconnect, leaking a goroutine per reconnect.
- Shutdown order: stop intake, drain in-flight work, then close dependencies, all inside the pod's grace period.
- A panic in a new goroutine takes the process down unless the repo's recovery policy is applied there.
- Evidence: cite the `-race` result and the `go vet` analyzers that apply (`copylocks`, `lostcancel`, `loopclosure`). The race detector only sees interleavings that ran: if no test drives the concurrent path with real contention, say so and rate the missing test.

## 3. Project rules and contracts

Use `profiles/<repo>.md` when present. Otherwise read, from the reviewed tree: `AGENTS.md`, `.agents/AGENTS.md`, `.agents/AGENT.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `CONTRIBUTING.md`, `.golangci.yml`, `.pre-commit-config.yaml`, the CI workflows and the `Makefile`. Flag only violations the diff introduces, and cite the rule source in every finding.

- Architecture and layering rules of the repo: import direction, where interfaces, DTOs and wiring live, one-responsibility-per-file conventions.
- Repo conventions for logging, configuration access, transactions and error mapping.
- Comment policy of the repo. Lint suppressions carry a reason.
- Contracts kept in sync: OpenAPI or swagger, proto, event schemas, telemetry keys, env vars documented and validated, migrations. Generated artefacts are regenerated by the tool, never hand-edited.
- Dependencies: each new one is justified, maintained and licensed compatibly; `go mod tidy` is clean; no `replace` left behind; `govulncheck` is clean.
- PR hygiene: title and branch conventions, ticket id, correct base branch, one shippable slice within the 400-line budget, no scratch files, no secrets, no tool attribution the repo forbids.
- CI: anything the pipeline will reject (lint, license headers, generated-file drift, build tags that do not compile).

## 4. Edge cases, compatibility and rollout

Enumerate inputs and states the author probably did not test, then trace each through the changed code.

- Empty and nil: empty body, JSON `null`, missing header, zero UUID, empty tenant or id, nil versus empty slice.
- Boundaries: 0, 1, max, negative config values, a zero duration, exactly at the threshold, window edges.
- Size: very large payloads, payloads over an upstream limit, huge lists, deep nesting.
- Encoding: multibyte text sliced by byte, compressed upstream responses, non-JSON error bodies.
- Lifecycle: client disconnect mid-stream, upstream timeout, cancellation during a retry or failover, retry after a partial write.
- Multi-tenancy: data of tenant A reachable from tenant B; a global and a scoped entity with the same key.
- Deployment modes the repo supports (planes, regions, hybrid, optional dependencies absent, first boot without state).
- Configuration: unset env var takes a sane default; an invalid value fails at boot, not at first request.
- Mixed versions: old and new pods run side by side during rollout. Can each read what the other writes (rows, cache entries, queue messages, events)?
- Rollback: after this version has run for an hour, is reverting the image enough? Schema and data changes follow expand then contract.
- Consumers: other services, dashboards and alerts that read the fields, metrics or events this PR changes.

## 5. Go API design and construction

Owns [go-staff-bar.md](go-staff-bar.md). Mandatory on every run.

- **Construction**: walk the full named constructor and functional option checklist for every type the diff creates, changes or wires. Report naming and options as separate outcomes, with the replacement signature and a call site.
- **Errors as API**: sentinels versus typed versus opaque, wrapping, single handling, `nil, nil`.
- **Interfaces and types**: consumer-side small interfaces, no premature abstraction, receivers, enums, durations and units, embedding leaks, nil versus empty contracts.
- **Generics**: justified by real duplication, narrow constraints.
- **Context and lifecycle in signatures**: `ctx` first, never stored, `Run`/`Close` instead of work in constructors.
- **Exported surface**: is each new exported identifier needed outside the package? Is any exported signature changed, and who breaks?
- **Idiom versus version**: propose standard-library facilities the module's Go version offers (`slices`, `maps`, `errors.Join`, `sync.OnceValue`, `context.WithoutCancel`) over hand-rolled equivalents the diff adds.

## 6. Architecture and SOLID

Owns sections 1, 2 and 5 of [architecture-patterns.md](architecture-patterns.md). Mandatory on every run that touches Go code. Return three explicit outcomes: SOLID, architecture, and framework and library coupling.

- **Right change, right place.** Does this belong in this layer, package and repo? Is there a simpler design that deletes code instead of adding it?
- **SOLID validator.** Answer the five questions for every type, interface and package the diff adds or changes. Name the principle, the symbol and the next change that will hurt.
- **Architecture validator.** Identify the profile (hexagonal, clean, layered, CQRS, event-driven, microservice, library) from the repo profile, `AGENTS.md` or the tree, and say which one you applied. List the imports of every changed package and check each new edge against the dependency rule.
- **Hexagonal repos**: walk the whole checklist: dependency rule, domain invariants, port naming and signatures, use-case orchestration and transaction boundary, driven adapters translating errors, thin driving adapters, composition root, cross-cutting concerns as decorators, parity between port implementations, DTO boundaries.
- **Coupling validator** (section 5). Classify every third-party import the PR adds. The HTTP framework stays in the transport adapter; drivers, ORMs, SDKs, the DI container and RPC types stay in theirs. No third-party type in a core signature. Apply the test: could this use case run behind another transport, and would replacing the library touch only its adapter?
- **Change amplification.** How many files must change to add the next variant? Name them.
- Rate each finding by real cost (bug risk, change amplification), not purity. Pure taste is 🔵.

## 7. Memory and allocations

Goal: the smallest footprint and the fewest allocations on every path the PR touches. Quantify: bytes and allocs per request or per item, or a benchmark.

- Hot paths (handlers, middleware, plugins, workers, per-item loops): `[]byte` to `string` conversions, `fmt.Sprintf` or `+` in loops, `strings.ToLower` copies, `regexp` where a byte check works, closures and goroutines per item, maps built per item, `append` without capacity, `json.RawMessage` copies, interface boxing, values escaping to the heap through `any` or closures.
- Logging: arguments computed for a level that is disabled (`slog.Debug("x", "v", expensive())`, `fmt.Sprintf` in the message), untyped `...any` pairs that box every value. Use typed attributes with `LogAttrs` or guard with `Enabled`.
- Errors: `fmt.Errorf` or `errors.New` on an expected, frequent path (cache miss, not found, rate limited). Return a preallocated sentinel.
- Built per call instead of once: `regexp.MustCompile`, templates, `strings.NewReplacer`, HTTP clients, encoders with fixed configuration.
- Copies: large structs passed, returned or ranged over by value (`for _, v := range items` copies each element), value receivers on large structs. Pointer-heavy shapes (`[]*T`, maps with pointer values) that add GC work where `[]T` fits; ask for a measurement before changing them.
- Decode once: a body decoded into raw messages and then decoded again; decode, encode, store, decode round trips; `io.ReadAll` where a streaming decoder works; decoding into `map[string]any` or `any` where a struct with the needed fields works; unmarshalling a whole payload to read one field.
- Bounds: every buffer, cache, queue, map, channel and dedup set has a hard bound in bytes or entries and an eviction policy. "Clear the whole map when full" is a thundering herd.
- Worst case: max request size times max concurrent requests must fit the pod limit. Name the budget the PR implies (for example 200 x 1 MiB on a 1 GiB pod).
- Stored size: verbose JSON kept in Redis, Postgres or queues where a compact or compressed form works; backlog and dead-letter entries with no size or age cap.
- Retention: a sub-slice that keeps a large backing array alive, pooled buffers kept after `Put`, timers and closures alive after `Close`.
- Pinned: a path the PR claims is allocation-free has a `testing.AllocsPerRun` test or a benchmark with `b.ReportAllocs`, so a regression fails CI instead of being found in a profile.
- Evidence: benchstat base versus head, and the escape analysis of the changed files (`escape.txt`): every new "escapes to heap" or "moved to heap" on a hot path is explained or removed. A hot-path change with no benchmark and no measurement is a 🟡 on its own.

## 8. Latency and throughput

Goal: minimum p99 and maximum throughput under the deployment's real limits (small pods, shared databases and caches).

- Round trips: count database and cache round trips per request and per batch item. N+1 where one statement, `unnest` or a pipeline works.
- Lock contention: one mutex on a path every request takes; a critical section that includes allocation, logging, hashing, serialisation or I/O that could run outside it; one lock guarding unrelated fields; `sync.Mutex` where reads dominate and an atomic snapshot or `RWMutex` fits, or `RWMutex` around a critical section so short that it costs more than `Mutex`; `sync.Map` outside its two cases (keys written once and read many times, or disjoint key sets per goroutine). Ask for a parallel benchmark (`b.RunParallel`, `-cpu 1,4,8`) or a mutex profile before accepting a new lock on a hot path.
- Database locks: transactions holding row locks across round trips, `FOR UPDATE` where `FOR NO KEY UPDATE` is enough, inconsistent lock order, retries without jittered backoff.
- Cheap checks first: auth, admission, content type and size rejections run before the body is read or decoded.
- Backpressure: queues and pools refuse with 429 or an explicit error instead of growing; admission is exact across replicas; `Retry-After` is set.
- Concurrency limits: worker counts against connection pool sizes; blocking reads holding a connection; slots held while sleeping on errors.
- Timeouts: every external call honours `ctx` and has a deadline; handler timeout plus settle time is below redelivery or claim time; shutdown fits the grace period.
- Caches: lock-free or sharded hit path, misses collapsed with `singleflight`, short negative caching, synchronous writes moved off the request path and coalesced.
- Failure behaviour: during a dependency outage retries must not burn attempts or dead-letter good work; recovery after the dependency returns is automatic.
- Evidence: name the expected cost in round trips or milliseconds, with benchmark or load numbers when the repo has a harness.

## 9. Security

Goal: nothing an unauthenticated or malicious caller sends can cost more than microseconds, reach another tenant's data or leak internals.

- AuthN and AuthZ: every new route behind the right middleware; the same rules on every verb of a resource; object-level checks (the tenant filter is in every query); tenant taken from the credential, never from the body; ids canonicalised before they key caches or SQL.
- Tokens: algorithm pinned, `none` refused, issuer, audience and expiry checked, key lookup bounded, failures answered uniformly.
- Cheap DoS: an unknown but well-formed credential must not cost a database query each time; failed auth is rate-limited on the real client address; lookups from service tokens are bounded.
- Input limits: body size, header size, item counts, string lengths, JSON depth, decompressed size (zip and gzip bombs), NUL bytes, Unicode normalisation and case folding where identity matters, timestamps bounded both ways.
- Injection: SQL built by concatenation, shell or exec with user input, `text/template` producing HTML, log injection through unescaped newlines, paths joined with user input without `os.Root` or a prefix check.
- SSRF: user-controlled URLs dialled without an allowlist, private and link-local ranges reachable, redirects not re-validated, DNS rebinding between check and dial.
- Redaction decides on what it protects: a withhold, mask or redact decision is taken on the exact text that is exported (and its own raw source), never on a wider container such as the whole request body. Check both directions: the secret that slips through and the benign text that is dropped.
- Leaks: no driver or decoder internals in response bodies; PII hashed or absent in logs; secrets shown once, stored hashed, never logged, never used as metric labels.
- Crypto: `crypto/rand` for secrets, constant-time comparison, no `InsecureSkipVerify`, modern hashes for stored keys, no home-made schemes.
- Fail closed: a missing dependency refuses to boot or refuses requests; it does not fall back to a weaker mode silently.
- Supply chain: new dependencies and `govulncheck` output from the evidence step.
- Evidence: for each finding name the attacker input and what it costs (queries, MiB, CPU) or reaches.

## 10. Tests and observability

- **Proof**: for each behaviour the PR adds or fixes, name the test that fails when the change is reverted. If none does, that is a 🟡, or 🔴 on a security or data path. Name a mutation that would survive (invert the condition, drop the option, skip the invalidation).
- **Coverage evidence**: changed lines with a zero count in the coverage profile from the evidence step, especially error branches.
- **Shape**: table-driven with subtests where there are branches; assertions on behaviour, not on private fields or call order; one reason to fail per case; error paths tested, not only the happy path.
- **Determinism**: no `time.Sleep` for synchronisation (inject a clock through an option, use channels, or `testing/synctest` on Go 1.25+); no dependence on map order, wall clock, free ports or shared globals; `t.Parallel()` only where state is isolated, never with `t.Setenv`.
- **Hygiene**: `t.Helper`, `t.Cleanup`, `t.TempDir`, `t.Context()` where the Go version has it; mocks generated by the repo's tool, not hand-written; golden files updated on purpose.
- **Concurrency under test**: concurrent paths exercised under `-race` with real contention, not a single goroutine.
- **Fuzz and benchmarks**: parsers, decoders and matchers on untrusted input have a fuzz target; hot paths have a benchmark with realistic input that reports allocations and whose result is not optimised away.
- **Build tags**: integration and functional suites still compile under their tags.
- **Observability**: every new failure mode is visible once, at the boundary, with structured attributes that identify the tenant and operation; new external calls have a metric or span and a timeout; metric labels have bounded cardinality; log levels match severity; no logging inside hot loops; renamed metrics or log keys do not break dashboards and alerts.

## 11. Design patterns and code smells

Owns sections 3 and 4 of [architecture-patterns.md](architecture-patterns.md). Mandatory on every run that touches Go code. Return an explicit outcome for design patterns.

- **Inventory.** List every pattern the diff introduces, extends or should have used: builder, factory and registry, strategy, repository, unit of work, proxy, decorator and middleware, adapter, facade, chain of responsibility, observer, state, template method, command, specification, null object, singleton, pool, iterator, circuit breaker and retry.
- **Missing.** Where the diff repeats a shape for the second or third time (another branch in a provider switch, another copy of retry or caching logic, another constructor per combination), name the pattern and the type that replaces the repetition.
- **Misapplied.** A pattern with one variant, no test seam and no second case in sight. A Java-shaped pattern where Go has a lighter idiom (function type, small interface, functional options). A pattern whose contract the implementation breaks (a proxy that swallows errors, a repository leaking driver types, a builder without validation).
- **Correct form.** For each pattern in the diff, check it against the "Idiomatic Go form" and "Flag" columns of the table.
- **Builder versus options.** Options configure a service at construction; a builder assembles a value in steps. Flag each used for the other's job. Construction findings themselves belong to axis 5: pass them with `axis_hint`.
- **Code smells** in changed code, with the cost named: long functions and deep nesting, large structs, feature envy, shotgun surgery, primitive obsession, data clumps, flag arguments, temporal coupling, duplication of logic that already exists in the repo, grab-bag packages, global mutable state, dead code, speculative parameters, magic values.
- Every finding states the direction (missing or misapplied), the type involved and the concrete shape that replaces it.

## 12. SQL and migrations

Runs when the diff touches `.sql` files, migrations, query strings or repository code. Owns sections 1 and 2 of [data-and-http.md](data-and-http.md). Return two explicit outcomes: queries and migrations.

- **Inventory.** List every query the diff adds or changes, its table, and the index that serves it. List every schema change.
- **Queries.** Walk the checklist: bound parameters and allowlisted identifiers, tenant filter, index use and what defeats it, no `SELECT *`, bounded results and keyset pagination, no query in a loop, exact `ON CONFLICT` targets, `NULL` semantics, protected read-modify-write, short transactions, lock order, `ctx`, rows closed.
- **Indexes.** Every new query pattern, foreign key and uniqueness rule has its index in the same PR. The index type and column order fit the queries. No redundant or unused index. A partial or expression index matches the query exactly.
- **Online safety.** How long does each statement lock, on a table of production size? `CREATE INDEX CONCURRENTLY` versus the migration tool's transaction, `NOT VALID` then validate, no table rewrite by surprise, `lock_timeout`, batched backfills, expand then contract.
- **Hygiene.** Idempotent up and down, ordering after the base branch, no edited migration, one concern per file, sound types, parity with repository code, models, fixtures and tests on a real database.
- Evidence: the query plan (`EXPLAIN (ANALYZE, BUFFERS)`) when the PR or a reachable database provides it. Without one, a new query on a large table carries the burden of proof: name the index or it is a finding.

## 13. HTTP endpoints

Runs when the diff touches routes, handlers, middleware or request and response DTOs. Owns section 3 of [data-and-http.md](data-and-http.md). Return an explicit outcome for endpoints.

- **Inventory.** List every route the diff adds or changes: method, path, auth, request DTO, response DTO, status codes.
- **Resource design and methods**: consistent paths, method semantics, idempotency.
- **Status codes and errors**: correct code per outcome, no existence leak across tenants, one error envelope, one place that maps domain errors.
- **Requests**: separate DTO, validation at the boundary, typed parameters, limits before decoding, pagination with a hard maximum, allowlisted filters and sorts.
- **Responses**: separate DTO, `[]` for empty lists, stable names and formats, no breaking change without a version.
- **Handler structure**: decode, validate, one use case, map error, encode. Deliberate middleware order. Auth on every route. API description updated. Tests for the status mapping of each route.
- Framework coupling seen from the handler side goes to axis 6 with `axis_hint`.
