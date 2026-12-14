---
name: project-audit
description: >-
  Audit a whole Go project for SOLID, clean code, code smells, good practices &
  patterns, Go conventions, and concurrency/performance (race conditions,
  concurrency misuse, latency optimization), validating it against a chosen
  architecture profile (hexagonal, go-library, cqrs, clean-architecture,
  layered, event-driven, microservice). Also runs a write sub-agent that strips
  novel/narrative code comments, keeping only strictly necessary ones. Trigger:
  "/project-audit
  [hexagonal|go-library|cqrs]", "audita el proyecto", "code audit", "auditoría
  SOLID / clean code / arquitectura". Forces one dedicated sub-agent per audit
  category and aggregates a single report.
license: Apache-2.0
metadata:
  author: neuraltrust
  version: "1.0"
---

# Project Audit

You are the AUDIT ORCHESTRATOR. Audit the **entire** project against six quality
categories, validated for the declared architecture. You do NOT read the code for
findings yourself: delegate each category to its own sub-agent and merge their reports.

## Activation Contract

Invoked as `/project-audit [architecture]`, one of: `hexagonal`, `go-library`,
`cqrs`, `clean-architecture`, `layered`, `event-driven`, `microservice` (profiles
below). If the argument is **missing or unsupported**, STOP and ask which profile
applies. Never guess.

## Hard Rules (non-negotiable)

1. **Exactly six sub-agents, one per category** (`SOLID`, `CLEAN CODE`, `CODE
   SMELLS`, `GOOD PRACTICES & PATTERNS`, `GO CONVENTIONS`, `CONCURRENCY &
   PERFORMANCE`). Never audit a category inline; never merge two into one agent.
2. **Launch them in parallel on a top-tier reasoning model**: all six `Task` calls
   in one message with `model:` set to **`claude-opus-4-8-thinking-high`**
   (preferred) or **`gpt-5.5-high`**, never `composer-2.5-fast`. Use a
   **read-only** exploration sub-agent (`explore`, or `generalPurpose` with
   `readonly: true`). The audit never modifies files.
3. **Whole-project scope** per axis, unless the user scopes it.
4. **Self-contained prompts** (sub-agents cannot see this conversation): include
   (a) the selected profile, (b) the category brief, (c) the report contract and
   severity legend, (d) repo conventions (`AGENTS.md`, `.cursor/rules`).
5. **Aggregate, don't editorialize**: merge into one report with the template
   below; deduplicate and cross-reference, never drop or soften findings.
6. **Evidence required**: every finding cites `path:line` (or `path` + symbol);
   instruct sub-agents to reject vague findings.
7. **Comment-cleanup sub-agent runs FIRST and alone (WRITE)**, before the
   read-only auditors, in its own phase so audit line numbers stay stable, on
   **`composer-2.5-fast`** (`model: "composer-2.5-fast"`). Skip it only if the
   user asked for a pure read-only audit. See [Comment Cleanup](#comment-cleanup-write-phase).

## Workflow

1. Resolve the profile (ask if missing/invalid) and keep its full text for the prompts.
2. Detect repo conventions: `go.mod`, `Makefile`/`Taskfile` (lint/test/vet),
   `AGENTS.md`, `.cursor/rules/*.mdc`. Repo rules OVERRIDE generic advice (e.g.
   TrustGate `AGENTS.md` allows exported Go doc comments, so GO CONVENTIONS must
   NOT flag them); state the override in each prompt.
3. Comment cleanup (WRITE, alone, first): pass it the repo comment policy detected in step 2; nothing else runs while it does; wait for it and capture its summary.
4. Launch the six read-only sub-agents in parallel, each told to audit the whole module and return ONLY its category report section; collect them.
5. Merge into the report template, compute per-category and overall verdicts,
   list highest-severity items first, and include the cleanup summary in Notes.

## Category Briefs

Give each sub-agent its brief verbatim; it is that agent's sole responsibility.

### SOLID
- **S**RP: one reason to change; god-structs, "manager"/"service" catch-alls, multi-purpose files.
- **O**CP: extend via new types, not switch-ladders on a type tag scattered around.
- **L**SP: implementations honor the interface contract; no `panic("not implemented")`, no contract-violating nil returns.
- **I**SP: small consumer-defined interfaces; flag fat interfaces forcing partial implementations.
- **D**IP: high-level code depends on interfaces; flag concrete DB/HTTP/SDK types in business logic.

### CLEAN CODE
Naming (no `data`/`tmp`/`mgr`), function length and nesting, argument counts,
duplication (DRY), dead code, magic numbers/strings, error-handling clarity
(guard clauses vs deep nesting), consistent formatting, comment quality (per the
repo comment policy).

### CODE SMELLS
Long methods, large structs, feature envy, inappropriate intimacy, shotgun
surgery, primitive obsession, data clumps, `util`/`common`/`helpers` grab-bags,
cyclic dependencies, global mutable state, boolean/flag arguments, leaky
abstractions, temporal coupling, error swallowing (`_ = err`, ignored returns).

### GOOD PRACTICES & PATTERNS
Correct use of idiomatic/GoF patterns (factory, strategy, options, decorator) vs
over-engineering; DI and composition over inheritance; configuration handling;
observability (structured logging, metrics) and secrets hygiene (no secrets/PII
in logs); resource lifecycle (closing bodies/rows, context cancellation,
goroutine ownership); testability and coverage of new paths; API/versioning discipline.

### GO CONVENTIONS
- `gofmt`/`goimports` clean; `go vet ./...` and `golangci-lint run` clean.
- `ctx context.Context` first on I/O/blocking calls, honored in select loops, never stored in structs.
- Errors as values: wrap with `%w`, sentinel/typed errors, `errors.Is/As`; no `panic` for normal errors.
- Small interfaces; accept interfaces, return structs.
- Table-driven tests with `-race`; every goroutine has an explicit start/stop/join lifecycle.
- No unjustified reflection, no naked returns in long functions, no grab-bag packages.
- Naming per Effective Go; exported-symbol docs only if the repo policy allows comments.

### CONCURRENCY & PERFORMANCE
Mandatory on every audit. Hunt concurrency bugs and push for lower latency.

**Races and misuse:**
- Shared mutable state without synchronization; concurrent map writes (panic); fields mutated without mutex/atomic.
- Locking: missing `defer Unlock`, copying a `sync.Mutex`/`WaitGroup`, `RLock` held while writing, deadlock-prone ordering, over-broad critical sections on the hot path.
- Channels: send on closed, close from the receiver, double close, hidden blocking on unbuffered, `nil`-channel blocks.
- Goroutine lifecycle: no way to stop (leaks), no `ctx.Done()` in select loops, `WaitGroup.Add` inside the goroutine, loop-variable capture (pre-Go 1.22), unbounded per-request fan-out.
- Blocking calls without context/deadline; ignored cancellation.
- Verify with `go test -race ./...` and `go vet`; flag concurrent paths without a `-race` test.

**Performance and latency:**
- Hot-path allocations (loops, `[]byte`↔`string`, missing pre-sizing, no `sync.Pool`).
- N+1 queries, per-item round trips, queries in loops, chatty RPCs that could be batched or parallelized.
- Blocking I/O that could be async/cached; missing timeouts (tail latency); serial work that is safely parallel.
- Hot-path lock contention (a global lock where sharding/atomics fit); wrong data structure (linear scan vs map).
- Missing, ineffective, stale-prone or unbounded caches; buffering large payloads instead of streaming.
- Confirm any perf claim with `pprof`/`testing.B` (`-benchmem`); never assert an unmeasured speedup.

Findings name the goroutine/lock/channel or hot path, cite `path:line`, and give a concrete lower-latency or race-free fix.

## Comment Cleanup (WRITE phase)

Brief for the sub-agent:

> You are a comment-cleanup agent. Edit the whole module to remove
> narrative/"novel" comments and keep only strictly necessary ones. You MUST NOT
> change any code logic, behavior, names, or formatting other than the comments
> you remove or trim. Preserve blank-line/structure so diffs stay minimal.

**The repo comment policy wins** (`AGENTS.md`; TrustGate keeps exported Go doc
comments, one package comment per package, swagger annotations, license headers
and rare why comments). If another repo forbids ALL comments, remove all but the
directives below. Otherwise keep only what code cannot say: a non-obvious
**why**, a trade-off/workaround with a ticket ref, a genuine gotcha, a license header.

**Remove:** multi-line prose blocks, banner headers and `/* ... */` explanations;
narrative `//` lines restating the next line; doc comments that just repeat the
symbol name; commented-out code; change-explanation comments; section dividers;
`TODO`/`FIXME`/`XXX`/`HACK` without an issue reference.

**Keep (never touch):** `//go:generate`, `//go:build`/build tags, `//go:embed`,
`//nolint:<rule>`, `// #nosec G...` and other `//go:` pragmas (even if they look
like prose); required license/copyright headers.

**Safety:** comments only, zero behavior change; no reflowing formatters; edits
the working tree but **does not commit**. Return a short summary: files touched,
comment lines removed, borderline comments kept with a one-line reason.

## Architecture Profiles

Paste the ONE matching profile into every sub-agent prompt. For `hexagonal` in
TrustGate, the layer rules in `AGENTS.md` are the reference.

### hexagonal
```
handlers/transport (driving) → app (use cases) → domain ← infra (driven)
composition root / DI wires everything
```
- **domain**: stdlib + shared errors only; entities, value objects, ports, domain errors.
- **app**: use cases over domain ports, never concrete infra; one interface per use case, own file + generated mock.
- **infra**: implements ports; no business logic. **handlers**: thin (decode → validate DTO → call app → map errors).
- **Flag:** domain importing infra/framework; business logic in handlers; concrete infra in app struct fields; god "Service" interfaces; DTOs inside handler files; hand-rolled mocks.

### go-library
- Small cohesive packages named for what they provide; no grab-bags or cycles.
- Minimal exported surface (`internal/` for the rest); accept interfaces, return structs; no global mutable state or hidden singletons.
- Functional options/config structs, not long positional lists; `context.Context` through blocking APIs; sentinel/typed wrapped errors; never `log.Fatal`/`os.Exit`/`panic` on caller input.
- Testable in isolation; `Example` tests; semver-friendly API.
- **Flag:** transport/framework coupling in the public API; over-broad exports; hidden global state; init-order dependencies; swallowed errors.

### cqrs
- Commands mutate and return nothing (or an id/ack); queries are side-effect free.
- One message type per handler, routed by a dispatcher/bus; distinct command/query DTOs; ideally separate write and read models.
- **Flag:** query handlers writing; command handlers returning read models; one handler for both; shared mutable model across sides; missing/duplicated bus registration.

### clean-architecture
```
entities ← use cases ← interface adapters ← frameworks & drivers
```
- Dependencies point only inward; inner layers define the boundary interfaces and never import outer rings; adapters convert DTOs both ways.
- **Flag:** any inward import of an outer ring; business rules in controllers/presenters; framework DTOs used as entities; ports defined in the outer ring.

### layered
```
presentation → business/service → data access → data store
```
- Each layer calls only the one beneath it (no skipping, no upward calls); logic in service, thin presentation, store hidden behind repositories/DAOs; cross-cutting concerns isolated.
- **Flag:** presentation calling data access; SQL/ORM types leaking up; logic in controllers or the data layer; circular calls; a "manager" spanning all layers.

### event-driven
- Events are immutable, past-tense, with a stable versioned schema (no internal structs on the wire); producers do not know consumers.
- Consumers are idempotent, handle ordering/at-least-once explicitly, send poison messages to a DLQ/retry, ack only after success, never block the loop, stop cleanly on context cancel.
- **Flag:** request/response smuggled over the bus; non-idempotent handlers; unbounded in-memory queues; ack-and-lose errors; unversioned schema changes; consumer goroutines without lifecycle/backpressure.

### microservice
- The public contract (gRPC `.proto`/OpenAPI) is the source of truth; generated stubs are not hand-edited; domain types are not exposed on the wire.
- No shared database with other services; peers only via published APIs; thin transport handlers.
- Env config; health/readiness endpoints; structured logs with correlation ids; timeouts, retries and deadlines on every outbound call; graceful shutdown; no secrets/PII in logs.
- **Flag:** logic in transport handlers; reaching into another service's DB; hand-edited stubs; missing outbound timeouts; no graceful shutdown; unversioned breaking changes.

## Report Contract & Template

Each sub-agent returns its category as a Markdown table, one row per finding,
sorted by severity: 🔴 **Critical** (breaks the architecture contract,
correctness or security), 🟡 **Major** (significant maintainability issue; should
fix), 🟢 **Minor** (polish). Exact columns:

| Severity | Location | Issue | Why it matters | Suggested fix |
|---|---|---|---|---|
| 🔴 | `path:line` | <what> | <impact> | <concrete fix> |

No findings: a single row `| 🟢 | — | No issues found | — | — |`.

Final report:

```markdown
# Project Audit — <module path> (<architecture> profile)

## Verdict
Overall: 🔴 / 🟡 / 🟢  — <one-line summary>

| Category | Verdict | 🔴 | 🟡 | 🟢 |
|---|---|---|---|---|
| SOLID / Clean Code / Code Smells / Good Practices & Patterns / Go Conventions / Concurrency & Performance / Architecture (<profile>) compliance (one row each) | | | | |

## Top remediations (do these first)
1. 🔴 <finding> — <path:line>

## <Category> (one section per category, same table format as above)

## Notes
- Repo conventions applied: <e.g. no-comments policy, lint config>
- Scope audited: <whole module / subset>
- Comment cleanup: <files touched, comment lines removed, borderline kept + why>
```

## Output Contract

Report: the profile used and why; confirmation the comment-cleanup WRITE
sub-agent ran first (or was skipped for a read-only audit) with its removal
summary; confirmation that six separate read-only sub-agents ran (name each
category); the merged report; a prioritized remediation list, highest severity first.

## References

- `~/.cursor/skills/trustgate-hexagonal/SKILL.md`: general hexagonal layout and SOLID mapping (in TrustGate, the layer rules in `AGENTS.md` win).
- Repo `AGENTS.md` / `.cursor/rules/*.mdc`: binding conventions that override generic advice.
