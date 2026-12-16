# Architecture, SOLID and design patterns

Four validators. Axis 6 owns SOLID, the architecture profile and framework and
library coupling. Axis 11 owns design patterns and code smells. Each returns an explicit outcome on every
review (`ok`, `findings` or `out of scope`), with the symbol that was checked.

Rate by real cost: a bug it enables, or how many files the next change must
touch. A violation in code the PR adds is 🟡. Purity without cost is 🔵.

## 1. SOLID in Go

For every type, interface and package the diff adds or changes, answer each question.

| Principle | Ask of the diff | Flag |
|---|---|---|
| **S** Single responsibility | Does this type, file or package now have a second reason to change? | A use case that also formats responses or builds SQL. A handler with business branching. A struct gaining one field per feature. `Manager`, `Service`, `Helper` catch-alls. A file holding several use cases. |
| **O** Open/closed | To add the next variant, does someone edit this code or add a new type? | A `switch` or `if` chain on provider, kind or type tag extended again. The same switch repeated in several files. Boolean or enum parameters that fork behaviour inside one function. |
| **L** Liskov substitution | Can every implementation replace any other without the caller knowing? | `panic("not implemented")`, silent no-ops, `nil, nil` where the contract promises a value, an implementation that ignores `ctx` or a parameter, different error semantics between implementations (one returns `ErrNotFound`, another `nil`), a fake or in-memory adapter weaker than the real one. |
| **I** Interface segregation | Does each consumer depend only on the methods it calls? | An interface growing a method that some implementations stub. A consumer taking a ten-method interface to call one. Aggregated `interfaces.go`. Mocks with dozens of unused methods. |
| **D** Dependency inversion | Do the high-level rules depend on abstractions they own? | Core or use-case code importing a driver, framework or SDK. Concrete adapter types in core struct fields. An interface declared next to its implementation instead of next to its consumer. `New<Type>` inside business code that should receive the dependency. |

Each SOLID finding names the principle, the symbol and the next change that will hurt.

## 2. Architecture profile

Find the profile first: the repo profile in `profiles/<repo>.md`, then the repo's
`AGENTS.md`, then the layout of the tree. State which profile you applied. Only
flag violations the diff introduces or worsens.

Evidence: list the imports of every changed package
(`go list -f '{{.ImportPath}}: {{join .Imports " "}}' <pkgs>`) and check each new
edge against the dependency rule.

### Hexagonal (ports and adapters)

```
driving adapters (HTTP, gRPC, CLI, consumers) → application (use cases) → domain ← driven adapters (DB, cache, clients)
composition root wires everything
```

- **Dependency rule.** Every import points inward. The domain imports the standard library and what the repo explicitly allows, never a framework, driver, transport or the application layer. A new import in the diff that points outward is a finding, whatever the reason.
- **Domain.** Entities enforce their own invariants in constructors and methods; a use case does not reach in and set fields. Value objects are immutable and validated at creation. Domain errors are sentinels or typed errors. No transport or persistence concepts: no status codes, no SQL, no request types.
- **Ports.** Declared in the core, where the repo's convention places them. Named for the role, not the technology (`TokenStore`, not `RedisClient`). As narrow as the use case needs. No driver or framework type in a port signature (`pgx.Tx`, `*redis.Client`, `*http.Request`, `*fiber.Ctx`). `ctx` first.
- **Application.** A use case orchestrates: load through ports, ask the domain to decide, persist through ports. It owns the transaction boundary through an abstraction (unit of work, `WithTx`), never through a driver type. Inputs and outputs are application types, not transport DTOs or database rows. One use case per type, following the repo's file convention.
- **Driven adapters.** Implement a port and nothing else. Map rows and payloads to domain types here. Translate driver errors to domain errors at this boundary (`pgx.ErrNoRows` becomes `ErrNotFound`). No business decisions. A compile-time assertion ties the adapter to its port.
- **Driving adapters.** Thin: decode, validate the DTO, call one use case, map errors to the transport, encode. No repository access, no business branching, no transactions.
- **Composition root.** The only place where concrete types meet. No service locator (a container passed around and queried), no wiring in `init()`, no globals.
- **Cross-cutting concerns.** Logging, metrics, tracing, caching and retries wrap ports as decorators or middleware. They do not live inside the domain.
- **Parity.** Every implementation of a port (SQL, in-memory, snapshot, fake) honours the same contract. A new port method or domain field is implemented in all of them.
- **DTO boundaries.** Transport DTOs, domain entities and persistence models are distinct where the repo keeps them distinct. A DTO never imports infra; a domain type never carries a transport concern.

### Other profiles

| Profile | Rule that must hold | Flag |
|---|---|---|
| Clean architecture | Source dependencies point inward: entities, use cases, interface adapters, frameworks | A use case importing the web framework or driver; ports declared in the outer ring; framework DTOs used as entities |
| Layered | Each layer calls only the one beneath it | Presentation calling data access; SQL or ORM types leaking upward; logic in controllers or in the data layer |
| CQRS | Commands mutate and return an ack; queries never mutate | A query handler that writes; a command returning a read model; one handler serving both; missing bus registration |
| Event-driven | Immutable, versioned events; idempotent consumers; ack after success | Non-idempotent handlers; ack-and-lose on error; unversioned schema changes; unbounded in-memory queues; consumers without lifecycle or backpressure |
| Microservice | The published contract is the source of truth; no shared database | Hand-edited stubs; domain types on the wire; another service's tables; outbound calls without deadlines; breaking contract changes without a version |
| Go library | Minimal exported surface, no global state, never exits or panics on caller input | Over-broad exports; hidden singletons; transport or framework types in the public API; init-order dependencies |

## 3. Design patterns

Two directions, both findings:

- **Missing.** The diff hand-rolls, for the second or third time, what a pattern would make one type: another branch in a provider switch, another copy of retry logic, another constructor per combination.
- **Misapplied.** A pattern with one variant, no test seam and no foreseeable second case is over-engineering. So is a pattern in its Java form where Go has a lighter idiom.

A pattern earns its place with at least two real variants today, or one variant plus a test seam the tests use. Name the type after the pattern only where the name carries meaning (`…Repository`, `…Factory`, `…Builder`).

| Pattern | The diff needs it when | Idiomatic Go form | Flag |
|---|---|---|---|
| Functional options | A constructor has optional behaviour | See the staff bar's Construction section | Everything in that checklist |
| Builder | A value needs many steps, ordering or validation across fields before it is usable (queries, requests, complex aggregates) | Methods on a builder returning the builder, one `Build() (T, error)` that validates; the product is immutable afterwards | A builder for a struct with three fields; `Build` without validation or error; a half-built value escaping; using a builder where functional options fit (a service's optional config); a builder reused after `Build` sharing slices or maps |
| Factory | The concrete type is chosen at runtime from config or input | A named function `New<Thing>(kind, deps) (Port, error)` or a registry `map[Kind]func(deps) (Port, error)` filled at one place; unknown kinds return an error | Creation logic scattered across call sites; a registry mutated at runtime without a lock; registration in `init()` across packages; a factory returning a concrete type per branch behind `any`; panics on unknown kinds; an "abstract factory" hierarchy for one family |
| Strategy | Behaviour varies by provider, tenant plan or algorithm | A small interface or a function type, selected once and injected; variants in their own files | The same `switch kind` in several functions; a strategy interface with one implementation; strategies that read shared mutable state; selection repeated on every call on a hot path |
| Repository | Domain objects are loaded and stored | A port in the core speaking domain types; one aggregate per repository; `ctx` first; not-found as a domain error; transactions through a unit of work | Driver types or query builders in the interface; a generic `Repository[T]` CRUD that hides the real queries; business rules in the adapter; `Find` returning `nil, nil`; N+1 methods instead of one batch method; a repository per table instead of per aggregate; pagination and filters as loose positional arguments |
| Unit of work | Several writes must commit together | `WithTx(ctx, func(ctx) error)` or an equivalent port; repositories take part through `ctx` or an explicit handle | Transactions opened in handlers; a driver transaction type crossing into the application; partial commits on error; nested transactions that silently commit |
| Proxy | Access to a subject must be controlled: caching, lazy loading, authorisation, rate limiting, remote access | A type that implements the same port, holds the real one and forwards; composed at the composition root | A proxy that changes the contract (different errors, dropped `ctx`, swallowed failures); caching without invalidation or bound; a proxy that the caller must know about; a missing method that falls through to an embedded nil |
| Decorator and middleware | Behaviour is added around a port or handler: logging, metrics, tracing, retries | `func(next Port) Port` or `func(next Handler) Handler`; order made explicit where they are composed | Cross-cutting code pasted into every implementation; decorators whose order matters but is implicit; a decorator holding per-request state; embedding the interface so that new methods bypass the decorator silently |
| Adapter | A third-party or legacy API is consumed | A type in infra that implements the core's port and translates types and errors | SDK types leaking past the adapter; the core shaped after the vendor's API; error translation missing |
| Facade | Callers need a simple entry to a subsystem | One type with a narrow API over several collaborators | A facade that becomes a god object; a facade that callers bypass half the time |
| Chain of responsibility | A request passes through ordered, optional handlers (plugins, filters, validators) | A slice of handlers with a clear stop rule and error rule | Order dependence that is undocumented; a handler mutating shared input for the next; no rule for partial failure |
| Observer and pub/sub | Parts react to events without the producer knowing them | Typed events, explicit subscription with unsubscribe, bounded delivery | Subscribers never removed (leak); unbounded fan-out goroutines; a callback invoked while holding a lock; using events for what is a direct call |
| State | Behaviour depends on a lifecycle stage with legal transitions | A typed state with a transition function or table that rejects illegal moves | Status strings compared across the code; transitions checked in some paths only; a state field set directly from outside |
| Template method | A fixed algorithm has varying steps | A function that takes the varying steps as an interface or function values | Emulating inheritance with embedding and overridden methods; a base struct with hooks that nothing overrides |
| Command | An operation must be queued, retried, logged or undone | A small struct carrying the data plus one executor | Commands that capture live dependencies or `ctx`; serialised commands without a version |
| Specification | Selection rules are combined and reused | Predicates or a small composable filter type translated by the adapter | Filters as `map[string]any`; SQL fragments built in the application layer |
| Null object | An optional collaborator would otherwise need nil checks everywhere | A no-op implementation of the port, chosen at the composition root | `if x != nil` scattered through the code; a no-op that hides a required dependency |
| Singleton | Almost never | A value created once at the composition root and injected; `sync.OnceValue` for lazy package-level data that is truly constant | Package-level mutable instances, `GetInstance()`, hidden global clients, anything that makes tests order-dependent |
| Object pool | Allocation of a large, short-lived object shows up in a profile | `sync.Pool` with reset on `Put`, never retaining what was returned | A pool without a benchmark that justifies it; pooled objects that escape; pooling small structs |
| Iterator | A large or lazy sequence is traversed | Range-over-func (`iter.Seq`) where the Go version allows, or a cursor with `Next`, `Err`, `Close` | Loading everything into a slice to iterate once; an iterator without `Close` or error reporting |
| Circuit breaker and retry | An outbound dependency can fail or slow down | A decorator on the port with bounded attempts, jittered backoff and a breaker; only idempotent calls are retried | Retries without backoff or cap; retrying non-idempotent writes; a breaker per call instead of per dependency; retry loops that ignore `ctx` |

Each pattern finding says which direction it is (missing or misapplied), the type involved and the concrete shape that replaces it.

## 4. Code smells

Flag in changed code, with the cost named: long functions and deep nesting that early returns would flatten; large structs; feature envy (a function that mostly reads another type's fields); shotgun surgery (one change, many files); primitive obsession for ids, money, durations and units; data clumps that want a type; flag arguments; temporal coupling (`Init` before `Use`); duplicated logic that already exists in the repo; `util`, `common` and `helpers` packages; cyclic or near-cyclic package dependencies; global mutable state; dead code and speculative parameters; magic numbers and strings outside named constants or configuration.

## 5. Framework and library coupling

The core of the service must not know which HTTP framework, driver, SDK or
utility library runs underneath. Owned by axis 6, on every review.

Evidence: the import edges the PR adds (`imports.txt`) and the `go.mod` diff.
Classify **every third-party import the PR adds** to a package:

| Class | Meaning | Outcome |
|---|---|---|
| Allowed here | The repo's rules place this library in this layer (the framework in the transport adapter, the driver in the repository) | ok |
| Infrastructure detail in the core | A framework, driver, SDK or client imported by domain, use cases or shared packages | Finding: move it behind a port owned by the core |
| In an exported signature | A third-party type in an exported function, method, struct field or interface of a core package | Finding: that library is now part of our contract; every caller and mock depends on it |
| Replaceable by the standard library | A dependency for what `slices`, `maps`, `errors`, `log/slog`, `net/http` or `context` already does at the module's Go version | Finding: remove the dependency |

HTTP framework (fiber, gin, echo, chi, `net/http`)
- Framework types appear only in the transport adapter: handlers, middleware, router and server. Never in use cases, domain, repositories, plugins' core logic or shared packages.
- No core signature takes or returns `*fiber.Ctx`, `fiber.Map`, `*gin.Context`, `echo.Context`, `http.ResponseWriter`, `*http.Request`, fasthttp types, or the framework's error and status helpers.
- The handler converts once: it extracts typed values (ids, tenant, body) and a standard `context.Context`, then calls the use case with those. Framework locals and request-scoped buffers do not travel inward; bytes owned by the framework are copied at the boundary.
- A use case returns domain errors. Only the adapter turns them into status codes. A `fiber.NewError(404)` or an HTTP status constant returned from a use case is a finding.
- The test: can this use case be called from a CLI, a queue consumer or a gRPC handler without importing the framework? Would replacing the framework touch only the transport packages? If not, name the files that would have to change.

Other libraries, same rule
- **Drivers and ORMs.** `pgx`, `pgtype`, `sql.Rows`, redis, mongo or ORM types stay inside the repository adapter. Domain entities are not ORM models and carry no `db`, `gorm` or `bson` tags where the repo keeps persistence models separate.
- **Transport and RPC.** gRPC `status` and `codes`, generated protobuf types and broker message types stay in their adapter; they are mapped to domain types at the boundary.
- **Cloud and vendor SDKs.** AWS, GCP, Azure and provider SDK types never appear in a port. The port is shaped by what the core needs, not by the vendor's API.
- **Dependency injection.** Container types (`dig.In`, `dig.Out`, `fx`, wire sets) live in the composition root only. No service locator in business code.
- **Validation and serialisation.** Validator tags and JSON library specifics on DTOs, not on domain entities, where the repo separates them.
- **Logging and observability.** The repo's logging API only (`log/slog` or what it chose). Tracing and metrics APIs in the core only where the repo allows it; SDK and exporter types at the composition root.
- **Configuration.** One configuration package. No `os.Getenv` or `viper.Get` scattered through the code.
- **Global state of libraries.** `http.DefaultClient`, the default Prometheus registry in `init()`, the global logger or tracer mutated outside the composition root.
- **Test libraries** never imported by production code.

Do not over-correct
- A wrapper earns its place by narrowing: a port sized to what the code uses. A wrapper that re-exports the whole library adds a layer and removes nothing.
- Stable, tiny, ubiquitous value types the repo already allows in the core (a UUID type, for example) are not findings. The repo's rules decide; say which rule you applied.
- Where the repo has `depguard` or an import linter, cite it. Where it does not and the PR breaks the rule, propose the linter rule that would make the finding mechanical.

A framework or driver type in a core signature that the PR adds is 🟡, and 🔴 when the repo's rules forbid that import in that layer.
