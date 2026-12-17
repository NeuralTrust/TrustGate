# Go staff bar

The standard every reviewer applies. Axis 5 owns this file end to end; the other
axes use the sections their checklist names.

## What staff level means

A senior review asks "is this code correct?". A staff review also answers:

1. **Is this the right change?** The problem is understood, this is the simplest design that solves it, it lives in the right layer and repo, and nothing in the diff is unrelated to the claim.
2. **Does it hold under concurrency, failure and partial rollout?** Not only on the happy path with one replica.
3. **Is this an API we want to live with?** Constructors, options, errors and names get copied. A weak shape merged today is the house style in six months.
4. **Does it respect the architecture?** SOLID holds, every new import points the way the repo's architecture allows, no framework or library leaks into the core, and each design pattern is either earned or absent.
5. **Is it proven?** A test fails when the change is reverted. A hot path has numbers.
6. **Is it operable?** A failure at 03:00 is visible, attributable and reversible.
7. **Can it be smaller?** Name what can be deleted.

Write for the author: the exact line, the failure, the replacement code. A finding that says "consider" or "might" is not finished.

## Sources and precedence

1. The reviewed repo's rules: `AGENTS.md`, `.agents/AGENTS.md`, `.agents/AGENT.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `.golangci.yml`, CI workflows, and `profiles/<repo>.md` here.
2. This file.
3. Sibling skills, when installed next to this one. Read the parts your axis needs:

| Axis | `{skill_dir}/../golang-pro` | `{skill_dir}/../golang-patterns/SKILL.md` |
|---|---|---|
| 2 Concurrency | `references/concurrency.md` | Concurrency Patterns |
| 5 API design | `references/interfaces.md`, `references/generics.md` | Core Principles, Error Handling Patterns, Interface Design, Struct Design |
| 6 Architecture and SOLID | `references/project-structure.md`, `references/interfaces.md` | Package Organization, Interface Design |
| 11 Design patterns | `references/interfaces.md` | Struct Design, Anti-Patterns to Avoid |
| 7 Memory | | Memory and Performance |
| 10 Tests | `references/testing.md` | Go Tooling Integration |

Known conflicts. The higher source wins; never raise a finding from the lower one:

| Topic | Sibling skills say | Apply |
|---|---|---|
| Comments | No comments at all in production Go | The repo's comment policy. Most NeuralTrust repos allow doc comments on exported identifiers. |
| Return type | Accept interfaces, return structs | The package's existing contract. Hexagonal repos return the port from `New<Interface>` with an unexported struct. Flag inconsistency inside a package, not the convention. |
| Options example | `type Option func(*Server)`, no validation, no nil guard | The stricter checklist below. |
| Layout | `cmd/`, `internal/`, `pkg/` template | The repo's layout. |
| Coverage | 80% or more | No percentage target. Changed branches must be exercised by a test that fails without the change. |
| Constructor name | `NewServer` in a package with one type | Always the specific `New<Type>` name, per the checklist below. |

## Version awareness

Read the `go` directive first. Do not flag a hazard the toolchain removed, and do not propose an API the module cannot use.

| Since | Changes what a reviewer flags or proposes |
|---|---|
| 1.20 | `errors.Join`, several `%w` in one `fmt.Errorf`, `context.WithCancelCause` |
| 1.21 | `log/slog`, `slices`, `maps`, `min`, `max`, `clear`, `sync.OnceFunc` / `OnceValue` / `OnceValues`, `context.WithoutCancel`, `context.AfterFunc` |
| 1.22 | Loop variables are per iteration: closure capture of a `for` variable is no longer a bug. Range over integers. `math/rand/v2` |
| 1.23 | Range-over-func iterators. Unreferenced `Timer` and `Ticker` are collected without `Stop`, so `time.After` in a loop costs allocations, not a leak. `go mod tidy -diff` |
| 1.24 | `t.Context()`, `b.Loop()`, `omitzero`, `os.Root` for traversal-safe file access, `tool` directives in `go.mod` |
| 1.25 | `testing/synctest`, `sync.WaitGroup.Go`, container-aware `GOMAXPROCS` |

For anything newer, check the release notes instead of assuming.

## Construction

Mandatory on every review. Trace each affected service, use case, handler, plugin, client, repository and worker from its constructor through DI providers, registries and every production and test caller. Check calls even when the constructor itself did not change.

### Named constructors

- **One named path.** A type with dependencies, invariants or non-zero defaults has an exported `New<Type>`, or `New<Interface>` where the package returns its port: `NewQuotaService`, not `New`, `NewService`, `NewHandler` or `NewClient`. The name must survive a second type being added to the package and must be greppable across the DI graph.
- **Variants are names, not flags.** `NewRedisLimiter` and `NewMemoryLimiter`, `NewClientFromConfig`, `Parse<Type>`. A constructor that takes a `kind string` or a `bool` to pick an implementation is a finding. `Must<Type>` only for package-level initialisation and tests, never on a request path.
- **Required dependencies are positional and typed.** Explicit, in a stable order, no `interface{}`, no `map[string]any` bag, no optional value passed as a positional `nil`.
- **Invalid input returns an error.** `(*T, error)` whenever a dependency can be nil or a value out of range. No panic on bad input. A nil interface dependency that would crash on first use is rejected at construction, not discovered in production. Watch typed nils.
- **Construction does no work.** No network or disk I/O and no goroutines inside `New<Type>`, unless the type has a matching `Close` or `Shutdown`, the owner is obvious and the error path releases what was acquired. Prefer `New<Type>` plus `Run(ctx)` or `Start(ctx)`. A constructor never retains `ctx`.
- **Fully built or not returned.** No two-phase `Init()`, no `SetX` after construction, no exported field written by the caller afterwards, no private field written by a test. The value is immutable configuration from the moment it is published.
- **No bypass.** No struct literal of the type outside its constructor in production code. Inside the package, tests build through the constructor too, so they exercise the defaults and validation that production uses.
- **Zero value is honest.** Either usable as is, or impossible to use by accident (unexported fields, constructor required, documented). A zero value that panics on the first method call is a finding.
- **Ownership at the boundary.** Slices and maps that are retained are copied in. Types holding a mutex or atomics are returned by pointer and never copied. Who closes each dependency is stated by the code: the constructor that opened it, or the caller that passed it in.
- **Return contract.** Keep what the package already does. If a concrete type must satisfy an interface, assert it at compile time: `var _ Port = (*impl)(nil)`.
- **DI adapters are named.** When a registry or container needs another signature, write a named provider. No anonymous factory closure that hides which constructor runs.

### Functional options

- **Use them for optional behaviour with a sane default.** Timeouts, clocks, loggers, limits, hooks, an HTTP client. Flag instead: boolean parameters, trailing optional positionals, config structs half-filled with zeros, chained setters, a second constructor per combination.
- **Do not use them for what is required.** `WithStore(store)` for a mandatory store turns a compile error into a runtime nil. Do not invent options for a type with no optional behaviour, and do not replace a plain validated `Config` value that is loaded as a whole.
- **Shape.** `opts ...Option` as the last parameter. `Option` when the package configures one type, `<Type>Option` when it configures several, so options cannot be passed to the wrong constructor. Options apply to an unexported options struct when the type is exported, derives state from them or shares them across constructors. Applying to the value under construction is acceptable only for a small type that validates afterwards and starts nothing.
- **Names.** `With<Noun>` describing the effect: `WithClock`, `WithMaxRetries`, `WithHTTPClient`. Avoid `WithX(bool)` when one direction is the default: `WithoutRetries()` reads at the call site, `WithRetries(false)` does not.
- **Order.** Defaults, then options in call order, then validation, then build, then start. The last option wins and that is the only precedence rule. Options never do I/O, never start goroutines, never read the environment.
- **One source of defaults.** A single `default<Type>Options()`. No `if s.timeout == 0 { ... }` at use sites, no default duplicated between the constructor and a method. Say what zero means: `WithTimeout(0)` is either "no timeout" or an error, never silently "the default".
- **Invalid options fail loudly.** Either `type Option func(*options) error` or validation after application. Never clamp or ignore a bad value without a documented rule. Never panic.
- **Nil-safe.** A `nil` in the variadic list must not panic: skip it or reject it.
- **No shared state between instances.** An option that captures a slice or map copies it. Options never mutate a package-level default. Two instances built from the same option values stay independent.
- **Forwarded, not dropped.** Wrappers and DI providers pass `opts...` through. Trace that an option set at the composition root reaches the instance that reads it.
- **Configuration is mapped at the composition root.** The DI module turns config or environment values into options. The constructor does not call `os.Getenv` or reach into global config.
- **Test seams are options.** Clock, id generator, randomness, HTTP client, sleep. Replace `svc.now = fakeNow` with `NewQuotaService(store, WithClock(fakeNow))`.
- **Stability.** Adding an option is not a breaking change; changing positional parameters breaks every caller. On a module imported by other repos, a positional change needs a version bump and a migration path.

Reference shape:

```go
type QuotaServiceOption func(*quotaServiceOptions)

type quotaServiceOptions struct {
	clock  func() time.Time
	window time.Duration
}

func defaultQuotaServiceOptions() quotaServiceOptions {
	return quotaServiceOptions{clock: time.Now, window: time.Minute}
}

func WithClock(now func() time.Time) QuotaServiceOption {
	return func(o *quotaServiceOptions) { o.clock = now }
}

func WithWindow(d time.Duration) QuotaServiceOption {
	return func(o *quotaServiceOptions) { o.window = d }
}

func NewQuotaService(store QuotaStore, opts ...QuotaServiceOption) (*QuotaService, error) {
	if store == nil {
		return nil, errors.New("quota service: store is required")
	}
	o := defaultQuotaServiceOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.clock == nil {
		return nil, errors.New("quota service: clock is required")
	}
	if o.window <= 0 {
		return nil, fmt.Errorf("quota service: window must be positive, got %s", o.window)
	}
	return &QuotaService{store: store, clock: o.clock, window: o.window}, nil
}
```

### Tests of construction

The diff must prove: the default path, each override, each invalid input returning an error, a nil option, and two instances that do not share state. Tests assert observable behaviour (expiry happens at the fake clock's time), never the value of a private field.

### Reporting construction findings

- Cite the changed call or definition and the constructor it reaches. Give the replacement signature and one representative call site. Group repeated call sites under one root cause.
- Code the PR adds that breaks this checklist is 🟡: the shape will be copied. Code the PR only touches is 🔵. Untouched code is `Pre-existing`. A demonstrated failure (nil dereference, dropped option, shared state) follows the normal severity rules and may be 🔴.
- Report naming and options as two separate outcomes, even when one fix resolves both.

## Errors as API

- An error is part of the signature. Decide per error whether callers branch on it: a sentinel (`ErrNotFound`) or a typed error with fields when they do, an opaque wrapped error when they do not.
- Wrap with `%w` and the operation and identifiers that the caller lacks: `fmt.Errorf("load gateway %s: %w", id, err)`. Do not repeat what the callee already said. Use `%v` on purpose to hide an implementation error from `errors.Is`.
- Compare with `errors.Is` and `errors.As`, never `==` or string matching. A new sentinel that is compared across a package boundary is a contract: renaming it breaks callers.
- Handle an error once: return it or log it, not both. Each layer logging the same error is a finding.
- Messages are lowercase, without trailing punctuation, without "failed to" chains, and without secrets, tokens or raw payloads.
- `nil, nil` is not a result. Return a sentinel or a `(value, ok, error)` triple.
- Panics stop at goroutine and request boundaries according to the repo's recovery policy. A new goroutine without that policy can take the process down.
- `errors.Join` for independent failures (cleanup paths, fan-out). A deferred `Close` error on a write path is not discarded.

## Interfaces and types

- Interfaces belong to the consumer and stay small. A new interface with one implementation and no test seam is premature. A new method on a widely implemented interface is a breaking change for every implementation and mock.
- Do not accept a wider interface than the function uses. Do not return an interface to hide a type, except for the package's established port.
- Receivers are consistent per type. Pointer receivers for anything with a mutex, atomics or mutation.
- Enums are typed constants whose zero value is invalid or unknown, with `String()` and validation at the boundary. No stringly-typed switches.
- Durations are `time.Duration`, sizes are named types or carry the unit in the name (`maxBodyBytes`). A bare `int` timeout is a finding.
- Embedding exports the embedded type's methods. An embedded `sync.Mutex` or client in an exported struct leaks API.
- `nil` versus empty slice or map is a contract when the value is serialised or compared. State which one the function returns.
- Generics remove real duplication across at least two concrete uses. Constraints are as narrow as the body needs. No `any` plus type switch dressed as a generic. No generic where an interface call reads better.
- Names: no stutter (`quota.QuotaService` is accepted only where the repo's constructor convention needs it), initialisms in one case (`ID`, `URL`, `HTTP`), no `Get` prefix on getters, no `util`, `common` or `helpers` packages, exported identifiers only when another package needs them.

## Context and lifecycle

- `ctx` is the first parameter of anything that blocks or does I/O. It is never stored in a struct, never replaced by `context.Background()` mid-chain. Work that must outlive the request uses `context.WithoutCancel` with its own timeout.
- Context values carry request-scoped data (ids, auth), never dependencies or optional parameters.
- Every goroutine has an owner, a stop signal and a join. Every acquired resource has one obvious release on every path.
- No package-level mutable state and no `init()` side effects beyond registration the repo already allows.
