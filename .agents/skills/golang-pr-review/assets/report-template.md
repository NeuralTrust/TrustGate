# Report template

Translate headings to the user's language. Omit empty sections, except
Evidence, Coverage, the two construction rows and the design, coupling, SQL and
HTTP rows, which always appear ("not touched" is a valid result).

```markdown
## Review: {pr_title} ({pr_link})

**Verdict:** REQUEST CHANGES | APPROVE WITH FIXES | APPROVE. {one sentence why}
Base `{base}` (merge-base `{merge_base_sha}`) · head `{head_sha}` · go {go_version} · {n_files} files · +{added}/−{removed} (non-generated; `git diff --numstat` minus the generated paths)

### Staff summary
- **Change:** {what it does, in one sentence, as the code does it, not as the title claims}
- **Right change?** {yes / no, and the simpler or better-placed alternative if no}
- **Biggest risk:** {the verifier's sentence}
- **Proof:** {which test and which numbers back it, or what is missing}

### Evidence
| Check | Result |
|---|---|
| Named constructors | ok / findings / out of scope, with a representative constructor or changed caller |
| Functional options | ok / findings / out of scope, with a representative option or call site |
| SOLID | ok / findings / out of scope, with the principle and symbol checked |
| Architecture ({profile}) | ok / findings / out of scope, with the import edges the PR adds |
| Design patterns | patterns found in the diff (builder, factory, strategy, repository, proxy, …) and ok / missing / misapplied |
| Framework and library coupling | third-party imports the PR adds, by layer: ok / findings |
| SQL queries | each new or changed query with the index that serves it: ok / findings / not touched |
| Migrations and indexes | index quality and lock safety: ok / findings / not touched |
| HTTP endpoints | each new or changed route: ok / findings / not touched |
| gofmt · go build · go vet (+ tags) | ✅ / ❌ {first error} |
| go test -race (changed pkgs) | … |
| Thread safety of shared types | types reachable from several goroutines and their contract: ok / findings / none in this diff |
| Coverage of changed lines | {n} changed branches never executed / all executed / not run |
| golangci-lint (new issues) | … / not installed |
| go mod tidy · govulncheck | … / not applicable |
| benchstat base → head | key deltas (sec/op, B/op, allocs/op) / no benchmarks |
| Escape analysis (changed files) | new heap escapes on hot paths / none / not applicable |
| apidiff | … / not applicable |

### 🔴 Blockers
1. **{title}** · [{file}:{line}]({file}:{line}) · axis {n} · {verdict}
   - Problem: {summary}
   - Scenario: {failure_scenario}
   - Fix: {fix}
   - {proposed_code as a fenced Go block when present}

### 🟡 Fix before merge
…same shape…

### 🔵 Nits
- [{file}:{line}]({file}:{line}): {summary}. {fix}

### Open questions
- [{file}:{line}]({file}:{line}): {question, and how each answer changes the verdict}

### Pre-existing (not blocking)
- …

### Merge checklist
1. {the ordered actions that turn this verdict into APPROVE: fixes, tests to add, numbers to measure, questions to answer}

### Coverage
| Axis | Raised / kept | Checked |
|---|---|---|
| 1 Correctness | x / y | {reviewer's "checked" sentence} |
| 2 Concurrency and lifecycle | … | … |
| 3 Project rules and contracts | … | … |
| 4 Edge cases, compatibility and rollout | … | … |
| 5 Go API design and construction | … | … |
| 6 Architecture and SOLID | … | … |
| 7 Memory and allocations | … | … |
| 8 Latency and throughput | … | … |
| 9 Security | … | … |
| 10 Tests and observability | … | … |
| 11 Design patterns and code smells | … | … |
| 12 SQL and migrations | … | … |
| 13 HTTP endpoints | … | … |
```

Rules:

- Construction findings at any severity include the proposed constructor signature and one representative call. Naming and options stay separate outcomes even when one fix covers both.
- SOLID, architecture and design pattern findings name the principle, the profile or the pattern, and include the replacement shape.
- SQL findings include the query, the missing or wrong index as a `CREATE INDEX` statement, and the lock the migration takes. HTTP findings include the route and the corrected status, DTO or validation. Coupling findings name the import, the layer and the port that replaces it.
- An axis that did not run says why in its row ("docs-only diff").
- In a public repository, security findings are left out of anything that will be posted; the report marks them "deliver privately".
- No section praises the PR. The staff summary is four lines; the biggest risk is the verifier's sentence, at most 40 words.
- Coverage convention: raised = findings the reviewer returned; kept = those that are reflected in the report, alone or merged into another finding. Rejected ones are not kept. Name the finding a merged one went into.
- A check that was not run, or run on a narrower scope than `evidence.md` asks (a lint on fewer directories, a suite that needs a service), says so in its row.

Verdict rule:

- **REQUEST CHANGES**: any CONFIRMED 🔴; or any PLAUSIBLE 🔴 with no test or measurement against it (the PR carries the burden of proof; say what evidence clears it); or a gate the PR breaks (build, vet, race tests, new lint issues).
- **APPROVE WITH FIXES**: no 🔴 and at least one CONFIRMED 🟡. It merges only after every CONFIRMED 🟡 is fixed.
- **APPROVE**: only 🔵, pre-existing notes or answered questions.
- An open question whose worst answer is a 🔴 counts as a PLAUSIBLE 🔴.
