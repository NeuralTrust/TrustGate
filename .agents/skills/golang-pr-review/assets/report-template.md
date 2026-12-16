# Report template

Translate headings to the user's language. Omit empty sections, except
Evidence, Coverage and the two construction rows, which always appear.

```markdown
## Review: {pr_title} ({pr_link})

**Verdict:** REQUEST CHANGES | APPROVE WITH FIXES | APPROVE. {one sentence why}
Base `{base}` · head `{head_sha}` · go {go_version} · {n_files} files · +{added}/−{removed} (non-generated)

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
| gofmt · go build · go vet (+ tags) | ✅ / ❌ {first error} |
| go test -race (changed pkgs) | … |
| Coverage of changed lines | {n} changed branches never executed / all executed / not run |
| golangci-lint (new issues) | … / not installed |
| go mod tidy · govulncheck | … / not applicable |
| benchstat base → head | key deltas (sec/op, B/op, allocs/op) / no benchmarks |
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
| Axis | Kept / raised | Checked |
|---|---|---|
| 1 Correctness | x / y | {reviewer's "checked" sentence} |
| 2 Concurrency and lifecycle | … | … |
| 3 Project rules and contracts | … | … |
| 4 Edge cases, compatibility and rollout | … | … |
| 5 Go API design and construction | … | … |
| 6 Architecture and maintainability | … | … |
| 7 Memory and allocations | … | … |
| 8 Latency and throughput | … | … |
| 9 Security | … | … |
| 10 Tests and observability | … | … |
```

Rules:

- Construction findings at any severity include the proposed constructor signature and one representative call. Naming and options stay separate outcomes even when one fix covers both.
- An axis that did not run says why in its row ("docs-only diff").
- In a public repository, security findings are left out of anything that will be posted; the report marks them "deliver privately".
- No section praises the PR. The staff summary is four lines.

Verdict rule:

- **REQUEST CHANGES**: any CONFIRMED 🔴; or any PLAUSIBLE 🔴 with no test or measurement against it (the PR carries the burden of proof; say what evidence clears it); or a gate the PR breaks (build, vet, race tests, new lint issues).
- **APPROVE WITH FIXES**: no 🔴 and at least one CONFIRMED 🟡. It merges only after every CONFIRMED 🟡 is fixed.
- **APPROVE**: only 🔵, pre-existing notes or answered questions.
- An open question whose worst answer is a 🔴 counts as a PLAUSIBLE 🔴.
