---
name: golang-pr-review
description: "Trigger: /golang-pr-review, review Go PR, revisa la PR, code review Go, staff review, /trustgate-pr-review. Staff-level review of a Go pull request or branch in any Go repo. Thirteen axes cover correctness, concurrency, project rules, edge cases and rollout, Go API design, architecture and SOLID, memory, latency, security, tests, design patterns, SQL and migrations, and HTTP endpoints. Always checks named constructors, functional options, SOLID, the architecture profile (hexagonal and others), framework and library coupling and design patterns; checks SQL queries, indexes and migrations and HTTP endpoint design when the diff touches them."
license: Apache-2.0
metadata:
  author: neuraltrust
  version: "2.5"
---

## Host mapping

| Host | Read-only reviewers and verifier |
|---|---|
| Claude Code | `Agent` with `general-purpose`, the strongest model and the read-only clause. When `CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1` pins named subagents to a small model, use `subagent_type: "fork"` so reviewers keep the session model. A fork inherits the whole session (about 150k tokens each) and the `advisor` tool, which the prompts forbid. |
| Cursor | `Task` with `explore`, `readonly: true` and `claude-opus-4-8-thinking-high`. |
| Codex | `spawn_agent` with the inherited model and the read-only prompt. |
| Other agents | Native delegation; same prompts and evidence. |

Resolve references relative to the directory containing this `SKILL.md` and pass it to reviewers as `{skill_dir}`.

## Activation Contract

Review one Go pull request or local branch, in any Go repository. Accept a PR number, URL or branch name, defaulting to the current branch. Use `project-audit` for whole-repo audits. In a mixed-language diff review the Go files and name the others.

The bar is a staff Go engineer who will own this code in production and answer the page. Approval means "I would put my name on this". [references/go-staff-bar.md](references/go-staff-bar.md) defines the bar.

## Hard Rules

- **Staff bar, no courtesy.** No praise, no hedging. Report a finding with evidence or nothing. Review what is missing as hard as what is present: the test not written, the caller not updated, the cache not invalidated, the number not measured.
- **Construction is always reviewed.** Axis 5 applies the [named constructor and functional option checklist](references/go-staff-bar.md#construction) on every run, including renames, wiring changes and tests-only diffs. The verifier repeats it independently. The report records both outcomes even with zero findings.
- **SOLID, architecture and design patterns are always reviewed.** Axis 6 runs the SOLID validator and the architecture validator for the repo's profile (hexagonal, clean, layered, CQRS, event-driven, microservice, library). Axis 11 runs the design pattern validator in both directions: a pattern the diff needed and a pattern it misapplied. [references/architecture-patterns.md](references/architecture-patterns.md) holds the three checklists. The report records the three outcomes even with zero findings.
- **Frameworks and libraries stay at the edge.** Axis 6 classifies every third-party import the PR adds. The HTTP framework, drivers, ORMs, SDKs and the DI container stay in their adapters and never appear in a core signature.
- **SQL and HTTP are reviewed by their own axes when touched.** Axis 12 names the index behind every new or changed query and reviews each migration for index quality and lock safety. Axis 13 reviews each new or changed route. [references/data-and-http.md](references/data-and-http.md) holds both checklists.
- **Precedence.** Rules of the reviewed repo (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, linter config, CI) win over `go-staff-bar.md`, which wins over the sibling skills `golang-pro` and `golang-patterns`. The staff bar lists the known conflicts.
- **Version-aware.** Read the `go` directive in `go.mod` before flagging or proposing anything that depends on the Go version.
- **Anchored.** Findings point at lines the PR adds or changes, or at code whose behaviour the PR changes. Untouched debt goes to `Pre-existing` (max 3, never blocking).
- **Every 🔴 and 🟡 carries a scenario**: input or state, then the wrong outcome. Design findings (axes 5, 6, 10, 11, 13) may use a misuse or change-amplification scenario. No scenario means 🔵 or nothing.
- **Do not hand-review what a linter enforces.** Cite the linter output. Do not flag a lint the repo disabled on purpose.
- Read-only. Never edit, commit, push or post to GitHub, Linear or Slack unless the user asks; show the exact text and wait for a yes.
- In a public repository, security findings never go on the PR. Deliver them privately.
- Skip generated files: `**/mocks/**`, `*.pb.go`, `*_gen.go`, `*_mock.go`, `docs/swagger.*`, `docs/openapi.json`, `docs/docs.go`.
- Never read `.env*`. A secret in the diff is an immediate 🔴.
- Report in the user's language (Castilian Spanish if Spanish).

## Decision Gates

| Situation | Action |
|---|---|
| PR number or URL given | `gh pr view`, then a detached worktree of the PR head in the scratchpad (Setup). No `gh pr checkout` in the user's checkout |
| Branch or no input | Base = `gh pr view --json baseRefName`, else `develop`, else the default branch; diff `origin/<base>...HEAD`; compare against `git merge-base origin/<base> HEAD` |
| Repo has `references/profiles/<repo>.md` (`<repo>` = GitHub repository name from the `origin` remote, lowercase; never the Go module path) | Give it to every reviewer (rules and per-axis hotspots). The tree's own sources win; report any profile line the tree contradicts |
| No profile | Reviewers read the rule sources in the tree (see axis 3) |
| Base is the production branch | Hotfix or promotion: raise the bar on blast radius, rollback and config drift |
| Diff over 1500 changed lines (non-generated) | Warn about the 400-line budget; review core packages first |
| Small diff (under 300 changed lines, axes 12 and 13 not touched) | Axes 2, 6 and 11 may share one reviewer when the diff adds no goroutine, lock, channel or type; disclose it |
| Diff touches `.sql` files, migrations, query strings or repository code | Axis 12 runs; otherwise it is reported as "not touched" |
| Diff touches routes, handlers, middleware or request and response DTOs | Axis 13 runs; otherwise it is reported as "not touched" |
| Only docs changed | Axes 1 and 3 |
| Only tests changed | Axes 1, 3, 5 and 10 |
| Architecture profile not stated by the repo | Axis 6 infers it from the tree, names it in the report and reviews against it |
| Diff touches a hot path (handler, middleware, plugin, worker, queue, cache, repository) | Axes 7 and 8 must quantify: benchstat base vs head, escape analysis of the changed files, or bytes, allocs and round trips per request |
| Diff adds or changes a goroutine, lock, channel or a type shared between requests | Axis 2 states the thread-safety contract of each shared type; race tests run with `-count=3`; a new lock on a hot path needs a parallel benchmark or mutex profile |
| Exported API of a module imported by other repos changed | Axis 5 treats every signature change as breaking until proven otherwise; run `apidiff` if available |
| `go.mod` or `go.sum` changed | Evidence adds `go mod tidy -diff` and `govulncheck ./...`; axes 3 and 9 review each new dependency |
| Several PRs in one session | Run the evidence step serially; parallel `golangci-lint` runs abort and timing tests flake |

## Execution Steps

1. Resolve the target and write the context pack (`diff.patch`, `files.txt`, PR title, body and ticket or the string `none`, the `go` directive, the architecture profile, the repo visibility) to `<scratchpad>/go-review-<id>/`. Fetch the PR head and build the head and base worktrees as in [evidence.md, Setup](references/evidence.md#setup). Base means the merge-base, never the moving tip.
2. Collect evidence with [references/evidence.md](references/evidence.md). Never block on a missing tool; report it as not run. Write `evidence-summary.md`, one line per check.
3. Launch the reviewers in a single message with [assets/reviewer-prompt.md](assets/reviewer-prompt.md), its section of [references/review-axes.md](references/review-axes.md), the profile and the evidence: one reviewer per active axis, except axes 7 and 8, which share one reviewer (they read the same evidence). Write the filled placeholders once to `<context_dir>/reviewer-common.md`. If delegation is unavailable, run one pass per axis and disclose it in the report.
4. Launch the verifier with every reviewer finding as JSON: dedupe by root cause, try to disprove each one, recheck construction, mark `CONFIRMED`, `PLAUSIBLE` or `REJECTED`. It may reproduce a finding with a throwaway test, only in the scratchpad worktree.
5. Drop `REJECTED`, apply the verdict rule, render the report, then remove the worktrees and the fetched ref (Setup).

## Output Contract

Use [assets/report-template.md](assets/report-template.md): verdict (`REQUEST CHANGES`, `APPROVE WITH FIXES`, `APPROVE`), staff summary, evidence table, findings by severity with `file:line`, axis, scenario and a fix concrete enough to apply, then the merge checklist. If the host has a `ReportFindings` tool, also call it once with the verified findings, most severe first: 🟡 and 🔴 map to `important`, 🔵 to `nit`, `Pre-existing` to `pre_existing`; `question` and `REJECTED` are not reported there. When the user also asks for the findings in the final message, that request wins over the tool's "no text" note.

## References

- [references/go-staff-bar.md](references/go-staff-bar.md): what staff level means, precedence over `golang-pro` and `golang-patterns`, construction and options checklist, Go API rules, version table.
- [references/review-axes.md](references/review-axes.md): checklists for the thirteen axes.
- [references/architecture-patterns.md](references/architecture-patterns.md): SOLID validator, architecture profiles with the full hexagonal checklist, design pattern table, code smells, and framework and library coupling.
- [references/data-and-http.md](references/data-and-http.md): SQL queries, indexes and migrations, and HTTP endpoint design.
- [references/evidence.md](references/evidence.md): commands for build, vet, race, lint, coverage, layer imports, benchmarks, escape analysis, contention, dependencies and API diff.
- [references/profiles/](references/profiles/): one file per repo with its architecture profile, rule sources, evidence commands, rules and per-axis hotspots. A review corrects the profile line the tree contradicts.
- [assets/reviewer-prompt.md](assets/reviewer-prompt.md): reviewer and verifier prompts, finding schema, severity.
- [assets/report-template.md](assets/report-template.md): report shape and verdict rule.
