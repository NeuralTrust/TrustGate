---
name: golang-pr-review
description: "Trigger: /golang-pr-review, review Go PR, revisa la PR, code review Go, staff review, /trustgate-pr-review. Staff-level review of a Go pull request or branch in any Go repo. Ten axes cover correctness, concurrency, project rules, edge cases and rollout, Go API design, architecture, memory, latency, security and tests. Always checks named constructors and functional options."
license: Apache-2.0
metadata:
  author: neuraltrust
  version: "2.0"
---

## Host mapping

| Host | Read-only reviewers and verifier |
|---|---|
| Claude Code | `Agent` with `general-purpose`, the strongest model and the read-only clause. When `CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1` pins named subagents to a small model, use `subagent_type: "fork"` so reviewers keep the session model. |
| Cursor | `Task` with `explore`, `readonly: true` and `claude-opus-4-8-thinking-high`. |
| Codex | `spawn_agent` with the inherited model and the read-only prompt. |
| Other agents | Native delegation when available. Same prompts, checklists and evidence on every host. |

Resolve references relative to the directory containing this `SKILL.md` and pass it to reviewers as `{skill_dir}`.

## Activation Contract

Review one Go pull request or local branch, in any Go repository. Accept a PR number, URL or branch name, defaulting to the current branch. Use `project-audit` for whole-repo audits. In a mixed-language diff review the Go files and name the files left out.

The bar is a staff Go engineer who will own this code in production and answer the page. Approval means "I would put my name on this". [references/go-staff-bar.md](references/go-staff-bar.md) defines the bar.

## Hard Rules

- **Staff bar, no courtesy.** No praise, no hedging, no summary of what the diff does well. Report a finding with evidence or nothing. Review what is missing as hard as what is present: the test that was not written, the caller not updated, the cache not invalidated, the number not measured.
- **Construction is always reviewed.** Axis 5 applies the [named constructor and functional option checklist](references/go-staff-bar.md#construction) on every run, including renames, wiring changes and tests-only diffs. The verifier repeats it independently. The report records both outcomes even with zero findings.
- **Precedence.** Rules of the reviewed repo (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, linter config, CI) win over `go-staff-bar.md`, which wins over the sibling skills `golang-pro` and `golang-patterns`. The staff bar lists the known conflicts.
- **Version-aware.** Read the `go` directive in `go.mod` before flagging or proposing anything that depends on the Go version.
- **Anchored.** Findings point at lines the PR adds or changes, or at code whose behaviour the PR changes. Untouched debt goes to `Pre-existing` (max 3, never blocking).
- **Every 🔴 and 🟡 carries a scenario**: input or state, then the wrong outcome. Design findings (axes 5, 6, 10) may use a misuse or change-amplification scenario. No scenario means 🔵 or nothing.
- **Do not hand-review what a linter enforces.** Cite the linter output. Do not flag a lint the repo disabled on purpose.
- Read-only. Never edit, commit, push or post to GitHub, Linear or Slack unless the user asks. Show the exact text and wait for a yes before posting.
- In a public repository, security findings never go on the PR. Deliver them privately.
- Skip generated files: `**/mocks/**`, `*.pb.go`, `*_gen.go`, `*_mock.go`, `docs/swagger.*`, `docs/openapi.json`, `docs/docs.go`.
- Never read `.env*`. A secret in the diff is an immediate 🔴.
- Report in the user's language (Castilian Spanish if Spanish).

## Decision Gates

| Situation | Action |
|---|---|
| PR number or URL given | `gh pr view`, then a detached worktree of the PR head in the scratchpad |
| Branch or no input | Base = `gh pr view --json baseRefName`, else `develop`, else the default branch; diff `origin/<base>...HEAD` |
| Repo has `references/profiles/<repo>.md` | Give it to every reviewer; it holds the repo's rules and per-axis hotspots |
| No profile | Reviewers read the rule sources in the tree (see axis 3) |
| Base is the production branch | Hotfix or promotion: raise the bar on blast radius, rollback and config drift between environments |
| Diff over 1500 changed lines (non-generated) | Warn about the 400-line review budget; still review, core packages first |
| Only docs changed | Axes 1 and 3 |
| Only tests changed | Axes 1, 3, 5 and 10 |
| Diff touches a hot path (handler, middleware, plugin, worker, queue, cache, repository) | Axes 7 and 8 must quantify: benchstat base vs head, or bytes, allocs and round trips per request |
| Exported API of a module imported by other repos changed | Axis 5 treats every signature change as breaking until proven otherwise; run `apidiff` if available |
| `go.mod` or `go.sum` changed | Evidence adds `go mod tidy -diff` and `govulncheck ./...`; axes 3 and 9 review each new dependency |
| Several PRs in one session | Run the evidence step serially; parallel `golangci-lint` runs abort and timing tests flake |

## Execution Steps

1. Resolve the target and `git fetch origin <base>`. Write `diff.patch`, `files.txt`, the PR title, body and ticket, the `go` directive and the repo visibility to `<scratchpad>/go-review-<id>/`.
2. Collect evidence in the reviewed tree with [references/evidence.md](references/evidence.md). Record the output. Never block on a missing tool; report it as not run.
3. Launch one reviewer per active axis in a single message (in batches if the host limits concurrency) with [assets/reviewer-prompt.md](assets/reviewer-prompt.md), its section of [references/review-axes.md](references/review-axes.md), the profile and the evidence. If delegation is unavailable, run one pass per axis and disclose it in the report.
4. Launch the verifier with every finding: dedupe, try to disprove each one, recheck construction, mark `CONFIRMED`, `PLAUSIBLE` or `REJECTED`.
5. Drop `REJECTED`, apply the verdict rule, render the report and remove any worktree you created.

## Output Contract

Use [assets/report-template.md](assets/report-template.md): verdict (`REQUEST CHANGES`, `APPROVE WITH FIXES`, `APPROVE`), staff summary, evidence table, findings by severity with `file:line`, axis, scenario and a fix concrete enough to apply, then the merge checklist. If the host has a `ReportFindings` tool, also call it with the verified findings.

## References

- [references/go-staff-bar.md](references/go-staff-bar.md): what staff level means, precedence over `golang-pro` and `golang-patterns`, construction and options checklist, Go API rules, version table.
- [references/review-axes.md](references/review-axes.md): checklists for the ten axes.
- [references/evidence.md](references/evidence.md): commands for build, vet, race, lint, coverage, benchmarks, dependencies and API diff.
- [references/profiles/trustgate.md](references/profiles/trustgate.md): TrustGate rules and hotspots. Add one file per repo as it earns one.
- [assets/reviewer-prompt.md](assets/reviewer-prompt.md): reviewer and verifier prompts, finding schema, severity.
- [assets/report-template.md](assets/report-template.md): report shape and verdict rule.
