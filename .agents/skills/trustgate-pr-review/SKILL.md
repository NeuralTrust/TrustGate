---
name: trustgate-pr-review
description: "Review a TrustGate PR or branch with /trustgate-pr-review, review TrustGate PR, revisa la PR or code review TrustGate. Check correctness, races and leaks, project rules, edge cases and SOLID. Always review Go named constructors and functional options."
license: Apache-2.0
metadata:
  author: neuraltrust
  version: "1.1"
---

## Host mapping

| Host | Read-only reviewers and verifier |
|---|---|
| Claude Code | Use `Agent` with `general-purpose`, `model: opus` and the read-only clause in the prompt. |
| Cursor | Use `Task` with `explore`, `readonly: true` and `claude-opus-4-8-thinking-high`. |
| Codex | Use `spawn_agent` with the inherited model and the read-only prompt. |
| Antigravity and other agents | Use native delegation when available. Keep the same prompts, checklists and evidence requirements on every host. |

Resolve all references and prompts relative to the directory containing this `SKILL.md`. Pass that directory to reviewers as `{skill_dir}`.

## Activation Contract

Review one TrustGate (`NeuralTrust/TrustGate`) pull request or local branch. Input: PR number/URL, branch name, or nothing (current branch). Not for whole-repo audits (use `project-audit`) or non-TrustGate repos (use `code-review`).

## Hard Rules

- **Always review Go named constructors and functional options at senior Go engineer level.** Apply the [axis 3 checklist](references/review-axes.md#go-named-constructors-and-functional-options) to renames, wiring changes and test-only diffs as well. Report both outcomes even when there are no findings.
- Read-only. Never edit, commit, push, or post to GitHub/Linear unless the user asks; show the exact comment text and wait for a yes before posting.
- Run all five axes unless the decision gates narrow the review. Launch one reviewer per active axis together, in batches if the host limits concurrency, followed by one verifier. If delegation is unavailable, perform separate passes for the same axes and a final verification pass. Disclose that fallback in the report.
- Findings must anchor to lines the PR adds/changes, or to code whose behaviour the PR changes. Untouched pre-existing debt goes to `Pre-existing` (max 3, never blocking).
- Every 🔴/🟡 needs a concrete failure scenario (input/state → wrong result). No scenario → downgrade to 🔵 or drop.
- Skip generated files: `**/mocks/**`, `*.pb.go`, `*_gen.go`, `docs/swagger.*`, `docs/openapi.json`, `docs/docs.go`.
- Never read `.env*`. A secret in the diff is an immediate 🔴.
- Report in the user's language (Castilian Spanish if Spanish).

## Decision Gates

| Situation | Action |
|---|---|
| PR number/URL given | `gh pr view` + detached worktree of the PR head in the scratchpad |
| Branch / no input | Base = `gh pr view --json baseRefName`, else `develop`; diff `origin/<base>...HEAD` |
| Base is `main` | Hotfix: raise bar on blast radius and rollback; flag feature work targeting `main` |
| Diff > 1500 changed lines (non-generated) | Warn about the 400-line soft cap; still review, prioritise `pkg/app`, `pkg/infra`, `pkg/runtimeconfig` |
| Only docs/tests changed | Run axes 1, 3, 4 only; state it in the report |

## Execution Steps

1. Resolve target, `git fetch origin <base>`, write `diff.patch`, `files.txt`, and PR title/body/Linear id to `<scratchpad>/tg-review-<id>/`.
2. In the reviewed tree, run cheap evidence (record output, never block on missing tools): `go build ./...`, `go vet ./...`, `go vet -tags functional ./tests/functional/...`, `go test -race -count=1` on changed packages, `golangci-lint run` on changed packages if installed.
3. Give each active reviewer [the reviewer prompt](assets/reviewer-prompt.md) and their section of [the review axes](references/review-axes.md). Give axis 3 [the project rules](references/trustgate-rules.md) as well.
4. Give the verifier the reviewer schema, the diff, the skill directory and all findings, even when the list is empty. Use the verifier prompt to deduplicate findings, try to disprove each and mark it `CONFIRMED`, `PLAUSIBLE` or `REJECTED`.
5. Drop `REJECTED`. Check the changed construction paths in the reviewed tree to fill both Go evidence rows. An empty findings list alone cannot establish that either check passed. Render the report and remove any worktree you created.

## Output Contract

Use [assets/report-template.md](assets/report-template.md): verdict (`APPROVE` / `APPROVE WITH FIXES` / `REQUEST CHANGES`), evidence table, findings by severity with `file:line`, axis, failure scenario, fix. If the host has a `ReportFindings` tool, also call it with the verified findings.

## References

- [references/review-axes.md](references/review-axes.md) — per-axis checklists with TrustGate hotspots.
- [references/trustgate-rules.md](references/trustgate-rules.md) — project norms and their local sources.
- [assets/reviewer-prompt.md](assets/reviewer-prompt.md) — reviewer + verifier prompts, finding schema.
- [assets/report-template.md](assets/report-template.md) — final report shape.
