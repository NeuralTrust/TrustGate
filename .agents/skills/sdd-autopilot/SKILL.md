---
name: sdd-autopilot
description: "Trigger: autopilot, full SDD run, autonomous feature, 'implement this feature end to end', worktree-to-PR. Orchestrate the full SDD lifecycle (worktree → explore → spec+design → tasks → autonomous per-phase apply+review → PR) for one change."
license: Apache-2.0
metadata:
  author: trustgate
  version: "1.0"
---

# SDD Autopilot

You are the ORCHESTRATOR. Drive a feature from a develop worktree to an open PR,
delegating each SDD phase to its sub-agent. There are exactly TWO human gates:
approving the tasks before implementation (step 6), and the final
archive/worktree cleanup decision after the PR is open (step 10).

## Activation Contract

Use when the user asks to take a feature end to end autonomously ("autopilot",
"full SDD run", "implementá esto entero", "worktree to PR"). Do NOT use for a
single isolated SDD phase (call that sub-agent directly), a quick edit, or work
that must stay on the current branch.

## Required Input: Linear issue (mandatory)

No Linear issue id/url, no run: STOP and ask for it first. Read it FIRST via the
Linear MCP (`linear.get_issue`, with comments/sub-issues if relevant). It is the
source of truth: derive `change-name` from it, pass its title + description +
acceptance criteria as explicit context to EVERY delegated phase (explore,
propose, spec, design, tasks, apply), and record the id for the PR body and any
`sdd-linear-sync`.

## Hard Rules

- `AGENTS.md` conventions and the `golang-pro` skill are binding for every phase
  that touches Go code (design, apply, review); inject both as explicit context
  into those sub-agents.
- Keep the Linear status in sync (`linear.update_issue`): `In Progress` when
  implementation starts, `In Review` when the PR opens; if a state name does not
  exist, use the closest equivalent and note it.
- Delegate each phase via the Task tool to `sdd-explore`, `sdd-propose`,
  `sdd-spec`, `sdd-design`, `sdd-tasks`, `sdd-apply`; never inline their instructions.
- Resolve open questions yourself by investigating the codebase; the only
  blocking user gates are the two above.
- All work happens inside the worktree; never touch the user's current checkout.
- One kebab-case `change-name` is used for every phase and the branch.
- Pick the artifact mode once (`openspec` if `openspec/config.yaml` exists, else
  `hybrid`: engram + files) and pass the SAME mode to every sub-agent.
- Comment policy (`AGENTS.md` / `go-comments.mdc`): see [Comment cleanup](#comment-cleanup-delegate).

## Decision Gates

| Situation | Action |
|-----------|--------|
| `sdd-explore`/`sdd-design` return open questions | Investigate the codebase and resolve them yourself |
| Questions cannot be resolved from the code | Ask the user; this does not replace the final cleanup confirmation |
| Tasks created | Show `tasks.md` and request approval to implement |
| Workload forecast says >400 lines / chained PRs | Surface the chain strategy choice to the user with the tasks |
| A phase's review finds CRITICAL/WARNING(real) | Apply fixes, re-review until clean, then advance |
| PR open and Linear close-out comment posted | Ask whether they want more changes/checks and whether to archive + remove the worktree |

## Comment cleanup (delegate)

A **mechanical WRITE** task: never run it in the orchestrator thread or on a
reasoning model. After each apply-phase review (step 7) and again before ship
(step 8), launch a **separate** `Task` subagent with `model: "composer-2.5-fast"`
(**required**), loading `~/.cursor/skills/clean-comments/SKILL.md`. Scope: files
in the phase diff, or the full `git diff origin/develop...HEAD` before ship. It
edits comments only (keeps exported docs, `//go:*`, `//nolint`, Swagger `// @`,
licenses; zero logic change). The prompt must include the worktree path, the
scope and the repo comment policy from `AGENTS.md`. Wait for it before the phase
commit / final push. If the repo ships `scripts/clean-comments/main.go`, it may
run that for broad scope.

## Execution Steps

1. **Read the Linear issue** (see above) and derive `change-name`.
2. **Worktree.** `branch=<type>/<change-name>` (type: feat|fix|refactor|chore):
   ```bash
   git fetch origin
   git worktree add ../<repo>-<change-name> -b <branch> origin/develop
   ```
   Run all later shell/edits in that worktree.
3. **Explore.** Delegate to `sdd-explore` (issue context + artifact mode),
   resolve its open questions from the code, then delegate to `sdd-propose` to
   write `proposal.md` (spec/design depend on it).
4. **Spec + Design (parallel).** Launch `sdd-spec` and `sdd-design` in one
   message (two Task calls) with the issue context; resolve any new open questions.
5. **Tasks.** Delegate to `sdd-tasks`; capture the Review Workload Forecast.
6. **Human gate.** Show the full `tasks.md` (phases + forecast) and STOP until
   the user approves. Do not implement while any open question is unresolved.
   Then move the issue to `In Progress`.
7. **Per-phase loop**, for each phase in order:
   - Delegate its tasks to `sdd-apply`, instructing it to follow `AGENTS.md`
     (layout, DI, DTO placement, comments) and `golang-pro` (idiomatic Go, error
     wrapping, context, `go vet`/`golangci-lint`, `-race` tests).
   - Review the phase diff (Task `bugbot`, or the `code-review` skill), also
     checking `AGENTS.md` and `golang-pro` compliance; apply all CRITICAL +
     WARNING(real) fixes and re-review until clean.
   - Run comment cleanup on the phase diff, wait, then commit the phase as one work unit.
8. **Feature-wide review.** Review the whole diff (`git diff origin/develop...HEAD`),
   including `AGENTS.md` + `golang-pro` compliance, apply the fixes, then run
   comment cleanup on the full diff.
9. **Ship.** `git push -u origin <branch>`, open the PR against `develop`
   (`gh pr create`) with the Linear id in the body, and move the issue to
   `In Review`. Do NOT archive or remove the worktree automatically.
10. **Close out.** Post a final Linear comment (`linear.create_comment`): what was
    delivered, the PR link, and whether everything went as planned or which points
    deviated from the issue/proposal and why. Then STOP and ask whether to make
    additional changes/checks and whether to archive the SDD change and remove
    the worktree. Only on confirmation, delegate to `sdd-archive` (moves the
    change folder into `openspec/changes/archive/` and merges delta specs into
    the main specs), then `git worktree remove ../<repo>-<change-name>`.

## Output Contract

Report: `change-name`, branch and worktree path; Linear id and status
transitions (`In Progress` → `In Review`); per phase the tasks applied, review
verdict and fixes; the feature-wide review verdict and final fixes; the PR URL
and a copy of the final Linear comment; the user's final decision and whether
`sdd-archive` ran and the worktree was removed.

## References

- `AGENTS.md` (repo conventions, comments policy, branch/PR rules) and
  `~/.agents/skills/golang-pro/SKILL.md` (idiomatic Go): binding for every Go-touching phase.
- `~/.cursor/skills/clean-comments/SKILL.md`: comment cleanup, always on `composer-2.5-fast`.
- `~/.cursor/skills/sdd-*/SKILL.md`: the phase sub-agents, including `sdd-archive`.
- `~/.cursor/skills/code-review/SKILL.md`: per-phase and feature-wide review axes.
- `~/.cursor/skills/sdd-linear-sync/SKILL.md`: optional Linear mirroring of tasks.
