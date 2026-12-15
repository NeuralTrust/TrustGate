# Report template

Translate headings to the user's language. Omit empty sections.

```markdown
## Review — {pr_title} ({pr_link})

**Verdict:** REQUEST CHANGES | APPROVE WITH FIXES | APPROVE — {one sentence why}
Base `{base}` · {n_files} files · +{added}/−{removed} (non-generated)

### Evidence
| Check | Result |
|---|---|
| Go named constructors | Pass / finding / out of scope / unverified. Cite a constructor or changed caller, or explain why the check could not apply or run. |
| Go functional options | Pass / finding / out of scope / unverified. Cite the optional behavior and how callers configure it, or explain why the check could not apply or run. |
| go build | ✅ / ❌ {first error} |
| go vet (+ functional tag) | … |
| go test -race (changed pkgs) | … |
| golangci-lint | … / not installed |

### 🔴 Blockers
1. **{title}** — [{file}:{line}]({file}:{line}) · axis {n} · {verdict}
   - Problem: {summary}
   - Scenario: {failure_scenario}
   - Fix: {fix}

### 🟡 Should fix
…same shape…

### 🔵 Nits
- [{file}:{line}]({file}:{line}) — {summary}. {fix}

### Pre-existing (not blocking)
- …

### Coverage
| Axis | Findings kept / raised |
|---|---|
| 1 Bugs | x / y |
| 2 Races & leaks | … |
| 3 TrustGate rules | … |
| 4 Corner cases | … |
| 5 Anti-patterns & SOLID | … |
```

Always include both Go evidence rows, even when the review finds no issues. For Go construction findings at any severity, include the proposed constructor signature and a representative call. Keep naming and options outcomes separate even if they share one fix.

Verdict rule: any CONFIRMED 🔴 → REQUEST CHANGES; only 🟡 or PLAUSIBLE 🔴 → APPROVE WITH FIXES; otherwise APPROVE.
