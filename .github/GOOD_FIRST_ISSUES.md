# Good First Issues

Curated tasks for new contributors. Each has clear scope and acceptance criteria.

If you'd like to work on one, open a GitHub issue referencing this task so others know it's in progress.

---

## 1. Document the Remaining Policy Configuration Options

**Area:** Documentation  
**Difficulty:** Easy-Medium  
**Skills:** Technical writing, Go (to read source)

### Description

Document the settings of the built-in policies, one subsection per policy in [`docs/reference.md`](../docs/reference.md). They are declared in [`pkg/app/plugins/catalog_metadata.go`](../pkg/app/plugins/catalog_metadata.go) and listed by `GET /v1/policies-catalog`, except `model_allowlist` and `tool_allowlist`, which that endpoint hides.

### Acceptance Criteria

- [ ] Add a subsection under the Policies section of [`docs/reference.md`](../docs/reference.md) for each of: `model_allowlist`, `tool_allowlist`, `per_tool_rate_limiter`, `prompt_template`, `prompt_compression`
- [ ] Document all configuration fields with types and defaults
- [ ] Include example JSON snippets for each policy

### References

- [Policy source](../pkg/infra/plugins/)
- [Policies table in docs/reference.md](../docs/reference.md#policies)

---

## 2. Improve Error Messages in Admin API

**Area:** Core / Admin API  
**Difficulty:** Medium  
**Skills:** Go

### Description

Find the remaining Admin API errors that return a bare code without a hint, and add an actionable message to each. Each error should explain what went wrong and how to fix it.

### Acceptance Criteria

- [ ] Identify 5+ endpoints whose errors lack an actionable hint
- [ ] Update error messages to include:
  - What failed
  - Why it failed (validation, not found, auth)
  - How to fix it (when possible)
- [ ] Add tests for the improved error cases
- [ ] Keep errors secure (don't leak internal details)

### References

- [API handlers](../pkg/api/handler/http/)
- [Error mapping](../pkg/api/handler/http/httpio/errors.go)

---

## How to Contribute

1. **Comment on or open an issue** indicating you want to work on a task
2. **Fork the repository** and create a branch from `develop`
3. **Follow the development setup** in [CONTRIBUTING.md](../CONTRIBUTING.md)
4. **Open a PR** referencing the issue

Questions? Join our [Slack community](https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg), ask on the issue you picked, or see [SUPPORT.md](../SUPPORT.md).
