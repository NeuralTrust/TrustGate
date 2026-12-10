# Good First Issues

Curated tasks for new contributors. Each has clear scope and acceptance criteria.

If you'd like to work on one, open a GitHub issue referencing this task so others know it's in progress.

---

## 1. Document All Policy Configuration Options

**Area:** Documentation  
**Difficulty:** Easy-Medium  
**Skills:** Technical writing, Go (to read source)

### Description

Create a comprehensive policy configuration reference documenting all available settings for each built-in policy.

### Acceptance Criteria

- [ ] Create a `docs/policies/` directory
- [ ] Add individual docs for: `ratelimit`, `tokenratelimit`, `requestsize`, `semanticcache`, `modelallowlist`
- [ ] Document all configuration fields with types and defaults
- [ ] Include example JSON snippets for each policy
- [ ] Link from the Policies section of `docs/reference.md`

### References

- [Policy source](../pkg/infra/plugins/)
- [Policies table in docs/reference.md](../docs/reference.md#policies)

---

## 2. Improve Error Messages in Admin API

**Area:** Core / Admin API  
**Difficulty:** Medium  
**Skills:** Go

### Description

Audit Admin API endpoints and improve error messages to be more actionable. Each error should explain what went wrong and how to fix it.

### Acceptance Criteria

- [ ] Identify 5+ endpoints with unclear error responses
- [ ] Update error messages to include:
  - What failed
  - Why it failed (validation, not found, auth)
  - How to fix it (when possible)
- [ ] Add tests for the improved error cases
- [ ] Keep errors secure (don't leak internal details)

### References

- [API handlers](../pkg/api/handler/http/)
- [Domain errors](../pkg/domain/)

---

## How to Contribute

1. **Comment on or open an issue** indicating you want to work on a task
2. **Fork the repository** and create a branch from `develop`
3. **Follow the development setup** in [CONTRIBUTING.md](../CONTRIBUTING.md)
4. **Open a PR** referencing the issue

Questions? Join our [Slack community](https://join.slack.com/t/neuraltrustcommunity/shared_invite/zt-2xl47cag6-_HFNpltIULnA3wh4R6AqBg), ask on the issue you picked, or see [SUPPORT.md](../SUPPORT.md).
