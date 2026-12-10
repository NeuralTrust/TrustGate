# Security Policy

TrustGate sits between applications, agents, LLM providers and tool servers, so
security reports get priority attention. Thank you for helping keep TrustGate
and its users safe.

## Supported versions

Security fixes are merged into `main` and ship in the next tagged release. Fixes
are not backported; upgrade to the latest release to receive them.

| Version | Supported |
|---|---|
| `main` and the latest release | Yes |
| Older releases | No, upgrade to the latest release |

Please check that the issue still reproduces on the latest `main` or the latest
[tagged release](https://github.com/NeuralTrust/TrustGate/releases) before you
report it.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security
vulnerability.** Public reports put every user at risk before a fix exists.

Report it through NeuralTrust support. Email
[support@neuraltrust.ai](mailto:support@neuraltrust.ai) or open a request in the
[Support Portal](https://support.neuraltrust.ai), or use GitHub's
[Report a vulnerability](https://github.com/NeuralTrust/TrustGate/security/advisories/new)
form. Use a clear subject, for
example "Security vulnerability in TrustGate". Send the details by email or in
the private portal request, never in a public GitHub issue.

## What to include

The more detail you give, the faster we can understand and reproduce the issue:

- **Affected version or commit**: a release tag or a commit SHA, and which
  component is involved (admin, proxy, MCP or agent plane).
- **Description**: what the vulnerability is and where it lives.
- **Steps to reproduce**: a minimal configuration, request or proof of concept.
- **Impact**: what an attacker can do and under which conditions.
- **Suggested fix**, if you have one.

Please do not include real credentials, API keys or customer data in a report.

## Scope

This policy covers the code in this repository. Vulnerabilities in third-party
dependencies should be reported to their maintainers; tell us as well if
TrustGate is exposed in a way that needs a fix here.

## Disclosure

Please give us a reasonable chance to investigate and fix the issue before you
disclose it publicly, and avoid accessing data that is not yours or disrupting
services while you test. We will coordinate the disclosure with you through your
report.
