# Changelog

All notable changes to TrustGate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Each release also has a page on the
[releases page](https://github.com/NeuralTrust/TrustGate/releases). Entries
before 1.3.0 are not listed here; see the releases page.

## [Unreleased]

### Added

- `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `SUPPORT.md`, `CHANGELOG.md`, `.editorconfig` and a pull request template.
- `docs/README.md`, an index of the documentation folder, and `docs/architecture.md`, which holds the architecture material that used to be in the README.

### Changed

- The README is restructured; architecture details moved to `docs/architecture.md`.

### Removed

- Stray root files `commits.txt`, `request.json` and an empty `package-lock.json`.

## [1.4.0] - 2026-12-04

### Added

- Per-user MCP header values: each person can set their own values for a per-user MCP server, and the install stores them. Headers an admin sets for every caller are now validated.
- Confidential OAuth clients for Microsoft 365 Copilot.
- CAST Highlight in the MCP catalog.
- Stable error codes on gateway error responses, carried in the `X-NeuralTrust-Error-Code` header and an error body `code` field (see `docs/error-codes.md`).

### Changed

- The gateway records the auth method when no identity principal resolved, and keeps the playground subject out of the trace.
- Error bodies are built once and the error code header is stamped at relay.

### Fixed

- Public tools are isolated from custom grant lookups in the MCP Store.
- OAuth quota is reconciled after partial withdrawals.
- Concurrent Postgres index builds for telemetry are retried.
- Vertex AI Claude request bodies are validated.
- Incomplete Alinia moderation verdicts are rejected.
- The Google Drive entries of the MCP catalog use the upstream tool names.
- A possible overflow while assembling JSON error bodies.
- Generated OpenAPI files are byte-identical to the output of `make docs`.

## [1.3.1] - 2026-12-03

### Changed

- Unit and functional tests are sharded in CI, with a warm Go build cache.

### Fixed

- Telemetry pruning in Postgres is restricted to operator exporters.
- CI fails when an empty unit shard or a failed `go list` would have hidden tests.

## [1.3.0] - 2026-12-03

### Added

- Alinia moderation guardrail policy.
- Anthropic Claude models through the Vertex AI provider, with native Vertex AI Claude paths on the proxy.
- The gateway MCP host in telemetry; request metadata is kept in `trustgate_data`.
- Index and pruning for the hybrid raw telemetry table.

### Changed

- Non-Anthropic error bodies are returned in Anthropic's envelope.
- Bare Vertex AI model ids are priced as their `@default` entry.

### Fixed

- The public Config Sync listener requires gateway-scoped tokens.
- Dynamic OAuth client registration storage is bounded.
- The MCP Store lists granted custom MCP servers and requires a grant for them.
- Upstream MCP failures are recorded as `-32603` instead of the gateway's own code `0`.
- The key kind and group of MCP requests are recorded, and the lock wait of a migration is bounded.

[Unreleased]: https://github.com/NeuralTrust/TrustGate/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/NeuralTrust/TrustGate/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/NeuralTrust/TrustGate/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/NeuralTrust/TrustGate/compare/v1.2.0...v1.3.0
