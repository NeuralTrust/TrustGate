# Telemetry sink examples

Schema-accurate representative records (not a live capture) for one gateway request fanned out to the data-class sinks. They derive from [`pkg/infra/telemetry/otlp/mapping.go`](../../../pkg/infra/telemetry/otlp/mapping.go) and [`pkg/infra/telemetry/postgres/exporter.go`](../../../pkg/infra/telemetry/postgres/exporter.go). Scenario: an OpenAI chat completion whose request contains an email that a TrustGuard policy flags as `pii`.

Live check of metadata OTLP, raw OTLP and postgres against a local compose stack (boots postgres/redis/otel-collector, starts admin+proxy with [`config/telemetry.verify.yaml`](../../../config/telemetry.verify.yaml), drives a request, checks event names, body presence per class and a `trustgate_data` row):

```bash
bash scripts/telemetry/verify_three_sinks.sh
```

Routing is config-driven: the YAML **group** (`metadata` vs `raw`) picks the data class; the exporter **type** (`otlp` vs `postgres`) picks the transport.

| Sink | YAML path | Goes to |
|------|-----------|---------|
| metadata OTLP | `exporters.metadata[].type: otlp` | `OTEL_EXPORTER_OTLP_ENDPOINT` (OpenTelemetry Collector) |
| raw OTLP | `exporters.raw[].type: otlp` | Same endpoint, `EventName: trustgate.<version>.raw` |
| postgres | `exporters.raw[].type: postgres` | `dsn` -> table **`trustgate_data`** (17 columns per row) |

| Sink | Event name | Bodies | `policy_chain` | `is_flagged` | File |
|------|-----------|:------:|:--------------:|:------------:|------|
| 1 metadata OTLP | `trustgate.3.metadata` | no | yes | yes | [`sink-1-metadata-otlp.json`](./sink-1-metadata-otlp.json) |
| 2 raw OTLP | `trustgate.3.raw` | yes | - | - | [`sink-2-raw-otlp.json`](./sink-2-raw-otlp.json) |
| 3 postgres (raw) | - | yes | - | - | [`sink-3-postgres.json`](./sink-3-postgres.json) |
| 3 MCP metadata OTLP | `trustgate.3.metadata` | no | - | yes | [`sink-3-mcp-metadata-otlp.json`](./sink-3-mcp-metadata-otlp.json) |

Notes:

- Event name is `trustgate.<version>.<verb>`: `<version>` is the **event** schema version (`events.SchemaVersion`, currently `3`), `<verb>` the data class. One trace emits both `.metadata` and `.raw`.
- The `trustgate_data` `schema_version` column is the **storage** schema version (`metrics.SchemaVersion`, currently `5`), which tracks the table shape.
- The email is clear text in the raw sinks (2 and 3): land them on a restricted destination.
- `trustgate.security` and `trustgate.policy_chain` are JSON strings; each `policy_chain` entry has the keys of `events.PolicyEntry`.
- Join sink 1 to sinks 2/3 on `trace_id`.
- Postgres sink `settings.retention`: a Go duration, default `2160h` (90 days), `"0"` disables pruning. One replica deletes expired rows hourly, in batches. Gateway exporter settings cannot start a purge, including for a gateway's own `dsn`.
- The postgres exporter builds the read indexes (`tenant_id, created_at, trace_id` and `created_at`) concurrently in the background, retrying with backoff until ready or the exporter closes.

Full field mapping: [`../otlp-metadata-contract.md`](../otlp-metadata-contract.md).
