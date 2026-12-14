# Configuration and observability

Back to the [README](../README.md).

## Configuration

Everything is configured through environment variables; [`.env.example`](../.env.example)
documents most of them. The ones you are most likely to set:

| Variable | Default | Purpose |
|---|---|---|
| `SERVER_ADMIN_PORT`, `SERVER_PROXY_PORT`, `SERVER_MCP_PORT`, `SERVER_AGENT_PORT` | `8080`, `8081`, `8082`, `8084` | Plane ports. |
| `SERVER_SECRET_KEY` | — (`make up` seeds one) | Signs admin tokens and encrypts stored credentials. At least 32 bytes (`openssl rand -base64 32`). Changing it makes stored credentials unreadable. |
| `SERVER_ADMIN_HOST` | every interface | Bind the admin API to one address, such as `127.0.0.1`. |
| `SERVER_ADMIN_TLS_CERT_FILE`, `SERVER_ADMIN_TLS_KEY_FILE` | unset | Serve the admin API over HTTPS. |
| `DB_*`, `REDIS_*` | localhost | Postgres and Redis. |
| `PROVIDER_REQUEST_TIMEOUT` | `60s` (`.env.example` sets `300s`) | Upper bound on a provider call. |
| `PROVIDER_MAX_RETRIES` | `0` | Extra attempts on the same backend after a transport error, 5xx, 429 or 408. Timeouts are never retried. |
| `OUTBOUND_ALLOW_PRIVATE_NETWORKS` | `true` | Set to `false` on multi-tenant deployments so that gateway configuration cannot target private or internal network addresses. |
| `LOG_LEVEL`, `LOG_FORMAT` | `INFO`, `json` | At `INFO`, one `http access` line per request identifies the caller, TrustGate's `trace_id` and the client's `client_trace_id`. |

## Observability

Each gateway exports a record per request to the OTLP collectors you configure:

```json
{
  "telemetry": {
    "exporters": [{
      "name": "my-collector",
      "type": "otlp",
      "settings": { "endpoint": "collector:4317", "protocol": "grpc" }
    }]
  }
}
```

A record carries the application, the caller, the model, tokens, cost and
latency. Raw-class exporters also get the payloads and the client's trace id as
the record's own trace context, so it shows inside the caller's trace. See
[`pricing.md`](pricing.md) for how cost is computed,
[`config/telemetry.example.yaml`](../config/telemetry.example.yaml) for an
example configuration, and the example records in
[`telemetry/examples`](telemetry/examples/README.md).
