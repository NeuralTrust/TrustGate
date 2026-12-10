# Configuration and observability

Back to the [README](../README.md).

## Configuration

Everything is configured through environment variables; [`.env.example`](../.env.example)
lists them all. The ones you are most likely to touch:

| Variable | Default | Purpose |
|---|---|---|
| `SERVER_ADMIN_PORT`, `SERVER_PROXY_PORT`, `SERVER_MCP_PORT`, `SERVER_AGENT_PORT` | `8080`–`8084` | Plane ports. |
| `SERVER_SECRET_KEY` | — | Signs admin tokens. At least 32 bytes. |
| `SERVER_ADMIN_HOST` | every interface | Bind the admin API to one address, such as `127.0.0.1`. |
| `SERVER_ADMIN_TLS_CERT_FILE`, `SERVER_ADMIN_TLS_KEY_FILE` | unset | Serve the admin API over HTTPS. |
| `DB_*`, `REDIS_*` | localhost | Postgres and Redis. |
| `PROVIDER_REQUEST_TIMEOUT` | `60s` | Upper bound on a provider call. |
| `PROVIDER_MAX_RETRIES` | `0` | Extra attempts on the same backend after a 5xx, 429 or transport error. |
| `OUTBOUND_ALLOW_PRIVATE_NETWORKS` | `true` | Set `false` when untrusted people can configure gateways, so they cannot aim TrustGate at your internal network. |
| `LOG_LEVEL`, `LOG_FORMAT` | `INFO`, `json` | At `INFO`, one `http access` line per request names the caller and both trace ids. |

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
[`docs/telemetry/otlp-metadata-contract.md`](telemetry/otlp-metadata-contract.md),
[`pricing.md`](pricing.md) for how cost is computed, and
[`config/telemetry.example.yaml`](../config/telemetry.example.yaml).
