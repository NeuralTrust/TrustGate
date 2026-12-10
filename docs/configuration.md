# Configuration and observability

Back to the [README](../README.md).

## Configuration

Everything is configured through environment variables; [`.env.example`](../.env.example)
documents most of them. The ones you are most likely to set:

| Variable | Default | Purpose |
|---|---|---|
| `SERVER_ADMIN_PORT`, `SERVER_PROXY_PORT`, `SERVER_MCP_PORT`, `SERVER_AGENT_PORT` | `8080`, `8081`, `8082`, `8084` | Plane ports. |
| `SERVER_SECRET_KEY` | — (`make up` seeds one) | Signs admin tokens and encrypts stored credentials. Use at least 32 bytes (`openssl rand -base64 32`): startup rejects a shorter key unless `APP_ENV` is `prod` or `production`. Changing it makes stored credentials unreadable. |
| `SERVER_ADMIN_HOST` | every interface | Bind the admin API to one address, such as `127.0.0.1`. |
| `SERVER_ADMIN_TLS_CERT_FILE`, `SERVER_ADMIN_TLS_KEY_FILE` | unset | Serve the admin API over HTTPS. |
| `DB_*`, `REDIS_*` | localhost | Postgres and Redis. |
| `PROVIDER_REQUEST_TIMEOUT` | `60s` (`.env.example` sets `300s`) | Upper bound on a provider call. |
| `PROVIDER_MAX_RETRIES` | `0` | Extra attempts on the same backend after a transport error, 5xx, 429 or 408. Timeouts are never retried. |
| `OUTBOUND_ALLOW_PRIVATE_NETWORKS` | `true` | Set to `false` on multi-tenant deployments so that gateway configuration cannot target private or internal network addresses. |
| `RATE_LIMIT_ENABLED`, `RATE_LIMIT_SYNC_INTERVAL`, `RATE_LIMIT_SYNC_TIMEOUT`, `RATE_LIMIT_COLD_READ_TIMEOUT`, `RATE_LIMIT_FAILED_RETENTION` | `true`, `1s`, `200ms`, `1s`, `30s` | The per-tenant plan limiter and its background sync to Redis. See [plan rate limiting](architecture/plan-rate-limiting.md). |
| `CONSOLE_EVENTS_URL` | unset | Where the gateway posts signed events: personal keys created, rotated or revoked on the MCP Store, and the first time a group budget's monthly limit is reached. Empty: it posts nothing. See [LLM Store](llm-proxy/llm-store.md). |
| `CONSOLE_MODEL_REQUESTS_URL` | unset | Where the Store's model-request tool asks about a request for a provider's models and files it, signed like the events. Empty: the Store offers no request tool. See [LLM Store](llm-proxy/llm-store.md). |
| `LOG_LEVEL`, `LOG_FORMAT` | `INFO`, `json` | At `INFO`, one `http access` line per request identifies the caller, TrustGate's `trace_id` and the client's `client_trace_id`. |

## Client IP resolution

TrustGate records the caller's IP address and a few request headers as an
`original_request` snapshot. The `trustguard` policy sends it with every
evaluation call of a request, response inspection included, on LLM proxy and
MCP traffic alike. The snapshot is taken once, when the request arrives, and does
not depend on telemetry being enabled.

| Variable | Default | Purpose |
|---|---|---|
| `ORIGINAL_REQUEST_IP_MODE` | `peer` | `peer` uses the address of the connection and ignores forwarding headers. `gcp` takes the client address from `X-Forwarded-For`, but only when the connection comes from a trusted proxy range. |
| `ORIGINAL_REQUEST_TRUSTED_PROXY_CIDRS` | unset | Comma-separated CIDR ranges of the proxies allowed to set `X-Forwarded-For`. Required when the mode is `gcp`: startup fails without it. |

In `gcp` mode, behind a Google Cloud Application Load Balancer, Google appends the client
address and the forwarding-rule address as the last two entries of `X-Forwarded-For`.
Both must parse as IP addresses. TrustGate takes the second to last entry and ignores
every entry to its left, because the caller can set those. A missing, malformed or oversized
chain (more than 4096 bytes or 32 entries) falls back to the address of the connection. For
a load balancer that reaches the backends through Google's front ends, the trusted ranges
include `130.211.0.0/22` and `35.191.0.0/16`, plus the proxy-only subnet of your own VPC.

The snapshot carries only these headers: `Accept`, `Content-Type`, `User-Agent` and
`X-Request-Id`, each with at most four values of at most 512 bytes and no line breaks.
Credentials and every other header are left out.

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
[`llm-proxy/pricing.md`](llm-proxy/pricing.md) for how cost is computed,
[`config/telemetry.example.yaml`](../config/telemetry.example.yaml) for an
example configuration, and the example records in
[`telemetry/examples`](telemetry/examples/README.md).
