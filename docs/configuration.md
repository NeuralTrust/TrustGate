# Configuration and observability

Back to the [README](../README.md).

## Configuration

All configuration is environment variables ([`.env.example`](../.env.example) documents most). Common ones:

| Variable | Default | Purpose |
|---|---|---|
| `SERVER_ADMIN_PORT`, `SERVER_PROXY_PORT`, `SERVER_MCP_PORT`, `SERVER_AGENT_PORT` | `8080`, `8081`, `8082`, `8084` | Plane ports. |
| `SERVER_SECRET_KEY` | — (`make up` seeds one) | Signs admin tokens and encrypts stored credentials. Use at least 32 bytes (`openssl rand -base64 32`): startup rejects a shorter key unless `APP_ENV` is `prod` or `production`. Changing it makes stored credentials unreadable, unless `STORED_SECRETS_KEY` is set first. |
| `STORED_SECRETS_KEY` | — (uses `SERVER_SECRET_KEY`) | Encrypts stored credentials in place of `SERVER_SECRET_KEY`, which then only signs tokens. At least 32 bytes. Every plane needs the same value. Follow the steps in `.env.example`: a replica that cannot read the new key cannot read what the others write. Once it is set, the control plane moves stored credentials onto it and logs `stored secrets re-encryption complete` when none is left under another key. |
| `STORED_SECRETS_READ_KEYS` | — | More keys stored credentials are read under, comma-separated without spaces. `SERVER_SECRET_KEY` is always read. |
| `SERVER_ADMIN_HOST` | every interface | Bind the admin API to one address, such as `127.0.0.1`. |
| `SERVER_ADMIN_TLS_CERT_FILE`, `SERVER_ADMIN_TLS_KEY_FILE` | unset | Serve the admin API over HTTPS. |
| `DB_*`, `REDIS_*` | localhost | Postgres and Redis. |
| `SERVER_PROXY_BODY_LIMIT_MIB` | `128` | Largest request body the LLM proxy accepts, 8 to 128 MiB; the other planes keep 8 MiB. It shares a per-pod memory budget: [error codes](error-codes.md). |
| `SECRET_STORES_FILE` | unset | Store file that lets a self-hosted plane resolve credentials written as `secret://store/path` from Vault, AWS Secrets Manager, Google Secret Manager, Azure Key Vault, CyberArk Conjur, mounted files or environment variables. See [`secret-stores.example.yaml`](../downloads/secret-stores.example.yaml). |
| `SECRET_STORES_GATEWAYS` | `hybrid` | Which gateways may hold those references: `hybrid`, or `all` when you run every plane yourself. |
| `PROVIDER_REQUEST_TIMEOUT` | `60s` (`.env.example` sets `300s`) | Upper bound on a provider call. |
| `PROVIDER_MAX_RETRIES` | `0` | Extra attempts on the same backend after a transport error, 5xx, 429 or 408. Timeouts are never retried. |
| `OUTBOUND_ALLOW_PRIVATE_NETWORKS` | `true` | Set to `false` on multi-tenant deployments so that gateway configuration cannot target private or internal network addresses. |
| `RATE_LIMIT_ENABLED`, `RATE_LIMIT_SYNC_INTERVAL`, `RATE_LIMIT_SYNC_TIMEOUT`, `RATE_LIMIT_COLD_READ_TIMEOUT`, `RATE_LIMIT_FAILED_RETENTION` | `true`, `1s`, `200ms`, `1s`, `30s` | The per-tenant plan limiter and its background sync to Redis. |
| `CONSOLE_EVENTS_URL` | unset | Where the gateway posts signed events: personal keys created, rotated or revoked on the MCP Store, and the first time a group budget's monthly limit is reached. Empty: it posts nothing. |
| `CONSOLE_MODEL_REQUESTS_URL` | unset | Where the Store's model-request tool asks about a request for a provider's models and files it, signed like the events. Empty: the `request` action of `trustgate_access` is not offered. |
| `LOG_LEVEL`, `LOG_FORMAT` | `INFO`, `json` | At `INFO`, one `http access` line per request identifies the caller, TrustGate's `trace_id` and the client's `client_trace_id`. |

## Client IP resolution

TrustGate snapshots the caller's IP and a few request headers as
`original_request` once, when the request arrives (independent of telemetry). The
`trustguard` policy sends it with every evaluation call, response inspection
included, on LLM proxy and MCP traffic.

| Variable | Default | Purpose |
|---|---|---|
| `ORIGINAL_REQUEST_IP_MODE` | `peer` | `peer` uses the address of the connection and ignores forwarding headers. `gcp` takes the client address from `X-Forwarded-For`, but only when the connection comes from a trusted proxy range. |
| `ORIGINAL_REQUEST_TRUSTED_PROXY_CIDRS` | unset | Comma-separated CIDR ranges of the proxies allowed to set `X-Forwarded-For`. Required when the mode is `gcp`: startup fails without it. |
| `ORIGINAL_REQUEST_CLOUDFLARE_CIDRS` | unset | Cloudflare's edge ranges. A request span's `client.address` takes `CF-Connecting-IP` only when the client address resolved above is inside them; unset, the header is never read. |

In `gcp` mode behind a Google Cloud Application Load Balancer, Google appends the
client address and the forwarding-rule address as the last two `X-Forwarded-For`
entries (both must parse as IPs). TrustGate takes the second to last and ignores
entries to its left, which the caller can set. A missing, malformed or oversized
chain (over 4096 bytes or 32 entries) falls back to the connection address.
Behind Google's front ends the trusted ranges include `130.211.0.0/22` and
`35.191.0.0/16`, plus your VPC's proxy-only subnet.

Only `Accept`, `Content-Type`, `User-Agent` and `X-Request-Id` are snapshotted,
each with at most four values of at most 512 bytes and no line breaks; credentials
and other headers are left out.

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

A record carries the application, caller, model, tokens, cost and latency.
Raw-class exporters also get the payloads and the client's trace id as the
record's trace context. See [pricing](reference.md#pricing-and-cost),
[`config/telemetry.example.yaml`](../config/telemetry.example.yaml) and
[`telemetry/examples`](telemetry/examples/README.md).

Operational traces and metrics (`OPS_TRACES_ENABLED`, `OPS_METRICS_ENABLED`)
name the pod on their resource when these are set. Product events and usage
records never carry them.

| Variable | Default | Purpose |
|---|---|---|
| `K8S_DEPLOYMENT_NAME` | unset | Recorded as `k8s.deployment.name`. |
| `K8S_NAMESPACE_NAME` | unset | Recorded as `k8s.namespace.name`; set it from the Kubernetes downward API. |
| `K8S_POD_NAME` | unset | Recorded as `k8s.pod.name`; set it from the Kubernetes downward API. |
