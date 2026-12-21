# Operational metrics and traces

## Metrics

Set `OPS_METRICS_ENABLED=true` (default `false`) to record operational metrics through the process-wide OpenTelemetry `MeterProvider`. Some instrument names keep the `agentgateway.` prefix. Independent from `TELEMETRY_ENABLED` and the product-event pipeline (per-request records: [OTLP metadata contract](otlp-metadata-contract.md)); never reads or emits bodies, identifiers, hosts, addresses or error text. Collector/exporter setup is deployment-owned.

- `http.server.request.duration` (seconds): bounded method, route and status class.
- `agentgateway.request.outcome_total` (`{request}`): `plane`, `route`, `outcome`.
  - Planes: `admin`, `proxy`, `mcp`, `agent`.
  - Routes: `health`, `version`, `admin.gateways`, `admin.catalog`, `admin.config_sync`, `admin.docs`, `proxy.forward`, `mcp.rpc`, `mcp.oauth`, `agent.card`, `agent.rpc`, `other`.
  - Outcomes: `allowed`, `denied_auth`, `denied_forbidden`, `denied_throttled`, `denied_policy`, `client_error`, `server_error`, `probe`.

### Traffic labeling

`outcome` is the only label (bounded whatever the number of gateways, consumers or label sets); per-request detail is in the `traffic_labels` events.

- `agentgateway.traffic_labels.intake_total` (`{request}`): `accepted`, `sampled_out`, `body_too_large`, `buffer_full` (out of slots or bytes), `shutting_down`.
- `agentgateway.traffic_labels.enqueue_total` (`{request}`): `queued`, `no_text`, `quota_exceeded`, `queue_error`.
- `agentgateway.traffic_labels.result_total` (`{request}`): `classified`, `cache_hit`, `failed`, `poison`, `unconfigured` (selected registry or model cannot serve it: deleted, wrong gateway, no stored credentials, or provider 4xx), `invalid`, `unpublishable` (its gateway is gone), `publish_retry` (left pending to be published again).
- `agentgateway.traffic_labels.call.duration` (seconds): each classifier LLM call. `ok`, `backpressure` (provider 429 or 503), `error`.
- `agentgateway.traffic_labels.stream.length` / `.stream.pending` (`{entry}`): gauges read on every collection; a growing length means requests arrive faster than they are labeled.

### Product-event pipeline

- `agentgateway.telemetry.dropped_events` (`{event}`): events that never reached an exporter. `reason`: `closed` (after shutdown began), `queue_full`, `panic` (exporter task panicked).
- `agentgateway.telemetry.omitted_bodies` (`{body}`): request bodies left out of an event, which is then queued for export as usual. `reason`: `too_large` (over 8 MiB). What such an event loses is listed in the OTLP metadata contract, under *Events without a body*.
- `agentgateway.telemetry.exporters.configured` (`{exporter}`): gauge of default exporters per `data_class` (`metadata`, `raw`); `0` for a class with none.

### `trustgate_search`

Labels are bounded (never a query, tool name, gateway, consumer or person). `surface` is `store` or `application` on all three.

- `trustgate.mcp.searches` (`{search}`): every call. `kind`: `tool`, `overview`, `detail` (lookup by `name`), `catalog`, `agent`, `model`, `unknown` (unreadable arguments). `result`: `results`, `empty`, `catalog_only` (no tool matched but the Store catalog or an agent did), `found`/`not_found` (lookup), `answered` (other kinds), `invalid`. A tool search adds `match`: `ranked`, `substring` (ranking scored nothing, substring fallback answered), `listing` (no query).
- `trustgate.mcp.search.follow_ups` (`{call}`): the first tool call a caller makes within 10 minutes of a tool search with a query, by where the search ranked the tool. `result`: `hit_1`, `hit_3` (2nd-3rd), `hit_10` (4th-10th), `hit_later`, `not_returned`; `via`: `direct`, `trustgate_call`, `trustgate_call_tool`. Read against `trustgate.mcp.searches{kind="tool",match!="listing"}`. The last search is kept per replica, so with several replicas counts are a lower bound.
- `trustgate.mcp.unknown_tool_calls` (`{call}`): calls naming a tool nobody serves, by `via` and `after_search` (searched in the prior 10 minutes).

### MCP Code Mode

See [Code Mode](../mcp/code-mode.md). Same bounded labels plus `tool` (`trustgate_execute`; `trustgate_query` for the retired tool). A program's calls also count in `trustgate.mcp.search.follow_ups`.

- `trustgate.mcp.code.programs` (`{program}`): `result` is `ok`, `thrown`, `timeout`, `compute` (compute budget ran out), `memory`, `call_limit`, `output_limit`, `code_limit`, `stalled`, `crashed`, `busy` (no slot on the replica, or none of its gateway's, within the wait), `aborted` (a consent or rate limit stopped it), `invalid` (no code), `not_offered` (the gateway's Code Mode does not offer the tool).
- `trustgate.mcp.code.program_duration` (seconds): program runtime, tool calls included.
- `trustgate.mcp.code.program_calls` (`{call}`): tool calls per program.
- `trustgate.mcp.code.bytes_read` (bytes): what programs' calls handed them (results and errors); the model did not read it.
- `trustgate.mcp.code.bytes_returned` (bytes): what programs handed back to clients, logs included; what the model read.

### Usage records

- `agentgateway.usage.records` (`{record}`): by `outcome`: `emitted`, `dropped`, `skipped`, `export_failed`.

### TrustGuard policy

Reported by the TrustGuard plugin client.

- `trustguard_evaluations_total`: every `/v1/evaluate` answer (and `/v2/evaluate`, for `verified_consent` tool calls), by `plugin` (`trustguard` or `trustguard_v2`), `engine` (from the `X-TrustGuard-Engine` response header: `v1`, also when absent; `v2`; `unknown` for any other value) and `status_class` (`2xx`, `4xx`, `5xx`). A failure before any answer (timeout, transport) appears only in the failures counter.
- `trustguard_evaluate_failures_total`: call failures by `reason` ([values](policy-chain-extras.md#trustguard-failures)).
- `trustguard_stream_evals_total`: per-block evaluations of streamed responses, by `outcome`.
- `trustguard_stream_responses_total`: streamed responses inspected block by block, by `outcome`.
- `trustguard_stream_guard_calls_per_response` (histogram) counts the blocks in each streamed response that received a verdict from every participating policy.
- `trustguard_stream_added_latency_ms` (histogram, `ms`): per streamed response, the sum of how long each held block waited before its first event reached the client.

### Config Sync and snapshots

Config Sync distributes the runtime configuration snapshot to data planes.

Data plane:

- `trustgate.configsync.snapshot.loaded` (gauge): `1` when a snapshot is loaded, else `0`.
- `trustgate.configsync.snapshot.source` (gauge): `1` for the source of the served snapshot (`none`, `lkg`, `live`), `0` for the others; attribute `source`. `live` means applied by a successful converge, not currently connected to the control plane.
- `trustgate.configsync.snapshot.age` (gauge, seconds): since the served snapshot was applied; absent while none is loaded.
- `trustgate.configsync.secret_refs_on_old_data_plane` (counter): snapshot versions withheld from data planes that do not understand secret references. Attribute `op`.
- `trustgate.configsync.sealing_keys_fetched` (counter): `GetSealingKeys` calls made for keys a pulled snapshot needs, by `outcome` (`ok`, `error`, `missing` when the control plane holds no key for a named key id, `persist_error` when the keys arrived but could not be written next to the LKG, `recovered` when a snapshot that would not open was decoded again after a refetch).
- `trustgate.configsync.sealed_open_failures` (counter): sealed credentials the data plane could not open, by `reason` (`unknown_kid`, `wrong_gateway`, `corrupt`). The snapshot that holds them is refused and the current one kept.

Control plane (admin):

- `trustgate.configsync.admin_snapshot_source` (gauge): `1` for the source of the snapshot the admin serves (`none`, `compiled`, `persisted`), `0` for the others; attribute `source`.
- `trustgate.configsync.admin_snapshot.age` (gauge, seconds): since compiled; absent while none is served.
- `trustgate.configsync.admin_lkg.persist` (counter): persist attempts by `result` (`ok`, `superseded`, `error`).
- `trustgate.configsync.admin_lkg.load` (counter): persisted rows seen at boot by `result` (`ok`, `expired`, `key_mismatch`, `undecryptable`, `checksum_mismatch`, `error`).
- `trustgate.configsync.clear_snapshot_served` (counter): pulls answered for data planes that do not open sealed credentials while `CONFIG_SYNC_SEALING_KEY` is set; `not_modified` answers are not counted. Attribute `op` (`get_snapshot`: served the unsealed copy; `get_manifest`: refused a layered pull). Each scope, instance and version also logs `clear_credentials_on_old_data_plane` once.
- `trustgate.configsync.listener.admissions` (counter): attributes `listener`, `credential_class`, `decision`, `rpc_group`.
- `trustgate.configsync.legacy_token_accepts` (observable counter): RPCs accepted with the previous signing secret or without `instance_id`. Attribute `event`.
- `trustgate.configsync.legacy_token_streams` (observable up-down counter): open `Sync` streams authenticated that way. Attribute `event`.
- `trustgate.configsync.legacy_token_report_panics` (observable counter): panics swallowed while reporting legacy tokens.
- `trustgate.configsync.revoked_token.presented` (counter): revoked tokens presented, by `mode` and `reason` (the revocation rule).
- `trustgate.configsync.revocation.refresh` (counter): revocation reloads by `result`.
- `trustgate.configsync.revocation.streams_closed` (counter): `Sync` streams closed because their token was revoked.

Snapshot compilation:

- `trustgate.configsnapshot.compiles` (`{compile}`): by `mode`, `reason` (why a full compile ran), `outcome` (`ok`, `failed`).
- `trustgate.configsnapshot.compile_stage_duration` (histogram, seconds): per stage. Attributes `stage`, `mode`, `outcome`.
- `trustgate.configsnapshot.encoded_bytes` (gauge, `By`): encoded size of the last published snapshot. `flavour`: `catalog`, `global`, `scoped`; `scoped` adds `stat` (`max`, `total`).
- `trustgate.configsnapshot.scopes` (gauge, `{scope}`): scoped snapshots in the last published snapshot.
- `trustgate.configsnapshot.entities` (gauge, `{entity}`): entities in the last published snapshot. `kind`: `auths`, `owned_auths`, `personal_consumers`, `personal_links`.
- `trustgate.configsnapshot.drift` (`{snapshot}`): flavors whose incremental compile differed from the full compile on the backstop. `scope_kind`: `global`, `scoped`.
- `trustgate.configsnapshot.routing.quarantined` (counter): consumers whose smart routing was withheld from a snapshot because it failed admission. Attribute `stage`.
- `trustgate.configsnapshot.session_revocations.errors` (counter): session revocation listings that failed during a compile, by `result` (`fallback` reuses the last known set, `fail_closed` refuses the compile).
- `trustgate.configsnapshot.tenant_caps.errors` (counter): snapshots compiled without fresh tenant plan caps because reading them failed.

### Rate limiting

- `trustgate.ratelimit.fail_open` (counter): requests allowed because enforcement failed open. Attribute `reason`.
- `trustgate.ratelimit.sync.duration` (histogram, seconds): one background sync of plan counters to Redis.
- `trustgate.ratelimit.sync.errors` (counter): failed background syncs; requests keep being served from memory. Each failed sync also emits a `ratelimit.sync` span with status `Error` and the `ratelimit.tenants`, `ratelimit.failed` and `ratelimit.outage` attributes; a successful or idle sync emits none.
- `trustgate.ratelimit.sync.dropped` (counter): plan units dropped unsent; `reason` `retention` (Redis unreachable past the retention) or `shutdown` (shutdown flush ran out of time).
- `trustgate.ratelimit.sync.kicks` (counter): early syncs requested because a tenant's unsynced usage reached a tenth of its cap.
- `trustgate.ratelimit.tenant_caps.load_errors` (counter): failed reloads of tenant plan caps; the last good copy keeps being used.
- `trustgate.ratelimit.tracked_tenants` (gauge): tenants with an in-memory plan counter on this pod.

### Secrets

Labels never carry a store name, path, field or value.

- `trustgate.secretstore.fetches` (`{fetch}`): payload reads by `store_type` and `result` (`ok` or the error class).
- `trustgate.secretstore.fetch_duration` (histogram, seconds): by `store_type`.
- `trustgate.secretstore.stale_served` (`{resolution}`): references resolved with a value past its TTL because the store did not answer, by `store_type`.
- `trustgate.secretstore.forced_refreshes` (`{refresh}`): payloads re-read because an upstream rejected the credential, by `changed`.
- `trustgate.secretstore.probes` (`{probe}`): store credential probes by `store_type` and `result`.
- `trustgate.secretstore.unresolved_references` (`{reference}`): references left empty while building a gateway's runtime data, by `error_class`.
- `trustgate.stored_secrets.unreadable_fields` (counter): stored credentials returned empty because they could not be decrypted. Attribute `table`.

### OAuth

- `trustgate.oauth.known_client_redirect` (counter): authorize requests accepted on an upstream identity provider `client_id`, by `redirect_kind`.
- `trustgate.oauth.registration.admissions` (counter): dynamic client registrations by quota `outcome`.
- `trustgate.oauth.registration.accounting_failures` (counter): failed registration quota operations.
- `trustgate.oauth.registration.renewal_failures` (counter): failed expiry renewals of readable registrations.

### Other

- `trustgate.policy.unreadable_rows` (counter): policy rows skipped from a list because their content could not be decoded. Attribute `operation`.
- `trustgate.proxy.max_tokens_clamped` (counter): requests whose max output tokens were clamped to a model limit. Attributes `provider`, `source`.

## Traces

Set `OPS_TRACES_ENABLED=true` (default `false`) to emit one server span per request, with the same bounded classification as the metrics and no request URL.

### Resource and span attributes

Traces and metrics share one resource:

| Attribute | Value |
| --- | --- |
| `service.name` | `trustgate` on every plane |
| `nt.plane` | the plane the process serves: `admin`, `proxy`, `mcp`, `agent`, `worker` or `run` |
| `k8s.deployment.name`, `k8s.namespace.name`, `k8s.pod.name` | from `K8S_DEPLOYMENT_NAME`, `K8S_NAMESPACE_NAME` and `K8S_POD_NAME`; left off when unset |

Each request span records the caller and the hop it came through:

- `client.address`: the address the metrics and rate limiters count (in `gcp` mode, the `X-Forwarded-For` entry a trusted proxy appended; otherwise the connection address). When that address is inside `ORIGINAL_REQUEST_CLOUDFLARE_CIDRS`, `CF-Connecting-IP` instead. A caller-supplied header never reaches it; in `peer` mode behind a proxy it is the proxy's address.
- `network.peer.address`: the connection's remote address, without the port.

`client.address` from `CF-Connecting-IP` only proves the request crossed Cloudflare, not which Cloudflare zone; use it for analysis, never for a limit or an allowlist.

### Sampling

| Variable | Applies to | Default |
| --- | --- | --- |
| `OPS_TRACES_SAMPLING_RATIO` | every route except the probes | `1.0` |
| `OPS_TRACES_PROBE_SAMPLING_RATIO` | the `health` route only | `0.01` |

Probes (`/health`, `/healthz`, `/readyz`, all four planes) get their own budget so their spans do not outnumber real traces.

- `0` on the main ratio falls back to `1.0` (disable with `OPS_TRACES_ENABLED=false`); `0` on the probe ratio is honoured.
- An out-of-range value falls back to that knob's default (probe ratio `10` becomes `0.01`). Effective values are logged at startup.
- Sampling applies to root spans only; children inherit.

### Propagation boundary

The gateway is always the **root** of its trace.

- **It never adopts inbound trace context.** A caller's `traceparent` (and `X-AG-Trace-Id`) is ignored: honouring client-supplied trace identity on an internet-facing edge would let a consumer merge traffic or graft onto another tenant's trace.
- **It injects W3C trace context into internal service calls only**: the TrustGuard evaluate call and the firewall complexity call. Each gets a client span with a bounded name (`trustguard.evaluate`, `firewall.complexity`) and a `peer.service` attribute.
- **It injects nothing into LLM provider calls** (third parties must not receive our trace identity).

`X-Trace-ID` (the product trace id) is unaffected and still sent on the TrustGuard call, which prefers it over the trace it adopted. Injection is inert unless `OPS_TRACES_ENABLED=true`.
