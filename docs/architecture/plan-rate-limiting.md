# Plan rate limiting

TrustGate meters proxied LLM requests and MCP calls against the plan of the tenant that owns the gateway. This document describes the model: what is counted, where the numbers live, how a request is decided without waiting on Redis, how pods reconcile with each other, and what happens when something fails.

The counter is per tenant, not per gateway, and it is kept in memory: a request never waits on Redis. Each pod reconciles with Redis in the background (see [3b](#3b-in-memory-counter-and-background-sync)). The settings are `RATE_LIMIT_ENABLED` (default `true`), `RATE_LIMIT_SYNC_INTERVAL` (`1s`), `RATE_LIMIT_SYNC_TIMEOUT` (`200ms`), `RATE_LIMIT_COLD_READ_TIMEOUT` (`1s`) and `RATE_LIMIT_FAILED_RETENTION` (`30s`); see [Storage and settings](#5-storage-and-settings).

The plan limiter is **not** the `rate_limiter`, `token_rate_limiter` or `per_tool_rate_limiter` policy plugins. Those are a different mechanism, configured per policy.

---

## Summary

| Unit | Counter | Redis |
|------|---------|-------|
| One proxied LLM request, or one metered MCP call | per **tenant** (`metadata.tenant_id`), shared by all of its gateways | Shared cluster, key prefix `gt:rl:`; only the background sync touches it |

| Actor | Role |
|-------|------|
| **TrustGate data plane** | Resolves `gateway -> tenant -> caps` from memory, counts in memory, answers 429, syncs to Redis every `RATE_LIMIT_SYNC_INTERVAL` |
| **Control plane** | Stores the tenant's caps in `tenant_entitlements`, publishes them in the config snapshot, recompiles it when a plan changes |

**Unmetered (OSS).** A gateway with no `tenant_id`, or a tenant with neither stored caps nor a stamp on the gateway, is not metered: no check, no counter, no Redis key, no meter entry. Self-hosted installs behave as if no plan existed.

Switch: `RATE_LIMIT_ENABLED` (default **on**; `false` disables the limiter, the sync and its Redis client).

Outside the plan: health and readiness probes, public docs, OAuth discovery, the whole admin and control API (protected at the edge), and the policy-level rate limiter plugins.

---

## 1. Contract versus usage

```
Contract (tenant / organisation)           Usage (TrustGate)
────────────────────────────────           ───────────────────────────────
Plan free | standard | enterprise  ──►     ONE counter per tenant
  · burst and quota of the plan              shared by ALL its gateways
  · max instances                            and by ALL pods
```

The plan is assigned to the tenant and usage is measured per tenant. **Creating more gateways does not multiply the budget.**

| | Meaning |
|---|---------|
| **Contract** | Burst per minute, quota per month and the instance cap assigned to the tenant |
| **Usage** | One quota counter and one burst counter per tenant, summed across its gateways and pods |
| **Total capacity** | The quota of the plan: two gateways of one tenant share one monthly quota, they do not each get their own |

### Where the caps come from

1. **`tenant_entitlements`** (Postgres): one row per tenant. It is written by `PUT /v1/tenants/{id}/entitlements` (the restamp, platform JWT only) **in the same transaction** that stamps the gateways, even when the tenant has no gateway yet. A stamped gateway create **fills the row only if there is none** and never overwrites one. The caps are validated to at most `2 147 483 647`, because they are stored as `INTEGER` and travel in the snapshot as `int32`.
2. **The snapshot compiler** publishes the rows in the typed field `tenant_caps` (field 14). A snapshot scoped to one gateway carries **only the row of its own tenant**. If the table cannot be read while compiling, the snapshot is published anyway with the **last listing that succeeded** (a counter and a warning record it); only a compiler that never listed them publishes none. A snapshot without `tenant_caps` decodes without caps, and the stamped gateway caps are used, against the tenant's counter.
3. **A DB-less data plane** resolves `gateway -> tenant -> caps` from the snapshot, in memory. **A plane that reads Postgres** (`run`, or `proxy`/`mcp` without config sync) resolves the gateway as before and reads the caps from an in-memory copy of `tenant_entitlements` reloaded every **30 s** (one query per reload and pod, never per request). The copy is loaded once, synchronously and bounded to 2 s, **before the servers start**; if that fails the plane starts anyway on the gateway stamp and retries with a backoff of 2 s doubling up to 30 s.

The restamp **always** signals the snapshot, whether or not it touched a gateway, because the tenant's row is part of the snapshot.

| Situation | Result |
|-----------|--------|
| Tenant has a caps row | Those caps are used |
| No row, gateway has a stamp | The gateway stamp is the number, **counted against the tenant's counter** |
| Caps copy not loaded yet, or a reload failed | Behaves as "no row". A failed reload keeps the last good copy and is counted (`tenant_caps.load_errors`) |
| No row and no stamp | Unmetered |
| Gateway has no tenant | Unmetered |
| Entitlements lookup fails (not "not found") | Fail-open + `fail_open{reason=tier_load}` |
| Gateway not found | Fail-open + `fail_open{reason=tier_load}` (the request then gets its own 404) |
| Redis error or timeout on a cold read | Fail-open + `fail_open{reason=cold_read}` and a warning that names the tenant. The next sync still loads the total |
| Redis slow or down for a tenant this pod already tracks | The request does not wait. The sync fails, is logged, and requests are served from memory (fail-open) |

A tier change is applied **to the next request** of each pod: the decision compares the cached total with the *current* caps.

**A per-gateway entitlements edit** (`PUT /v1/gateways/{id}` with `entitlements`) changes the stamp of that gateway only. Once the tenant has a row, the row wins, so metering follows the restamp, not the single-gateway edit.

---

## 1b. Flag behaviour

| Capability | Honours `RATE_LIMIT_ENABLED`? | Notes |
|------------|-------------------------------|-------|
| Burst / quota | Yes: no-op checker when off | Default on |
| Max instances (create returns 409) | Yes | Applies only with the flag on, with a tenant and a cap |
| Background sync | Yes | With the flag off there is no meter, no goroutine and no Redis sync client use |
| Entitlements stamp | Platform JWT only | A tenant JWT that sends `entitlements` gets 422 |
| Monthly quota with Usage System | Yields to Usage System | Where the plane enforces Usage System's block (`USAGE_SYSTEM_ENABLED`; on DB-less data planes, the snapshot's `usage_enforcement` flag), and the plane holds a usage list from Usage System (on a data plane, a complete list with an `as_of` version; on the run plane, at least one UsageSync snapshot, not only the Redis cache), the monthly quota is still counted in Redis but refuses nothing: Usage System sets the consumption limit (402). While that list is missing, the quota still applies. The burst is unchanged. Turning Usage System off brings the quota back on the next request, with the month's real totals |

---

## 2. Scope

| Surface | Plan |
|---------|------|
| Proxy LLM (`ALL /*`) | Yes: one request, one unit of the tenant's counter |
| MCP `POST /*` (`tools/list`, `tools/call`, `resources/list`, `resources/read`, `resources/templates/list`, `prompts/list`, `prompts/get`) | Yes: one call, one unit |
| Admin / control API, catalogs, playground traces, config sync | No (edge protection) |
| OAuth and MCP discovery | No |
| Policy plugins `rate_limiter`, `token_rate_limiter`, `per_tool_rate_limiter` | No (another mechanism) |

The unit is the **admitted attempt**: the plan is charged when the request enters `Forward` (or the metered MCP method), not after the upstream succeeds. Attempts rejected by a later plugin still consume budget; attempts rejected by the plan itself do not.

---

## 3. Redis

```
gt:rl:quota:{<tenant>}:<YYYY-MM>        TTL until 00:00 UTC on the 1st of the next month
gt:rl:burst:{<tenant>}:<unix_minute>    TTL 2 min
gt:rl:tok:{<tenant>}:<pod>-<round>      TTL max(2 x retention, 1 min): idempotency token of one sync round
```

- The subject is a **hash tag** (`{...}`): the quota, the burst and the token of one tenant land in one Redis Cluster slot, which the multi-key script requires. Braces inside the tenant id are replaced by `_`.
- The prefix `gt:` keeps these keys apart from other users of the same Redis database.
- **Burst is the calendar minute** (`unix_minute`), not a sliding window.
- A Lua script per tenant does `INCRBY delta` on quota and burst, sets the TTL when a key has none, and returns both totals. With `delta = 0` it is a read and creates nothing. **One pipeline per sync round**, one `EVALSHA` per active tenant. The script is loaded with `SCRIPT LOAD` and reloaded on `NOSCRIPT` (go-redis does not fall back inside a pipeline).
- **Idempotency by token.** A round with deltas carries a token `<random pod id>-<round number>`. The script first does `SET <token> NX PX <ttl>`; if the token already existed the `INCRBY` is **not applied** and the current totals are returned. The token key shares the tenant's hash tag, so the script stays single-slot.

---

## 3b. In-memory counter and background sync

A request that already has a counter never calls Redis. It counts in memory, and one loop per pod reconciles. A pod with no counter for the tenant reads the shared totals before it decides (`RATE_LIMIT_COLD_READ_TIMEOUT`, default 1 s). That read is a zero delta, so a closed socket (EOF, reset, or broken pipe) is tried once more inside the same budget. Startup pings Redis and loads the script, bounded, before the servers listen; if that fails the pod still starts and the cold read fails open.

### Request path (memory only)

For each tenant the pod keeps, for quota and for burst: `synced` (the tenant total the last time the pod looked at Redis), `inflight` (on its way to Redis) and `pending` (admitted since the last sync).

1. Resolve `gateway -> (tenant, caps)` from the context, the gateway cache and the snapshot (or the polled copy).
2. If `synced + inflight + pending + 1 > cap`, answer **429** (`Retry-After` comes from the local clock: seconds to the next minute, or to the 1st of next month).
3. Otherwise admit and add 1 to `pending`. **The plan's own 429s add nothing.**
4. Quota is counted **also for plans without a monthly cap**, so the number exists the day the plan gets one.

No I/O and no goroutine per request. This is proved with a call-counting hook on **both** Redis clients (the process-wide one and the sync one): 0 commands on the proxy forward path and on the MCP `tools/call` path.

### Sync loop (one goroutine per pod)

Every `RATE_LIMIT_SYNC_INTERVAL` (default **1 s**):

1. Freeze each tenant's `pending` into `inflight`.
2. One pipeline with one script per tenant adds the delta and returns the totals.
3. Write the totals into `synced`: every pod learns the whole tenant's total.

**Early flush (kick).** A request sends a **non-blocking** signal (channel of capacity 1) when a tenant's `pending` reaches `max(1, 10 % of the cap)`, and **on the first request that creates a tenant's counter** on the pod (a cold pod or an evicted tenant: until its first sync the pod does not know what the others spent). The loop then syncs early, with **at least 50 ms between syncs**. That kick is not the cold read; the cold read already ran, on its own budget, before the decision. A kick is suppressed only while the last sync *round* failed (the call failed, or every tenant in a round of several did); one tenant's own failure does not silence the others.

Other properties:

- **A failed round is resent unchanged.** A timeout or a cancellation does not say whether Redis applied the round. The pod keeps the failed round (same deltas, **same token**) and resends it on the next tick: if Redis had applied it the token detects it; if not, it is applied then. Usage admitted after the failure **never joins the failed round**: it travels in a new round with a new token. Meanwhile the failed round's usage still counts as `inflight`, so the decision does not change.
- **Redis down.** A round counts as an outage when a call fails, or when **every tenant** of a round with several fails. Tenants are counted, not entries: a tenant with a retained round and a new one is still one tenant, and a single tenant failing on its own item is not an outage. While the last sync failed there are no early flushes: the loop keeps its cadence (one attempt per interval) instead of one per 50 ms. The "sync failed" warning is logged at most **once every 30 s**, with the number of failures since the last log.
- **Time-based retention.** The usage of a failed round is kept for `RATE_LIMIT_FAILED_RETENTION` (default **30 s**) from that round's *first* failure, then dropped and counted in `sync.dropped`. It is time and not a number of attempts so that the retry cadence does not decide how much is lost. A round that fails once past the retention is dropped; if Redis returns earlier, even an old round is sent.
- **Token TTL.** `max(2 x retention, 1 min)`. Every resend that finds its token renews it to the full TTL (`PEXPIRE` inside the script), so a round sent in several chunks, whose later chunks go out late, does not lose its token between two sends: the TTL only has to cover the gap between sends. Start-up rejects any configuration where `retention + sync interval + 2 x sync timeout + 5 s` is not below that TTL (the first failing call spends one timeout before the retention clock starts, and the last resend another), and a retention above **10 min** or a sync timeout above **5 s**. Live token keys are of the order of `active tenants x TTL / interval` in the worst case; a tick without usage writes no token.
- The sync call **does not inherit the loop's cancellation** (`context.WithoutCancel` plus `RATE_LIMIT_SYNC_TIMEOUT`): a SIGTERM does not abort a round already on the wire.
- **Shutdown (SIGTERM).** After the servers stop and **before the sync client closes**, one last sync flushes the deltas, bounded by `FlushTimeout` (2 s): once it expires it stops starting new chunks but never cancels the one already on the wire, and the usage not yet sent is counted in `sync.dropped` with `reason=shutdown`. A crash loses at most one interval (accepted undercount).
- **Dedicated Redis client** for the sync and the cold read: `ContextTimeoutEnabled`, read, write and pool timeouts of `RATE_LIMIT_COLD_READ_TIMEOUT` (default **1 s**, capped at 5 s) and a dial timeout of `max(RATE_LIMIT_SYNC_TIMEOUT, 1 s)` (also capped at 5 s). The sync loop's own context stays at `RATE_LIMIT_SYNC_TIMEOUT` (default **200 ms**), so a background round does not inherit the longer command budget. The pool keeps **one connection dialed in the background** (`MinIdleConns = 1`) and closes a socket idle for **4 minutes** (`ConnMaxIdleTime`), under the 30 minute client default. The dialer's 30 second keepalive already holds a load-balancer flow open, so an idle EOF is ElastiCache Serverless closing the socket; the cold read dials a new one inside its budget instead of writing to that dead TLS session. Before the servers listen, startup pings (HELLO/AUTH) and `SCRIPT LOAD`s, bounded by 2 s; a failure is logged and the pod still serves. Also `MaxRetries = -1`, a pool of 2. A dial that fails is not silent: go-redis logs `failed to dial after N attempts`.
- **Month change.** The usage not yet sent for the month that just ended is sent to *that* month's key; usage is not lost at the boundary.
- **Idle tenants** (10 min without traffic and nothing pending) are evicted from memory. A request holding an evicted counter looks it up again; nothing spins.
- **Observability.** All instruments are under the `trustgate.ratelimit.` prefix except the snapshot one. `trustgate.ratelimit.sync.duration` (histogram, and a `ratelimit.sync` span with `ratelimit.tenants`, `ratelimit.failed` and `ratelimit.outage` attributes), `sync.errors`, `sync.dropped` (attribute `reason`: `retention` or `shutdown`), `sync.kicks`, `tracked_tenants`, `tenant_caps.load_errors`, `trustgate.configsnapshot.tenant_caps.errors` and `fail_open` (`trustgate.ratelimit.fail_open`). A round with nothing to do emits no span, and a request emits none.

### Measured overshoot (deterministic simulation)

A pod that has not seen a tenant yet admits its requests until its first sync, and at each new minute every pod starts the burst bucket at 0. So the limit is crossed a little before it blocks. The numbers come from `pkg/app/ratelimit/meter_simulation_test.go` (virtual clock of 1 ms, 1 s tick staggered between pods, 5 ms RTT, burst cap of 300/min):

| Scenario | Measured overshoot | Test bound |
|----------|--------------------|------------|
| Sustained load above the cap, 2 pods (20 rps) | 10 | <= rps x interval = 20 |
| Same, 3 pods (30 rps) | 20 | <= 30 |
| Same, 5 pods (50 rps) | 40 | <= 50 |
| **Flood at the minute edge**, 3 pods x 1000 rps, **without** early flush | 600 (admits **3.0x** the cap) | >= 0.9 x pods x cap (documents the problem) |
| Same, **with** early flush | 118 (**1.4x**) | <= cap + pods x (10 % of cap + rps x (50 ms + RTT)) |
| Flood, 10 pods x 1000 rps, without early flush | 2586 (**9.6x**) | >= 0.9 x pods x cap |
| Same, with early flush | 512 (**2.7x**) | <= cap + pods x (...) |

Reading it: under sustained load the overshoot is **the tenant's rps x the sync interval** (the burst limits the rps: a tenant at 1000/min is about 17 rps, so on the order of 20 requests). A synchronized flood of every pod at the minute edge is the worst case: the early flush brings it from about P x to cap + P x (threshold + what a pod admits during a 50 ms gap and one RTT). It does not eliminate it; with many pods and extreme traffic a bounded overshoot remains.

### Failure behaviour

| Failure | What happens |
|---------|--------------|
| Redis error or timeout on the cold read | That request fails open (`fail_open{reason=cold_read}`, warning names the tenant). A tenant already tracked does not wait. Sync fails after `RATE_LIMIT_SYNC_TIMEOUT`, is logged (throttled), counted in `sync.errors`; no kicks while the outage lasts |
| Reply lost after Redis applied the round | The round is resent under the same token; Redis returns totals without applying twice |
| Redis down longer than the retention | The round is dropped, `sync.dropped` counts the units; undercount bounded by the retention, never an unbounded queue |
| Redis restarts (script cache lost) | `NOSCRIPT` triggers a reload and one retry of the affected items |
| One tenant's keys fail in a batch | Only that item fails; the others count. It does not read as an outage and does not silence kicks |
| Pod crash | Loses at most one interval of usage |
| Pod receives SIGTERM | Servers drain, then one final flush, then the sync client closes |
| Caps table unreadable at compile time | Snapshot published with the last good caps (or none, on a compiler that never read them) |
| Caps table unreadable on a Postgres plane | The last good copy is kept; before the first load the gateway stamp applies |

---

## 4. Tiers

The tier labels are `free`, `standard` and `enterprise`. The caps behind them are not defined in the data plane: the control plane stamps them (`Limits{BurstPerMin, QuotaPerMonth, MaxInstances}` in `pkg/domain/ratelimit/tier.go`), and the data plane has no built-in catalogue. All gateways of a tenant share that burst and quota.

Common rules:

- When `quota_per_month` is `0` (no monthly cap), only the burst is **checked**; the quota is still **counted**, with no cap.
- `0` means **no cap** for `burst_per_min`, `quota_per_month` and `max_instances` (an unmetered install stamps all three as `0`); the burst is still counted.
- Redis failures are fail-open (metric and log); requests do not notice.
- A tier change is a restamp in Postgres (`tenant_entitlements`) followed by a snapshot recompile, applied to each pod's next request.
- Max instances: create and update are checked under a per-tenant advisory lock, and a downgrade is applied even when the tenant is already above the new cap (the response reports `over_cap`).

---

## 5. Storage and settings

| | Postgres | Redis |
|---|----------|-------|
| What | Tier and caps of the tenant | Usage (shared counters) |
| Where | `tenant_entitlements` (`tenant_id`, `tier`, `burst_per_min`, `quota_per_month`, `max_instances`, `updated_at`). `gateways.entitlements` remains the per-instance stamp, used when the tenant has no row | `gt:rl:burst:{tenant}:<unix_minute>`, `gt:rl:quota:{tenant}:YYYY-MM` |

| Variable | Default | Effect |
|----------|---------|--------|
| `RATE_LIMIT_ENABLED` | `true` | Turns off the limiter, the sync and its client: with `false` no meter and no sync Redis client are built (nor the credentials provider) |
| `RATE_LIMIT_SYNC_INTERVAL` | `1s` | How often a pod reconciles with Redis. Sustained overshoot is about the tenant's rps x this value |
| `RATE_LIMIT_SYNC_TIMEOUT` | `200ms` | Bound of each **background sync** round trip. A request that already has a counter does not wait on it. Maximum 5 s |
| `RATE_LIMIT_COLD_READ_TIMEOUT` | `1s` | Bound of the one Redis read that fills a missing counter. A hard error still fails open. Maximum 5 s |
| `RATE_LIMIT_FAILED_RETENTION` | `30s` | How long, from its first failure, the usage of a sync that did not reach Redis is kept before it is dropped. Maximum 10 min; it sets the token TTL |

`REDIS_DB` selects the database as for every other Redis use of the process.

Data planes that run outside the control plane's environment meter against their scoped snapshot and sync to the Redis they are configured with.

---

## 6. Flow

```
Client ──proxy/MCP──► TrustGate data (gateway G, tenant T)
                        │
                        ├─ in-memory counter of T ──429?──► stop
                        │
                        └─ plugins…

         (in the background, every pod, every ~1 s: one pipeline to Redis with T's deltas)
```

**The trustguard policy.** The plan limiter counts only requests that enter this gateway. When a policy uses the `trustguard` plugin and the TrustGuard service answers its evaluate call with a 429, the plugin keeps the `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reason` headers (`burst` or `quota`) from that response (`pkg/infra/plugins/trustguard/client.go`) and returns a rate-limit error instead of failing open; a 503 from that service (entitlements unavailable) is an availability failure and fails open, unless the policy sets `failure_mode: closed`, in which case a blocking mode answers 403 `trustgate_content_uninspectable` (see [error codes](../error-codes.md)). The gateway marks the body with `"source": "trustguard"` and answers 429 with the error code `trustgate_guard_rate_limited` (see [error codes](../error-codes.md)), where the gateway's own plan limit uses `trustgate_plan_rate_limited`. The policy chain records the plugin entry with decision `rate_limited` and `extras.rate_limit_reason`, not `blocked`: it is a plan limit, not a verdict on the content.

---

## 7. 429 response

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 42
X-RateLimit-Limit: …
X-RateLimit-Remaining: 0
X-RateLimit-Reason: burst|quota
```

MCP: JSON-RPC `-32004` plus the same HTTP headers.

When the 429 comes from the trustguard plugin rather than from this gateway's plan, `X-RateLimit-Limit` carries the value the TrustGuard service reported (see [6. Flow](#6-flow)).

---

## Annex A. Counter semantics

- **Fixed window (burst):** calendar minute. At the edge between windows each pod starts its bucket at 0, so an aggressive client can approach 2x `burst_per_min` over a short interval (plus the overshoot above); it is not a sliding window.
- **Decision:** `synced + inflight + pending + 1 > cap`. The plan's own 429s add nothing. A pod that has not seen the tenant admits until its first sync (at most one interval, shortened by the early flush).
- **Redis fail-open:** a failed sync keeps the last total and requests continue. Unsent deltas are kept with their token and resent on the next tick, then dropped after the retention (`sync.dropped`).
- **Unit = admitted attempt** (see [2. Scope](#2-scope)).
- **Tenant, not gateway:** the counter key has no gateway id. Two gateways of one tenant add to one counter; a gateway with no tenant is not metered.

## Annex B. Not covered here

- A single counter per tenant means a tenant's burst is shared across **all** its gateways and pods; the overshoot table is the price of not calling Redis on the request path.
- When a create carries only the default free tier, the creator still gives the new gateway the highest tier among its sibling gateways. That stamp only seeds `tenant_entitlements` when the tenant has no row; it never changes an existing one.