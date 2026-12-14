# MCP testing guide

How to exercise TrustGate's **MCP plane** locally: configure registries and
consumers on Admin, call JSON-RPC on `:8082`, point an agent client at the
gateway, and map manual checks to the functional suite. This is not the Proxy
LLM plane's OpenAI-style tool calling: agents talk MCP **to** TrustGate, which
dials upstream MCP servers **as a client** (`streamable-http`, official Go SDK).

## 1. Model

```mermaid
flowchart LR
  Agent["Agent_Cursor_Claude"] -->|"JSON-RPC MCP"| MCPPlane["TrustGate_MCP_:8082"]
  Admin["Admin_:8080"] -.->|config| MCPPlane
  MCPPlane -->|"composer + go-sdk"| Upstream["Upstream_MCP_or_OpenAPI_REST"]
  MCPPlane -->|"optional plugin"| Guard["TrustGuard_tool_guard"]
```

Admin objects:

1. **Gateway**: owns registries, consumers, auth, policies.
2. **Registry** (`type: mcp`): a remote MCP URL (`mcp_target.source` omitted/`mcp`)
   or an OpenAPI document (`source: openapi` + `mcp_target.openapi.spec_url`).
   Auth for MCP URLs: `none` / `static` / `passthrough` / `exchange` /
   `forwarded` / `client_credentials`; OpenAPI sources: `none` / `static` /
   `client_credentials`.
3. **Consumer** (`type: mcp`): binds registries; optional `toolkit`, `fail_mode`
   (`open` | `closed`).

Consumer → TrustGate auth: interactive agents should use **OAuth2** (gateway
brokers login; plain OIDC attach is rejected for MCP consumers). For smoke
tests an **API key** attached to the consumer works, sent as `X-AG-API-Key`
(same as the Proxy plane). Bearer tokens are accepted when OAuth/JWT auth is
configured. Never send the Admin JWT to the MCP plane, only the consumer
credential.

Endpoint (shared-host / path-scoped, as functional tests use):

```text
POST {MCP_URL}/{consumer_slug}/mcp
```

Pin the **Host** header to the gateway MCP host (`{gateway_slug}.{MCP_BASE_DOMAIN}`,
the `hosts.mcp` field of the gateway create/get response). Path-first auth
resolves the consumer from the path, but the Host must still match a known
gateway host for scoping.

## 2. Prerequisites

```bash
# Full stack (admin + proxy + mcp + agent + infra)
make up
curl -sf localhost:8080/healthz   # admin
curl -sf localhost:8082/healthz   # mcp

# Or infra in Docker + planes on the host
make compose-up
make run-admin   # :8080
make run-mcp     # :8082
```

Env (see `.env.example`):

| Variable | Default / role |
|---|---|
| `SERVER_MCP_PORT` | `8082` |
| `MCP_BASE_DOMAIN` | MCP host suffix (`{slug}.<domain>`) |
| `GATEWAY_BASE_DOMAIN` | Proxy host suffix (separate from MCP) |
| `MCP_OAUTH_PUBLIC_BASE_URL` | Optional fixed origin for upstream connect `redirect_uri` (cloud shared OAuth apps), and for the `client_id` URL `/oauth/client-metadata/{provider}` an upstream without DCR fetches (Aircall) |
| `MCP_OAUTH_CLIENT_NAME` | `client_name` sent in upstream dynamic client registration and published in the client metadata document; one per environment (default `TrustGate MCP Gateway`); letters, digits, hyphens and spaces only, other characters become spaces |
| `MCP_OAUTH_REGISTRATION_MAX_CLIENTS` | Max active gateway-issued OAuth registrations per Redis deployment (default 4096) |
| `MCP_OAUTH_REGISTRATION_QUOTA_ENFORCED` | Reject new registrations at capacity (default `false`, observation mode) |
| `STS_SIGNING_KEY` | RSA PEM for MCP session / JWKS (required in prod; ephemeral OK in local non-prod) |

The MCP registration endpoint accepts up to 16 KiB per POST or PUT, a 256-byte
client name and 16 redirect URIs of up to 2 KiB each; name plus URIs together up
to 8 KiB. Existing registrations stay readable and deletable.

Registration quota rollout:

- Before enforcing, verify Redis keeps the accounting index under memory
  pressure (e.g. `noeviction` with headroom for sessions). Run all writers in
  observation mode for one healthy 30-day registration lifetime so active clients
  enter the count and idle records expire. Watch
  `trustgate.oauth.registration.accounting_failures`, admission outcomes and
  session health, and size the limit from them (4096 is an observation threshold).
- A successful registration or renewal in observation mode initializes the index.
  At capacity new registrations get HTTP 429; if the index is missing during
  enforcement they get 503 while existing clients stay readable. Watch
  `trustgate.oauth.registration.renewal_failures` for incomplete TTL renewals.
  Set enforcement back to `false` if legitimate admissions are interrupted.
  After a restore or loss of accounting data, reinitialize in observation mode
  and repeat the window.
- Withdrawal records intent before deleting. If Redis cannot record it, DELETE
  returns 503 and the same registration access token can retry. If Redis deletes
  the client but quota cleanup fails, a later admission can finish releasing the
  reservation.

Mint an Admin token as in [Admin token](../admin-api-walkthrough.md#admin-token)
(`SERVER_SECRET_KEY` → HS256 JWT).

## 3. Happy path (Admin API + curl)

Type fields are case-insensitive in the Admin API (`mcp` → `MCP`).

### 3.1 Gateway

```bash
ADMIN="http://localhost:8080"
MCP="http://localhost:8082"
TOKEN="$ADMIN_TOKEN"

GW=$(curl -s -X POST "$ADMIN/v1/gateways" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"slug":"mcp-demo"}')
GW_ID=$(echo "$GW" | jq -r .id)
GW_SLUG=$(echo "$GW" | jq -r .slug)
MCP_HOST=$(echo "$GW" | jq -r .hosts.mcp)   # e.g. mcp-demo.mcp.example.com
```

### 3.2 MCP registry (upstream)

**A. Catalog prefill.** List entries, then use one's URL and auth hints (or "Add
MCP server" in the Admin UI):

```bash
curl -s "$ADMIN/v1/mcp-servers-catalog" \
  -H "Authorization: Bearer $TOKEN" | jq '.mcp_servers[0:3]'
```

**B. Local upstream.** Point `mcp_target.url` at any reachable streamable-HTTP
MCP (functional tests use `startMCPUpstream` in
[`tests/functional/mcp_e2e_test.go`](../../tests/functional/mcp_e2e_test.go)).
Transport defaults to `streamable-http`; omit `mcp_target.auth` (or
`"mode":"none"`) for an open upstream.

```bash
REG=$(curl -s -X POST "$ADMIN/v1/gateways/$GW_ID/registries" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "local-mcp",
    "type": "mcp",
    "weight": 1,
    "mcp_target": { "url": "http://127.0.0.1:9100/mcp" }
  }')
REG_ID=$(echo "$REG" | jq -r .id)
```

**C. OpenAPI document (REST → MCP tools).** Same `type: mcp`; set
`mcp_target.source` to `openapi` and `mcp_target.openapi.spec_url` to an OpenAPI 3
document TrustGate can fetch. Optional `mcp_target.url` is the API base URL
(overrides `servers[0]`; Admin persists the resolved base there). Validate first:

```bash
curl -s -X POST "$ADMIN/v1/gateways/$GW_ID/registries/validate-openapi" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "spec_url": "http://127.0.0.1:8080/openapi.json",
    "base_url": "http://127.0.0.1:8080"
  }' | jq '{ok, stage, tool_count, title, warnings}'
```

Then create the registry (auth `none` / `static` / `client_credentials` only):

```bash
REG=$(curl -s -X POST "$ADMIN/v1/gateways/$GW_ID/registries" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "admin-openapi",
    "type": "mcp",
    "weight": 1,
    "mcp_target": {
      "source": "openapi",
      "url": "http://127.0.0.1:8080",
      "openapi": { "spec_url": "http://127.0.0.1:8080/openapi.json" },
      "auth": {
        "mode": "static",
        "header": "Authorization",
        "value": "Bearer '"$TOKEN"'"
      }
    }
  }')
REG_ID=$(echo "$REG" | jq -r .id)
```

Admin serves its own OpenAPI 3 document at **`GET /docs/openapi.json`** (public,
like Swagger UI), a good compile target: omit `base_url` (the spec declares
`servers: [{"url": "/"}]`, so the base resolves to the serving host). Expect
tools like `get_healthz` and gateway/registry CRUD; operations without
`operationId` get synthetic names. `/docs/*` (Swagger UI) publishes **Swagger
2.0**, which the compiler rejects at the `parse` stage. OpenAPI registries expose
**tools only** (empty prompts/resources). Supported versions, auth, pagination
and complex types: [OpenAPI → MCP tools](https://docs.neuraltrust.ai/trustgate/mcp/openapi).

### 3.3 MCP consumer + API key

An empty/omitted `toolkit` on an **inline** MCP consumer grants **full access**
to tools of the bound registries (`TestMCPServer_ToolsListAndCallWithFullAccess`).

```bash
CON=$(curl -s -X POST "$ADMIN/v1/gateways/$GW_ID/consumers" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "name": "agent-client",
    "type": "mcp",
    "registries": [{"id": "'"$REG_ID"'"}]
  }')
CON_ID=$(echo "$CON" | jq -r .id)
CON_SLUG=$(echo "$CON" | jq -r .slug)

AUTH=$(curl -s -X POST "$ADMIN/v1/gateways/$GW_ID/auths" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"agent-key","type":"api_key"}')
AUTH_ID=$(echo "$AUTH" | jq -r .id)
API_KEY=$(echo "$AUTH" | jq -r .api_key)

curl -s -X POST "$ADMIN/v1/gateways/$GW_ID/consumers/$CON_ID/auths/$AUTH_ID" \
  -H "Authorization: Bearer $TOKEN"
```

Optional toolkit (filter + alias):

```json
"toolkit": [
  { "registry_id": "<REG_ID>", "tool": "echo", "expose_as": "alias-echo" }
]
```

Optional `fail_mode`: `"closed"` fails the whole list/call when any bound
upstream is down; `"open"` skips dead upstreams.

### 3.4 JSON-RPC smoke

```bash
mcp_rpc() {
  local method="$1"
  local params="${2:-null}"
  curl -s -X POST "$MCP/$CON_SLUG/mcp" \
    -H "Host: $MCP_HOST" \
    -H "Content-Type: application/json" \
    -H "X-AG-API-Key: $API_KEY" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$params}"
}

mcp_rpc initialize '{"protocolVersion":"2025-03-26"}'
mcp_rpc ping null
mcp_rpc tools/list null
mcp_rpc tools/call '{"name":"echo","arguments":{"message":"hola"}}'
mcp_rpc prompts/list null      # optional
mcp_rpc resources/list null    # optional
```

Notifications (no `id`) return **202 Accepted**:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$MCP/$CON_SLUG/mcp" \
  -H "Host: $MCP_HOST" \
  -H "Content-Type: application/json" \
  -H "X-AG-API-Key: $API_KEY" \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
```

GET on the MCP path without `Accept: text/event-stream` returns **405**; with it,
GET opens the streamable-HTTP notification stream.

Admin UI equivalent: gateway → **MCP** registries ("Add MCP server" from
catalog, custom MCP URL, or **OpenAPI document**) → consumer type MCP → attach
auth → call the MCP URL.

## 4. Real agent client (Cursor / Claude)

Config keys vary by client; the contract is **URL**
`http://localhost:8082/{consumer_slug}/mcp` (or your public MCP host/path) and
header `X-AG-API-Key: <key>`. If the client cannot set `Host`, use a DNS/ingress
name that already resolves to `{gateway_slug}.{MCP_BASE_DOMAIN}`. Cursor
`mcp.json` shape:

```json
{
  "mcpServers": {
    "trustgate": {
      "url": "http://localhost:8082/agent-client/mcp",
      "headers": { "X-AG-API-Key": "<consumer api key>" }
    }
  }
}
```

Checklist:

1. Client completes `initialize` against TrustGate (not the upstream).
2. `tools/list` shows only toolkit-allowed tools (and aliases). Each tool's
   `title` (and `description`, when present) is prefixed with the bound registry
   name, so hosts that flatten upstreams under one connector (Claude Desktop
   Connectors) still show the source. A single-registry consumer keeps the
   upstream RPC name (or `expose_as`). Federated consumers and per-instance
   installations publish tools and prompts as
   `mcp_<registry-hash>_<name>_<name-hash>`: the registry hash is the first eight
   SHA-256 bytes of the registry ID as 16 lowercase hex characters, the name hash
   uses the same encoding over the original name, and the readable name part is
   capped at 26 characters so the full name stays within 64. The namespace stays
   fixed when another upstream becomes unavailable. Clients must refresh tool and
   prompt lists after upgrading; old federated names are not accepted as aliases
   because they can identify a different upstream.
3. `tools/call` returns upstream content; blocked tools get an RPC error (e.g.
   `-32602` for a toolkit miss).

Limits: remote MCP responses are capped at 8 MiB per JSON body or SSE event;
each catalog listing at 16 MiB, 10,000 entries and 100 pages, and repeated
pagination cursors are rejected. Oversized upstream responses should fail with an
RPC error while a following healthy request still succeeds.

For OAuth-backed consumers use the MCP plane's well-known / `/oauth/*` flow (see
the OAuth shared host test below) instead of a static API key.

## 5. Scenario checklist ↔ functional tests

```bash
cp .env.functional.example .env.functional   # once
make test-functional                         # boots a real binary incl. the MCP plane
```

| Scenario | Manual check | Test |
|---|---|---|
| Reject unauthenticated | Omit `X-AG-API-Key` → 401 | `TestMCPServer_RejectsUnauthenticatedRequests` |
| initialize / ping / notification | §3.4 | `TestMCPServer_InitializePingAndNotification` |
| tools list/call (full access) | Empty toolkit, call a tool | `TestMCPServer_ToolsListAndCallWithFullAccess` |
| OpenAPI → tools | Compile Admin [`docs/openapi.json`](../openapi.json), call `get_healthz` | `TestCompilerCompilesTrustGateAdminOpenAPI`, `TestOpenAPIUpstreamCallsTrustGateAdminHealthz` |
| Toolkit filter + aliases | `expose_as`; alias works, raw name fails | `TestMCPServer_ToolkitFiltersAndAliasesTools` |
| Prompts / resources | `prompts/*`, `resources/*` with toolkit globs | `TestMCPServer_PromptsAndResources` |
| Fail closed / open | Bind a dead upstream URL | `TestMCPServer_FailModeClosedRejectsWhenUpstreamIsDown`, `TestMCPServer_FailModeOpenSkipsDeadUpstream` |
| Cross-consumer credential | Consumer B's key on consumer A's path | `TestMCPServer_CredentialOfAnotherConsumerIsRejected` |
| Unknown / malformed RPC | Bad method / `jsonrpc: "1.0"` | `TestMCPServer_UnknownMethodAndMalformedBody` |
| OAuth shared host | `/{slug}/mcp` + well-known resource metadata | [`mcp_oauth_shared_host_test.go`](../../tests/functional/mcp_oauth_shared_host_test.go) |
| Plugin enforce / observe | TrustGuard (or stub) on tool call chain | [`mcp_plugin_chain_test.go`](../../tests/functional/mcp_plugin_chain_test.go) |
| Per-tool rate limit | Deny on `tools/call` | `TestPluginE2E_PerToolRateLimiter_MCPToolCallDeny` |
| DB-less OAuth vault | Redis vault without Postgres session store | [`dbless_mcp_vault_test.go`](../../tests/functional/dbless_mcp_vault_test.go) |

Living documentation: [`tests/functional/mcp_e2e_test.go`](../../tests/functional/mcp_e2e_test.go).

## 6. Catalog health / hide broken vendors

The curated list is
[`seed/mcp-catalog/enterprise-servers.json`](../../seed/mcp-catalog/enterprise-servers.json),
embedded at build time. Entries with `"hidden": true` are omitted from
`GET /v1/mcp-servers-catalog` (Admin UI and product Registry never show them);
keep the row in git with `hidden_reason` for audit/re-probe. List hidden ones
with `grep -n '"hidden": true'` on the seed file.

Probe every concrete `server_url` (unauthenticated reachability):

```bash
make mcp-catalog-probe ARGS='-out /tmp/mcp-catalog-probe.jsonl'
# After reviewing broken_* lines:
make mcp-catalog-probe ARGS='-out /tmp/mcp-catalog-probe.jsonl -apply'
```

| Status | Meaning | `-apply` |
|---|---|---|
| `ok` | `initialize` reached an MCP server | clears `hidden` if set |
| `auth_required` | HTTP 401 (expected for many OAuth/static servers) | no change |
| `broken_forbidden` | HTTP 403 / other hard client deny (e.g. vendor allowlist) | sets `hidden` |
| `broken_unreachable` | DNS / TLS / timeout / 5xx / 404 | sets `hidden` |
| `broken_protocol` | HTTP 2xx but not MCP | sets `hidden` |
| `broken_unsupported` | `transport: sse` (TrustGate only speaks `streamable-http`) | sets `hidden` |
| `skipped_needs_config` | URL templates / required `url_variables` | no change |

Figma (`com.figma/mcp`) may return **401** (keep; OAuth) or **403** (vendor
allowlist) depending on network; only hide on `broken_forbidden`.

**Setup guide links.** Entries needing operator input carry a `config_guide`
whose optional `docs_url` must keep pointing at the right page; vendors move
docs and redirect to a generic landing page that still answers `200`:

```bash
make mcp-catalog-probe ARGS='-check-docs'
```

It fails on any link that 404s or redirects and reports which entries use it.
`403`/`429` count as bot protection, not a dead link; verify those by hand.

**Tool names.** An entry's `tools` feed the console's tool pickers, and an
application saved with a subset is enforced by name; a name the server does not
expose grants nothing and keeps the real tool out. Names must be what
`tools/list` returns, not vendor-doc titles:

```bash
make mcp-catalog-probe ARGS='-check-tools -out /tmp/mcp-catalog-tools.jsonl'
# After reviewing the drift lines:
make mcp-catalog-probe ARGS='-check-tools -apply-tools'
```

It calls `tools/list` without credentials, so it only verifies servers that
answer anonymously; the rest report `auth_required` and need a manual
authenticated check. It fails when a listed server has a catalog name it does not
expose, or exposes a tool the catalog lacks. `-apply-tools` takes the upstream
list in upstream order, keeps the catalog's description for existing names, and
leaves every other field and entry untouched. Servers that hide part of their
tools until a key is sent (`partialToolsList` in the probe) only fail on missing
tools. CI runs it on every catalog change and nightly
([`.github/workflows/mcp-catalog.yml`](../../.github/workflows/mcp-catalog.yml)).

## 7. TrustGuard on the MCP chain

When a gateway policy runs the TrustGuard plugin on MCP `tools/call`
(pre-request / pre-response), poisoned tool descriptions and argument inspection
are TrustGuard's concern. TrustGate's own plugin-chain behaviour (enforce block,
observe-only, fail-open on guard errors) is covered by `mcp_plugin_chain_test.go`.

## 8. Troubleshooting

| Symptom | Likely cause |
|---|---|
| HTTP 401 | Missing/wrong `X-AG-API-Key`; auth not attached to this consumer; wrong Host/path so path-first auth cannot scope |
| HTTP 403 / 401 with another key | Credential of a different consumer |
| Empty `tools` | No registry bound; toolkit denies all; upstream down with `fail_mode=closed` (RPC `-32603`) |
| Toolkit call error `-32602` | Tool name not in toolkit (use the `expose_as` alias if configured) |
| Resource read error `-32002` | URI outside toolkit resource glob |
| OAuth / session issues | Set a stable `STS_SIGNING_KEY` (required in prod); DB-less deployments need the Redis vault |
| GET → 405 | Expected without `Accept: text/event-stream`; JSON-RPC is POST-only on `/{slug}/mcp` |
| Confusing LLM tool_calls | That traffic hits the **Proxy** plane (`:8081`), not MCP (`:8082`) |
