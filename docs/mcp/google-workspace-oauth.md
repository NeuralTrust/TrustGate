# Google Workspace MCP OAuth (Gmail, Calendar, …)

How TrustGate connects to Google’s remote MCP servers (Gmail, Calendar, Drive,
and future Workspace MCP products), why the UI asks for a **client ID and secret**,
and how an operator can configure a **shared platform OAuth client** so end users
do not have to paste credentials.

## 1. Mental model

Connecting Gmail, Calendar, or Drive MCP is always **OAuth 2.0**. Someone’s application
must be registered with Google as “the thing asking for access.” That
registration produces a **client ID** and **client secret**.

```mermaid
sequenceDiagram
  participant User
  participant TrustGate
  participant GoogleAuth as Google OAuth
  participant GoogleMCP as Gmail/Calendar/Drive MCP

  User->>TrustGate: Connect Gmail/Calendar/Drive
  TrustGate->>GoogleAuth: Authorize (client_id, redirect_uri, scopes, PKCE)
  User->>GoogleAuth: Sign in + consent
  GoogleAuth->>TrustGate: Redirect with code (/oauth/callback)
  TrustGate->>GoogleAuth: Exchange code (client_id + client_secret)
  TrustGate->>TrustGate: Store tokens in credential vault
  TrustGate->>GoogleMCP: tools/call with Bearer access_token
```

| Role | Who |
|------|-----|
| OAuth **client** (the registered app) | Whoever owns the GCP OAuth client — the customer (BYO) or the gateway operator (shared) |
| OAuth **authorization server** | Google (`accounts.google.com` / `oauth2.googleapis.com`) |
| Resource / MCP server | e.g. `https://gmailmcp.googleapis.com/mcp/v1`, `https://calendarmcp.googleapis.com/mcp/v1`, `https://drivemcp.googleapis.com/mcp/v1` |
| Token broker + vault | TrustGate (`forwarded` MCP auth) |

Catalog entries for these servers use:

- `registration: "manual"`
- `dcr: false`
- `pkce: true`

Google does **not** support Dynamic Client Registration (DCR) for these MCP
endpoints. The host cannot invent a client at connect time (unlike Granola,
Notion-style DCR servers with `registration: "auto"`).

## 2. Who owns the OAuth client

Google issues tokens to a registered OAuth client, so one always has to exist.
In TrustGate it is one of two:

| Setup | Who owns the OAuth client? | User sees |
|-------|----------------------------|-----------|
| No shared-client env (default) | **You** (BYO) | Paste client ID + secret |
| `GOOGLE_WORKSPACE_MCP_CLIENT_ID` + `_SECRET` set (§5) | The **operator** of the gateway (shared) | Sign in + consent only |

OAuth clients are bound to a specific application name, redirect URI allowlist,
and Google Cloud project, so a client registered for another product cannot be reused.

## 3. Catalog entries (source of truth)

Seeded in [`seed/mcp-catalog/enterprise-servers.json`](../../seed/mcp-catalog/enterprise-servers.json):

| Catalog name | Vendor | Server URL |
|--------------|--------|------------|
| `com.google.workspace/gmail` | Gmail | `https://gmailmcp.googleapis.com/mcp/v1` |
| `com.google.workspace/calendar` | Google Calendar | `https://calendarmcp.googleapis.com/mcp/v1` |
| `com.google.workspace/drive` | Google Drive | `https://drivemcp.googleapis.com/mcp/v1` |

Shared OAuth endpoints:

- Authorize: `https://accounts.google.com/o/oauth2/v2/auth`
- Token: `https://oauth2.googleapis.com/token`

### Gmail scopes (catalog)

Google’s configure-MCP page lists `gmail.readonly` and `gmail.compose` (search,
read, drafts). Label tools (`label_thread`, `unlabel_thread`, `label_message`,
`create_label`) require [`gmail.modify`](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/label_thread):

- `openid`
- `email`
- `https://www.googleapis.com/auth/gmail.readonly`
- `https://www.googleapis.com/auth/gmail.compose`
- `https://www.googleapis.com/auth/gmail.modify`

Do **not** request `https://mail.google.com/` (permanent delete). After adding
`gmail.modify`, add it on the GCP consent screen Data Access list and
**Reconnect** Gmail so Google re-issues the grant.

### Calendar scopes (catalog)

Configure-screen docs list mostly readonly scopes; write tools require events
write access. Catalog uses:

- `openid`
- `email`
- `https://www.googleapis.com/auth/calendar.calendarlist.readonly`
- `https://www.googleapis.com/auth/calendar.events` (read + write)
- `https://www.googleapis.com/auth/calendar.events.freebusy`

### Drive scopes (catalog)

Google’s [Drive MCP setup](https://developers.google.com/workspace/drive/api/guides/configure-mcp-server)
lists:

- `openid`
- `email`
- `https://www.googleapis.com/auth/drive.readonly`
- `https://www.googleapis.com/auth/drive.file` (files the app creates or the user
  opens with the app — needed for upload / write tools)

Do **not** request the full `drive` scope unless a tool actually needs it; it is
restricted and slows OAuth verification.

### Calendar tools (preview in catalog)

`list_calendars`, `list_events`, `search_events`, `get_event`, `suggest_time`,
`create_event`, `update_event`, `delete_event`, `respond_to_event`.
Authoritative tool set is discovered at runtime after connect. Official setup:
[Configure the Calendar MCP server](https://developers.google.com/workspace/calendar/api/guides/configure-mcp-server).

### Drive tools (preview in catalog)

Google’s own test prompts use `search_files` and `read_file_content`. Catalog
preview lists those two. Authoritative tool set is discovered at runtime after
connect. Official setup:
[Configure the Drive MCP server](https://developers.google.com/workspace/drive/api/guides/configure-mcp-server).

---

## 4. Current path: BYO Google OAuth client (per customer / env)

Use this today when connecting Gmail, Calendar, or Drive from the Registry UI.

### 4.1 Prerequisites

- A Google Cloud project you control
- Ability to configure the OAuth consent screen and create OAuth clients
- TrustGate gateway reachable at a stable HTTPS (or localhost) base URL whose
  callback you can allowlist

### 4.2 Enable Google APIs

Replace `PROJECT_ID` with your GCP project id.

**Calendar**

```bash
gcloud services enable calendar-json.googleapis.com --project=PROJECT_ID
gcloud services enable calendarmcp.googleapis.com --project=PROJECT_ID
```

**Gmail** (enable the Gmail API and Gmail MCP API for your project — same
pattern as Calendar; see Google Workspace MCP product docs for the exact MCP
service name for Gmail).

**Drive**

```bash
gcloud services enable drive.googleapis.com --project=PROJECT_ID
gcloud services enable drivemcp.googleapis.com --project=PROJECT_ID
```

### 4.3 Configure the OAuth consent screen

In Google Cloud Console → **Google Auth Platform** (or APIs & Services →
OAuth consent screen):

1. App name (e.g. `TrustGate` or your company name).
2. User support email and developer contact.
3. Audience:
   - **Internal** — Google Workspace org only.
   - **External** — any Google account (requires test users until verified).
4. Under **Data Access**, add the scopes listed in §3 for the products you
   enable.
5. If External and unverified: **Audience → Test users** → add every account
   that will connect.

### 4.4 Create the OAuth client

1. **Google Auth Platform → Clients → Create client**.
2. Application type: **Web application**.
3. Name: e.g. `TrustGate MCP`.
4. **Authorized redirect URIs** — MCP **connect** callbacks are per provider:

   ```text
   https://<OAUTH_PUBLIC_HOST>/oauth/callback/<provider>
   ```

   Examples (provider codes match the MCP catalog `code`):

   ```text
   https://gateway-mcp.example.com/oauth/callback/com.google.workspace/calendar
   https://gateway-mcp.example.com/oauth/callback/com.google.workspace/gmail
   https://gateway-mcp.example.com/oauth/callback/com.google.workspace/drive
   ```

   Local / BYO (no `MCP_OAUTH_PUBLIC_BASE_URL`) uses the gateway request host:

   ```text
   http://localhost:8082/oauth/callback/com.google.workspace/calendar
   https://gw-xxxxx.mcp.example.com/oauth/callback/com.google.workspace/gmail
   https://gw-xxxxx.mcp.example.com/oauth/callback/com.google.workspace/drive
   ```

   Path shape is `{base}/oauth/callback/{provider}` from `connectCallbackURL`
   (not the inbound IdP path `/oauth/callback`). Google requires an **exact**
   match (scheme, host, port, full path). With a fixed platform base you
   allowlist one host and one URI per Google MCP product.

5. Create → copy **Client ID** and **Client secret**.

### 4.5 Connect in TrustGate / Registry

1. Open the MCP catalog → Gmail, Google Calendar, or Google Drive.
2. When prompted for manual OAuth, paste:
   - **Client ID**
   - **Client secret** (if the panel asks for it)
3. Complete the browser consent for the Google account that owns the mailbox /
   calendar / Drive files.
4. Tokens are stored in TrustGate’s credential vault; later tool calls use
   `forwarded` auth with that user’s access token. TrustGate requests Google
   **offline** access (`access_type=offline` + `prompt=consent` on
   `accounts.google.com`) so the vault stores a **refresh_token**. Without it,
   the access token dies in ~1 hour and tools force reconnect.

### 4.6 Common failures

| Symptom | Likely cause |
|---------|----------------|
| `redirect_uri_mismatch` | Callback URL not exactly allowlisted on the OAuth client |
| Access blocked / app not verified | External app + user not in Test users |
| Tools fail with insufficient scope | Consent screen missing write scopes (e.g. Calendar `calendar.events`, Gmail `gmail.modify`) |
| Gmail `label_thread` / `create_label` returns Forbidden | Token was issued with `gmail.readonly` + `gmail.compose` only. Catalog now requests `gmail.modify`. Add that scope on the GCP consent screen and Reconnect Gmail |
| API not enabled | Forgot `calendarmcp.googleapis.com` / Calendar API (or Gmail / Drive equivalents) |
| Works once, fails ~1h later / “reconnect” | Grant has no `refresh_token` (pre-offline build, or user must **Reconnect** once after deploy so Google re-issues offline access) |
| Connect page: `invalid_client` / “The provided client secret is invalid” | The client ID and secret on the server's registry are not an active pair in Google Cloud: a rotated or deleted secret, a secret from another OAuth client, or (before trimming) a stray space. The page and `trustgate_access` say an administrator must update it; the log line is `the server's OAuth client was rejected`, with the registry's name. Each gateway has its own registry: update every one that uses this client |
| Google answers 401 to a token it just refreshed | The grant no longer opens the server (its scopes changed, or access was revoked). TrustGate marks the account for a reconnect (`credential_rejected`): the Store and the agent show the server as waiting on the person, and `trustgate_access` with `connect` gives the link |

### 4.7 Rotating the client secret

Google keeps two secrets active on one OAuth client, so a rotation needs no
downtime:

1. In Google Cloud, add a new secret to the client. Copy it then: the list
   only shows it truncated afterwards.
2. Put it where TrustGate reads it:
   - **BYO client:** the server's registry in the console, on every gateway
     that uses this client.
   - **Shared client (§5):** `GOOGLE_WORKSPACE_MCP_CLIENT_SECRET` in the
     gateway’s secret configuration, then restart the MCP plane and the control plane
     (it is read at start and travels in the config snapshot). With the shared
     client set, a registry whose client ID is the shared one uses this secret,
     not the one on the registry.
3. Connect once to check, then disable the old secret in Google Cloud.

---

## 5. Shared platform OAuth client (optional)

Operators can register one Google OAuth client for the whole deployment so end
users never paste a client ID or secret. This is optional operator configuration;
without it, the BYO path in §4 applies.

### 5.1 Operator setup

1. Create the Google OAuth client as in §4.2–§4.4, and allowlist one
   `/oauth/callback/{provider}` URI per Google MCP product on a fixed host.
2. Set the connect callback origin on the MCP plane:

   ```bash
   MCP_OAUTH_PUBLIC_BASE_URL=https://gateway-mcp.example.com
   ```

   Leave it empty for self-hosted / BYO so `redirect_uri` uses the request gateway
   host.

### 5.2 Product behaviour

Catalog `registration: "manual"` still describes Google’s constraint (no DCR).
The platform client works by **injecting the credentials and hiding the fields**, not by DCR.

1. Gateway environment (never in git or `enterprise-servers.json`):

   ```text
   GOOGLE_WORKSPACE_MCP_CLIENT_ID=...
   GOOGLE_WORKSPACE_MCP_CLIENT_SECRET=...
   ```

   Both must be non-empty. The client ID is not secret; keep the
   client secret in your secret store.

2. On create/update of `com.google.workspace/gmail`,
   `com.google.workspace/calendar`, and `com.google.workspace/drive`, TrustGate injects those credentials into
   `forwarded` auth when the request did not send a different `client_id`.
   OAuth start/refresh re-reads the platform secret so rotation does not
   require rewriting stored registries.

3. `GET /v1/mcp-servers-catalog` then reports `requires_config: false` and
   `platform_client: true` for those three entries. A catalog client can
   skip the config panel (same as DCR auto) and not ask for a Client ID / Secret.

4. BYO remains when:
   - the env vars are unset (self-hosted default),
   - the operator pastes their own `client_id` (not overwritten),
   - the shared redirect URI is not registered for that host.

---

## 6. Related code & docs

| Area | Location |
|------|----------|
| MCP catalog seed | [`seed/mcp-catalog/enterprise-servers.json`](../../seed/mcp-catalog/enterprise-servers.json) |
| Connect OAuth callback path | [`pkg/app/oauth/connect.go`](../../pkg/app/oauth/connect.go) → `connectCallbackURL` (`/oauth/callback/{provider}`) |
| Fixed connect callback origin | `MCP_OAUTH_PUBLIC_BASE_URL` → `ServerConfig.MCPOAuthPublicBaseURL` |
| Inbound IdP callback (separate) | [`pkg/app/oauth/proxy_types.go`](../../pkg/app/oauth/proxy_types.go) → `CallbackPath` (`/oauth/callback`) |
| Forwarded MCP credentials | [`pkg/app/mcp/credentials.go`](../../pkg/app/mcp/credentials.go) |
| Shared Google OAuth client | `GOOGLE_WORKSPACE_MCP_CLIENT_ID` / `_SECRET` → `pkg/app/mcpoauth` |
| Registry inject on create/update | [`pkg/app/registry/mcp_catalog_auth.go`](../../pkg/app/registry/mcp_catalog_auth.go) |
| Catalog `requires_config` / `platform_client` overlay | [`pkg/app/catalog/mcp_servers.go`](../../pkg/app/catalog/mcp_servers.go) |
| Registry UI (manual client fields) | TrustGate `mcp-registries-view.tsx` |
| Local MCP plane testing | [`docs/mcp/testing-guide.md`](testing-guide.md) |
| Google Calendar MCP setup | https://developers.google.com/workspace/calendar/api/guides/configure-mcp-server |
| Google Drive MCP setup | https://developers.google.com/workspace/drive/api/guides/configure-mcp-server |

---

## 7. Short FAQ

**Why can’t TrustGate DCR against Google like Granola?**  
Google Workspace remote MCP requires a pre-created Cloud Console OAuth client.
Catalog marks `dcr: false` / `registration: "manual"`.

**How does an operator enable one-click connect?**  
Set `GOOGLE_WORKSPACE_MCP_CLIENT_ID` and `GOOGLE_WORKSPACE_MCP_CLIENT_SECRET`
(§5) and allowlist the connect callback URIs. Leave the env unset for BYO.

**Can the client secret go in `enterprise-servers.json`?**  
No. Secrets belong in platform config / secret manager, not the public catalog.
