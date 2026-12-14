# Google Workspace MCP OAuth (Gmail, Calendar, Drive)

How TrustGate connects to Google's remote MCP servers, why the UI asks for a
**client ID and secret**, and how an operator configures a **shared platform
OAuth client** so users need not paste credentials.

## 1. Model

Connecting is always **OAuth 2.0** and needs an OAuth client (client ID +
secret) registered with Google. Google does **not** support Dynamic Client
Registration for these endpoints, so catalog entries use `registration:
"manual"`, `dcr: false`, `pkce: true`.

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

TrustGate is the token broker and vault (`forwarded` MCP auth); Google
(`accounts.google.com` / `oauth2.googleapis.com`) is the authorization server.

Who owns the OAuth client (bound to an application name, redirect URI allowlist
and Google Cloud project, so a client from another product cannot be reused):

| Setup | Owner | User sees |
|---|---|---|
| No shared-client env (default) | **You** (BYO) | Paste client ID + secret |
| `GOOGLE_WORKSPACE_MCP_CLIENT_ID` + `_SECRET` set (§4) | Gateway **operator** (shared) | Sign in + consent only |

## 2. Catalog entries

Seeded in [`seed/mcp-catalog/enterprise-servers.json`](../../seed/mcp-catalog/enterprise-servers.json):

| Catalog name | Server URL |
|---|---|
| `com.google.workspace/gmail` | `https://gmailmcp.googleapis.com/mcp/v1` |
| `com.google.workspace/calendar` | `https://calendarmcp.googleapis.com/mcp/v1` |
| `com.google.workspace/drive` | `https://drivemcp.googleapis.com/mcp/v1` |

Authorize: `https://accounts.google.com/o/oauth2/v2/auth`. Token:
`https://oauth2.googleapis.com/token`.

All three request `openid` and `email`, plus:

- **Gmail:** `https://www.googleapis.com/auth/gmail.readonly`, `.../gmail.compose`,
  `.../gmail.modify` (label tools `label_thread`, `unlabel_thread`,
  `label_message`, `create_label` need
  [`gmail.modify`](https://developers.google.com/workspace/gmail/api/reference/mcp/tools_list/label_thread)).
  Do **not** request `https://mail.google.com/` (permanent delete). After adding
  `gmail.modify`, add it to the GCP consent screen Data Access list and
  **Reconnect** Gmail.
- **Calendar:** `.../calendar.calendarlist.readonly`, `.../calendar.events`
  (read + write), `.../calendar.events.freebusy`.
- **Drive:** `.../drive.readonly`, `.../drive.file` (files the app creates or the
  user opens with it; needed for write tools). Do not request the full `drive`
  scope unless a tool needs it: it is restricted and slows OAuth verification.

The tool set is discovered at runtime after connect. Catalog previews: Calendar
`list_calendars`, `list_events`, `search_events`, `get_event`, `suggest_time`,
`create_event`, `update_event`, `delete_event`, `respond_to_event`; Drive
`search_files`, `read_file_content`. Google setup guides:
[Calendar](https://developers.google.com/workspace/calendar/api/guides/configure-mcp-server),
[Drive](https://developers.google.com/workspace/drive/api/guides/configure-mcp-server).

## 3. BYO Google OAuth client (default)

**Prerequisites:** a Google Cloud project you control; rights to configure the
consent screen and create OAuth clients; a stable HTTPS (or localhost) gateway
base URL whose callback you can allowlist.

**Enable APIs** (replace `PROJECT_ID`; Gmail follows the same pattern, see
Google's Workspace MCP docs for its exact MCP service name):

```bash
gcloud services enable calendar-json.googleapis.com calendarmcp.googleapis.com --project=PROJECT_ID
gcloud services enable drive.googleapis.com drivemcp.googleapis.com --project=PROJECT_ID
```

**Consent screen** (Google Auth Platform): set app name, support email and
developer contact; Audience **Internal** (Workspace org only) or **External**
(any Google account; requires **Audience → Test users** for every connecting
account until verified); under **Data Access** add the §2 scopes for the
products you enable.

**OAuth client:** Google Auth Platform → Clients → Create client → **Web
application**. **Authorized redirect URIs** are per provider (provider codes
match the catalog `code`):

```text
https://<OAUTH_PUBLIC_HOST>/oauth/callback/com.google.workspace/calendar
https://<OAUTH_PUBLIC_HOST>/oauth/callback/com.google.workspace/gmail
https://<OAUTH_PUBLIC_HOST>/oauth/callback/com.google.workspace/drive
```

Without `MCP_OAUTH_PUBLIC_BASE_URL` (local/BYO) the host is the gateway request
host, e.g. `http://localhost:8082/oauth/callback/com.google.workspace/calendar`
or `https://gw-xxxxx.mcp.example.com/oauth/callback/com.google.workspace/gmail`.
The path is `{base}/oauth/callback/{provider}` (`connectCallbackURL`), not the
inbound IdP path `/oauth/callback`. Google requires an **exact** match (scheme,
host, port, path). Copy the **Client ID** and **Client secret**.

**Connect:** MCP catalog → Gmail / Google Calendar / Google Drive; paste the
Client ID and secret when prompted; consent with the Google account that owns
the data. Tokens go to the credential vault and later calls use `forwarded`
auth with that user's access token. TrustGate requests **offline** access
(`access_type=offline` + `prompt=consent`) so the vault stores a
**refresh_token**; without it the access token dies in ~1 hour and tools force
reconnect.

### Common failures

| Symptom | Likely cause |
|---|---|
| `redirect_uri_mismatch` | Callback URL not exactly allowlisted on the OAuth client |
| Access blocked / app not verified | External app and user not in Test users |
| Tools fail with insufficient scope | Consent screen missing write scopes (Calendar `calendar.events`, Gmail `gmail.modify`) |
| Gmail `label_thread` / `create_label` Forbidden | Token issued with only `gmail.readonly` + `gmail.compose`; add `gmail.modify` on the consent screen and Reconnect Gmail |
| API not enabled | Missing `calendarmcp.googleapis.com` / Calendar API (or Gmail / Drive equivalents) |
| Works once, fails ~1h later / "reconnect" | Grant has no `refresh_token` (pre-offline build); **Reconnect** once so Google re-issues offline access |
| Connect page `invalid_client` / "The provided client secret is invalid" | The registry's client ID and secret are not an active pair in Google Cloud (rotated or deleted secret, secret from another client, or a stray space before trimming). The page and `trustgate_access` say an administrator must update it; the log line is `the server's OAuth client was rejected` with the registry's name. Each gateway has its own registry: update every one that uses this client |
| Google answers 401 to a just-refreshed token | The grant no longer opens the server (scopes changed or access revoked). TrustGate marks the account for reconnect (`credential_rejected`): the Store and agent show the server as waiting on the person, and `trustgate_access` with `connect` gives the link |

### Rotating the client secret

Google keeps two secrets active per client, so rotation needs no downtime:

1. In Google Cloud add a new secret and copy it then (the list truncates it
   afterwards).
2. Put it where TrustGate reads it:
   - **BYO:** the server's registry in the console, on every gateway using this client.
   - **Shared (§4):** `GOOGLE_WORKSPACE_MCP_CLIENT_SECRET` in the gateway's
     secret configuration, then restart the MCP plane and the control plane (read
     at start, travels in the config snapshot). A registry whose client ID is the
     shared one uses this secret, not the registry's.
3. Connect once to check, then disable the old secret in Google Cloud.

## 4. Shared platform OAuth client (optional)

One Google OAuth client for the whole deployment, so users never paste
credentials. Without it, §3 applies.

1. Create the client as in §3 and allowlist one `/oauth/callback/{provider}` URI
   per Google MCP product on a fixed host.
2. Set the connect callback origin on the MCP plane
   (`MCP_OAUTH_PUBLIC_BASE_URL=https://gateway-mcp.example.com`; leave empty for
   self-hosted/BYO so `redirect_uri` uses the request gateway host).
3. Set in the gateway environment (never in git or `enterprise-servers.json`;
   both non-empty; the ID is not secret, keep the secret in your secret store):

   ```text
   GOOGLE_WORKSPACE_MCP_CLIENT_ID=...
   GOOGLE_WORKSPACE_MCP_CLIENT_SECRET=...
   ```

Behaviour: catalog `registration: "manual"` still describes Google's constraint;
the platform client works by **injecting the credentials and hiding the fields**,
not by DCR.

- On create/update of the three `com.google.workspace/*` entries, TrustGate injects
  the credentials into `forwarded` auth when the request did not send a different
  `client_id`. OAuth start/refresh re-reads the platform secret, so rotation does
  not require rewriting stored registries.
- `GET /v1/mcp-servers-catalog` reports `requires_config: false` and
  `platform_client: true` for those entries, so a catalog client can skip the
  config panel (like DCR auto).
- BYO remains when the env vars are unset, the operator pastes their own
  `client_id` (not overwritten), or the shared redirect URI is not registered
  for that host.

## 5. Related code

| Area | Location |
|---|---|
| Catalog seed | [`seed/mcp-catalog/enterprise-servers.json`](../../seed/mcp-catalog/enterprise-servers.json) |
| Connect callback path | [`pkg/app/oauth/connect.go`](../../pkg/app/oauth/connect.go) `connectCallbackURL` |
| Fixed callback origin | `MCP_OAUTH_PUBLIC_BASE_URL` → `ServerConfig.MCPOAuthPublicBaseURL` |
| Inbound IdP callback (separate) | [`pkg/app/oauth/proxy_types.go`](../../pkg/app/oauth/proxy_types.go) `CallbackPath` |
| Forwarded MCP credentials | [`pkg/app/mcp/credentials.go`](../../pkg/app/mcp/credentials.go) |
| Shared client | `GOOGLE_WORKSPACE_MCP_CLIENT_ID` / `_SECRET` → `pkg/app/mcpoauth` |
| Registry inject on create/update | [`pkg/app/registry/mcp_catalog_auth.go`](../../pkg/app/registry/mcp_catalog_auth.go) |
| Catalog `requires_config` / `platform_client` | [`pkg/app/catalog/mcp_servers.go`](../../pkg/app/catalog/mcp_servers.go) |
| Registry UI | TrustGate `mcp-registries-view.tsx` |
| Local MCP testing | [`docs/mcp/testing-guide.md`](testing-guide.md) |

The client secret never goes in `enterprise-servers.json`; secrets belong in
platform config or a secret manager.
