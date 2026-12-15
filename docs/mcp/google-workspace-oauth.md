# Google Workspace MCP OAuth (Gmail, Calendar, Drive)

How TrustGate connects to Google's remote MCP servers and how an operator can
configure a **shared platform OAuth client** so users need not paste credentials.

## 1. Model

Connecting is **OAuth 2.0** with an OAuth client (client ID + secret)
registered with Google. Google does **not** support Dynamic Client Registration
for these endpoints, so catalog entries use `registration: "manual"`,
`dcr: false`, `pkce: true`. TrustGate is the token broker and vault
(`forwarded` MCP auth): it sends the user to Google
(`accounts.google.com`), exchanges the code at `oauth2.googleapis.com` on
`/oauth/callback/{provider}`, stores the tokens in the credential vault and
calls the MCP server with the user's Bearer access token.

Who owns the OAuth client (bound to an application name, redirect URI
allowlist and Google Cloud project, so a client from another product cannot be
reused):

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
  `.../gmail.modify` (the label tools `label_thread`, `unlabel_thread`,
  `label_message`, `create_label` need it). Do **not** request
  `https://mail.google.com/` (permanent delete). After adding `gmail.modify`,
  add it to the consent screen's Data Access list and **Reconnect** Gmail.
- **Calendar:** `.../calendar.calendarlist.readonly`, `.../calendar.events`
  (read + write), `.../calendar.events.freebusy`.
- **Drive:** `.../drive.readonly`, `.../drive.file` (files the app creates or the
  user opens with it; needed for write tools). Do not request the full `drive`
  scope unless a tool needs it: it is restricted and slows OAuth verification.

The tool set is discovered at runtime after connect. Google setup guides:
[Calendar](https://developers.google.com/workspace/calendar/api/guides/configure-mcp-server),
[Drive](https://developers.google.com/workspace/drive/api/guides/configure-mcp-server).

## 3. BYO Google OAuth client (default)

**Prerequisites:** a Google Cloud project you control, rights to configure the
consent screen and create OAuth clients, and a stable HTTPS (or localhost)
gateway base URL whose callback you can allowlist.

**Enable APIs** (replace `PROJECT_ID`; Gmail follows the same pattern, see
Google's Workspace MCP docs for its MCP service name):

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

Without `MCP_OAUTH_PUBLIC_BASE_URL` ([testing guide](testing-guide.md#2-prerequisites))
the host is the gateway request host, e.g.
`http://localhost:8082/oauth/callback/com.google.workspace/calendar`. The path
is `{base}/oauth/callback/{provider}`, not the inbound IdP path
`/oauth/callback`. Google requires an **exact** match (scheme, host, port,
path). Copy the **Client ID** and **Client secret**.

**Connect:** MCP catalog → Gmail / Google Calendar / Google Drive; paste the
Client ID and secret; consent with the Google account that owns the data.
TrustGate requests **offline** access (`access_type=offline` + `prompt=consent`)
so the vault stores a **refresh_token**; without it the access token dies in
~1 hour and tools force reconnect.

### Common failures

| Symptom | Likely cause |
|---|---|
| `redirect_uri_mismatch` | Callback URL not exactly allowlisted on the OAuth client |
| Access blocked / app not verified | External app and user not in Test users |
| Tools fail with insufficient scope | Consent screen missing write scopes (Calendar `calendar.events`, Gmail `gmail.modify`) |
| Gmail `label_thread` / `create_label` Forbidden | Token lacks `gmail.modify`; add it on the consent screen and Reconnect Gmail |
| API not enabled | Missing `calendarmcp.googleapis.com` / Calendar API (or Gmail / Drive equivalents) |
| Works once, fails ~1h later / "reconnect" | Grant has no `refresh_token` (pre-offline build); **Reconnect** once so Google re-issues offline access |
| Connect page `invalid_client` / "The provided client secret is invalid" | The registry's client ID and secret are not an active pair in Google Cloud (rotated or deleted secret, secret from another client, stray space). The log line is `the server's OAuth client was rejected` with the registry's name; the page and `trustgate_access` say an administrator must update it. Each gateway has its own registry: update every one that uses this client |
| Google answers 401 to a just-refreshed token | The grant no longer opens the server (scopes changed or access revoked). TrustGate marks the account for reconnect (`credential_rejected`; the Store and the agent show the server as waiting on the person); `trustgate_access` with `connect` gives the link |
| Reconnect asked after the server's client ID changed (`grant_client_changed`) | The grant was issued to the previous client and Google refuses it to the new one (`invalid_client` / `unauthorized_client`). The grant is kept: the person reconnects, or setting the previous client ID back restores it. Each replica logs `the server's OAuth client was rejected` with `cause=grant_client_changed` once per server and client ID; if reconnecting then stops on Google's own error page, check that the new client ID exists in Google Cloud |

### Rotating the client secret

Google keeps two secrets active per client, so rotation needs no downtime:

1. In Google Cloud add a new secret and copy it then (it is truncated afterwards).
2. Put it where TrustGate reads it: **BYO:** the server's registry in the
   console, on every gateway using this client. **Shared (§4):**
   `GOOGLE_WORKSPACE_MCP_CLIENT_SECRET` in the gateway's secret configuration,
   then restart the MCP plane and the control plane (read at start, travels in
   the config snapshot); a registry whose client ID is the shared one uses this
   secret, not the registry's.
3. Connect once to check, then disable the old secret in Google Cloud.

## 4. Shared platform OAuth client (optional)

One Google OAuth client for the whole deployment, so users never paste
credentials. Without it, §3 applies.

1. Create the client as in §3 and allowlist one `/oauth/callback/{provider}` URI
   per Google MCP product on a fixed host.
2. Set `MCP_OAUTH_PUBLIC_BASE_URL=https://gateway-mcp.example.com` on the MCP
   plane (empty for self-hosted/BYO).
3. Set in the gateway environment (both non-empty; never in git or
   `enterprise-servers.json`; keep the secret in your secret store):

   ```text
   GOOGLE_WORKSPACE_MCP_CLIENT_ID=...
   GOOGLE_WORKSPACE_MCP_CLIENT_SECRET=...
   ```

The platform client works by **injecting the credentials and hiding the
fields**, not by DCR.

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

Catalog seed [`seed/mcp-catalog/enterprise-servers.json`](../../seed/mcp-catalog/enterprise-servers.json)
(never put the client secret there); connect callback
[`pkg/app/oauth/connect.go`](../../pkg/app/oauth/connect.go) `connectCallbackURL`
(separate from the inbound IdP `CallbackPath` in
[`proxy_types.go`](../../pkg/app/oauth/proxy_types.go));
`MCP_OAUTH_PUBLIC_BASE_URL` → `ServerConfig.MCPOAuthPublicBaseURL`; forwarded
credentials [`pkg/app/mcp/credentials.go`](../../pkg/app/mcp/credentials.go);
shared client `pkg/app/mcpoauth`; registry inject
[`pkg/app/registry/mcp_catalog_auth.go`](../../pkg/app/registry/mcp_catalog_auth.go);
catalog flags [`pkg/app/catalog/mcp_servers.go`](../../pkg/app/catalog/mcp_servers.go).
Local MCP testing: [testing-guide.md](testing-guide.md).
