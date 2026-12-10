# MCP API key auth and external credential ownership

How inbound authentication to the MCP gateway relates to the credentials
TrustGate uses against external MCP servers, and how a principal connects its
`forwarded` registries through the connect page.

## 1. Mental model

The identity that calls the gateway and the credential used against an external
MCP server are independent concepts:

1. **Inbound authentication** identifies who calls TrustGate.
2. **External credential ownership** decides whether a registry uses a personal
   or a shared upstream account.
3. **Authorization** limits which registries and tools a principal may use,
   regardless of which upstream account is selected.

The same MCP URL can be distributed manually or through MDM to every user of a
consumer. Isolation depends entirely on the inbound credential:

- One API key is one service principal. Everyone holding that key shares the
  external credentials linked to it.
- OAuth2 creates one principal per user through the IdP's stable subject.
  Personal registries then keep one credential per principal.
- A registry whose forwarded `account` is `shared` uses one credential held by
  the instance for every caller, even when inbound authentication is OAuth2.

## 2. How the principal is derived

```text
OAuth2:
  principal = stable subject returned by the IdP

API key:
  principal = name of the auth record bound to the key
```

The OAuth2 access token is not the identity — it expires and rotates. The
binding must use the subject obtained after validating it.

For API keys the long-term identifier should be immutable
(`"api_key:" + auth_id`), but the current implementation deliberately keeps the
auth record name so that credentials already stored in the vault keep resolving.
Changing it requires a vault migration and is out of scope.

## 3. External credential selection

`mcp_target.auth.mode` decides the behavior:

| Mode | Credential used |
|---|---|
| `forwarded` | Looked up in the vault by `(gateway_id, principal_sub, provider)`; with `account: shared`, `principal_sub` is the instance's shared subject (see section 4) |
| `static` | Fixed header and value stored on the registry, for every call |
| `passthrough` | The principal's own inbound credential |
| `exchange` | The principal's identity exchanged for an upstream token |
| `client_credentials` | OAuth2 client-credentials grant against `token_url` with the registry's client id and secret; `token_endpoint_auth_method` is `client_secret_basic` or `client_secret_post` |
| `none` | No credential injected |

So `forwarded` means "per principal", which yields:

```text
Same MCP gateway API key
  -> same principal
  -> same forwarded grant for every provider
  -> one shared upstream account for all holders of the key

OAuth2 IdP
  -> one principal per subject
  -> personal registry: one upstream grant per principal
  -> shared account: one credential held by the instance
```

## 4. Personal versus shared accounts

### Personal

Each principal authorizes its own upstream account. This is the natural case for
mail, calendars, Linear or Notion, where per-user permissions and audit matter.

```text
OAuth2 inbound:   user -> IdP -> subject -> connect -> vault[subject, provider]
API key inbound:  key  -> service principal -> connect -> vault[principal, provider]
```

The second variant does not represent individual people. If several people share
the key, they all use whichever upstream account was connected for that
principal.

### Shared account

A `forwarded` registry can set `auth.account` to `user` (each principal connects
its own account) or `shared` (one account for every caller of that registry
instance). A shared account is stored in the vault under the subject
`instance:<registry_id>` instead of the caller's `principal_sub`, so two
instances of the same server hold two accounts. `static` and `client_credentials`
modes also give every principal the same upstream credential.

### Scopes

A shared upstream account does not imply unlimited access. Upstream OAuth scopes
bound what the provider allows; TrustGate policies, roles and toolkits bound what
each caller can execute. TrustGate can attribute activity to a person only when
inbound authentication is per-user OAuth2 — with a shared API key it can only
attribute activity to the key. The upstream provider always sees the shared
account.

## 5. The connect page and its tickets

A principal connects its `forwarded` providers on a page the gateway serves.
The page is opened with a connect ticket and the provider's OAuth flow ends in
the vault entry for that principal.

```mermaid
flowchart LR
  Ticket["Connect ticket"] --> Page["/{slug}/mcp/connect?ticket=..."]
  Page --> Provider["OAuth against Linear, Notion, ..."]
  Provider --> Vault["vault[gateway, principal, provider]"]
  Client["MCP client uses the MCP URL + credential"] --> Vault
```

An application mints a link for one of its end users with
`POST /:slug/connections/links` and reads the connection state with
`GET /:slug/connections`. Tickets stay redeemable for 15 minutes; the one-time
OAuth state lasts 10 minutes.

### Routes

```text
GET  /+/connect                 -> the connect page for a ticket
GET  /oauth/connect/finish       -> end of the flow
GET  /oauth/connect/*           -> confirmation page for a provider (GET never starts the flow)
POST /oauth/connect/*           -> start the upstream OAuth flow
GET  /oauth/callback/*          -> upstream OAuth callback
POST /oauth/disconnect/*        -> remove the stored credential
POST /oauth/user-headers/:instance
POST /oauth/user-headers-remove/:instance
                                -> save or remove the headers a user supplies
```

`/+/connect` is an internal Fiber pattern, never a URL shown to a user.

### Provider snapshot

A ticket can carry the set of forwarded providers that were authorized when it
was minted. Page rendering, start, callback and disconnect then operate within
that snapshot, so a provider added or renamed after issuance cannot widen an
outstanding ticket's authorization, and a provider removed from the registry
can still be unlinked.

### Rate limiting

A Redis fixed-window limiter bounds attempts, keyed by HMAC-derived buckets so
raw addresses and consumer IDs never reach Redis. Each bucket counts in its own
namespace and the endpoints that use it are:

| Bucket | Keyed by | Used by | Limit |
|---|---|---|---|
| `source` | Client source address | `GET /:slug/connections`, `POST /:slug/connections/links` and the API-key lookup of the who-am-I endpoint | `MCP_CONNECT_RATE_LIMIT_SOURCE` per window |
| `consumer` | Consumer ID | Minting a connect link (`POST /:slug/connections/links`) | `MCP_CONNECT_RATE_LIMIT_CONSUMER` per window |
| `register` | Client source address | OAuth dynamic client registration | `MCP_CONNECT_RATE_LIMIT_SOURCE` per window |
| `personal_key` | Gateway and person | Create, rotate and revoke on the personal key page | 10 per hour, fixed |

| Variable | Default | Meaning |
|---|---|---|
| `MCP_CONNECT_RATE_LIMIT_ENABLED` | `true` | Turns the limiter on; off, no attempt is counted |
| `MCP_CONNECT_RATE_LIMIT_SOURCE` | `10` | Attempts per source per window |
| `MCP_CONNECT_RATE_LIMIT_CONSUMER` | `100` | Attempts per consumer per window |
| `MCP_CONNECT_RATE_LIMIT_WINDOW` | `1m` | Window duration |
| `MCP_CONNECT_TRUSTED_PROXY_CIDRS` | empty | Proxies whose `X-Forwarded-For` is trusted; empty uses `ORIGINAL_REQUEST_IP_MODE` |

When `MCP_CONNECT_TRUSTED_PROXY_CIDRS` is empty, the source is the client IP the
plane resolves everywhere else (`ORIGINAL_REQUEST_IP_MODE` and
`ORIGINAL_REQUEST_TRUSTED_PROXY_CIDRS`, see
[Client IP resolution](../configuration.md#client-ip-resolution)). Behind a GCP
Application Load Balancer, leave it empty and use `ORIGINAL_REQUEST_IP_MODE=gcp`:
the socket peer is one of several managed proxies, so counting by peer splits one
caller across buckets, and the chain ends with the forwarding rule's address,
which every caller shares.

When set, `X-Forwarded-For` is only honored when the peer matches a trusted CIDR, and
parsing is bounded to 2048 bytes and 16 hops so a crafted header cannot burn CPU.
Configuration rejects `0.0.0.0/0` and `::/0`, which would trust anyone. Exceeded
limits answer `429` with a `Retry-After` in whole seconds; limiter backend
failures surface as an opaque `503`.

### Audit

Lifecycle events are emitted with identifiers only, never with the secret:

| Event | Fields |
|---|---|
| `mcp_connect_ticket_created` | `gateway_id`, `consumer_id`, `auth_id` |
| `mcp_provider_linked` | plus `provider_id`, `instance_id` |
| `mcp_provider_unlinked` | plus `provider_id` |

Vault deletion is a single atomic Redis script that checks the stored entry
before deleting it, so concurrent disconnects delete once.

### Other guarantees

The connect pages set `Cache-Control: no-store`.

## 6. The built-in identity provider never covers an API-key consumer

`MCP_DEFAULT_IDP_ISSUER` lets an MCP consumer that carries **no** credential of
its own fall back to the NeuralTrust platform login, so a deployment does not have
to register an identity provider. That fallback is added to the path's auth scope,
and the platform issues a code to any authenticated user without checking team
membership against the gateway.

It therefore applies only while the path has no enabled credential. As soon as
one is attached — an api key, mTLS, or the consumer's own OAuth2 IdP — the
fallback is withheld and that credential is the only way in. Otherwise any
platform login would reach an API-key consumer without its key, and the key
would stop being an access control.

The rule holds in three places, because a client discovers OAuth through more
than the challenge header:

| Surface | Behaviour for a credential-protected consumer |
|---|---|
| Auth chain scope | The built-in provider is absent, so a brokered session is refused |
| `/.well-known/oauth-protected-resource/{path}` | No `authorization_servers` advertised |
| `/oauth/authorize` | `invalid_target`; no login is brokered |

Fixing only the auth chain leaves a client offering an authorization prompt
that ends in a session the gateway rejects, so all three follow the same
condition.

The `invalid_target` refusal travels back on the client's `redirect_uri` as
RFC 6749 §4.1.2.1 prescribes, carrying `state` and a description that names the
`X-AG-API-Key` header. Rendering it on the gateway instead would strand an MCP
client that is parked on its callback: the access is denied either way, but the
client only learns of it through the redirect. The `redirect_uri` is therefore
validated against the client before the resource is resolved — a request whose
redirect cannot be trusted is still refused on the gateway, since following it
would be an open redirect.

## 7. Implementation map

| Concern | File |
|---|---|
| Ticket creation and lifecycle | `pkg/app/oauth/connect.go` |
| Audit events | `pkg/app/oauth/connect_auditor.go` |
| Attempt limiter interface | `pkg/app/oauth/connect_attempt_limiter.go` |
| Rate limiter | `pkg/infra/ratelimit/connect.go` |
| Route registration | `pkg/server/router/mcp_router.go` |
| Atomic vault delete | `pkg/infra/repository/vault/redis_repository.go` |

## 8. Known limitations

### Vault key granularity

The vault is keyed by `(gateway_id, principal_sub, provider)`, and
`Find(ctx, gatewayID, principalSub, provider)` reads it. There is no
`registry_id` column. Registry instances are told apart in two ways:

- A `shared` account uses the subject `instance:<registry_id>` as its
  `principal_sub`, so each instance holds its own account.
- A `user` account uses the caller's `principal_sub`, so two registries for the
  same provider and the same upstream deployment reuse one credential for that
  caller.

### Out of scope

- Telling apart several people behind one API key.
- Migrating `principal_sub` from the auth name to `auth_id`.
- Personal upstream API-key credentials.

## 9. Operational note

If an API key leaks, the holder can act as that principal and use every external
account connected for it. Revoke or replace the key to stop that access.
