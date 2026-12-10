# MCP identity and upstream accounts

Every MCP request is read for itself: the gateway decides who the caller is from the credential the request carries, not from a setting on the consumer. An application holding a machine credential (API key or client certificate) acts as the application, or as an end user when the `X-NeuralTrust-End-User` header names one; a verified person is whoever their token says. That principal decides which upstream account a call uses and whether Access rules apply.

In the admin API an application is a consumer. `GET /v1/gateways/{gateway_id}/auths` lists the consumers each key reaches (`consumers`), and `include_synthetic=true` on the consumer list adds the Store consumer.

## 1. MCP flow matrix

A consumer does not declare who its callers are: each request is read for
itself. There are three answers, and the credential the
caller presented decides which:

| What the request carries | Who the principal is | Upstream accounts | Access rules | Enforced |
|---|---|---|---|---|
| A machine credential (API key or client certificate), no end-user header | the application — `app:<consumer_id>` | on a `shared` instance, the instance's; on a `user` instance, none, and the call is refused with both remedies | no | `resolveMCPConsumer` → `AppPrincipal`, `machineCredential` |
| A machine credential **+** `X-NeuralTrust-End-User` | that person, under this application — `app:<consumer_id>:<end_user>` | per end user; the app mints links and reads states through `/{slug}/connections/links` and `/{slug}/connections` | no (the app is the boundary) | `EndUserPrincipal`; a malformed id is a 400, and a user login may not assert one |
| A verified token (NeuralTrust login, or a company IdP the consumer admits) | the person the token names, with their own `sub` and groups | per person; the consent error and `trustgate_connect_*` hand them a connect page | Access applies where it applies (§4) | `AdmitsPrincipal`, `emptySurfaceInsteadOfError` |

The namespacing is the point of the second row: the end user's name is
*asserted* by the application, not verified, so two applications naming
`user_123` must never reach the same account. A verified person keeps their own
subject, which is what lets their accounts follow them across applications.

Invariants:

- The credential shape follows the identity at attach time and on every
  identity change (`ValidateAuth` / `ValidateAuthConfig`, 409), and the UI only
  offers what the gateway accepts.
- A per-user surface is never computed without a principal: the scoper and the
  surface watcher skip when the subject is empty.
- The end-user swap only happens after the caller proved it is the application
  (API key or certificate); a platform session cannot impersonate an end user.
- **The gateway's own subject namespaces are reserved.** `app:` and `instance:`
  are minted here and nowhere else, so a credential whose subject arrives from
  outside — a token an identity provider signed, a certificate a CA issued —
  may not wear them (`identity.ReservedSubject`, refused in the auth chain).
  Without that, a token saying `app:<another team's consumer>` *is* that
  application at the vault, and `subject_claim` is configurable per credential,
  so the subject can be a claim a person edits about themselves. An api key is
  exempt: its subject is this gateway's own label for the key.
- Per-user credentials are keyed by the principal subject everywhere (vault,
  consent tickets, statuses, stream fingerprint), so the three subjects
  (`app:<id>`, `app:<id>:<user>`, a verified `sub`) never share an account.
- The Store is the platform-users row with the catalog as its server set.
- Client certificates authenticate on both planes: the MCP plane through the
  auth chain, the LLM proxy plane through `MTLSIdentityResolver` (TLS handshake
  or `X-Forwarded-Client-Cert` from a peer in `TRUST_XFCC_FROM`); the binding's
  allowed subjects apply on both.
- The built-in NeuralTrust login only ever rescues the Store, which carries no
  credential by construction (`WantsSignIn`). Revoking the last key of any other
  consumer locks it down rather than opening it to every platform login.
- Naming an end user needs no setting to be turned on: any application holding a
  machine credential may send the header, per call. Handing that pattern out
  well is the client's job, not a per-consumer flag.

## 2. Upstream MCP authentication for a machine consumer

This section answers how an **MCP consumer that acts as the
application itself** — called with an API key, a client certificate, or a
bearer token validated against an IdP — authenticates against upstream MCP
servers that want credentials of their own, and where.

### 2.1 Where: on the server, never on the consumer

The upstream credential belongs to the **registry** (the MCP server entry),
`mcp_target.auth` (`pkg/domain/registry/mcp_target.go`), and is applied per
request by `credentialResolver.Apply` (`pkg/app/mcp/credentials.go`). The
consumer's own credential never travels upstream; it only decides **which
upstream modes are usable** and **whose identity the upstream sees**.

Six modes exist, and what each needs from the caller is what makes it usable or
not for a machine consumer:

| Upstream mode | What the upstream receives | What it needs from the caller |
|---|---|---|
| `none` | nothing | nothing |
| `static` | a header + secret the admin configured | nothing |
| `client_credentials` | a token the gateway mints as an OAuth client | nothing |
| `forwarded` | the access token of an account linked per principal (vault), or the one the instance holds for everyone | a principal **subject**, plus one linking step — nothing, when the account is shared |
| `passthrough` | the caller's own token, audience-checked | the caller's **raw bearer token** |
| `exchange` · impersonation / delegation | a token the gateway mints asserting the caller's subject | a principal **subject** |
| `exchange` · OBO / token_exchange | a token the IdP mints from the caller's token | the caller's **raw bearer token** |

### 2.2 How each consumer credential fares

The machine principal is built by the auth chain
(`pkg/api/middleware/auth_chain.go`): an API key resolves to
`Principal{Subject: auth.Name, Method: api_key}` with **no raw token**; an IdP
JWT resolves to the token's own subject **with** the raw token. On the MCP
plane, a consumer that acts as the application then runs as
`app:<consumer_id>` instead, whenever the credential was an api key or a
certificate (§3) — the rows below say "the application's principal" for
that reason.

| Consumer credential | `none` / `static` / `client_credentials` | `forwarded` | `exchange` impersonation / delegation | `passthrough`, `exchange` OBO / token_exchange |
|---|---|---|---|---|
| **API key** | works | works — one shared account, linked to the application's principal | works (minted from the application's principal) | **impossible**: no token to reuse |
| **Client certificate (mTLS)** | works | works — the same account as its api keys reach | works | **impossible** |
| **IdP JWT (validated)** | works | works — keyed by the token's `sub` | works | works |

So the answer is: **a machine consumer authenticates upstream either with a
credential the server owns (`static`, `client_credentials`), with one shared
account linked once (`forwarded`), or with a gateway-minted assertion
(`exchange` impersonation/delegation). Reusing the caller's token is only
available behind an identity provider.**

### 2.3 The linking step for `forwarded`, without a person in the loop

A machine consumer has no browser, but `forwarded` needs an account. **Whose
account it is is settled on the server's instance, not on the consumer**
(§2.3.1): an instance is either `user` — every caller links their own — or
`shared` — one account an admin connects once, which every caller rides on.

That leaves exactly two linking paths, and neither of them is a page a machine
can reach:

1. **The admin connects the instance** —
   `POST .../registries/{id}/shared-account/connect-link` mints the connect page
   with the subject pinned to `instance:<registry_id>`. This is the answer for
   an application that runs as itself: it has no person to walk a consent page,
   so the account cannot be its own. Its optional `resume_url` is the console
   screen the admin started from; once the account is connected the page sends
   them back there (an absolute https URL, see `oauth.NormalizeResumeURL`).
2. **A person links their own** — the `trustgate_connect_<provider>` tool
   (`pkg/app/mcp/connection_tool.go`) on the consumer's own tool list returns a
   connect URL for the current principal, and `ConsentRequiredError` carries the
   same `connect_url`, so the first failing tool call is self-describing. It
   needs a principal who can complete the page: a verified person, or the end
   user an application names with `X-NeuralTrust-End-User`.

A request that runs as the application itself against a `user` instance
therefore has nothing to link and is refused outright
(`ApplicationNotConnectedError`), naming both remedies: name the end user it
acts for, or have an admin switch the instance to a shared account. There is no
per-consumer accounts API: the question "which account does *this consumer*
hold?" is answered by the instance.

#### 2.3.1 The account an instance holds for everyone

A connect page hangs the account off whoever walks it, which is the right answer
when that is a person linking their own login, and the wrong one when a team
wants one Notion login behind a server and does not want to answer "whose" at
all. So the instance can hold the account instead: `MCPTarget.Auth.Account` is
`user` (the default, and what every instance was before) or `shared`.

Nothing about the OAuth changes — same client, same scopes, same vault — only
whose account it is:

- **The subject.** `registry.CredentialSubject(reg, principalSub)` answers the
  caller's own subject, or `instance:<registry_id>` when the account is shared.
  The instance, not the catalog code: two instances of one server (a Production
  and a Sandbox Notion) are two accounts, which is what having two is for.
- **The refusal.** A caller cannot connect an account they do not own, and a
  connect link handed to them would let any user of the gateway bind the account
  every other user rides on. So the consent funnel answers
  `ApplicationNotConnectedError{Shared: true}` instead of a ticket, and says an
  admin connects it on the instance.
- **The admin's side.** `GET|DELETE .../registries/{id}/shared-account` reads
  and drops it; `POST .../shared-account/connect-link` mints the same connect
  page the runtime hands a user, with the subject pinned to the instance — so
  what the admin authorizes belongs to the server, and an admin who leaves does
  not take it with them.

A `static` header and a `client_credentials` grant are already the same for
every caller by construction, so they carry no account and validation refuses
one.

## 3. The model, implemented

**The upstream account belongs to the application, not to one of its
credentials.** A consumer that acts as the application *runs as* the
application: `consumerdomain.AppSubject(consumerID)` = `app:<consumer_id>`,
namespaced exactly like the end users an application names
(`app:<consumer_id>:<end_user>`).

Where the swap happens, and why there: `resolveMCPConsumer`
(`pkg/api/handler/http/mcp/mcp_handler.go`), right after the consumer's auth
binding has been applied to the real caller. It cannot happen in
`resolveAPIKey`, where the old subject was set, because `consumer_auth` is a
**many-to-many** table: one api key can serve several consumers, so the
credential alone cannot say whose application this is. Only the request path
knows, which is the same reason the app-identified end-user swap already lives
there.

What it is limited to, deliberately: a caller that presented an **api key or a
client certificate** (`machineCredential`). A bearer token keeps its own
subject. On a consumer that admits tokens from an external IdP the token may
well be one person's, and collapsing those onto one subject would hand every
holder the account the first of them linked — sharing is the direction that
cannot be undone. A client-credentials token needs nothing from this anyway:
its subject is the application's client id already.

Everything but the subject carries over (`AppPrincipal`): issuer, scopes,
claims and the raw token, because a `passthrough` or `exchange` upstream
forwards the caller's own token and dropping it would break those modes on a
machine consumer. The credential's own subject is kept as the
`credential_subject` claim, and the trace's principal subject prefers it, so
"which key called" survives while "whose account is this" is the application.

By construction, then:

- Rotating, renaming, adding or removing a credential never touches a linked
  account.
- Two credentials of one application share the account **by design**; a name
  is not an identity.
- Two applications never cross, even holding a key with the same name, since
  the subject carries the consumer id.
- An application's accounts are enumerable by prefix, so deleting the consumer
  can revoke them.
- Whose account a server uses is a property of its instance (§2.3), so nothing
  about a credential is needed to reach it: an application that authenticates
  only with a client certificate has the same account.

What stays unchanged: an upstream whose credential the server owns (`static`,
`client_credentials`) needs none of this, and remains the right default for a
machine consumer. What `forwarded` buys is *one shared service account per
application*.

## 4. Access governs the Store, not a consumer

**No access mode and
no grant narrows a consumer's surface.** A consumer's servers are the ones an
admin bound to it, identical for every caller it admits, whatever its identity.
`scoper.Scope` returns any non-Store consumer untouched
(`pkg/app/store/scoper.go`), and the grant store is not even read on that path,
so an Access outage cannot affect an application.

The reasoning: Access exists for the **self-service catalog**, where a person
picks servers themselves and there is no per-application configuration to read —
mode (All / Selected / None) plus grants are how an admin bounds that choice. A
consumer is the opposite: someone already decided, deliberately, which servers
this application routes to. Layering Access on top puts two places in charge of
one surface, and the failure it produces is silent and confusing — an admin
binds a server to a consumer and the consumer's own users do not see it, because
a grant elsewhere does not name them.

What this means in practice:

- **Governance of a login consumer is admission, not scoping.** Who can enter it
  at all is the question — its credential, and for the built-in NeuralTrust login
  the auth binding. Everyone admitted sees the whole set. If per-person subsets
  of one application are ever wanted, the answer is more consumers (each with its
  own server set), not Access inside one.
- **Policies, not the surface, can still be narrowed inside one consumer** to a
  registry, a tool or a group with `mcp_scope`: see [MCP policy scope](../policies/mcp-scope.md).
- **The Store keeps everything.** Live mode resolution (own policy → most
  permissive group → gateway default), grants by catalog code or instance,
  install approvals, and the re-check at request time rather than only at install
  time.
- **The Portal is unaffected**: it previews the Store, and Access only ever
  grants catalog servers and instances, never consumers.

## 5. `trustgate_list_tools`: the surface a caller cannot otherwise see

> Clients now see `trustgate_search`, `trustgate_call` and `trustgate_access`; see [gateway tools](../mcp/gateway-tools.md). This section describes the behaviour behind the earlier names (`trustgate_list_tools`, `trustgate_store_install`, `trustgate_store_search`), which still answer on `tools/call`.

`tools/list` can only carry the tools of servers that answered discovery. A
server the user has but has not connected contributes nothing to it — the
composer skips it on `ConsentRequiredError`, and on `ApplicationNotConnectedError`
when the caller has no account there and cannot connect one, so the connected
ones still federate (§2.3) and a surface left with none lists empty rather than
failing — and neither does one that is down, or one whose tools the consumer's
toolkit turns away. The result is a list that is silent about exactly the servers
someone needs to act on: an agent asked "can you query Notion?" sees no Notion
tool and answers no, when the truth is "you have Notion, it needs one click".

`trustgate_list_tools` (`pkg/app/mcp/inventory_tool.go`) is the view that is not
silent. It answers server by server, each with a state:

| State | Meaning | What fixes it |
| --- | --- | --- |
| `ready` | the server answered; its tools are callable now | — |
| `needs_connect` | bound, but waiting for this principal's upstream account | the tool named in the entry's `connect_tool` (`trustgate_connect_*` on an application, `trustgate_store_install` with the entry's `code` on the Store), or the connect page |
| `unavailable` | the gateway could not reach it | operational |
| `no_tools` | it answered but offers this consumer nothing | the consumer's toolkit |

Three decisions worth keeping:

- **One discovery pass feeds both views.** `compose` and the inventory read the
  same `serverSurface` list (`pkg/app/mcp/composer.go`), and the inventory runs
  the same `resolveNames` over the reachable bindings, so a name it advertises is
  a name `tools/call` accepts. Two passes would eventually disagree, and a caller
  told a name the gateway does not answer to is worse off than one told nothing.
- **A server that is not serving is described from the catalog.** Its tools come
  from `catalogdomain.MCPServer.Tools` — the unauthenticated snapshot the catalog
  already carries — and are returned with `callable: false`. That is what turns
  "Notion is not connected" into "Notion is not connected, and these are the
  fifteen tools you would get". The names are the server's own; qualification
  happens when it starts serving, which is why they are never marked callable.
- **The upstream's failure text stays in the log.** An `unavailable` entry says
  the gateway could not reach the server, not which host refused the connection.
  The caller cannot act on the latter, and it is not theirs to read.
- **It also names what the user could add.** Asked what they have, someone is
  asking what they can do here, and a server the Store entitles them to install
  answers that as surely as one already bound — it was simply invisible unless
  they thought to search. The `installable` list is the Store tool's own rule
  (`StoreOffer`, `pkg/app/mcp/store_tool.go`) read through the same grants and
  mode its search uses, narrowed twice: to servers that install outright (one
  they would have to *request* is not theirs, and listing it as if it were is
  how a client ends up promising a tool nobody can call), and to servers not
  already on the surface. Under Open access every catalog entry qualifies, so
  the offer is unbounded and the answer names `trustgate_store_search` instead
  of handing back the catalog. The entries sit next to servers the user really
  has, so the text says in words that they are not usable yet — a client that
  blurs the two answers "yes, I can do that" for a server nobody has added.

One more thing it has to do, found the first time someone asked a client "what
do I have in TrustGate?": the client read `tools/list`, found the gateway's own
tools in it — they have to be listed to be callable — and reported them to
the user as tools they have, under a heading of their own. They are not: they
are how the user's surface is managed. MCP has no way to mark a tool as plumbing
rather than capability, so the only lever is prose, and it is used in three
places: every gateway tool's description disowns itself
(`GatewayToolDisclaimer`) and points at this tool for the real answer, this
tool's description says what its answer excludes, and the answer itself ends by
saying it is the whole list. The text body carries it, not only
`structuredContent`, because the text is the part many clients hand the model.

### 5.1 `trustgate_call_tool`: reaching a tool the client never listed

> Clients now see `trustgate_search`, `trustgate_call` and `trustgate_access`; see [gateway tools](../mcp/gateway-tools.md). This section describes the behaviour behind the earlier names (`trustgate_call_tool`, `trustgate_store_install`, `trustgate_store_search`), which still answer on `tools/call`.

A user who installs or connects a server mid-session gains tools, and the
gateway announces them with `notifications/tools/list_changed` on every route a
client may be listening on: the GET stream, a `subscriptions/listen` stream, and
the reply to the client's next POST. Cursor and a directly configured Claude
Code re-list within seconds. Claude's hosted connectors (claude.ai web, Desktop,
mobile, and Claude Code sessions that use claude.ai connectors) do not: they keep
the `tools/list` they fetched when the connector was added and ignore the
notification, `ttlMs: 0` and a moved `serverInfo.version` alike, until the user
disconnects and reconnects the connector. Nothing the gateway sends changes that.

So the gateway offers a way round the stale list that does not depend on the
client re-listing. `trustgate_call_tool` (`pkg/app/mcp/call_tool.go`) takes
`{name, arguments}` and calls that tool. It is listed beside the inventory on
every consumer that gets the gateway's own tools, so it is in the first list a
client ever fetches; `trustgate_list_tools` with `tool` returns the named tool's
whole description and input schema, which the listing leaves out. The install
reply and the server instructions point the model at the pair instead of at the
user.

A stale list also hides that anything is missing, so the model has to be told
to look:

- **The inventory is read at the start of every conversation.** The server
  instructions and the inventory's own description (the one text a client is
  sure to hand the model) ask for one `trustgate_list_tools {"brief": true}`
  before answering. Brief drops every description — the full inventory of a
  user with Linear alone is ~16 KB — and keeps names and whether each can be
  called; `server` and `tool` give the rest on demand. A tool result is never
  cached the way `tools/list` is, so this is the user's surface as it is now.
  It costs one call per conversation on every client, Cursor included.
- **The schema comes with a refusal, not before the first call.** Most calls
  get their arguments right from the tool's name and description, so a
  call-through goes straight out. When the upstream refuses the arguments —
  a `-32602`, or an `isError` result from servers on the newer SDK — the
  answer carries the tool's input schema: in the error message (it stays a
  protocol error, so telemetry still records it) or as one more text block.
  Only the upstream's own answer qualifies: a policy stage that answered or
  refused in the tool's place said nothing about the arguments. Direct calls
  are untouched; their client already has the schema.

- **It is not a way round policy.** The dispatcher unwraps the call and
  continues with the named tool at resolve: toolkit denial, pending consent,
  scope selection, pre-request and pre-response policies, the upstream call and
  the audit all see the real tool and its arguments. Activity records the
  called tool, not the wrapper, and usage counts it as the user's.
- **It does not call the gateway's own tools.** They are always in the client's
  list, and a call-through of the call-through is a loop.
- **It is annotated as a write** (`destructiveHint: true`). It can reach any of
  the user's tools, so a client that asks before a write must ask here too.

It is offered to every consumer the gateway may add its own tools to, and
withheld from a deny-all toolkit — a consumer meant to expose nothing gets no
gateway tools either, the rule the connect tool already followed
(`metaToolsPermitted`). An empty surface is not an exception: the answer carries what the Store lets
the user add, and "nothing yet, and here is what you may add" is the whole of
what someone with nothing bound needs.

## 6. How many instances a server can hold

As many as an operator asks for.

Instances exist so one catalog server can be shelved twice with **different
configuration**: two Snowflake schemas, two Aha! domains, two API keys for two
accounts of the same SaaS.

Whose account an instance uses is such a configuration (§2.3): one instance
where each user connects their own, another on the account the team shares, a
third behind an API key. A catalog server is therefore not limited to one
instance.

A second instance is the operator's to weigh: it means one to pick on every install and uninstall,
every one of its tools renamed with an instance prefix (`resolveNames`'
`perInstance`), and two Access rows to grant. Someone who creates a copy of an
instance for no reason gets exactly that, and can delete it.

`self_service` is unaffected: it answers a different question (can a user
install this with nothing configured by an admin), it is declared per
catalog entry.

## 7. Why the user asked

Access → Approvals was built with a Reason column and nothing to put in it: it
rendered an em dash on every row, because no path ever collected one. An
approver deciding a request could see who asked, for what, and when — never
what for.

The requester's words travel with the request, on the installation row
(`reason`, bounded at 500 characters by `installation.MaxReasonLength`, checked
in `Validate` so no caller can route around it). Two paths collect it, because
there are two ways a request gets filed:

- **The Portal.** Pressing *Request access* opens a form and the request cannot
  be sent without a sentence. That is the only moment it can be asked: by the
  time the request exists the user has moved on, and asking the approver to
  chase them defeats the point of the queue. *Install* — a server the user's
  access already allows — asks nothing, because it asks nobody.
- **`trustgate_store_install`.** A user asking their own client for a server is
  the other way in, so the tool takes a `reason` argument, described as the
  user's own words and told not to invent one. An over-long reason from there is
  cut rather than refused: the caller is a model relaying a sentence, and
  failing the install over its length would serve no one. The Portal's API
  refuses instead, since a person can shorten it.

Two decisions worth keeping:

- **It is kept only on a request an approver must decide.** An install that
  needs no approval carries none even when the caller sends one — there is
  nobody to read it, and storing "why" for something nobody asked about invites
  reading it as something it is not.
- **The reason survives the decision.** `DecidedRequest` carries it too, so the
  History view says what was approved or denied *and* what it was asked for. A
  repeat request overwrites it with the newest words; an install never erases
  what a user wrote (the upsert keeps the stored one when the incoming one is
  empty).

The column is also searchable, since it is the most distinctive text on a row —
an approver looking for "the one about the pipeline review" can type that.
