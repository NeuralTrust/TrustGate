# A2A agent plane

The agent plane (`./trustgate agent`) puts [A2A](https://a2a-protocol.org)
agents behind a gateway: an application calls an agent with its consumer
credential; the gateway checks the call, runs the consumer's policies, binds
tasks to their caller and forwards the JSON-RPC call with the registry's own
credential. JSON-RPC only, A2A 0.3 and 1.0; each registry is pinned to one
version, never translated. Cloud-hosted agents: [Hosted agents](#hosted-agents);
non-A2A agents: [Translated agents](#translated-agents).

## Running the plane

| Variable | Where | Meaning |
|---|---|---|
| `SERVER_AGENT_PORT` | agent | Listen port, default `8084`. |
| `AGENT_BASE_DOMAIN` | admin, MCP | Agent host suffix, `{gateway_slug}.{AGENT_BASE_DOMAIN}`. Unset: no agents; `hosts.agent` absent, `/whoami` lists no agent URLs. |
| `STS_SIGNING_KEY` | agent (and MCP) | RSA key signing delegation tokens, backing `/.well-known/jwks.json`. No key outside prod: each pod generates its own and `delegation` is refused (`-32092`, `signing_key_unavailable`). In prod an unset key is read from the key shared in Redis. |
| `STS_ISSUER` | agent, admin | `iss` of delegation tokens. Default `trustgate`. |
| `CONFIG_SYNC_DATA_PLANE_ENABLED` | agent | `true`: DB-less from the config snapshot, like `proxy` and `mcp`; `/readyz` is 503 until one is loaded. |

Redis is required (task ownership).

Routes: `GET /health`, `/healthz`, `/readyz`; `GET /.well-known/jwks.json`
(keys verifying delegation tokens); `GET /{consumer}/agents/{agent}/.well-known/agent-card.json`
(the pinned card, rewritten); `POST /{consumer}/agents/{agent}` (JSON-RPC).

`{consumer}` is the consumer slug; `{agent}` the registry id, or its name when
exactly one enabled A2A registry of the consumer has it. Anything else: 404.

`GET /v1/gateways/{id}` publishes `hosts.agent` (e.g. `acme.agents.example.com`)
and `agent_token_issuer` (the issuer agents should expect); both absent when
`AGENT_BASE_DOMAIN` is unset.

## Setup

1. Preview the card (nothing is written):

   ```http
   POST /v1/gateways/{gateway_id}/registries/preview-agent-card
   {"card_url": "https://travel.example.com"}
   ```

   Answers `resolved_card_url`, `card`, `card_digest` (`sha256:…`), `versions` and `default_version`.

2. Register the agent:

   ```http
   POST /v1/gateways/{gateway_id}/registries
   {
     "name": "Travel planner",
     "type": "A2A",
     "a2a_target": {
       "card_url": "https://travel.example.com",
       "auth": {"mode": "exchange", "pattern": "delegation"}
     }
   }
   ```

   | `a2a_target` field | |
   |---|---|
   | `card_url` | Card URL or the agent's base URL. `https`; `http` only with `OUTBOUND_ALLOW_PRIVATE_NETWORKS`. |
   | `protocol_version` | `"0.3"` or `"1.0"`; default `1.0` if the card offers it, else `0.3`. |
   | `url` | `https` endpoint replacing the one the card names. |
   | `headers` | Static headers sent to the agent. `Authorization`, `Cookie`, `Host`, `Content-Length`, `A2A-Version` and `X-AG-*` are refused. |
   | `auth` | See [Identity](#identity). Default `none`. |
   | `allowed_methods` | Forwarded methods of the pinned version. Any other: `-32601`. |

   The response adds read-only `resolved_card_url`, `protocol_version`,
   `endpoint`, `card`, `card_digest`, `card_pinned_at`. Header values and auth
   secrets are encrypted at rest and masked.

3. Create a consumer of type `A2A` and bind the registry (then attach a key):

   ```http
   POST /v1/gateways/{gateway_id}/consumers
   {"name": "Research bot", "type": "A2A", "registries": [{"id": "{registry_id}"}]}
   ```

   An A2A consumer takes only A2A registries, and vice versa.

4. Call the agent:

   ```bash
   curl https://acme.agents.example.com/research-bot/agents/{registry_id} \
     -H "X-AG-API-Key: $KEY" -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"Plan a trip"}]}}}'
   ```

   Clients can start from `…/agents/{registry_id}/.well-known/agent-card.json`;
   `GET /whoami` on the MCP host lists each A2A consumer's agents with card URLs.

## Callers

As on the MCP plane: API key (`X-AG-API-Key` or `Authorization: Bearer ag_…`),
client certificate (mTLS or a trusted `X-Forwarded-Client-Cert`), or a JWT from
an identity provider configured on the gateway (`external_jwt` or
introspection).

A bearer token without the `ag_` prefix is validated as a token even when
`X-AG-API-Key` is also sent. MCP session tokens are not accepted.

With an API key or certificate, `X-NeuralTrust-End-User: <user>` runs the call
as `app:<consumer_id>:<user>`; without it, as `app:<consumer_id>`. A token runs
as its own subject.

Refusals, answered before the body is parsed or the agent is called: 401 no
valid credential; 403 credential not attached to the consumer, or the
consumer's `auth_binding` refuses the caller; 404 unknown consumer or agent, a
non-A2A consumer, or a disabled registry. Codes: [Errors](#errors).

[`scripts/a2a-user-check.sh`](../scripts/a2a-user-check.sh) exercises an agent as an application (card, message, task read-back, 401, refused methods, ownership). Env: `AGENT_URL=https://<gateway>.agents.<domain>/<consumer>/agents/<agent>`, `API_KEY`, `API_KEY_2` (another application's key).

### OpenAI chat completions

An agent can be called as a model at
`POST /{consumer}/agents/{agent}/v1/chat/completions`, with the same
credentials, policies and ownership as JSON-RPC. OpenAI SDK:
`base_url=https://<gateway>.agents.<domain>/<consumer>/agents/<agent>/v1`, any
`api_key`, header `X-AG-API-Key`, any `model`.

- The last user message (text or text parts) goes to the agent as one A2A
  message (`message/send`, or `SendMessage` by the pinned version); earlier messages and `model` are ignored (the agent keeps the
  conversation).
- The answer is a `chat.completion` of the message text, else the task's
  artifacts, else its status message; `usage` when the agent reports tokens.
- The conversation is the agent's contextId, returned in `X-AG-A2A-Context-Id`
  and as `a2a_context_id` on the completion and every chunk; send the header to
  continue it. A context the caller does not own: 404.
- `"stream": true` streams `chat.completion.chunk`s when the agent streams
  (else the whole text as one chunk), then `finish_reason: "stop"` and
  `data: [DONE]`. Working-status notes are not sent.
- Errors are OpenAI errors: policy block 403 (`policy_blocked`), rate limit 429,
  agent or gateway failure 502 (`upstream_error`), user identity required 401.
  In a stream the error is the last event before `[DONE]`.

## Card pinning

For a `card_url` whose path ends in `.json` or `/agentCard/v1.0` the gateway
reads that URL; otherwise it tries `/.well-known/agent-card.json`,
`/.well-known/agent.json`, `/agentCard/v1.0` under it, in order, keeping the
first JSON object. Reads go through the outbound network guard: 10 s total,
1 MiB per response.

The card must have `name` and offer the chosen version:

- 0.3: `url` with a `protocolVersion` starting `0.3` (or none), or an
  `additionalInterfaces` entry with `transport: "JSONRPC"`;
- 1.0: a `supportedInterfaces` entry with `protocolBinding: "JSONRPC"` and a
  `protocolVersion` starting `1.0`.

`card_digest` is `sha256:` over the card without `signatures`, keys sorted.

After pinning, the gateway checks the endpoint answers A2A: `tasks/get` (0.3) or
`GetTask` (1.0) for a nonexistent task, with the registry's credential,
expecting a JSON-RPC response (nothing changes on the agent). A website,
missing path, redirect or refused credential fails create/update with 422 and
says what came back (e.g. `did not answer A2A JSON-RPC: HTTP 405 (text/html)`).
A card whose `url` is a website needs `url` set on the registry. The check runs
only when the credential is the registry's own (`none`, `static`,
`client_credentials`); with an exchange it is skipped.

The plane always serves the pinned card, never the live one, with the gateway's
URL as the only JSON-RPC interface, the gateway API key (`X-AG-API-Key`) as the
only security scheme (no per-skill security), push notifications and the
extended card off, and `signatures` and the other version's interface and
security fields removed. Other fields are kept. The card needs the same
credential as a call.

An update re-pins only when `card_url` or `protocol_version` changes. To take a
new card from the same URL:

```http
POST /v1/gateways/{gateway_id}/registries/{id}/agent-card/refresh
```

Refresh answers `changed`, `pinned_digest`, `fetched_digest`, `changed_fields`, `skills_added`, `skills_removed` and `fetched_card`.

Refresh writes only the [skill scan](#skill-scan). Approve pins the card only
if the live card still has the digest you reviewed:

```http
POST /v1/gateways/{gateway_id}/registries/{id}/agent-card/approve
{"digest": "sha256:…"}
```

| Answer | When |
|---|---|
| 200 | Pinned, or digest already pinned |
| 409 | The live card has another digest |
| 422 | Registry is not A2A, or the new card no longer offers the pinned version |

### Skill scan

Each skill of a card (name, description and examples as one text) is scored by
TrustGuard's indirect prompt injection model on preview, pin, approve and every
refresh. The gateway gets a `scan`-scope token from
`POST {TRUSTGUARD_BASE_URL}/v1/token` with `TRUSTGUARD_CLIENT_ID` and
`TRUSTGUARD_CLIENT_SECRET`, reuses it until shortly before expiry, and calls
`POST {TRUSTGUARD_BASE_URL}/v1/scan/indirect-prompt-injection`. No policy is
involved and nothing is blocked.

Verdicts are `[{"skill_id", "flagged", "score"}]`, shown as `skill_scan` on the
registry's `a2a_target` and on a preview. A refresh rescans the pinned card's
skills, saves the verdicts with it (unless re-pinned meanwhile) and answers
them as `skill_scan`, plus `fetched_skill_scan` if the live card changed.
Absent means not scanned (no TrustGuard credentials, no skills, a
gateway-built card, or no TrustGuard answer); the card is still pinned.

## Identity

`a2a_target.auth.mode`:

| Mode | The agent receives |
|---|---|
| `none` | No credential |
| `static` | `header: value` |
| `client_credentials` | `Authorization: Bearer` with a token from `token_url`, cached until shortly before expiry |
| `exchange` + `pattern: "delegation"` | `Authorization: Bearer` with a JWT signed by the gateway |
| `exchange` + `pattern: "obo"` | An Entra token for the user, on-behalf-of (`scope` required) |
| `exchange` + `pattern: "token_exchange"` | A token from the user's IdP by RFC 8693 |

`passthrough`, `forwarded` and `exchange`/`impersonation` are refused with 422:
the caller's own credential never reaches an agent.

`obo` and `token_exchange` need a caller authenticated by an identity provider;
an API key (with or without `X-NeuralTrust-End-User`) gets `-32093`. A refused
exchange: `-32092` (`identity_exchange_failed`).

### Delegation token

| Claim | Value |
|---|---|
| `iss` | `STS_ISSUER` (`agent_token_issuer` on the gateway) |
| `aud` | `auth.audience`, else the agent endpoint the gateway calls |
| `gateway_id` | The `id` of the gateway that made the call. `iss` is the same for every gateway of a deployment |
| `sub` | The caller: IdP subject, `app:<consumer_id>:<user>`, or `app:<consumer_id>` |
| `act` | `{"sub": "app:<consumer_id>"}` when `sub` is a user; absent for the application |
| `orig_iss` | The IdP issuer, only when an IdP authenticated the caller |
| `scope` | The caller's scopes, when any |
| `iat`, `exp`, `jti` | Lifetime 5 minutes |

Signed RS256; keys at `https://{gateway_slug}.{AGENT_BASE_DOMAIN}/.well-known/jwks.json`. The agent verifies signature, `iss` (`agent_token_issuer`), `aud` (its own endpoint) and `gateway_id` (its own gateway). Require `gateway_id` only once every gateway pod runs a version that sends it.

## What reaches the agent

The pinned endpoint (or `url`) gets the caller's JSON-RPC body unchanged plus
the registry's credential and static headers, `Content-Type`, `Accept`,
`A2A-Version: 1.0` (1.0 registries), `X-AG-Trace-Id` and the caller's
`X-A2A-Extensions` (0.3) or `A2A-Extensions` (1.0). No other caller header is
sent (not `Authorization`, `Cookie` or any `X-AG-*`). The response keeps the
caller's JSON-RPC `id`.

## Methods

| 0.3 | 1.0 | |
|---|---|---|
| `message/send` | `SendMessage` | Forwarded |
| `message/stream` | `SendStreamingMessage` | Forwarded as SSE; `-32004` when the card does not declare `capabilities.streaming` |
| `tasks/get` | `GetTask` | Forwarded |
| `tasks/cancel` | `CancelTask` | Forwarded |
| `tasks/resubscribe` | `SubscribeToTask` | Forwarded as SSE |
| `tasks/pushNotificationConfig/{set,get,list,delete}` | `{Create,Get,Delete}TaskPushNotificationConfig`, `ListTaskPushNotificationConfigs` | Refused, `-32003` |
| `agent/getAuthenticatedExtendedCard` | `GetExtendedAgentCard` | Refused, `-32007` |
| — | `ListTasks` | Refused, `-32004` |

A method of the other version, or unknown: `-32601`. Refused calls never reach the agent.

## Task ownership

A task or context belongs to the consumer and subject that first received it
from the agent (the application, the user it named, or the IdP user). Two keys
of one application share tasks; two users of one application do not.

- Before `tasks/get`, `tasks/cancel`, `tasks/resubscribe` (and 1.0 names) and
  before a message naming a `taskId`, `contextId` or `referenceTaskIds`, the
  gateway checks the owner. Another owner, or none: `-32001` without calling
  the agent. A new conversation sends no `contextId`; the agent assigns it. A
  referenced task is only checked, not re-bound.
- Each task/context id an answer or stream event names is recorded for the
  caller in Redis for 7 days, renewed whenever an answer names it again.
- An answer naming an id another caller owns is not delivered (`-32092`,
  `ownership_conflict`) and none of its ids is recorded.
- Redis unreadable: `-32092` (`ownership_unavailable`), nothing sent.
  Unwritable: the answer is delivered, the failure logged; later calls on that
  task get `-32001`.

## Policies

Only plugins declaring A2A attach to an A2A consumer: `rate_limiter`,
`request_size_limiter`, `trustguard`, `trustguard_v2`. Global policies of other
plugins are left out of A2A plans.

TrustGuard evaluates an A2A call with `protocol: "a2a"`, as an LLM chat: one
`user` message on input and one `assistant` message on output, a text block per
text and data part (data as its JSON), file parts as `attachments`, the
application as `application_id`, the caller's `contextId` as `session_id`. No
`attributes.model` is sent.

A masking verdict (TrustGuard DLP) is applied: TrustGuard masks each block
separately and the gateway writes the masked text/JSON back into the part it
came from (the call before sending, the answer before relaying). A mask the
gateway cannot write blocks the call in a blocking mode (`-32090`,
`mask_unsupported`): a data part whose masked JSON is no longer JSON, a mask in
text the caller already got (streams), or a rewrite that does not line up with
the parts given.

Plugins see a normalised body, the same for both versions:

```json
{"method": "message/send", "agent": "Travel planner",
 "parts": [{"type": "text", "text": "…"},
           {"type": "data", "data": {}},
           {"type": "file", "url": "…", "media_type": "application/pdf", "filename": "a.pdf"}]}
```

`pre_request` sees the message parts. `pre_response` sees the parts of a
Message answer, or of a Task's status message, artifacts and agent messages in
its history, then as more parts an artifact's `name` and `description` (text)
and every non-empty `metadata` object (data). A policy may rewrite a text
part's text and a data part's data but must keep every part, in place.
`request_size_limiter` measures the JSON-RPC body as sent to the agent,
metadata and configuration included.

A part the gateway cannot read fails the call rather than reaching policies
unchecked (a `parts`, `artifacts` or `history` that is not a list, a
non-object item, a non-string text, a part of no known kind): `-32602` in a
request, `-32092` `invalid_upstream_response` in an answer or stream event. A
request's file part must carry `file.bytes` or `file.uri` (0.3), `raw` or `url`
(1.0); a file with neither (such as Vertex's REST `fileWithBytes`) answers
`-32602`.

A `tasks/cancel` (`CancelTask`) answer is relayed with the task's state only
(artifacts, history and status message removed); read them with `tasks/get`,
where `pre_response` runs.

A block answers `-32090` instead of calling the agent or instead of its answer.
In a stream each event with content is checked before relay and masks are
written into it. A blocked event is replaced by a `-32090` event, the stream is
closed and the gateway sends `tasks/cancel` (`CancelTask`) to the agent.

An artifact streamed in chunks (`append: true`) is read chunk by chunk: the
first text part of each chunk carries the end of the text already relayed (up
to its last 1 KiB) as `prior`, and TrustGuard reads both as one block, so a
value split across two chunks within that span is seen whole; content split
further apart is not. A mask in the chunk's own text is written to it; a mask
reaching into the prior cannot be undone, so the event is blocked and the
stream closed.

## Limits

Fixed values; breach answers:

- Request body 8 MiB: 413. `referenceTaskIds` over 32: `-32602`.
- Buffered answer 8 MiB: `-32092` `response_too_large`. One stream event (all
  its `data:` lines) 1 MiB: same, stream closed.
- Buffered call 300 s, agent opens no stream 120 s, agent answers a stream call
  with a JSON body 300 s to read it: `-32092` `upstream_timeout`.
- Silence between stream events 120 s: `-32092` `stream_idle`, stream closed.
- Stream duration 55 min: `-32092` `stream_max_duration`, stream closed;
  continue with `tasks/resubscribe` or `SubscribeToTask`.
- Ownership record 7 days after an answer last named the id: `-32001`.

Keep the load balancer's backend timeout above 55 minutes (bundled manifests use 3600 s).

## Errors

JSON-RPC errors are HTTP 200, except the 401, 403, 404 refusals, 413, and 402
when the usage plan is exhausted (`-32092`, `plan_unavailable`).

The 401/403/404 refusals carry `-32094`, `id` null (request not read) and
`error.data.reason`: `unauthenticated`, `credential_not_allowed`,
`caller_not_allowed`, `no_application`, `invalid_end_user`, or
`gateway_data_unavailable` (500). On `/v1/chat/completions` they are OpenAI
errors instead: `{"error": {"message", "type", "code"}}`, reason as `code`.

A request without an `id` is a notification: `204`, no body, nothing reaches
the agent.

| Code | Meaning | `error.data` |
|---|---|---|
| `-32700` | Body is not JSON | |
| `-32600` | Not a single JSON-RPC 2.0 request with an `id` (null or non-scalar `id`; no `id` is a notification), `Content-Type` is not `application/json`, or the request, its `params`, `message`, `configuration` or a part names a key twice (ignoring case and underscores) | |
| `-32601` | Method not of the pinned version, unknown, or outside `allowed_methods` | `{"reason": "method_not_in_version" \| "method_not_allowed", "version": "<pinned version>"}` |
| `-32602` | Params lack the message or task `id`, `referenceTaskIds` is not a list of up to 32 strings, a part cannot be read, or a file part carries no content | Vertex: `{"reason": "agent_rejected", "upstream_status", "message"}` when the agent refused it |
| `-32001` | Task or context not found or not the caller's | 1.0: `ErrorInfo` with `TASK_NOT_FOUND` |
| `-32003` | Push notifications refused | |
| `-32004` | `ListTasks`, or streaming on an agent without it | |
| `-32007` | Extended card refused | |
| `-32090` | Blocked by a policy | `{"reason": "policy_blocked" \| "mask_unsupported", "plugin": "<slug>"}` |
| `-32091` | Rate limited | `{"retry_after": <seconds>}` |
| `-32092` | The gateway could not complete the call | `{"reason": "<reason>"}`; with `upstream_error` and `invalid_upstream_response`, also `upstream_status`, the HTTP status of the agent's non-JSON-RPC answer |
| `-32093` | The identity mode needs an IdP user | `{"reason": "identity_required"}` |
| `-32094` | Refused before reading the call: no valid credential, a credential or caller the application does not take, no application at the path (HTTP 401, 403, 404) | `{"reason": "<reason>"}` |

`-32092` reasons: `upstream_unreachable`, `upstream_timeout`,
`upstream_error`, `invalid_upstream_response`, `response_too_large`,
`stream_idle`, `stream_max_duration`, `ownership_unavailable`,
`ownership_conflict`, `client_credentials_failed`, `identity_exchange_failed`,
`signing_key_unavailable`, `plan_unavailable`, `cloud_auth_failed` and
`upstream_auth_failed` (hosted agents).

An error the agent itself answers is relayed as it came.

Each call records an `a2a` span (registry, agent, method, version, task/context ids, task state, agent HTTP status, outcome `ok`/`blocked`/`refused`/`not_found`/`upstream_error`/`upstream_timeout`, blocking plugin, reason, identity mode, subject kind `user`/`app`), never the token.

## Agents in the Employee portal

People call the gateway's A2A agents from the Employee portal (the Store) and
from an MCP client connected to it at `/store/mcp`, without an application.

### Access

Access → Agents stores one row per principal:

| Field | Value |
|---|---|
| `principal_type` | `all`, `group` or `user` |
| `principal_id` | empty for `all`; the group key (as Store access policies name groups); the user's subject |
| `mode` | `all`, `selected` or `none` |
| `registry_ids` | the A2A registries picked when `selected`, else empty |

A person may call, in order: nothing when their own `user` row is `none`;
nothing when they have no own row and one of their groups' rows is `none`;
otherwise everything their own row, their groups' rows and the `all` row give,
added up (`all` is every enabled A2A registry of the gateway, later ones
included; `selected` the picked ones that are enabled); nothing when no row
applies (agents are published explicitly). A group key has no subject: its
group's row and the `all` row decide.

`GET /v1/gateways/{gateway_id}/store/agent-access` answers
`{"rows": [{"principal_type", "principal_id", "mode", "registry_ids"}]}`. `PUT`
on the same path takes one row and answers it (200), or 204 when `mode` is
empty, which deletes the row. Unreadable body or a registry id that is not a
UUID: 400; any other invalid row, or a registry that is not an A2A registry of
the gateway: 422. Deleting a registry removes it from every row. The rows ride
the config snapshot (field 19), so DB-less planes apply them; a plane built
before the field offers no agent.

### Tools

Agents are found with
`trustgate_search` (kind `agent`) and called with `trustgate_call`
`{"agent", "message" | "task_id", "context_id"?}`. The earlier names
`trustgate_list_agents` and `trustgate_call_agent` are no longer listed but
still answer on `tools/call` on the Store.

- Search lists the agents the caller may call: id, name, the card's
  description, skills (a skill TrustGuard flagged is left out, the agent
  stays), A2A version and whether it streams. The query filters on name,
  description and skill names, case-insensitive.
- `trustgate_call` with `agent` sends `message` (text only) to the agent, by id
  or exact name when no other agent the caller may call has it, and answers the
  agent's text with `context_id: …` (plus `task_id: … (state: …)` if the task
  is not completed). `task_id` instead of `message` reads that task.
  `structuredContent` is `{text, context_id, task_id?, state?}`. An agent the
  caller may not call and one that does not exist give the same tool error. A
  refusal is a tool error (`isError`): a block reads "Blocked by the gateway's
  policy.", an agent's own error carries its message. Off the Store, `agent`
  answers a `not_available` tool error.

The call goes through the agent plane's forwarder as the portal's agent
consumer (the Store's id, slug and name, type A2A), carrying the gateway's
global policies whose plugin supports A2A, so TrustGuard evaluates it as on the
agent plane. Tasks and contexts belong to the Store and the person's subject: a
`context_id` or `task_id` continues only for the person who started it.
Activity records the call under the agent's name, the message as preview.

The call gives up after three quarters of `SERVER_WRITE_TIMEOUT` (45 s by
default) with "… did not answer in time", naming the task to read later when
the call read one. The answer is not streamed: the MCP plane sends no
notifications during a tools/call.

## Hosted agents

`a2a_target.provider` is `bedrock_agentcore`, `azure_foundry` or
`vertex_agent_engine`. The agent is located by the provider's own ids, never a
URL; the gateway derives the card URL and endpoint and sends cloud credentials
only to that host over HTTPS.

| | `bedrock_agentcore` | `azure_foundry` | `vertex_agent_engine` |
|---|---|---|---|
| Locator | `runtime_arn`, `qualifier` (default `DEFAULT`) | `project_endpoint` (`*.services.ai.azure.com`), `agent_name` | `project`, `location`, `reasoning_engine_id` |
| `auth.mode` | `cloud` (`cloud_auth.aws`: keys, `use_role` + `role` + `external_id`, or the pod's identity), `client_credentials`, `exchange` `obo`/`token_exchange` | `cloud` (`cloud_auth.azure`: service principal or managed identity), `exchange` `obo` | `cloud` (`cloud_auth.gcp`: `service_account_json`, `impersonate_service_account`, or ADC) |
| Gateway sends | SigV4 (`bedrock-agentcore`) or a Bearer token | Entra token, scope `https://ai.azure.com/.default`, and `A2A-Version` on every call | Google token, scope `cloud-platform` |
| Versions | From the card | 1.0 (default) and 0.3 | 0.3 |
| Streaming | As the card says | No | No |

- The card is read with the registry's credential. With `obo` or
  `token_exchange` there is no user at registration, so `card_auth`
  (`client_credentials` on AgentCore, `cloud` on Foundry) names the application
  credential that reads it.
- On the shared data plane (`INSTANCE_DEPLOYMENT_TYPE=saas`), cloud credentials
  must be explicit: AWS static keys or an assumed role with `external_id`, an
  Azure service principal, or a GCP `service_account_json`. The pod's identity,
  managed identity, impersonation and ADC answer 422. Gateways on their own
  data plane are exempt.
- AgentCore: the gateway generates `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`
  per context and keeps it with the context's owner. JSON-RPC errors are read
  from non-2xx answers; `-32054` "Session operation in progress" is retried
  twice (100 ms, 400 ms) on buffered calls; 401 is `-32093`, a bare 403 is
  `-32092` `upstream_auth_failed`.
- Vertex speaks HTTP+JSON; callers still use JSON-RPC 0.3 and the gateway calls
  `/v1/message:send`, `/v1/tasks/{id}` and `/v1/tasks/{id}:cancel`. Not yet
  verified against a deployed Agent Engine. A call Vertex refuses as invalid
  (400, 422) answers `-32602` with `agent_rejected` data (see
  [Errors](#errors)).
- A credential the gateway cannot obtain: `-32092` `cloud_auth_failed`.

## Translated agents

`a2a_target.provider` is `agentcore_harness` or `databricks_agent`. These do
not speak A2A: the gateway turns each `message/send` into a call to the
provider's API and the answer into an A2A 0.3 message; `message/stream`
answers as a task (working, the text as one artifact appended chunk by chunk,
completed). They publish no card, so the gateway builds one (agent name, a
single `chat` skill, A2A 0.3, streaming) and pins it.

| | `agentcore_harness` | `databricks_agent` |
|---|---|---|
| Locator | `harness_arn` (`arn:aws:bedrock-agentcore:{region}:{account}:harness/{name}-{id}`), `qualifier` (default `DEFAULT`) | `workspace_url`, and `serving_endpoint` (Model Serving) or `app_url` (`*.databricksapps.com`) |
| `auth.mode` | `cloud` (`cloud_auth.aws`, as an AgentCore runtime) | `client_credentials` (service principal; `token_url` defaults to `{workspace_url}/oidc/v1/token`, `scopes` to `all-apis`), or `static` (`Authorization: Bearer` a personal access token) |
| Gateway calls | `POST /harnesses/invoke` (InvokeHarness), SigV4 `bedrock-agentcore` | `POST {workspace_url}/serving-endpoints/{serving_endpoint}/invocations`, or `POST {app_url}/responses` |
| Sends | `messages: [{role: user, content: [{text}]}]` | `input: [{role: user, content}]`, `context.conversation_id` |
| Reads | Text deltas of the event stream's assistant messages | `output_text` of the `message` output items |

- `message/send` and `message/stream` are forwarded. Tasks a stream names live
  only for that stream, so `tasks/get`, `tasks/cancel` and `tasks/resubscribe`
  answer `-32004`. A harness always streams; Databricks gets `stream: true` and
  its `response.output_text.delta` events are relayed as they come (a message
  item without deltas is sent when done).
- Databricks: `custom_inputs` and `databricks_options` (JSON objects) in the
  message's `metadata`, else `params.metadata`, go to the agent as they are.
- Tokens the agent reports (a harness's `metadata` event, the Responses
  `usage`) are shown in Activity as an LLM call's.
- The message's text parts, and data parts as JSON, are sent as one text. A
  file part answers `-32005`.
- The conversation is the call's `contextId`, or a new one the reply carries,
  bound to its owner like any context. On a harness it is the runtime session
  (`X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`); a Databricks agent gets it
  as `context.conversation_id` and keeps history only if it stores it there.
- An error the agent answers (a harness `runtimeClientError`, a Databricks
  400) is `-32603` with the agent's message; a refused credential is `-32092`
  `upstream_auth_failed`.
