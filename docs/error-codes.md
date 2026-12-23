# Gateway error codes

When TrustGate answers an LLM proxy request with an error of its own (policy
block, rate limit, routing failure), the response carries a stable,
machine-readable code. HTTP statuses and existing body fields are unchanged.
Every code starts with `trustgate_`, which no provider uses. The set is closed:
a code is never renamed or given another meaning, but new ones may be added, so
treat an unknown code by its HTTP status.

## Where the code is

| Place | Who reads it |
|---|---|
| `X-NeuralTrust-Error-Code` response header | Every client and SDK. **Read this one first.** |
| Top-level `code` member of the JSON body | Raw HTTP clients, the Anthropic SDKs (`e.body["code"]`), and the OpenAI SDKs when the body has no `error` member (`e.code`). Nothing inside an `error` object is changed. |

- Only the gateway's own errors carry the header: an upstream
  `X-NeuralTrust-Error-Code` is removed, so it also tells a gateway error from a
  relayed provider error. A relayed body is passed on as sent, so its `code` can
  be any value, `trustgate_*` included (for example an upstream TrustGate): treat
  the body `code` as a hint.
- The body value equals the header, except when the body already has its own
  top-level `code` (for example from a guardrail service): that is kept.
- When the body has an `error` member the OpenAI SDK reads only that, so use the
  header. A TrustGuard Runaway execution block repeats the code in `error.code`.
  An `error` object is left as before, including an existing `error.code` (such as
  `model_not_allowed`); if `error` is a string, the SDK keeps only the string.

## Codes

### Policy blocks (403)

| Code | Meaning |
|---|---|
| `trustgate_prompt_injection` | A policy detected a prompt injection or jailbreak attempt. |
| `trustgate_pii_detected` | A policy detected personal data. |
| `trustgate_secret_detected` | A policy detected a credential or other secret. |
| `trustgate_toxic_content` | A policy detected hateful, violent, sexual, self-harm or harassing content. |
| `trustgate_denied_topic` | The content is about a topic a policy denies. |
| `trustgate_denied_word` | The content contains a word or phrase a policy denies. |
| `trustgate_malicious_url` | A policy detected a malicious URL. |
| `trustgate_policy_blocked` | A policy blocked the request or response and no more specific code applies. |
| `trustgate_content_uninspectable` | Blocked because a policy could not inspect the content (fail-closed; see the end of the 5xx section). |
| `trustgate_mask_unsupported` | A policy required masking that cannot be applied on this protocol. |
| `trustgate_model_not_allowed` | The requested model is not allowed for this caller or route. |
| `trustgate_tool_not_allowed` | The request uses a tool that a policy does not allow. |
| `trustgate_cost_cap_exceeded` | The requested model's price exceeds a cost cap policy. |
| `trustgate_model_unpriced` | The model has no price, so a budget policy cannot be enforced on it. |
| `trustgate_no_model_access` | The key has no access to any model on this gateway. |
| `trustgate_forbidden` | The caller is not allowed on this route. |

Which guardrail findings map to which code:

| Guardrail | Mapping |
|---|---|
| TrustGuard | The signal in `reason`: Runaway execution's when it blocked with a message for the caller, whatever else blocked, else the primary finding's. `prompt_injection` and `jailbreak` → `trustgate_prompt_injection`, `pii` → `trustgate_pii_detected`, `secret` → `trustgate_secret_detected`, `toxicity` → `trustgate_toxic_content`. Any other signal → `trustgate_policy_blocked`. |
| Amazon Bedrock Guardrails | Topic policy → `trustgate_denied_topic`; word policy → `trustgate_denied_word`; `PROMPT_ATTACK` filter → `trustgate_prompt_injection`; other content filters → `trustgate_toxic_content`; credential entities (`AWS_ACCESS_KEY`, `AWS_SECRET_KEY`, `PASSWORD`, `PIN`) → `trustgate_secret_detected`; other PII entities → `trustgate_pii_detected`; custom regex and contextual grounding → `trustgate_policy_blocked`. |
| Google Model Armor | `pi_and_jailbreak` → `trustgate_prompt_injection`; `sdp` → `trustgate_pii_detected`; `rai` and `csam` → `trustgate_toxic_content`; `malicious_uris` → `trustgate_malicious_url`. |
| Azure Content Safety, OpenAI Moderation | `trustgate_toxic_content`. |
| Alinia | `trustgate_policy_blocked`; the flagged categories are in the body. |

### TrustGuard block messages

A TrustGuard block answers 403 with a flat JSON object: `status`, `message`,
`type`, `direction` (`input` or `output`), `reason` and the ids of the finding.
For most controls `message` names the finding's signal. The Runaway execution
control writes its own text for the caller (which tool was repeated and how many
times), so its block is also an error in the client's dialect, for the request
and for a response that is not streamed. It is never a 429: SDKs retry those.

| Client | Added to the flat body |
|---|---|
| OpenAI (Chat Completions, Responses and every other route in that dialect) | `error`, with the flat members and `code`, because the SDK exposes only that object |
| Anthropic | `error.type` (`permission_error`) and `error.message`; the top-level `type` is `error` instead of `trustguard_blocked` |
| Gemini | `error.code`, `error.message` and `error.status` (`PERMISSION_DENIED`) |
| Cohere | Nothing: its error is the top-level `message` |
| Bedrock (Converse and InvokeModel) | `__type` (`AccessDeniedException`), also in the `X-Amzn-Errortype` header; every gateway error on these routes has both |

To recognise it in every dialect, match `reason: "runaway_execution"`, not `type`.
With OpenAI's SDKs it is in the `error` object.

The other TrustGuard controls keep the flat body: their explanations can name
internal assets, so they stay in the policy event. The other guardrails answer
their own `error` object.

### Rate limits (429)

| Code | Meaning |
|---|---|
| `trustgate_plan_rate_limited` | The tenant's gateway plan limit was reached. |
| `trustgate_guard_rate_limited` | The tenant's TrustGuard plan limit was reached. |
| `trustgate_rate_limited` | A `rate_limiter` policy limit was reached. |
| `trustgate_concurrency_limited` | Too many requests are in flight for this policy. |
| `trustgate_token_limit_reached` | A token or budget limit was reached. |
| `trustgate_tool_rate_limited` | A per-tool rate limit was reached. |

### Request errors (4xx)

| Code | Status | Meaning |
|---|---|---|
| `trustgate_unauthenticated` | 401 | The gateway credential is missing or invalid. |
| `trustgate_invalid_provider_credential` | 401 | The provider credential sent by the caller was rejected. |
| `trustgate_managed_limit` | 402 | The organization reached its monthly limit for NeuralTrust-provided models. |
| `trustgate_plan_limit_reached` | 402 | The organization's free plan reached its monthly limit. |
| `trustgate_insufficient_funds` | 402 | The organization's prepaid balance is exhausted. |
| `trustgate_not_found` | 404 | No route, resource or model matched the request. |
| `trustgate_model_not_supported` | 404 | No registry serves the requested model. |
| `trustgate_method_not_allowed` | 405 | The route does not accept this HTTP method. |
| `trustgate_invalid_request` | 400 | The request is not valid for this route. |
| `trustgate_invalid_request_body` | 400 | The request body could not be read or decoded: it was malformed, compressed wrongly or shorter than declared. |
| `trustgate_invalid_model` | 400 | The model reference is malformed. |
| `trustgate_model_not_chat_capable` | 400 | The model does not support chat. |
| `trustgate_context_length_exceeded` | 400 | The request exceeds the model's context window. |
| `trustgate_tool_name_reserved` | 400 | The request defines a tool whose name the gateway reserves. |
| `trustgate_template_error` | 400 | The request does not fit its prompt template; `type` names the reason. A template the gateway cannot render answers 500 `trustgate_internal_error`. |
| `trustgate_length_required` | 411 | A request size policy requires a Content-Length. |
| `trustgate_request_too_large` | 413 | The request body exceeds the gateway's size limit or a request size policy. |
| `trustgate_request_timeout` | 408 | The client did not send the whole request in time. |
| `trustgate_unsupported_content_encoding` | 415 | The request body uses a Content-Encoding the gateway does not decode. |
| `trustgate_wrong_data_plane` | 421 | The gateway is served by its own data plane; send the request to that data plane's proxy. |
| `trustgate_request_headers_too_large` | 431 | The request headers exceed the gateway's limit. |

The LLM proxy accepts request bodies up to 128 MiB
(`SERVER_PROXY_BODY_LIMIT_MIB`, 8 to 128), counted after a gzip or deflate body
is decoded; the message of the 413 states the limit, and a request
with `Expect: 100-continue` is refused before it sends the body. The admin, MCP
and agent listeners keep 8 MiB.

The first 8 MiB of a proxy request body, raw and decoded, are read before the
request is authenticated, as on every listener, and must arrive within
`SERVER_READ_TIMEOUT` (default 60s). A route that reads the body before
authentication, such as the diagnostics endpoints, still gets at most those
8 MiB, and 413 past them. The rest is read only once the request is
authenticated, against a per-pod memory budget (`SERVER_PROXY_BODY_BUDGET_MIB`,
default 256, at least twice the body limit) held until the response, streamed or
not, is written. While one tenant has more than one body in the budget, they
hold at most half of it together, so one tenant, across all its keys and
gateways, cannot take it all from the others; a tenant's second body waits, or gets the 503 below, until its share
frees up.
A body of known length reserves what it has past its first 8 MiB before it is
read; one sent chunked, and the decoding of a gzip or deflate body, are charged
1 MiB at a time as they grow, and twice their size while put together; a
compressed body is let go, and no longer charged, once decoded. A request
waits up to 5 seconds for room, or none when the bodies holding the budget are
all themselves waiting for more of it, then gets 503
`trustgate_service_unavailable` with a `Retry-After` of 5 to 9 seconds; a
smaller body that fits is not held behind a larger one waiting, and a decoding
waits without holding a decoder slot. Decoding takes one of a fixed number of
slots and is refused at once with 503 and `Retry-After: 1` when none is free,
as before. That part must keep arriving at about 2 Mbit/s: within 10 seconds,
plus one second for every 256 KiB already read, or the answer is 408
`trustgate_request_timeout`. When the gateway refuses the body of an
authenticated request the client is still sending, it reads and discards up to
256 MiB of it, at the same pace, before it closes the connection, so a client
that uploads before it reads still gets the answer; it does so on at most 192
connections at once. Other refusals close the connection after the answer, as
for a body over the limit: a client still sending may see the connection reset
instead of the answer.

The three 402 codes come from tenant plan usage and are returned only when
usage enforcement is on (`USAGE_SYSTEM_ENABLED`, off by default; on data planes
without a database, the snapshot's `usage_enforcement` flag), which needs
NeuralTrust's usage service.

### Gateway and upstream failures (5xx)

| Code | Status | Meaning |
|---|---|---|
| `trustgate_internal_error` | 500 | The gateway failed unexpectedly. |
| `trustgate_guard_failed` | 502 | A blocking response policy failed. |
| `trustgate_backend_error` | 502 | The upstream call failed. |
| `trustgate_provider_credential_error` | 502 | The gateway could not obtain the provider credential. |
| `trustgate_no_backend_available` | 503 | No healthy backend can serve the model. |
| `trustgate_service_unavailable` | 503 | A dependency of the gateway is unavailable, or the gateway is at capacity for large or compressed request bodies; a capacity refusal carries `Retry-After`. |
| `trustgate_rate_limit_unavailable` | 503 | The rate-limit store is unavailable and the limit fails closed. |
| `trustgate_budget_unavailable` | 503 | The token budget store is unavailable and the limit fails closed. |
| `trustgate_secret_unavailable` | 503 | A secret the route needs could not be resolved. |
| `trustgate_upstream_timeout` | 504 | The upstream did not answer in time. |

A third-party guardrail that gives no verdict does not answer 5xx for that
reason (an unexpected error in a blocking `pre_response` stage is the separate
`trustgate_guard_failed`, 502). It depends on why:

- **Provider unreachable, timing out, throttling, or rejecting credentials or
  configuration** (availability failure): the request continues without that
  verdict, recorded as `failed_open`, in every mode.
- **The guardrail cannot inspect the content** (input failure, for example an
  undecodable body or one the provider refuses for size): a blocking mode
  refuses with 403 `trustgate_content_uninspectable`; observe continues and
  records it.
- **A plugin's `failure_mode: closed`** (TrustGuard, Alinia and Google Model
  Armor; default `open`): an availability failure is treated like an input
  failure. Google Model Armor's `timeout_failure_mode` decides a timeout and
  follows `failure_mode` when empty. Amazon Bedrock Guardrails, Azure Content
  Safety and OpenAI Moderation have no such setting and always fail open.

## Reading the code

Read the header first; fall back to the body only if headers are unreadable.

```python
import openai

client = openai.OpenAI(base_url="https://<gateway>/<application>/v1", api_key="<key>")
try:
    client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "..."}])
except openai.APIStatusError as e:
    code = e.response.headers.get("x-neuraltrust-error-code")
    if code is None:
        raise  # a provider error relayed by the gateway
```

- Anthropic SDK (base URL `https://<gateway>/<application>`): same, with
  `anthropic.APIStatusError`; `(e.body or {}).get("code")` is the body fallback.
  LangChain `ChatOpenAI` and `ChatAnthropic` raise subclasses of these.
- TypeScript: `err.headers?.get("x-neuraltrust-error-code")` on `OpenAI.APIError`
  or `Anthropic.APIError`.

## Retries and scope

- The OpenAI and Anthropic SDKs retry 429 and 5xx twice by default and honor
  `Retry-After`; a 403 policy block is never retried. A gateway rate limit sends
  `Retry-After` when the time to reset is known.
- The codes apply to the LLM proxy. The MCP gateway and the agent (A2A) gateway
  answer with JSON-RPC errors and their own codes.
- A policy block on a streamed response is not an error response: the stream
  ends with a content-filter finish reason and, in dialects that have one, a
  blocked event, with no `trustgate_*` code and no header. A refusal before the
  first byte that is not a policy block (uninspectable response, mask that cannot
  be applied, plan limit) is an ordinary error response with a code.
- A request with a non-standard HTTP method (for example `PROPFIND`) is refused
  by the HTTP server with a plain-text 400 and no code.
