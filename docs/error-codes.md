# Gateway error codes

When TrustGate answers an LLM proxy request with an error of its own (policy
block, rate limit, routing failure), the response carries a stable,
machine-readable code. Only the gateway's own errors carry the
`X-NeuralTrust-Error-Code` header, so it also tells a gateway error from a
relayed provider error. HTTP statuses are unchanged (policy block 403, rate
limit 429, failed dependency 5xx) and the existing body fields are kept.

## Where the code is

| Place | Who reads it |
|---|---|
| `X-NeuralTrust-Error-Code` response header | Every client and SDK. **Read this one first.** |
| Top-level `code` member of the JSON body | Raw HTTP clients, the Anthropic SDKs (`e.body["code"]`), and the OpenAI SDKs when the body has no `error` member (`e.code`). Nothing inside an `error` object is changed. |

- The body value equals the header, except when the body already has its own
  top-level `code` (for example from a guardrail service): that is kept and the
  header is the code to read.
- A response the provider answered never carries the header, and an upstream
  `X-NeuralTrust-Error-Code` is removed, so the header is the only proof this
  gateway refused the request. A relayed body is passed on as sent, so its `code`
  can be any value, `trustgate_*` included (for example an upstream TrustGate):
  treat the body `code` as a hint.
- When the body has an `error` member the OpenAI SDK reads only that, so use the
  header. If `error` is an object, it is left as before, including an existing
  `error.code` (such as `model_not_allowed` or `rate_limit_exceeded`). If `error`
  is a string, the SDK keeps only the string.

Every code starts with `trustgate_`, which no provider uses.

## Codes

The set is closed: a code is never renamed or given another meaning. New codes
may be added, so treat a code you don't know by its HTTP status.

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
| TrustGuard | The primary finding's signal (the one in `reason`): `prompt_injection` and `jailbreak` → `trustgate_prompt_injection`, `pii` → `trustgate_pii_detected`, `secret` → `trustgate_secret_detected`, `toxicity` → `trustgate_toxic_content`. Any other signal → `trustgate_policy_blocked`. |
| Amazon Bedrock Guardrails | Topic policy → `trustgate_denied_topic`; word policy → `trustgate_denied_word`; `PROMPT_ATTACK` filter → `trustgate_prompt_injection`; other content filters → `trustgate_toxic_content`; credential entities (`AWS_ACCESS_KEY`, `AWS_SECRET_KEY`, `PASSWORD`, `PIN`) → `trustgate_secret_detected`; other PII entities → `trustgate_pii_detected`; custom regex and contextual grounding → `trustgate_policy_blocked`. |
| Google Model Armor | `pi_and_jailbreak` → `trustgate_prompt_injection`; `sdp` → `trustgate_pii_detected`; `rai` and `csam` → `trustgate_toxic_content`; `malicious_uris` → `trustgate_malicious_url`. |
| Azure Content Safety, OpenAI Moderation | `trustgate_toxic_content`. |
| Alinia | `trustgate_policy_blocked`; the flagged categories are in the body. |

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
| `trustgate_invalid_request_body` | 400 | The request body could not be decoded. |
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

The three 402 codes come from the tenant's plan usage. They are returned only
when usage enforcement is on (`USAGE_SYSTEM_ENABLED`, off by default; on data
planes without a database, the snapshot's `usage_enforcement` flag), which
needs NeuralTrust's usage service; a gateway without it does not return them.

### Gateway and upstream failures (5xx)

| Code | Status | Meaning |
|---|---|---|
| `trustgate_internal_error` | 500 | The gateway failed unexpectedly. |
| `trustgate_guard_failed` | 502 | A blocking response policy failed. |
| `trustgate_backend_error` | 502 | The upstream call failed. |
| `trustgate_provider_credential_error` | 502 | The gateway could not obtain the provider credential. |
| `trustgate_no_backend_available` | 503 | No healthy backend can serve the model. |
| `trustgate_service_unavailable` | 503 | A dependency of the gateway is unavailable. |
| `trustgate_rate_limit_unavailable` | 503 | The rate-limit store is unavailable and the limit fails closed. |
| `trustgate_budget_unavailable` | 503 | The token budget store is unavailable and the limit fails closed. |
| `trustgate_secret_unavailable` | 503 | A secret the route needs could not be resolved. |
| `trustgate_upstream_timeout` | 504 | The upstream did not answer in time. |

A third-party guardrail that gives no verdict does not answer with a 5xx for
that reason. (An unexpected error in a blocking `pre_response` stage is a
different case: `trustgate_guard_failed`, 502.) What happens depends on why:

- **The provider is unreachable, times out, throttles, or rejects the
  credentials or configuration** (an availability failure). The request
  continues without that guardrail's verdict and the failure is recorded as
  `failed_open`, in every mode.
- **The guardrail cannot inspect the content itself** (an input failure, for
  example a body it cannot decode or one the provider refuses for its size). In
  a mode that blocks, the request is refused with a **403**
  `trustgate_content_uninspectable`. In observe it continues and the failure is
  only recorded.
- **A plugin's own `failure_mode: closed`.** TrustGuard, Alinia and Google
  Model Armor take a `failure_mode` setting (`open` by default). With `closed`,
  an availability failure is treated like an input failure: the same 403 in a
  mode that blocks, recorded only in observe. Google Model Armor also takes
  `timeout_failure_mode`, which decides a timeout and follows `failure_mode`
  when empty. The other guardrails (Amazon Bedrock Guardrails, Azure Content
  Safety, OpenAI Moderation) have no such setting, so an availability failure
  always fails open.

## Reading the code

Read the header first, fall back to the body only if headers are unreadable.

```python
import openai

client = openai.OpenAI(base_url="https://<gateway>/<application>/v1", api_key="<key>")
try:
    client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "..."}])
except openai.APIStatusError as e:
    code = e.response.headers.get("x-neuraltrust-error-code")
    if code is None:
        raise  # a provider error relayed by the gateway
    if code == "trustgate_prompt_injection":
        ...
```

- Anthropic SDK (base URL `https://<gateway>/<application>`): same, with
  `anthropic.APIStatusError` and `e.response.headers`; `(e.body or {}).get("code")`
  is the body fallback.
- LangChain `ChatOpenAI` and `ChatAnthropic` raise subclasses of the provider
  SDK's exceptions, so the code is read the same way.
- TypeScript: `err.headers?.get("x-neuraltrust-error-code")` on `OpenAI.APIError`
  or `Anthropic.APIError`; LangChain passes the SDK error on with its headers.

## Retries

The OpenAI and Anthropic SDKs retry 429 and 5xx twice by default and honor
`Retry-After`; a 403 policy block is never retried. A gateway rate limit sends
`Retry-After` when the time to reset is known.

## Scope

- The codes apply to the LLM proxy. The MCP gateway and the agent (A2A) gateway
  answer errors as JSON-RPC errors with their own codes.
- A policy block on a streamed response, at the first block or later, is not an
  error response: the stream ends with a content-filter finish reason and, in
  the dialects that have one, a blocked event. It carries no `trustgate_*` code
  and no header. A refusal before the first byte that is not a policy block (a
  response that could not be inspected, a mask that cannot be applied, a plan
  limit) is an ordinary error response and does have a code.
- A request whose HTTP method is not a standard one (for example `PROPFIND`) is
  refused by the HTTP server itself with a plain-text 400 and no code.
