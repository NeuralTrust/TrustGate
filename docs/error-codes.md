# Gateway error codes

When TrustGate answers an LLM proxy request with an error of its own, such as a
policy block, a rate limit or a routing failure, the response carries a stable,
machine-readable code. A client can tell from the code alone why the request was
refused, without parsing a message. It can also tell a gateway error from a
provider error that the gateway relayed: only the gateway's own errors carry the
`X-NeuralTrust-Error-Code` header.

HTTP status codes are unchanged: a policy block is still a 403, a rate limit a
429, a failed dependency a 5xx. Every field the error body had before is still
there; the code is added beside them.

## Where the code is

The code is in two places:

| Place | Who reads it |
|---|---|
| The `X-NeuralTrust-Error-Code` response header | Every client and every SDK, whatever the body looks like. **Read this one first.** |
| The top-level `code` member of the JSON body | A client reading raw HTTP, the Anthropic SDKs (`e.body["code"]`), and the OpenAI SDKs when the body has no `error` member (`e.code`). Nothing inside an `error` object is changed. |

The body carries the same value as the header, except when the error body
already has a top-level `code` of its own (for example a field a guardrail
service returned): that member is kept as it is, and the header is the code to
read.

A response the provider answered never carries the header, and an
`X-NeuralTrust-Error-Code` header sent by an upstream is removed. The header is
therefore the only proof that this gateway refused the request. A relayed error
body is passed on as the upstream sent it, so its top-level `code` can be any
value, a `trustgate_*` one included (for example when the upstream is itself a
TrustGate). Read the body only when you cannot read headers, and treat its
`code` as a hint.

When the body has an `error` member, an OpenAI SDK reads only that member, so
the top-level `code` is out of its reach and you read the header instead:

- **`error` is an object** (`{"error": {"type": ..., "message": ...}}`). The
  object is left exactly as before, including an `error.code` it already had
  (for example `model_not_allowed` or `rate_limit_exceeded`), so `e.code`
  returns what it always did. Clients that read `error.code` and fall back to
  `error.type` keep working unchanged.
- **`error` is a string** (`{"error": "rate limit exceeded", ...}`). The SDK
  keeps only the string.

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

The examples read the header first and fall back to the body.

### Python, OpenAI SDK

```python
import openai

client = openai.OpenAI(base_url="https://<gateway>/<application>/v1", api_key="<key>")

try:
    client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "..."}])
except openai.APIStatusError as e:
    code = e.response.headers.get("x-neuraltrust-error-code")
    if code is None:
        # A provider error relayed by the gateway: e.code is the provider's.
        raise
    if code == "trustgate_prompt_injection":
        ...
```

### Python, Anthropic SDK

```python
import anthropic

client = anthropic.Anthropic(base_url="https://<gateway>/<application>", api_key="<key>")

try:
    client.messages.create(model="claude-sonnet-4-5", max_tokens=256, messages=[{"role": "user", "content": "..."}])
except anthropic.APIStatusError as e:
    code = e.response.headers.get("x-neuraltrust-error-code")
    # The Anthropic SDK keeps the whole body. The body code is the same value,
    # but a relayed upstream body can carry one too, so use it only when the
    # header cannot be read:
    # code = (e.body or {}).get("code")
```

### Python, LangChain

`ChatOpenAI` and `ChatAnthropic` raise subclasses of the provider SDK's
exceptions (`OpenAIPermissionDeniedError` is an `openai.PermissionDeniedError`),
so the code is read the same way:

```python
import openai
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(base_url="https://<gateway>/<application>/v1", api_key="<key>", model="gpt-4o-mini")

try:
    llm.invoke("...")
except openai.APIStatusError as e:
    code = e.response.headers.get("x-neuraltrust-error-code")
```

### TypeScript, OpenAI SDK

```ts
import OpenAI from "openai";

const client = new OpenAI({ baseURL: "https://<gateway>/<application>/v1", apiKey: "<key>" });

try {
  await client.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: "..." }] });
} catch (err) {
  if (err instanceof OpenAI.APIError) {
    const code = err.headers?.get("x-neuraltrust-error-code");
  }
}
```

### TypeScript, Anthropic SDK

```ts
import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic({ baseURL: "https://<gateway>/<application>", apiKey: "<key>" });

try {
  await client.messages.create({ model: "claude-sonnet-4-5", max_tokens: 256, messages: [{ role: "user", content: "..." }] });
} catch (err) {
  if (err instanceof Anthropic.APIError) {
    const code = err.headers?.get("x-neuraltrust-error-code");
  }
}
```

### TypeScript, LangChain

```ts
import { ChatOpenAI } from "@langchain/openai";

const llm = new ChatOpenAI({ model: "gpt-4o-mini", apiKey: "<key>", configuration: { baseURL: "https://<gateway>/<application>/v1" } });

try {
  await llm.invoke("...");
} catch (err: any) {
  // LangChain passes the provider SDK error on, with its status and headers.
  const code = err?.headers?.get?.("x-neuraltrust-error-code");
}
```

## Retries

The OpenAI and Anthropic SDKs retry 429 and 5xx responses on their own, two
times by default, and wait for `Retry-After` when it is set. A 403 policy block
is never retried. A gateway rate limit sends `Retry-After` when the time to the
reset is known.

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
