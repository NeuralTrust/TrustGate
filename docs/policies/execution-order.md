# Policy execution order

This page describes how the gateway orders the policies of a plugin chain once a
plan has been selected: which plugins run first within a priority, how a rewrite
is handed on to the entries behind it, and how streamed responses are sent to a
guardrail in windows. The plan itself is selected by scope; see
[MCP policy scope](mcp-scope.md).

## Ordering is flat outside MCP

Inside MCP a scoped policy outranks an unscoped one at equal `priority`.
Outside MCP every entry scores 0, so the order stays `priority` → `slug` →
`id`. Adding
`groups: […]` to a policy attached to an LLM consumer must never move it ahead
of its peers, because that would change which plugin writes first.

## Rewriters and readers within a priority

**Rewriters run before readers within a priority.** A parallel batch runs on
isolated copies of the request and writes a rewrite back only when it ends, so a
policy that reads content would otherwise score the original text next to a
masker at the same priority. The planner therefore splits such a run into the
rewriters first and then the plugins that opted in as content readers:
`openai_moderation`, `azure_content_safety`, `alinia` and `semantic_cache` (at
`pre_request`). Readers stay parallel among themselves, and a run with no
rewriter, no reader, or a different priority is planned as before. If an earlier
rewriter blocks, or short-circuits at a request stage (a cache hit), the readers
after it do not run. The cost is latency: the rewriter and the slowest reader
now add up instead of overlapping. `semantic_cache` counts as a rewriter at the
response stages, so nothing is moved after it there.

**Local rewriters run before the rewriters that call a third party.** Among the
rewriters of such a run, the ones that opted in as local (their rewrite never
leaves the gateway: `regex_replace`, `prompt_template`, `prompt_compression`,
`model_allowlist`, `tool_allowlist`, `tool_injection`, `token_rate_limiter`,
`per_tool_rate_limiter`) take the rewriter slots first, and the rewriters that
send the content to a provider (`bedrock_guardrail`, `google_model_armor`,
`trustguard`) follow. So AWS, Google and TrustGuard receive the text with
`regex_replace`'s masks applied, never the raw values the client will not see.
Entries that neither rewrite nor read keep their exact place. A rewriter that
does not declare itself local is treated as remote, so forgetting the opt-in
can only move a plugin later. Two remote rewriters keep their order between
themselves: whichever runs first still sees the text the other one masks. Two
rewriters of one body were already sequential, so this adds no latency.

## Buffered response rewrites

**A buffered response rewrite is handed on.** At `pre_response` a plugin
rewrites the upstream body by returning the new one with a 2xx status. The
chain goes on over the rewritten body: later guards judge what the client
will receive, a later rewrite builds on the earlier one, and the last body
written is the one sent. A block after a rewrite still blocks, and a non-2xx
short-circuit is a denial that still ends the stage, so nothing can overwrite
it. Request stages are unchanged: a short-circuit there (a cache hit) still
ends the stage.

## Streamed responses

**Streamed responses follow the same rule.** A streamed segment does not use
batches: the chain walks the streaming entries one at a time. The walk is now
ordered like a batch (local rewriters, then remote rewriters, then opted-in
readers at the same priority; other entries keep their place, priorities are
never crossed), and a rewrite is handed on. When an enforcing entry masks a
segment, the entries behind it receive the masked text, so `openai_moderation`,
`bedrock_guardrail`, `google_model_armor` or `trustguard` at the same priority
as `regex_replace` never sends the unmasked text to its provider. Consequences:

- The last transform wins, and it already contains the earlier ones, because
  each rewriter transforms the previous rewriter's output.
- An `observe` entry's transform is never applied to the client, so it is not
  handed on: the entries behind it judge the text the client will actually get.
- A block still ends the chain and discards any transform of the same segment.
- If a guardrail fails on an availability failure after an earlier entry masked
  the segment, the failure fails open and the chain goes on with the masked
  text: what is released is the masked text, never the raw text. A failure that
  depends on the content of the block cuts the stream in a mode that blocks, and
  so does a mask that cannot be applied.
- Masks can stack within a block: a wide pattern in a later rewriter may match
  inside the placeholder an earlier one wrote (`[MASKED_*]`). Only placeholders
  change, never raw data. Across blocks they do not: `regex_replace` replaces
  only matches that reach into the block's new text, so a placeholder already
  released, even one matching its own pattern (`[SSN]` under `(?i)ssn`), is
  left alone instead of cutting the stream. The same rule keeps `^` and `\b`
  from matching where a tail window starts once a response passes
  `max_accumulated_bytes`. A match that starts in released text and ends in the
  new block still cuts: its first part is already with the client.
- The rule applies only within consecutive `parallel` entries of the same
  priority. A reader with `parallel: false`, or at another priority, is not
  moved.
- If the composed mask cannot be applied to the held text, the stream is cut, as
  for a single rewriter.

## Streaming windows and ceilings

**Each streaming entry is sent its own window.** One stream has one head gate
and one cadence, taken from the first entry that owns them, usually
`trustguard`. The stream's own `on_error` is `fail_open` when a guardrail takes
part, because no guardrail has a setting for it, and a passive rewriter
(`regex_replace`) does not change that: a guardrail's availability failure is
absorbed per entry and fails open, and one that depends on the content of the
block arrives as a cut verdict. The stream keeps the largest
`max_accumulated_bytes` of its participants, and each entry is handed only the
tail of the text that its own `streaming.max_accumulated_bytes` allows. So a
policy's setting bounds what its provider receives whatever policy owns the
stream, and a provider with a small limit never shrinks what another policy
inspects. A rewrite over that tail is put back behind the text the entry did
not see. The one exception is a block whose new text alone is larger than the
window: that text is about to reach the client, so it is screened in full, in
chunks of the window (at most 8 per block, four in flight, one for
`bedrock_guardrail`) that share an
overlap of 4,096 bytes where the window is 32 KiB or more, and an eighth of the
window below that, so a long secret lies whole in one chunk. A block that would
need more than 8 chunks is a failure of the content: a mode that blocks cuts the
stream (`input_too_large` / `chunk_limit`) and observe releases the block. The
chunks are read through the same rules as a buffered evaluation: a chunk that
blocks wins, a failure that is the content's cuts, a throttle on any piece but the
first is the content's too when the first piece answered without a throttle (the block's own pieces beside or before it may have
caused it; one on the first piece is the provider's load, which makes every throttle of the block fail open, and so
is every throttle on `bedrock_guardrail`, whose pieces are spaced so a throttle is attributed to traffic outside the block). A throttled piece of the first round is sent once more after a short backoff. A mask from any chunk is applied, and an
availability failure releases the block unless a mask or a finding can still be
used. A block is held for at most one piece timeout per round of pieces and never
more than four, whatever the provider does. A piece that was not started or was
cut by that deadline is availability only when some piece's call took more than
half of its timeout (the provider was slow), and otherwise the block's own size
used the time: it is cut in a mode that blocks as `input_too_large` /
`chunk_budget`. `trustguard` is not split: it bounds its own payload and is sent the block
whole, and a block of more than 65,536 bytes is refused before any call with the
failure reason `stream_block_too_large` (`input_too_large` / `chunk_limit`; a cut
in a mode that blocks, recorded in observe). The gateway does not split what the
upstream sends in one server-sent event, so a single upstream event of more than
64 KiB (the provider's own framing) is such a block and cuts a TrustGuard stream
in Enforce. Every other evaluation sends at most the entry's window, which a provider
ceiling caps whatever the setting asks for, so the time of a block does not grow
with the response and a long preamble cannot push the blocks that follow past
the per-block deadline. The
ceilings follow the providers' per-request limits and deadlines, and a larger
`streaming.max_accumulated_bytes` is capped to them:

- `google_model_armor`: 56 KiB (57,344 bytes), and never more. Model Armor
  skips its filters above 65,536 tokens, which the plugin counts as a filter
  that did not run, so a larger payload would release the block uninspected. The
  stream sends an 8 KiB correlation prompt with each block, and 57,344 bytes
  plus that prompt is 65,536. Google does not raise this limit, so a higher
  setting is treated as 56 KiB.
- `bedrock_guardrail`: 8 KiB, and never more. AWS bounds
  each `ApplyGuardrail` input per guardrail policy in text units of up to 1,000
  characters, at a number of units per second that goes as low as 25 (for
  example in eu-west-3, eu-south-1 and sa-east-1). A block of 8 KiB is at most
  9 units, so it leaves room for concurrent blocks and for the retry a
  throttled call gets within the block's deadline; a larger setting is treated
  as 8 KiB. A throttled block that is still throttled after its retries is
  released as an availability failure and does not count toward retiring the
  guardrail for the rest of the stream. A buffered Bedrock request is different:
  its chunks are sent one at a time and spaced under the region's quota, so a
  throttle there is always availability. The pieces of one streamed block larger
  than the window are sent one at a time and spaced by the same per-block spacer,
  so a throttle on a piece is other traffic and availability too; the block is
  held for at most four times the 2 s guard timeout.
- `openai_moderation`: 32 KiB, and never more. OpenAI documents no per-request
  input limit for moderations, so the window is fitted to the 1.5 second block
  deadline.
- `trustguard`: 64 KiB, and never more, fitted to the 2 second deadline that
  covers the token and the evaluate call.
- `alinia`: 10,000 bytes, and never more: one Alinia message holds at most
  10,000 characters and a byte is never fewer than a character. Every block sends
  the answer so far as the evaluated message, with the end of the last user
  message (its last 2,000 UTF-16 units) as context, under a 2 second guard
  timeout.

A buffered request (the whole prompt or response, not a stream block) is split
too, and the text a guardrail screens is bounded by what half of its evaluation budget
admits, which is separate from the timeout of each call (a provider that hangs
fails open after about one call, not after the budget). The budget is 30 seconds
for `azure_content_safety`, `openai_moderation`, `alinia` and `bedrock_guardrail`; Model
Armor's is the timeout of its call (15 seconds by default), which admits 16
chunks, and fewer with a shorter timeout. The first chunk is sent alone, so it is
a round of its own in the estimate. A
text above the ceiling is refused before any call as `input_too_large` /
`chunk_limit` in a mode that blocks. The ceilings, in characters or bytes and
in tokens at about four characters a token:

| Guardrail | Chunks | Text | Tokens |
|---|---|---|---|
| `azure_content_safety` | 57 | about 458,000 UTF-16 units | about 115,000 |
| `openai_moderation` | 25 | about 721,000 bytes | about 180,000 |
| `alinia` | 25 | about 202,000 UTF-16 units | about 50,000 |
| `bedrock_guardrail` | 10 | about 203,000 bytes | about 50,000 |
| `google_model_armor` | 16 | about 856,000 bytes | about 210,000 |
