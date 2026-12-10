# Smart routing

Smart routing has one policy. Its default keeps the conversation's committed
model while warm (`K=0`). The optional escape hatch permits one one-rung upgrade
on a harder distinct new user turn (`K=1`). Both settings use the same frozen
scorer; new two/three-model ladders use fixed cuts. The `smart_routing.sr1` object remains for API
compatibility:

```json
{
  "enabled": true,
  "algorithm": "smart-routing",
  "members": [
    {"registry_id": "<budget registry UUID>", "model": "<budget model>"},
    {"registry_id": "<balanced registry UUID>", "model": "<balanced model>"},
    {"registry_id": "<strong registry UUID>", "model": "<strong model>"}
  ],
  "smart_routing": {
    "sr1": {"cache_ttl_seconds": 300, "escape_hatch_enabled": false},
    "tiers": [
      {"min_score": 0, "registry_id": "<budget registry UUID>", "model": "<budget model>"},
      {"min_score": 0.187, "registry_id": "<balanced registry UUID>", "model": "<balanced model>"},
      {"min_score": 0.45, "registry_id": "<strong registry UUID>", "model": "<strong model>"}
    ]
  }
}
```

Each tier must match a member with the same registry and model. The Admin API
response retains `smart_routing.sr1` with an explicit `escape_hatch_enabled`
boolean. New API writes default an omitted flag to false; a null flag is invalid.


For two models use cuts `0` and `0.45`. For three use `0`, `0.187` and `0.45`.
Models must be concrete, with distinct registry/model pairs. The owner supplies
increasing capability order. A score selects the highest tier whose `min_score`
it reaches; a score equal to a cut enters the higher tier.

## Upgrading from the earlier configuration

The `20261007120000_canonicalize_smart_routing` database migration rewrites
stored smart configurations into the canonical form above, and
`20261008150000_preserve_legacy_smart_routing` applies the same translation in
databases that already ran the first one. Supported two/three-model ladders
without an `sr1` object receive the fixed cuts by threshold rank, with a
300-second lifetime and the escape hatch off. A single unambiguous tier becomes
a one-member pinned fixed pool and no longer needs the scorer. Ladders with four
or more tiers keep their original thresholds and routes, and the stored
`legacy_thresholds` marker applies the same conversation policy to those cuts.
The migration rejects empty ladders, ambiguous models, invalid explicit cuts and
unresolved registry references before writing any consumer, and it backs up the
original and canonical JSON. Reading, validating and serializing configurations
never migrate them.

Disabled stored pools permit unrelated consumer edits without rewriting routing.
Explicit API routing edits must be canonical even when disabled, including
changes to model policies, registry associations and fallback references. Clients
cannot create a retained-threshold ladder or change its migrated cuts/routes under
the compatibility marker. Unchanged updates inherit that marker from storage even
if clients omit it. Removing a registry preserves all surviving retained cuts; a
sole survivor becomes the pinned fixed route. The previous per-request smart
router is no longer a serving option.

## Conversation state

Configure session extraction and send a stable `X-Session-Id` for the whole
conversation. Without a reusable session ID each request is a cold decision.
Redis state is scoped by gateway, consumer, session and ladder configuration,
including the hatch setting; no message text is stored. Changing the ladder or
hatch starts a fresh lifetime. Operators can retain a valid provider-specific lifetime of 1–86400 seconds.
Each distinct client-supplied session ID can create another Redis key. TTL bounds
retention, not key creation rate or cardinality. Require authenticated consumers
and configure the gateway's rate and plan limits; reuse IDs per conversation and
size/monitor Redis for the permitted request rate and lifetime.

At a cold point, select the desired rung and reset the escape budget. While
warm, retain the commitment. With the hatch disabled, warm requests atomically
reuse and touch state without invoking the scorer. With the hatch enabled,
score only a distinct eligible new user turn while an escape is still possible.
One higher desired rung permits one one-rung increase per lifetime. Tool
continuations, identical-turn retries, spent budgets and strongest commitments
reuse state. The committed floor never decreases while warm.

The lifetime resets after a strictly greater-than-TTL idle gap. Redis server
time and atomic Lua updates enforce the budget across replicas. Turn identity
uses the latest user message's position/text and Responses
`previous_response_id`; clients sending only standalone strings cannot
distinguish a retry from a new identical prompt. Send conversation history for
that distinction.

The scorer consumes latest user text only from OpenAI/Responses, Anthropic,
Bedrock Converse text blocks and Gemini `contents`/`parts`. Tool-only Anthropic envelopes and Responses function-call
outputs are continuations. A trailing assistant text prefill keeps the latest
user turn eligible for an enabled escape. A cold continuation lacking user
history, image-only input or otherwise unreadable user text uses the strongest
available rung for that request and creates no commitment.

## Failures and bounds

Routing scores a turn through an external complexity-scoring service (the
Firewall Complexity API, configured with the `FIREWALL_*` settings), which rates
how hard the latest user message is on a 0 to 1 scale. Scoring requires raw
scores whose revision matches `FIREWALL_COMPLEXITY_MODEL_REVISION`. That setting
pins the scorer model revision the gateway accepts; a response reporting any
other revision is treated as a scorer failure. It defaults to the frozen
revision `9619f81d9db28141fc1cc0a3833c8446260ce603`. The routing client never
sends a conversation ID or consumes a session-modulated score. Missing
provenance, invalid cold input, scorer failures and Redis failures use the
strongest configured available rung. When state remains readable, failures
respect its committed floor and cannot spend a quality escape. A failed cold
request does not create or reset a commitment: the next healthy request scores
again. Fallback reads do not extend the lifetime; a warm request's normal probe
still refreshes its idle clock. Fallback retains the greater of the probed floor
and a fresh readable floor, including a commitment made by another replica.

Backend health and exclusions apply before route selection. Serve the first
available declared rung at or above the policy commitment. Operational health
or failure fallback can temporarily serve a higher model without changing that
commitment; recovery may return to the original committed model. This exception
does not lower the stored policy floor or consume the optional escape budget.
A passive-unhealthy backend becomes eligible for another attempt after its
configured health-check interval (30 seconds for historical missing settings),
so it can recover before the one-hour health record expires. A fresh failure
restarts cooldown; successful traffic restores healthy status. Explicit
request exclusions still apply. If Redis is unavailable, a floor already read
for this request is retained; an unreadable prior floor cannot be recovered.

With no route satisfying the bound, routing returns a policy exhaustion error.
Legacy fallback chains cannot bypass the ladder, including during upstream
failover, even for historical configurations without an explicit `sr1` envelope.
Registry deletion retains smart routing only when the surviving fixed ladder
still validates; otherwise the surviving pool uses round robin. Reconfigure
its ladder explicitly.

These availability bounds are deliberate: a declared stronger route may absorb
failure, but an undeclared backup or weaker rung cannot. When the strongest
commitment has no eligible provider, return policy exhaustion rather than change
its floor. Choose resilient providers within the declared ladder.

This routes demand and does not verify answers or guarantee output quality.

Snapshot admission validates the canonical routing contract for live updates and
restored snapshots, including explicit lifetime and escape settings; it never
migrates historical data. Admission quarantines a consumer, never the snapshot: a
consumer that fails it is published without its ladder, so its smart pool fails
closed while every other consumer and tenant keeps receiving configuration. Each
quarantine logs the gateway and consumer and increments
`trustgate.configsnapshot.routing.quarantined` (attribute `stage`: `encode` on
the admin, `decode` on readers). Admins advertise readiness after a successful
compilation following migration, or while serving a restored last-good snapshot
because compiling fails. New API writes without a canonical session configuration
are rejected.
