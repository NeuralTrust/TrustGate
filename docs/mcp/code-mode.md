# MCP Code Mode

`trustgate_execute` runs a short JavaScript program, written by the model, that
calls the user's tools inside the gateway and returns one result. With
`trustgate_search` (which gives each tool's TypeScript signature) it is the
whole surface a model needs. A multi-step task otherwise costs one model call
per step with every intermediate result in context; here only what the program
returns reaches the model.

```js
const { issues } = await tools.linear_list_issues({ assignee: "me", state: "started" });
const comments = await Promise.all(
  issues.slice(0, 10).map(i => tools.linear_list_comments({ issueId: i.id }))
);
return issues.slice(0, 10).map((i, k) => ({ id: i.identifier, comments: comments[k].comments.length }));
```

## Turning it on

A gateway setting, off by default: `PUT /v1/gateways/{id}` with
`{"mcp_code_mode": "on"}`. `off` offers no tools; `on` offers
`trustgate_execute`. The legacy values `read_only` and `full` mean `on`; the
response always carries `off` or `on`. The value lives in reserved gateway
metadata (`mcp_code_mode`); a client cannot set or remove it through
`metadata`.

Clients see the tool on their next `tools/list` (Claude's hosted connectors
keep their list until the person reconnects). A call to a tool the gateway does
not offer returns a tool error (`not_enabled`).

### Listing only the gateway's tools

`PUT /v1/gateways/{id}` with `{"mcp_tool_listing": "gateway"}` makes `tools/list`
return only `trustgate_search`, `trustgate_call`, `trustgate_access` and the
Code Mode tools, without asking upstreams for their lists; models find tools
with `trustgate_search` and call one with `trustgate_call` or several from a
program. Direct calls to tools the client already knows still work. Default
`all`. Trade-offs: a single call costs a search first; clients approve
`trustgate_call` once instead of per tool (policies still apply to every call);
per-tool toggles only see the gateway's tools.

## How the model learns to write a program

`trustgate_execute` is an ordinary MCP tool with one string argument, `code`.
The model learns it from the tool description (when to use it,
`await tools.<name>(args)`, what a call returns, the limits), the `initialize`
instructions (settings-dependent sentences right after the opening one) and
`trustgate_search` answers (TypeScript signatures, with a closing line saying
they are the API a program calls).

A client that listed tools before Code Mode was enabled can still run a program
with `trustgate_call {"tool": "trustgate_execute", "arguments": {"code": …}}` or
the older `trustgate_call_tool {"name": "trustgate_execute", …}`; the gateway
mode applies the same way. `trustgate_query` is retired: a client that kept it
gets a tool error (`replaced`) to send the same code to `trustgate_execute`; the
program is not run, because that client listed the tool as read-only and may run
it without asking. Such a client learns this from the `initialize` instructions and from the answer of the earlier `trustgate_list_tools`, which closes with how to run a program.

## What a program can do

- **Call a tool.** `tools.<name>(args)` (exact exposed name, as
  `trustgate_search` gives it) returns a promise of: the tool's
  `structuredContent`; else its one text block, parsed if a JSON object or
  array; else its text, or for several blocks an array of texts, other block
  types marked `{"type", "omitted": true}`.
- **Catch failures.** A failed call throws a `ToolError` whose `name` is:

  | Name | Why |
  |---|---|
  | `ToolError` | The tool answered `isError`, or the upstream failed |
  | `PolicyError` | A request policy refused it |
  | `NotAllowedError` | The application may not use the tool, or it is a gateway tool |
  | `NotFoundError` | No such tool; the message names the closest ones |

- **Parallelism.** `Promise.all` works; pending calls run together, four at a
  time.
- **Log.** `console.log/info/warn/error/debug` lines come back with the result.
- **Return.** The return value, as JSON, is the result. Calls not awaited before
  returning are not made.

Not available: filesystem, network, environment, timers, real sleep, modules,
and gateway tools (`trustgate_*`), so programs do not nest.

## Every call is a direct call

Each call goes through the same path as a `tools/call` naming that tool:
resolution (consumer's toolkit and Store scoper), one rate-limit check, the
destination's policy plan, then request policies, upstream, response policies.

- **Ends the program:** a consent the user must give, or a rate limit; the
  client gets the protocol error a direct call would (e.g. the consent link).
- **Can be caught:** a policy refusal or upstream failure. Errors the gateway
  did not word for callers (they can carry an upstream URL with a token) become
  `internal error` or `upstream MCP server unreachable`; detail goes to the log.

What the program hands back (its answer, and its message and logs on failure)
passes the response policies once more as a whole, because it can decode, join
or reshape what it read. The plan is every policy that ran on one of its calls,
each once, so a policy scoped to one server, tool or user group sees answers
built from that data. A program with no tool calls, or a consumer without
scoped policies, uses the consumer's base plan.

A program that stops early has already made its earlier calls; nothing is
rolled back and a rerun repeats them. Request policies do not inspect the
program's code, only each call it makes.

## No read-only mode

A program may call any tool the user can call. Annotations (`readOnlyHint`,
`openWorldHint`) are unverified server claims, so rules on them refused
ordinary reads and passed mislabelled writes; the real controls are the
application's tool restrictions, request and response policies, consent and
rate limits. `trustgate_execute` is annotated `destructiveHint: true`, so
clients that confirm such tools show the program first. A client's per-tool
allow/ask/deny rules do not reach calls inside a program, and allowing
`trustgate_execute` without asking allows every tool the user can call: rules
that must hold belong in the gateway. To keep an application's agents from
writing, restrict it to tools that read. `mcp_target.read_only_tools` is
no longer read or returned.

## The sandbox

QuickJS compiled to WebAssembly under wazero, no cgo (patched fastschema/qjs in
`third_party/qjs`, runner `pkg/infra/jsrun`).

- **Isolation.** A fresh runtime per program, discarded after. The runner's own functions are read-only, and the JSON functions it uses are taken before the program runs. No directory
  mounted; QuickJS `std`/`os` removed from the global object (`import("qjs:std")`
  still loads them but sees an empty filesystem); no sockets, environment or
  processes. The runner trusts nothing handed back: every limit is enforced
  again in Go on what crosses over.
- **Memory.** WebAssembly memory 64 MiB; QuickJS allocations 48 MiB. Overrun
  gives an out-of-memory error.
- **Time.** The program's context ends its runtime anywhere, including infinite
  loops; there is no real sleep. A separate compute budget (JavaScript time,
  call waits excluded) stops runaway loops with `compute`. Stack overflow
  traps: `crashed`, runtime discarded.
- **Concurrency.** 8 programs per process, 2 per gateway; past that a program
  waits up to 5 s for a slot, then fails with `busy`.
- **Warm-up.** Engine compiled once per process (about 0.5 s) at MCP plane start.

| Limit | Default |
|---|---|
| Run time, calls included | 30 s (lower when the server's write timeout × ¾ is) |
| Tool calls | 50 |
| Calls at once | 4 |
| Program size | 20,000 bytes |
| Result | 25,000 bytes of JSON |
| One call's result handed to the program | 4 MiB |
| One call's arguments | 4 MiB |
| Log lines | 100, of 1,000 bytes |
| Error message | 4,000 bytes, 10 lines of stack |
| Compute (JavaScript running) | 5 s |
| What one step hands the runner | 16 MiB |
| Programs at once | 8 per process, 2 per gateway |
| Wait for a slot | 5 s |

A program that does not finish returns a tool error carrying `error` (one of
`thrown`, `timeout`, `compute`, `memory`, `call_limit`, `output_limit`,
`code_limit`, `stalled`, `crashed`, `busy`), a message written for the model to
fix the program, the calls made so far, and its logs.

Answer shape:

```json
{
  "content": [{"type": "text", "text": "<the result as JSON>\n\nLogs:\n…"}],
  "structuredContent": {
    "result": "…",
    "calls": [{"tool": "linear_list_issues", "ok": true, "ms": 120}],
    "logs": ["…"]
  }
}
```

## Activity, usage and metrics

The program's request names the servers its calls went to (one as a direct call
names it, several joined by name); that is Activity's Provider.

- **Activity.** One event, `mcp.tool` = `trustgate_execute` (`trustgate_query`
  on requests from before it was retired). Each call is in `mcp.calls[]`:
  `tool`, `upstream_tool`, `server_name`, `registry_id`, `catalog_code`,
  `upstream_status`, `rpc_error_code`, `latency_ms`, `tool_risk`, `decision`,
  `error` (the error's name only, never its message). The request also has
  `program_bytes_read` (what its calls handed the program) and
  `program_bytes_returned` (the text the client got); the console estimates
  tokens kept out of context from the difference at 4 bytes per token.
  On OTLP: `trustgate.mcp.program_calls`, `trustgate.mcp.program_tools`,
  `trustgate.mcp.program_bytes_read`, `trustgate.mcp.program_bytes_returned`
  (see [the OTLP contract](../telemetry/otlp-metadata-contract.md)). Each call
  has its own MCP span marked with the program (`trace.MCPAttrs.Program`).
- **Usage.** The program's own request is the gateway's and not billed. Each call
  that reached its tool (resolved to a server and answered, with a result or
  tool error) is a request. Calls refused by a policy or for an unserved name
  are not counted.
- **Metrics** (see [operational metrics](../telemetry/operational-metrics.md)):
  `trustgate.mcp.code.programs` (by `surface`, `tool`, `result`),
  `trustgate.mcp.code.program_duration`, `trustgate.mcp.code.program_calls`,
  `trustgate.mcp.code.bytes_read`, `trustgate.mcp.code.bytes_returned`. A
  program's first call after a search counts as that search's follow-up in
  `trustgate.mcp.search.follow_ups`, with `via` naming the program's tool.

## Code

Runner `pkg/infra/jsrun` (limits, batched event loop, prelude); engine
`third_party/qjs`; tool, call path and result shaping
[`pkg/app/mcp/code_mode.go`](../../pkg/app/mcp/code_mode.go); metrics
[`pkg/app/mcp/code_mode_metrics.go`](../../pkg/app/mcp/code_mode_metrics.go);
`MCPCodeMode` in `pkg/domain/gateway`; Activity and usage in
[`pkg/app/metrics/builder.go`](../../pkg/app/metrics/builder.go) and
`pkg/app/usage`. Tests: `go test ./pkg/infra/jsrun/ ./pkg/app/mcp/ -run 'Run|CodeMode'`.

## Measuring whether models use it

The agent eval (calls a model API, costs money; run by hand) measures whether a
model writes a program when one helps. Run it before and after changing a tool
description or the instructions:

```sh
EVAL_MODEL=<model id> go test -tags agenteval ./pkg/app/mcp -run TestCodeModeAgentEval -v -timeout 30m
```

It runs ten tasks (eight multi-step) over fake Linear, GitHub and Calendar servers
([`pkg/app/mcp/code_mode_eval_world_test.go`](../../pkg/app/mcp/code_mode_eval_world_test.go))
and reports per gateway mode: correct answers, tool calls, tokens, programs
written. `EVAL_MODES` (default `off,on`), `EVAL_TASKS` (subset), `EVAL_REPORT`
(JSON file). A model-free reference program solves each task through
`trustgate_execute`; that test runs in CI.
