# MCP Code Mode

For engineers on the MCP plane and admins deciding whether to enable Code Mode.
`trustgate_execute` runs a short JavaScript program, written by the model, that
calls the user's tools inside the gateway and returns one result. With
`trustgate_search` it is the whole surface a model needs: one tool to find, one
to run.

Why: a multi-step task (list issues, read each one's comments, count the
unanswered) otherwise costs one model call per step, with every intermediate
result in context. With Code Mode only what the program returns reaches the
model. `trustgate_search` already gives each tool's TypeScript signature.

```js
const { issues } = await tools.linear_list_issues({ assignee: "me", state: "started" });
const comments = await Promise.all(
  issues.slice(0, 10).map(i => tools.linear_list_comments({ issueId: i.id }))
);
return issues.slice(0, 10).map((i, k) => ({ id: i.identifier, comments: comments[k].comments.length }));
```

## Turning it on

A gateway setting, off by default:

```http
PUT /v1/gateways/{id}
{"mcp_code_mode": "on"}
```

| `mcp_code_mode` | Offered tools |
|---|---|
| `off` | none |
| `on` | `trustgate_execute` |

The legacy values `read_only` and `full` are accepted and mean `on`. The
gateway response always carries `off` or `on`. The value lives in reserved
gateway metadata (`mcp_code_mode`); a client cannot set or remove it through
`metadata`.

Clients see the tools on their next `tools/list`. Claude's hosted connectors
keep their list until the person reconnects. A call to a tool the gateway does
not offer returns a tool error (`not_enabled`).

### Listing only the gateway's tools

To stop models calling the user's tools one at a time when a program would do:

```http
PUT /v1/gateways/{id}
{"mcp_tool_listing": "gateway"}
```

`tools/list` then returns only `trustgate_search`, `trustgate_call`,
`trustgate_access` and the Code Mode tools, without asking upstreams for their
lists. The model finds tools with `trustgate_search` and calls one with
`trustgate_call` or several from a program. Direct calls to tools the client
already knows still work. Default is `all` (lists both).

Trade-offs: a single call costs a search first; clients approve `trustgate_call`
once instead of per tool (gateway policies still apply to every call); clients'
per-tool toggles only see the gateway's tools.

## How the model learns to write a program

A Code Mode tool is an ordinary MCP tool with one string argument, `code`. The
model learns it from:

1. **The tool description** (the one place every client passes on): when to use
   it, `await tools.<name>(args)`, what a call returns, the limits.
2. **The `initialize` instructions**: settings-dependent sentences come right
   after the opening one, since clients cut long instructions.
3. **`trustgate_search` answers**: TypeScript signatures, and with Code Mode on a
   closing line saying they are the API a program calls.

### Clients with a stale tool list

A client that listed tools before Code Mode was enabled has no
`trustgate_execute`. Two call-throughs run a program for it:
`trustgate_call {"tool": "trustgate_execute", "arguments": {"code": …}}` and the
older `trustgate_call_tool {"name": "trustgate_execute", …}`. The gateway mode
applies the same way.

`trustgate_query` (programs limited to read-only tools) is retired. A client
that kept it gets a tool error (`replaced`) telling it to send the same code to
`trustgate_execute`; the program is not run, because that client listed the tool
as read-only and may run it without asking. Such clients learn this from the
`initialize` instructions and the earlier `trustgate_list_tools` answer.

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

- **Ends the program:** a consent the user must give, or a rate limit. The
  client gets the protocol error a direct call would, so it can show the
  consent link.
- **Can be caught:** a policy refusal or upstream failure, reported as the
  `tools/call` handler would. Errors the gateway did not word for callers (they
  can carry an upstream URL with a token) become `internal error` or `upstream
  MCP server unreachable`; the detail goes to the log.

What the program hands back (its answer, and its message and logs on failure)
passes the response policies once more as a whole, because it can decode, join
or reshape what it read. The plan is every policy that ran on one of its calls,
each once, so a policy scoped to one server, tool or user group sees answers
built from that data. A program with no tool calls, or a consumer without
scoped policies, uses the consumer's base plan.

A program that stops early (time, consent, rate limit) has already made its
earlier calls; nothing is rolled back and a rerun repeats them.

Request policies do not inspect the program's code (a code-injection detector
would flag every program); they inspect each call it makes.

## No read-only mode

A program may call any tool the user can call. `trustgate_query` was removed
because:

- Annotations (`readOnlyHint`, `openWorldHint`) are the server's unverified
  claim and servers differ (Slack marks channel reads open-world, many mark
  nothing), so rules on them refused ordinary reads and passed mislabelled
  writes.
- The gateway already has the real controls: the application's tool
  restrictions decide which tools exist, and each call passes request and
  response policies, consent and rate limits.
- `trustgate_execute` is annotated `destructiveHint: true`, so clients that
  confirm such tools show the program first. A client's per-tool allow/ask/deny
  rules do not reach calls inside a program, and allowing `trustgate_execute`
  without asking allows every tool the user can call. Rules that must hold
  belong in the gateway: tool restrictions and policies.

To keep an application's agents from writing, restrict it to tools that read.
`mcp_target.read_only_tools` is no longer read or returned, and is ignored when
sent.

## The sandbox

QuickJS compiled to WebAssembly under wazero, no cgo. The engine is a patched
copy of fastschema/qjs in `third_party/qjs` (its README lists the patches); the
runner is `pkg/infra/jsrun`.

- **Isolation.** A fresh runtime per program, discarded after. No directory
  mounted; QuickJS `std`/`os` removed from the global object (`import("qjs:std")`
  still loads them but sees an empty filesystem); no sockets, environment or
  processes. The runner's own functions are read-only and the JSON functions it
  uses are captured before the program runs. The runner trusts nothing handed
  back: every limit is enforced again in Go on what crosses over (step size,
  log lines, error message, each call's name and JSON-object arguments, result
  as valid JSON).
- **Memory.** WebAssembly memory 64 MiB; QuickJS allocations 48 MiB. Overrun
  gives an out-of-memory error.
- **Time.** The program's context ends its runtime anywhere, including infinite
  loops. There is no real sleep (a timer spins inside WebAssembly).
- **Compute.** Separate budget for JavaScript execution time (call waits
  excluded); a runaway loop stops with `compute`.
- **Crashes.** Stack overflow traps inside WebAssembly: `crashed`, runtime
  discarded.
- **Concurrency.** 8 programs per process, 2 per gateway; past that a program
  waits up to 5 s for a slot, then fails with `busy`.
- **Warm-up.** Engine compiled once per process (about 0.5 s) in the background
  when the MCP plane starts.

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
  `error` (the error's name only, never its quoted message). The request also
  has `program_bytes_read` (what its calls handed the program, as it saw them)
  and `program_bytes_returned` (the text the client got). The console estimates
  tokens kept out of context from the difference at 4 bytes per token, a floor
  since direct results also carry the MCP envelope and are resent each turn.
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

| Where | What |
|---|---|
| `pkg/infra/jsrun` | runner: limits, batched event loop, prelude |
| `third_party/qjs` | patched engine |
| [`pkg/app/mcp/code_mode.go`](../../pkg/app/mcp/code_mode.go) | the tool, each call's path, result shaping |
| [`pkg/app/mcp/code_mode_metrics.go`](../../pkg/app/mcp/code_mode_metrics.go) | metrics |
| `pkg/domain/gateway` | `MCPCodeMode` setting |
| [`pkg/app/metrics/builder.go`](../../pkg/app/metrics/builder.go), `pkg/app/usage` | Activity and usage of a program's calls |

Tests: `go test ./pkg/infra/jsrun/ ./pkg/app/mcp/ -run 'Run|CodeMode'`.

## Measuring whether models use it

The agent eval measures whether a model writes a program when one helps. It runs
by hand (calls a model API, costs money):

```sh
EVAL_MODEL=<model id> go test -tags agenteval ./pkg/app/mcp -run TestCodeModeAgentEval -v -timeout 30m
```

It gives a model the gateway's real tool list, Code Mode sentence and
dispatcher over fake Linear, GitHub and Calendar servers
([`pkg/app/mcp/code_mode_eval_world_test.go`](../../pkg/app/mcp/code_mode_eval_world_test.go)),
with ten tasks (eight multi-step), and reports per gateway mode: correct
answers, tool calls per task, input/output tokens, multi-step tasks that got a
program, first programs that ran. `EVAL_MODES` picks modes (default `off,on`),
`EVAL_TASKS` a subset, `EVAL_REPORT` a JSON results file. Run it before and
after changing a tool description or the instructions.

A model-free reference program solves each task through `trustgate_execute`;
that test runs in CI.
