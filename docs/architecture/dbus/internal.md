# Internal peer-to-peer interfaces (draft)

These interfaces connect `atenia-taskd` with the services of a running task
(ADR-0004). They run over peer-to-peer D-Bus on a socket that taskd passes to each
unit as its standard input and output; there is no bus daemon and no well-known
name. They are **internal**: they may change in any release, because taskd, the
agent, the toolhost and the egress proxy are always shipped together. They carry
the `1` suffix anyway, so that a mismatch between installed binaries is detected
rather than misread.

```
taskd ──TaskRuntime1──► atenia-agent     (taskd is the server, the agent the client)
taskd ──ToolHost1─────► atenia-toolhost  (the toolhost is the server, taskd the client)
taskd ──Egress1───────► atenia-egress    (the egress proxy is the server, taskd the client)
taskd ──system bus────► capd (Capabilities1), for every tool call
```

No task service has any other channel: no bus, no `/run`, no host network except
the egress proxy's (ADR-0004).

**Peer identity comes from construction.** taskd creates each socket pair with
`socketpair(2)` and passes one end to the unit it starts, through
`StandardInputFileDescriptor` and `StandardOutputFileDescriptor`. The other end
never leaves taskd. `SO_PEERCRED` and `SO_PEERPIDFD` are **not** evidence of the
peer here: on a socket pair they report the credentials "in effect at the time of
the call to ... socketpair(2)" (`unix(7)`), which are taskd's own on both ends.
For monitoring and signals, taskd gets a pidfd for the unit's `MainPID` and
confirms it with `GetUnitByPIDFD` (ADR-0004).

## org.atenia.TaskRuntime1 (served by taskd to the agent)

**Implemented so far (T013).** taskd serves `Hello`, `Note` and `Finish`
(revision 1) on each agent's channel, a socket pair whose other end is the
agent service's standard input and output. `Hello` comes first and once;
its `usage` is the task's stored usage, of which taskd so far counts only the
wall time of each ended active period (steps, tokens and money stay zero until
the calls that spend them are served); `tools_json` is `[]` until grants and
the toolhost are wired in. `Note` takes
`note` and `plan` events only, stored with source `agent`. `Finish` takes, once,
the `outcome` of the section below (`done` or the name of any catalog code;
anything else is refused with `InvalidArgument`) and a result that is empty or
a JSON object of at most 1 MiB. taskd treats the outcome and the exit status
as claims of a possibly compromised agent (issues #49, #125): a task ends
`done` only if it was `running`, called `Finish("done", ...)` and exited 0. A
failure keeps the code only if it is one an agent may report (`agent_failed`,
`plan_invalid`, `provider_error`, `protocol_mismatch`, `internal`,
`unavailable`); any other, such as `cancelled`, `grant_denied`,
`decision_expired`, `root_identity_mismatch` or `steps_exhausted`, becomes
`agent_failed`. Neither report wins over the other: when the agent called
`Finish` and its outcome and exit status, so limited, name different reasons,
the task fails with `agent_failed`; without `Finish` the exit status alone
decides. systemd's `timeout` and `oom-kill` and the person's cancel win over
both (Tasks1.md). `GetContext`, `ModelCall`, `ToolCall` and `WaitDecision` are
not served yet (`org.freedesktop.DBus.Error.UnknownMethod`).

```
Hello(in u protocol, out a{sv} task)
```

First call. Returns `task_id` `s`, `class` `s`, `request` `s`, `plan_json` `s`
(empty without a plan), `budget` `a{sv}`, `usage` `a{sv}`, `resume_seq` `t`
(non-zero when resuming after a decision or an interruption), `tools_json` `s`
(tool schemas the grant allows, from `ToolHost1.ListTools`). `budget` and
`usage` have the keys and types of `Task1.Budget` and `Task1.Usage`
(Tasks1.md); `budget` is empty before the grant, and the agent does not run
without one. `usage` is what the task's earlier active periods used, so that
the agent's own count of the budget starts there (T014). The agent refuses a
dictionary with a missing or unknown key, a wrong type, or a `usage` currency
other than the budget's. Fails with `org.atenia.Error.InvalidArgument`, its
message starting with `protocol_mismatch`, if `protocol` differs from taskd's;
the agent then exits with `protocol_mismatch` without calling `Finish`.

```
GetContext(in h fd)
```

Writes the stored context as JSON Lines to `fd`, one message of
`atenia.router.request/1` per line (`role`, `content` and the `label` taskd set),
for resuming, and closes it. Nothing stored writes nothing, and the agent then
starts afresh. taskd keeps the context of the task's latest model call in this
layout, which is what the agent reads back:

1. the messages of the agent's latest `ModelCall` request, in order, each with
   the label taskd computed for it;
2. if that call's stream ended with `done` and stop reason `tool_use`, the
   answer: one `assistant` message with the text of its `delta` events as one
   `text` block (none when empty), then one `tool_call` block for every
   `tool_call` event, in stream order, with the `id`, `name` and `arguments`
   relayed. taskd does not filter the calls: the agent checks them again;
3. once a call of that answer has returned, one `user` message that holds only
   `tool_result` blocks, one for each `ToolCall` of that answer that taskd
   answered `ok`, `tool_error` or `denied`, and one for each call whose decision
   the person denied, in the order they were answered. `call_id` is the
   `ToolCall`'s `call_id`; `content` is the text the agent gives the model for
   that outcome (for `ok` and `tool_error` the text items of the MCP result
   joined by newlines, or else its JSON, cut at 32 KiB; `The call was refused
   before it reached the tool.` for a `tool_error` without a result; `The call
   was refused: <reason>.` for `denied`; `The person denied this call.`), and
   `is_error` is set for everything but an `ok` whose result has no `isError`.
   taskd stores the result before `ToolCall` returns.

A `needs_decision` reply stores nothing, and neither does a `ToolCall` that taskd
refuses with an error: such a call did not reach the tool. So a call without a
stored result never ran, and when resuming the agent makes exactly those calls,
in their order, after checking the answer as it checks a fresh one (a call to a
tool that is not offered is not made and the model is told). Their results join
the message of point 3, so the next request carries one result for each call.
The latest answer is the last `assistant` message: when the latest call did not
end with `tool_use`, it is an answer of the request itself, whose results (and
the agent's own text) the agent already sent. The agent ends the task with
`internal`, without any call, when the stored context after that answer has a
message that is not `user`, a result for a call the answer does not have, or two
results for one call.

```
ModelCall(in s request_json, in h stream, out s call_id)
```

The agent's model request. The fields of `atenia.router.request/1` that only
taskd sets never come from the agent: the server refuses with `InvalidArgument`
a request that sets `grant_id`, `privacy_mode` or `escalation_decision`, and
replaces every message's `label` with the fail-closed `(untrusted, private)`
before taskd's service sees it. taskd then sets `grant_id` from the task's
grant, `privacy_mode` from the task (`Tasks1.Create` option `privacy_mode`) and
`escalation_decision` only from an `escalation` decision that the person
approved through `Decisions1` for this task (Router1.md: routerd does not look
it up), replaces every label with the one it computed (ADR-0012), forwards the
request to `Router1.Complete` with the task ID, records the trace and relays the
stream events to `stream`.

```
ToolCall(in s call_id, in s tool, in s name, in s arguments_json,
         out s outcome, out s result_json, out s decision_id)
```

The agent asks for a tool call. `call_id` is the model's ID of the call, the
`id` of a `tool_call` event of the latest answer (1 to 256 bytes without control
characters; anything else is refused with `InvalidArgument`); taskd stores the
call's result under it (`GetContext`, point 3), and refuses with
`InvalidArgument` a `call_id` that is not a call of the latest answer or that
already has a stored result. taskd:

1. sets the arguments' labels to the current context label (ADR-0012);
2. calls `Capabilities1.Check` itself with those labels;
3. on `allow` or `needs_decision`, resolves every path in capd's `paths`, read
   or write, beneath its grant root without following links (ADR-0009, the
   write record). A write, create or delete path that is `unresolvable` (a link
   or mount on the way, or, for write and create, a file with a second name
   through a hard link) fails
   the call with `path_unresolvable`, whatever the verdict, and no decision is
   raised for it. If the call has a `write` or `create` path, taskd also walks
   every directory among the paths for entries named `.git`, `.envrc` or
   `.direnv` (ADR-0015 §1). On a match it adds `irreversible` to a
   `needs_decision`; an `allow` with `exact_match` false is not forwarded but
   raised with `Capabilities1.Escalate` (reason `repository_in_subtree`) and
   continues as a `needs_decision`; an `allow` with `exact_match` true goes on.
   If `Escalate` fails with any error (the grant expired or was revoked in
   between, a limit, capd unreachable), the call fails and is **never
   forwarded**: the original `allow` is not used (fail closed, follow-up #52);
4. on `allow`, records the before state of every path the call writes, creates
   or deletes in the task's write record and journals `journal_paths` if any,
   tells the egress proxy that a call to this tool is in flight (if the tool has
   network), and forwards `check_id` and the **canonical arguments** capd
   returned to `ToolHost1.Call`; for `atenia.memory` it calls `Memory1` instead
   (T027);
5. when the call returns, records the after state of the same paths;
6. labels the result from the manifest and the paths bound into the tool's
   sandbox (`private` if a read path was unresolvable, ADR-0012), stores it in
   the context under `call_id` (`GetContext`, point 3) and appends it to the
   trace, and returns:

* `outcome` `ok` or `tool_error`: `result_json` holds the MCP result (with
  `isError` for tool errors, which the model may use to correct itself);
* `denied`: `result_json` holds the catalog reason as a JSON string (for
  example `"out_of_scope"`); the model sees a refusal;
* `needs_decision`: taskd has raised a decision for capd's `check_id`,
  `decision_id` names it, and the agent calls `WaitDecision`.

```
WaitDecision(in s decision_id, in t timeout_us, out s outcome)
```

Blocks until the decision is answered or the timeout passes. `outcome` is the
decision's state (`pending` when the timeout passed, `approved`, `denied`,
`expired`, `withdrawn`). taskd may stop the task's units while it waits
(ADR-0004); the agent then resumes from `Hello` with `resume_seq` set and
repeats the calls of the latest answer that have no stored result (`GetContext`),
among them this one, which capd now allows once. On `approved` without a restart
the agent repeats the call itself, with the same `call_id` and arguments. On
`denied` taskd stores the call's result (`The person denied this call.`).

```
Note(in s kind, in s payload_json)
```

Agent-side trace events (plan progress, short notes). They appear in the trace
with source `agent`. `kind` is `note` or `plan`; any other kind, and a payload
that is not that kind's document, is refused with `InvalidArgument` before
taskd sees it.

```
Finish(in s outcome, in s result_surface_json)
```

Last call: `outcome` is `done` or the name of the catalog code the task failed
with (for example `steps_exhausted`); the result as a surface document
(`atenia.surface/1`; until T032 defines it, one `text` block). The agent then
exits with the matching exit code: `0` for `done`, otherwise the code's number.

Cancellation is not a method: taskd stops the unit, and the agent handles
`SIGTERM` by exiting at once with status 143, the status of a process that
`SIGTERM` ended, without `Finish`.

## org.atenia.ToolHost1 (served by the toolhost to taskd)

```
Configure(in s task_id, in s scope_json, in a{sv} options, out a{sv} info)
```

First call. `scope_json` is the part of the grant the toolhost needs to build
sandboxes, which taskd read from `Capabilities1.Get`: the tools in scope, and the
paths with their access. The toolhost loads the manifests of those tools and
returns `landlock_abi` `u` and `tools` `as`. Fails if a manifest is missing or
invalid, or if the kernel's Landlock ABI is below a manifest's floor.

```
ListTools(out s tools_json)
```

The tools and actions the model may use: the intersection of each server's
`tools/list`, the manifest's declared actions, and the grant's tool scope.

```
Call(in s check_id, in s tool, in s name, in s canonical_arguments,
     out s outcome, out s result_json)
```

Runs one call that capd allowed: `tools/call` on the sandboxed server, with
`canonical_arguments` placed verbatim as `params.arguments` and `check_id`
recorded in the toolhost's log for correlation. `outcome` is `ok` or
`tool_error`. There is no label in or out: taskd labels the result from the
manifest (ADR-0012).

```
Shutdown()
```

Stops all tool servers (closing their stdin, then `SIGTERM`, then `SIGKILL`, as
the MCP stdio transport describes).

## org.atenia.Egress1 (served by the egress proxy to taskd)

Only present when the grant has host scopes (ADR-0006).

```
Configure(in s task_id, in a(sa(sq)) tools_hosts, out a{sv} info)
```

`tools_hosts` is, per tool with `network = "proxy"`, the `(host, port)` entries
of the grant whose `tools` include it (a leading `*.` marks subdomains). The
proxy creates `/run/atenia-egress/<tool>.sock` for each and returns `sockets`
`as`.

```
Open(in s tool, in s check_id)
Close(in s check_id)
```

taskd marks a call to `tool` as in flight before forwarding it, and as finished
when the toolhost returns. The proxy accepts connections on a tool's socket only
while at least one call to that tool is open; connections still open when the
last call closes are cut.

```
ConnectionOpened(s tool, s check_id, s host, q port, s address)   (signal)
```

Emitted for each accepted connection, for the trace. No payload is ever seen or
sent.
