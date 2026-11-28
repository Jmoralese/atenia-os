# Internal peer-to-peer interfaces (draft)

These interfaces connect `atenia-taskd` with the two services of a running task
(ADR-0004). They run over peer-to-peer D-Bus on a socket that taskd passes to each
unit as its standard input and output; there is no bus daemon and no well-known
name. They are **internal**: they may change in any release, because taskd, the
agent and the toolhost are always shipped together. They carry the `1` suffix
anyway, so that a mismatch between installed binaries is detected rather than
misread.

```
taskd ──TaskRuntime1──► atenia-agent     (taskd is the server, the agent the client)
taskd ──ToolHost1─────► atenia-toolhost  (the toolhost is the server, taskd the client)
toolhost ──system bus──► capd (Capabilities1)
```

Peer identity comes from the socket: taskd created both ends, and the kernel's
`SO_PEERCRED` and `SO_PEERPIDFD` confirm the peer runs in the expected unit.

## org.atenia.TaskRuntime1 (served by taskd to the agent)

```
Hello(in u protocol, out a{sv} task)
```

First call. Returns `task_id` `s`, `class` `s`, `request` `s`, `plan_json` `s`,
`budget` `a{sv}`, `resume_seq` `t` (non-zero when resuming after a decision or an
interruption), `tools_json` `s` (tool schemas the grant allows, from
`ToolHost1.ListTools`). Fails if `protocol` differs from taskd's.

```
GetContext(in h fd)
```

Writes the stored context (messages and their labels) as JSON Lines to `fd`, for
resuming.

```
ModelCall(in s request_json, in h stream, out s call_id)
```

The agent's model request. taskd attaches the labels it computed for each message
(ADR-0012), forwards it to `Router1.Complete` with the task ID, records the trace
and relays the stream events to `stream`.

```
ToolCall(in s tool, in s name, in s arguments_json,
         out s outcome, out s result_json, out s decision_id)
```

The agent asks for a tool call. taskd sets the arguments' labels to the current
context label, forwards to `ToolHost1.Call`, labels the result, appends it to the
context and the trace, and returns:

* `outcome` `ok` or `tool_error`: `result_json` holds the MCP result (with
  `isError` for tool errors, which the model may use to correct itself);
* `denied`: `result_json` holds the catalog reason; the model sees a refusal;
* `needs_decision`: taskd has raised a decision, `decision_id` names it, and the
  agent calls `WaitDecision`.

```
WaitDecision(in s decision_id, in t timeout_us, out s outcome)
```

Blocks until the decision is answered or the timeout passes. taskd may stop the
task's units while it waits (ADR-0004); the agent then resumes from `Hello` with
`resume_seq` set and repeats the call, which capd now allows once.

```
Note(in s kind, in s payload_json)
```

Agent-side trace events (plan progress, short notes). They appear in the trace
with source `agent`.

```
Finish(in s outcome, in s result_surface_json)
```

Last call: `outcome` `done` or `failed` with a catalog code; the result as a
surface document (`atenia.surface/1`). The agent then exits with the matching
exit code.

Cancellation is not a method: taskd stops the unit, and the agent handles
`SIGTERM` by exiting promptly.

## org.atenia.ToolHost1 (served by the toolhost to taskd)

```
Configure(in s task_id, in s grant_id, in a{sv} options, out a{sv} info)
```

First call. The toolhost attaches to the grant (`Capabilities1.Attach`), loads
the manifests of the tools in scope, and returns `landlock_abi` `u` and
`tools` `as`. Fails if attaching fails.

```
ListTools(out s tools_json)
```

The tools and actions the model may use: the intersection of each server's
`tools/list`, the manifest's declared actions, and the grant's tool scope.

```
Call(in s tool, in s name, in s arguments_json, in (ss) labels,
     out s outcome, out s result_json, out s args_digest, out (ss) result_labels)
```

Runs one call: `Capabilities1.Check` first (capd parses the arguments and
computes the digest), then, on `allow`, `tools/call` on the sandboxed server.
`outcome` is `ok`, `tool_error`, `denied` or `needs_decision`. `result_labels`
come from the manifest's `output_integrity` and confidentiality.

Tools whose manifest says `exec = "builtin:memory"` (T027) are not separate
processes: the toolhost forwards those calls to taskd through the reverse method
below, after the same capd check, so memory is reached without giving any task
process the session bus.

```
Shutdown()
```

Stops all tool servers (closing their stdin, then `SIGTERM`, then `SIGKILL`, as
the MCP stdio transport describes) and detaches from the grant.

### Reverse call (served by taskd on the same connection)

```
org.atenia.TaskRuntime1.MemoryCall(in s action, in s arguments_json,
                                   out s outcome, out s result_json)
```

`action` is `search` or `remember`. taskd calls `Memory1` with the task ID and the
current labels, and returns results with their stored labels.
