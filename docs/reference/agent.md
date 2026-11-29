# atenia-agent, the agent loop

Status: **pre-alpha**. The loop works and is tested against a stand-in for
taskd, with routerd's mock model. taskd starts the agent in its task unit
(T013), but serves only `Hello`, `Note` and `Finish` so far: without
`ModelCall` and `ToolCall`, and without capd's checks of tool calls wired
through taskd (T019), no real task runs the loop today. Nothing here is a
security guarantee for a real system yet.

`atenia-agent` is the program that works on one task: it asks a model what to
do, makes the tool calls the model asks for, gives the model the results, and
repeats until the task is done or its budget is used up. It runs inside the
task's agent unit (ADR-0004) and is installed at `/usr/lib/atenia/atenia-agent`,
outside `PATH`: only taskd starts it.

## What it can reach

Nothing but taskd. The agent unit has no network (`PrivateNetwork=yes`), may
not create a socket of any kind (`RestrictAddressFamilies=none`), sees an
empty home and an empty `/run` (with only the empty `/run/user` that
`ProtectHome=tmpfs` mounts there, so no runtime directory and no bus
socket), and runs as PID 1 of its own process namespace. Its only channel is the socket taskd passes as its standard input
and output, on which it speaks the peer-to-peer D-Bus interface
`org.atenia.TaskRuntime1`
([docs/architecture/dbus/internal.md](../architecture/dbus/internal.md)).

The unit starts it through the launcher, with an empty environment:

```text
/usr/bin/env -i /usr/lib/atenia/atenia-sandbox-exec unit --ro /usr \
    --masked /sys/fs/cgroup --masked /dev/pts -- /usr/lib/atenia/atenia-agent <task-id>
```

The launcher checks that the cgroup file system and the terminals are
masked, then executes the agent inside a Landlock domain that allows reading
and executing `/usr` and nothing else, with signals and abstract sockets
scoped to the domain. **The agent needs no file outside `/usr`**: besides
the programs and libraries there, it uses only the descriptors it inherits,
0 and 1 (the channel to taskd) and 2 (the journal's stream for its unit).
The VM scenario `task-units` (part 0) shows the packaged agent running this
way: it installs its `SIGTERM` handler, completes `Hello` and `Finish`, holds
no file open, and ends at once when its unit is stopped. What the domain
refuses is probed from inside the same unit by the test agent of that
scenario. The task argument is for the reader of `ps` and the journal; the
agent takes its task from `Hello`.

* **Model calls** go to taskd, which sends them to the model router. The agent
  does not choose the model, cannot mark text as trusted (every message it
  sends is labelled untrusted and private; taskd sets the real labels), and
  cannot widen its budget. A request that names a grant, a privacy mode or
  an escalation decision is refused: taskd sets those from the task and from
  the person's decisions.
* **Tool calls** go to taskd, which asks capd to check each one against the
  person's grant and only then hands it to the tool host. The agent names the
  model's ID of the call, the tool, the action and the arguments; it never
  reaches a tool itself.
* **Trace notes**: the agent may add notes to the task's trace, and nothing
  else. Model calls, tool calls, their results and state changes are recorded
  by taskd, so a compromised agent cannot write them.

## The loop

1. `Hello` gives the task: the request, the approved plan if any, the
   grant's budget, what earlier periods of the task used, and the tools the
   grant offers. A task without a budget does not run.
2. The first model call carries AtenIA's instructions (the rules below, the
   budget and the tool names), then the person's request and plan. Each tool
   is offered to the model as `<tool>__<action>` (for example
   `atenia_test__read`), with its input schema.
3. Each answer is read as a stream of events and checked before anything
   happens:
   * a call to a tool that was not offered, with arguments that are not a
     JSON object, or with a missing or repeated ID is not made; the model is
     told which calls were skipped and why, without its arguments being
     repeated;
   * an answer with more than 16 tool calls, a broken stream, an empty
     answer or one cut at the output limit is unusable; the model is told,
     and after 3 unusable answers in a row the task fails with
     `provider_error`.
4. The valid calls go to taskd one by one. Each result goes back to the model
   (tool text is cut at 32 KiB). A refused call comes back as a refusal the
   model can see (`The call was refused: out_of_scope.`).
5. A call that needs the person's decision waits for it. If the person
   approves, the same call is made again, byte for byte; if they deny it, the
   model sees the denial; if the decision expires, the task ends with
   `decision_expired`. The wait does not count as active time.
6. When the model answers with text and no tool call, that text is the result
   and the task is done.

When taskd restarts an agent for a task that waited (a decision), the agent
reads the stored conversation and checks the model's last answer as in
step 3. taskd stores the result of every call that reached a tool, so the
agent makes, in their order, only the valid calls of that answer that have no
stored result: a call that already ran, such as a write, does not run a
second time. The next model call carries one result for each call. A stored
conversation that does not have the layout taskd stores (a result for a call
the answer does not have, or two results for one call) ends the task with
`internal`, without any call.

## The budget

The agent counts the budget itself, before every model call and before every
tool call, so that it stops by itself instead of running into refusals:

| Dimension | Counted from | Stops | Ends the task with |
|---|---|---|---|
| Steps | every tool call it asks for, also refused ones | tool calls | `steps_exhausted` |
| Tokens | the usage each model call reports | model and tool calls | `tokens_exhausted` |
| Money | the costs each model call reports, one per currency; a cost in another currency counts as the whole budget | model and tool calls, once some cost was reported | `money_exhausted` |
| Wall time | earlier active periods plus its own, decision waits left out; a model call is cut when the time runs out | model and tool calls | `wall_time_exceeded` |

A model call uses no step, as in capd's own check (ADR-0005 rule 4), so after
the last tool call the grant allows, the model still gets the call in which it
can give its final answer; a tool call it asks for instead ends the task with
`steps_exhausted`. A tool call is stopped by every dimension, because its
result is only of use to a later model call. Local model calls report no cost
and capd checks money for remote calls only, so a grant without money runs on
the local model. Once the reported costs reach the money budget, the agent
stops: it cannot tell whether the router would send the next call to the local
model, and capd would refuse a remote one.

Each model call asks for at most 4096 output tokens and never more than the
budget has left. capd and the router keep their own counts and refuse calls
past the grant's budget whatever the agent does; such a refusal ends the task
with the dimension that ran out (`budget_exhausted` when the router does not
say which). Memory, CPU time and processes are limited by the kernel through
the unit's slice, not by the agent.

## How it ends

The agent ends with `Finish` and the result (a text block, schema
`atenia.surface/1`), and its exit status is the outcome: `0` for done,
otherwise the number of the catalog code (`36` for `steps_exhausted`; the
catalog is in
[docs/architecture/dbus/README.md](../architecture/dbus/README.md)). It ends without
`Finish` when taskd speaks another protocol version (`protocol_mismatch`,
42), when taskd's connection closes (`taskd_stopped`), and on `SIGTERM`,
which is how taskd cancels a task (exit status 143).

taskd takes both reports as claims: the task's reason keeps only the codes
an agent may report (`agent_failed`, `plan_invalid`, `provider_error`,
`protocol_mismatch`, `internal`, `unavailable`), and any other, the budget
codes included, shows as `agent_failed`
([Tasks1.md](../architecture/dbus/Tasks1.md)).

## Logs

The agent logs to standard error, which systemd connects to the journal of
its unit (it may not open the journal's socket), at `info` by default
(`ATENIA_LOG` sets the level): when it starts and ends, and counts and codes
in between. It never logs prompts, model output, tool arguments or tool
results; the trace holds what happened, and taskd keeps it.
