# org.atenia.Tasks1 (draft)

* **Bus**: session. **Name**: `org.atenia.Tasks1`. **Served by**: `atenia-taskd`.
* **Root object**: `/org/atenia/Tasks1`, implementing `org.atenia.Tasks1` and
  `org.freedesktop.DBus.ObjectManager`.
* **Task objects**: `/org/atenia/Tasks1/task/<id>`, implementing `org.atenia.Task1`.
* Decisions live in [Decisions1](Decisions1.md); approving a task's plan and grant
  is a decision of kind `grant`.
* **Store**: `$XDG_STATE_HOME/atenia/tasks.sqlite` (ADR-0016), with its limits
  and scrub rules.

**Implemented so far (T012, T013).** The store, the state machine, crash
recovery and every method and signal below, and task execution (T013,
ADR-0004): `Create` returns with the task `planning` in its own slice
`app-atenia-task-<id>.slice` and agent service `atenia-agent-<id>.service`,
under the planning limits of `taskd.toml` ([configuration
reference](../../reference/configuration.md#taskdtoml)); `Units` names them
while they run. `Cancel` stops the slice and returns once it has stopped,
also when it comes while the units are still being created (none is created
after it). A task that ends any other way, such as the trace limit
(`failed`, `trace_limit`), has its slice stopped too: a final task has no
running units. When the agent service ends, its
systemd result decides the end: `timeout` (`RuntimeMaxSec=` reached) is
`timed_out` with reason `wall_time_exceeded`, `oom-kill` is `failed` with
`oom`, and the agent's exit status and its `TaskRuntime1.Finish` outcome give
only the reasons an agent may report (`agent_failed`, `plan_invalid`,
`provider_error`, `protocol_mismatch`, `internal`, `unavailable`); any other
code is `agent_failed`, so an agent cannot make its task look `cancelled` or
refused a grant, and when the two name different reasons the reason is
`agent_failed` ([internal.md](internal.md#orgateniataskruntime1-served-by-taskd-to-the-agent)).
An agent's report never gives a budget reason, so an agent that stops at its
step budget ends `failed` with `agent_failed`; taskd logs the outcome the agent
claimed next to the reason it stored. A planning
task never ends `done`: it goes on only with a plan, and nothing submits one
yet. T024's decision flow raises the `grant` decision for a plan and, once
capd issues the approved grant, moves the task to `running`
([Decisions1](Decisions1.md)), but no method of the agent or of
`TaskRuntime1` hands taskd a plan (issue #149), and running a task's tools
in its tools unit under that grant is T043's. `Resume` of an `interrupted`
task without a grant plans it again in new units. Without a service manager on the bus (`org.freedesktop.systemd1`)
taskd stores tasks but does not run them: they stay `created`. The tools and
egress units, `Resume` of a task with a grant, and `Undo` are not there yet
and answer `Unavailable` where the state machine would allow them. The
`privacy_mode` option is stored; checking that it is stricter than the
person's policy needs routerd's policy and is not done yet, so `Create` does
not answer `PolicyDenied` today.

## Task states

The authoritative state machine is `atenia_proto::task::TaskState` (T010);
`crates/atenia-proto/tests/state_machine.rs` checks every ordered pair of
states against the transitions below.

| State | Meaning | Final |
|---|---|---|
| `created` | Stored, not yet planned. | |
| `planning` | The agent is turning the request into a plan and a proposed grant. | |
| `awaiting_approval` | A `grant` decision is pending; units stop after a grace period. | |
| `running` | The task's units are running (ADR-0004). | |
| `waiting_decision` | A call needs the person; units stop after a grace period. | |
| `done` | Finished successfully. | yes |
| `failed` | Finished with an error; `StateReason` says which. | yes |
| `cancelled` | Stopped by the person. | yes |
| `timed_out` | Wall-time budget reached (`RuntimeMaxSec`). | yes |
| `budget_exhausted` | Steps, tokens or money used up. | yes |
| `interrupted` | taskd or the session stopped while it ran; can be resumed. | no |

Legal transitions; every other one, including a state to itself, is refused
with `IllegalTransition`:

| From | To |
|---|---|
| `created` | `planning`, `failed`, `cancelled` |
| `planning` | `awaiting_approval`, `failed`, `cancelled`, `timed_out`, `interrupted` |
| `awaiting_approval` | `running`, `failed`, `cancelled`, `timed_out`, `interrupted` |
| `running` | `awaiting_approval`, `waiting_decision`, `done`, `failed`, `cancelled`, `timed_out`, `budget_exhausted`, `interrupted` |
| `waiting_decision` | `running`, `failed`, `cancelled`, `timed_out`, `interrupted` |
| `interrupted` | `planning`, `running`, `failed`, `cancelled` |
| final states | none |

`running` is reached only after approval (`awaiting_approval`), an answered
decision (`waiting_decision`) or a resume (`interrupted`); `running` goes back
to `awaiting_approval` when the agent asks for a wider grant. A pending
decision that expires fails the task (`decision_expired`).

Both waiting states keep the task's units for a grace period before taskd
stops them (ADR-0004, default 60 s); this includes `awaiting_approval` after
`planning` or `running`, whose agent is still alive. Two consequences:

* **Timeout.** `RuntimeMaxSec=` keeps counting while the units are alive, so
  the grace period counts towards the wall-time budget; only the time after
  taskd has stopped the units costs nothing. A `Result=timeout` during the
  grace period ends the task as `timed_out` from either waiting state, and its
  pending decisions are withdrawn.
* **Interruption.** If taskd or the session stops during the grace period, the
  units have no live channel on restart; taskd stops them and marks the task
  `interrupted` from either waiting state, withdrawing its pending decisions
  because the agent that asked is gone. A waiting task whose units taskd had
  already stopped keeps its state and its pending decision.

`Resume` takes an interrupted task to `planning` if no grant has been issued
yet (the agent proposes it again) and to `running` otherwise; a withdrawn
decision is raised again when the agent repeats its call.

Undo does not change the state; it is reported by the `Undo` property.

## Interface `org.atenia.Tasks1` (root object)

### Methods

```
Create(in s request, in a{sv} options, out o task, out s task_id)
```

Creates a task from the person's request text and starts planning. Options:

| Key | Type | Meaning |
|---|---|---|
| `class` | `s` | Hint for the task class (`classify`, `extract`, `summarise`, `draft`, `plan`, `tool_use`, ...). |
| `parent` | `s` | Task ID this one follows from; its labels are inherited (ADR-0012). |
| `privacy_mode` | `s` | Override for this task, only towards stricter (`local-only` beats `prefer-local`). |
| `plan_only` | `b` | Stop at `awaiting_approval` even if a standing policy would auto-approve. |
| `public_request` | `b` | The person states the request contains nothing private, so it is labelled `(user, public)` instead of `(user, private)` (ADR-0012). Default false. |

Errors: `InvalidArgument`, `PolicyDenied`.

The request must hold more than whitespace and is at most 1 MiB (the
document limit). The `Title` is its first non-empty line, trimmed, cut to 80
characters. Without a `class` hint the class is `plan` until planning sets it.
The task's object is exported, and `InterfacesAdded` sent, before `Create`
returns.

```
List(in as states, in s cursor, in u limit,
     out a(sosstt) tasks, out s next_cursor)
```

Lists tasks, newest first, filtered by state (empty array: all). Each item is
`(id, path, state, title, created_at, updated_at)`. The cursor is the ID of
the last task of the previous page; `limit` `0` means 100, the maximum.

```
Get(in s task_id, out o task)
```

Returns the object path. Errors: `NotFound`.

### Properties

| Name | Type | Access | Meaning |
|---|---|---|---|
| `Version` | `u` | read | Implementation revision. |
| `RunningCount` | `u` | read | Tasks in `running`. |
| `WaitingCount` | `u` | read | Tasks in `awaiting_approval` or `waiting_decision`. |

### Signals

```
TaskStateChanged(s task_id, s old_state, s new_state)
```

Emitted on every transition, so clients like `atenia-ctl task run --wait` need
only one match rule. Also reflected in the task object's `State` property.

## Interface `org.atenia.Task1` (task objects)

### Properties (all read-only)

| Name | Type | Meaning |
|---|---|---|
| `Id` | `s` | Task ID. |
| `Title` | `s` | Short title. Plain text; may derive from untrusted content, so clients never render it as markup. |
| `Request` | `s` | The person's original request. |
| `Class` | `s` | Task class. |
| `State` | `s` | See the table above. |
| `StateReason` | `s` | Catalog code for the last transition (`oom`, `provider_error`, ...); empty if none. |
| `CreatedAt`, `UpdatedAt`, `FinishedAt` | `t` | Timestamps. |
| `Plan` | `s` | JSON `atenia.plan/1`: steps and the proposed grant. Empty before planning. |
| `GrantId` | `s` | The issued grant, empty before approval. |
| `Budget` | `a{sv}` | Limits: `steps` `u`, `input_tokens` `t`, `output_tokens` `t`, `money_micros` `t`, `currency` `s`, `wall_us` `t`, `memory_max_bytes` `t`, `cpu_quota_percent` `u`, `tasks_max` `u`. |
| `Usage` | `a{sv}` | Same keys, amounts used so far. Emits `PropertiesChanged` at most once per second. |
| `Labels` | `(ss)` | Context label (integrity, confidentiality), ADR-0012. |
| `PendingDecisions` | `ao` | Paths of pending decisions for this task. |
| `Undo` | `s` | `unavailable`, `available`, `in_progress`, `done`, `partial`, `conflict`. |
| `Units` | `a{ss}` | `slice`, `agent`, `tools` unit names while running (for administrators). |

### Methods

```
Cancel()
```

Stops the task's slice; the task becomes `cancelled`. Errors: `IllegalTransition`
on final states.

```
Resume()
```

Restarts an `interrupted` task from its stored state. Errors: `IllegalTransition`.

```
Undo(in a{sv} options)
```

Starts undo (ADR-0009). Returns at once; progress via the `Undo` property. A
conflict creates a decision of kind `undo_conflict`. Options: `dry_run` `b`
(fills the trace with what would be restored, changes nothing). Errors:
`IllegalTransition` (task not final), `Unavailable` (nothing to undo).

```
GetTrace(in t after_seq, in u limit, out a(tstss) events, out t next_seq)
```

Trace events in order, each `(seq, kind, at, source, payload_json)`. `kind` is
one of `plan`, `model_call`, `routing`, `tool_call`, `tool_result`, `check`,
`decision`, `state`, `note`; `source` is `taskd` or `agent`; payload schemas are
in `atenia-proto` (`atenia.trace/<kind>/1`). `next_seq` is `0` at the end.
`source` is what taskd knows about who handed the event over, never a claim in
the payload: the agent can report only `note` and `plan` events, and `state`
and `decision` events come only from taskd (ADR-0016). An event whose payload
was over 1 MiB is stored as a `note` from `taskd` naming its kind and size. A
page holds at most 8 MiB of payloads besides its first event.

```
ExportTrace(in h fd)
```

Writes the complete trace as JSON Lines to `fd` and closes it. Each line is
`{"seq":…,"kind":…,"at":…,"source":…,"payload":{…}}`, with `at` in
microseconds and `payload` the event's document. The call returns at once and
the writing goes on in the background, without blocking taskd: `fd` must be a
pipe, a socket or a regular file (else `InvalidArgument`), and a reader that
makes no room for `export_stall_timeout_ms` (30 s by default) gets its
descriptor closed early (ADR-0016). The descriptor is set non-blocking, which
also changes the caller's copy of it.

```
GetResult(out s surface_json)
```

The result as a surface document (`atenia.surface/1`, T032). Errors:
`IllegalTransition` while the task is not final. A final task without a
result (cancelled, failed) returns an empty string.

```
Delete()
```

Removes a final task, its trace, its decisions and its undo data, then scrubs
the store (ADR-0016). Errors: `IllegalTransition` for non-final tasks;
`ScrubPending` when the task is deleted but the store is not yet scrubbed
(taskd repeats the scrub before its next operation and at its next start).

### Signals

```
TraceAppended(t seq, s kind)
```

A new trace event exists; read it with `GetTrace`. Rate-limited to 10 per second
per task; clients must tolerate gaps and read from their last `seq`.

## Authorization

All methods: session user. No method is callable from inside a task (task units
have no session-bus access, ADR-0004).
