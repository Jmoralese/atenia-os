# org.atenia.Decisions1 (draft)

* **Bus**: session. **Name**: `org.atenia.Decisions1`. **Served by**: `atenia-taskd`.
* **Root object**: `/org/atenia/Decisions1`, implementing `org.atenia.Decisions1`
  and `org.freedesktop.DBus.ObjectManager`.
* **Decision objects**: `/org/atenia/Decisions1/decision/<id>`, implementing
  `org.atenia.Decision1`.

**Implemented so far (T012, T024).** taskd stores decisions, serves both
interfaces, and withdraws a task's pending decisions when the task ends or is
interrupted (T012). T024 adds the decision flow in `atenia_taskd::decisions`:
raising `grant`, `action` and `escalation` decisions with fixed-template text,
the notification, `Decide` with its binding and caller checks, the
ADR-0015 §6 limits, and expiry. Tests drive all of it over D-Bus on a
private bus, with taskd in process, a recording capd and a mock notification
server (`crates/atenia-taskd/tests/decision_flow.rs`).

Nothing a running task does raises a decision yet. `ToolCall` and
`WaitDecision` on `TaskRuntime1` are not served (internal.md), so the agent
cannot reach the flow; serving them, and the VM scenario where a task pauses
on a decision, is approved with `atenia-ctl` and completes, is T043 (issue
#150). Nothing submits a plan either, so no `grant` decision is raised from a
planning task (issue #149). `undo_conflict` is raised by undo (T022).
Approved escalations are kept in memory for the model call to use once, for
the provider and model they name (follow-up #74); a restart forgets them, so
the task asks again.

A decision is a question to the person with options, a recommendation and,
when it concerns an action, a **binding** to the exact call it would allow
(ADR-0005). It is the project's answer to "the person supervises and decides".

## Kinds

| Kind | Raised when | Approving does |
|---|---|---|
| `grant` | A task's plan and proposed grant are ready. | taskd asks capd to issue the grant; the task starts. |
| `action` | capd answered `NeedsDecision` for a call (irreversible, or private egress from untrusted context, ADR-0012). | taskd calls `Capabilities1.RecordApproval` with that verdict's `check_id`; capd allows the call with the bound digest once. |
| `escalation` | routerd would send private content to a remote provider under `prefer-local` (ADR-0007). | That one call may go to the named provider. |
| `undo_conflict` | Undo found paths it must not restore silently (ADR-0009): a path the task wrote that someone else also changed (before the task's first write to it, between its writes, after its last write, or after the task ended); a path that changed during the task but that no call of the task wrote (an unknown writer); or a path whose parent is now a symbolic link or a mount point. Each path is listed with the reason and when it was detected. | The chosen option (keep current, restore the pre-task state, or skip) applies to the listed paths. |

## States

`pending`, `approved`, `denied`, `expired`, `withdrawn` (the task ended, was
cancelled or was interrupted before the person decided; see the task states in
[Tasks1](Tasks1.md)). Only `pending` decisions can be answered.

## Interface `org.atenia.Decisions1` (root object)

### Methods

```
List(in as states, in s cursor, in u limit,
     out a(ossssb) decisions, out s next_cursor)
```

Each item is `(path, id, task_id, kind, state, irreversible)`, newest first.

### Properties

| Name | Type | Access | Meaning |
|---|---|---|---|
| `Version` | `u` | read | Implementation revision. |
| `PendingCount` | `u` | read | Decisions in `pending`. |

New decisions appear through `ObjectManager.InterfacesAdded`. taskd also sends a
desktop notification through `org.freedesktop.Notifications` (T024) whose text is
generic ("A task needs your decision"): notifications can appear on a locked
screen, so they never contain arguments.

## Interface `org.atenia.Decision1` (decision objects)

### Properties (all read-only)

| Name | Type | Meaning |
|---|---|---|
| `Id` | `s` | Decision ID. |
| `TaskId` | `s` | Task it belongs to. |
| `Kind` | `s` | See the table above. |
| `State` | `s` | See above. |
| `CreatedAt`, `ExpiresAt`, `DecidedAt` | `t` | Timestamps. Default expiry: 24 h, never later than the grant's expiry. |
| `Irreversible` | `b` | The action cannot be undone. Shells must show this prominently (T031). |
| `Title` | `s` | Short question, written by taskd from a fixed template, not by the model. |
| `Explanation` | `s` | Why the decision was raised, from fixed templates (for example "This action follows content from example.org"). |
| `Reasons` | `as` | Codes: `irreversible`, `untrusted_origin`, `private_egress`, `declassify` (private data written into a directory the person declared public, ADR-0012), `remote_escalation`, `grant_approval`, `undo_conflict`. |
| `Options` | `a(sssb)` | `(option_id, label, description, recommended)`. `approve` and `deny` always exist for `grant`, `action` and `escalation`. |
| `Recommendation` | `s` | The recommended `option_id`, with the reason in that option's description. |
| `Binding` | `a{sv}` | For `action`: `grant_id` `s`, `tool` `s`, `action` `s`, `args_digest` `s`, `check_id` `s`. For `grant`: `grant_request_digest` `s`. For `escalation`: `provider` `s`, `model` `s`, `call_id` `s`. |
| `Arguments` | `s` | For `action`: the exact arguments as canonical JSON (RFC 8785), the bytes capd returned, digested and will let run. For `grant`: the proposed grant as the `atenia.grant-request/1` JSON text taskd passes to `Capabilities1.Issue` byte for byte, including every preapproved call with its tool, action, full canonical arguments and number of `uses`, and the identity (`dev`, `ino`, `mount_id`) taskd resolved for every root, never a bare digest. It is that text verbatim, not re-encoded as RFC 8785: re-encoding could merge duplicate members or round numbers that capd's strict parser must see and refuse. `grant_request_digest` is the SHA-256 of these bytes. For `escalation`: `{"call_id":…,"model":…,"provider":…}`. Clients display them verbatim as plain text. |
| `Highlights` | `a(ss)` | `(json_pointer, origin)`: argument values that appeared in untrusted content, and where from, so the shell can mark them. |

### Methods

```
Decide(in s option_id, in s binding_digest, in a{sv} options)
```

Answers the decision. `binding_digest` must equal the digest in `Binding`
(`args_digest`, `grant_request_digest`, or for `escalation` and `undo_conflict`
the SHA-256 of `Arguments`): the client proves it showed the person what is
bound. A mismatch fails with `BindingMismatch` and changes nothing, so approving
decision A can never authorize anything else (T024). Options: `note` `s`, a
short comment stored in the trace (at most 1024 bytes).

The checks run in this order, and each failure changes nothing: the caller
(see [Authorization](#authorization)), the note, the state, the expiry, the
digest, the option. Then taskd acts on the answer before it records it:
approving an `action` calls `Capabilities1.RecordApproval`, approving a
`grant` resolves every root again and calls `Capabilities1.Issue` with
`Arguments`. If capd refuses, its error is returned and the decision stays
`pending`.

Errors: `AccessDenied` (the caller may not answer), `NotFound`,
`IllegalTransition` (not `pending`), `Expired` (the decision, or capd's grant
for an `action`), `BindingMismatch`, `InvalidArgument` (unknown option, note
too long), `Unavailable` (capd cannot be reached; or a `grant` root changed
since the decision was raised, which also fails the task with
`root_identity_mismatch` and withdraws the decision), and capd's own errors
from `RecordApproval` or `Issue`.

### Limits (ADR-0015 §6)

* One pending decision per task: a second request while one is pending is
  refused with `decision_pending` and raises nothing.
* A call whose `args_digest` the person denied in this task is refused with
  `denied_by_person` and is not asked again.
* At most `decision_limit` decisions per task (`taskd.toml`, default 20);
  the request that would raise one more fails the task with
  `decision_limit`.
* A decision that expires fails its task with `decision_expired`. Answering
  a `grant` with `deny` cancels the task (`grant_denied`); denying an
  `action` or `escalation` leaves the task running and the call refused.

### Grant roots (ADR-0005, threat model C28)

Before a `grant` decision is raised, taskd resolves every path and public
directory of the request one component at a time from `/`, each with
`openat(2)` and `O_PATH | O_NOFOLLOW` relative to the component before it, so
no link is followed, and records each root's `(dev, ino, mount_id)` in the
request the decision shows. It does not use the `openat2(2)` that ADR-0005
names: taskd's unit sets `RestrictSUIDSGID=yes`, under which `openat2` fails
with `ENOSYS` (issue #161, for the architect to amend ADR-0005 and C36). A root with a symbolic link component raises no
decision: taskd refuses the grant, naming the link and its target (bytes that
are not UTF-8 as `\x..`), so the planner can propose the target instead.

### Literal addresses (threat model C20)

A grant host that is a privileged literal address (private, shared, unique
local and the other ranges that are not globally reachable; capd refuses
loopback and link-local outright) is named in the `grant` explanation with
the fixed label "a device on your local network or VPN", so the person sees
what a bare number reaches. The classification is
`atenia_proto::address`, the one capd applies at `Issue`.

## Authorization

`Decide` is accepted only from the session user. taskd additionally requires the
caller to be a process outside any task slice (it would be anyway, since task
units have no session bus) and records the caller's unit in the trace
(`atenia-shell.service`, or the terminal scope for `atenia-ctl`). There is no
method to create, change or withdraw a decision from outside taskd.
