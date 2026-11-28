# org.atenia.Decisions1 (draft)

* **Bus**: session. **Name**: `org.atenia.Decisions1`. **Served by**: `atenia-taskd`.
* **Root object**: `/org/atenia/Decisions1`, implementing `org.atenia.Decisions1`
  and `org.freedesktop.DBus.ObjectManager`.
* **Decision objects**: `/org/atenia/Decisions1/decision/<id>`, implementing
  `org.atenia.Decision1`.

**Implemented so far (T012).** taskd stores decisions, serves both
interfaces, and withdraws a task's pending decisions when the task ends or is
interrupted. Raising decisions and answering them (`Decide`, expiry, the
notification) is the decision flow of T024: until then `Decide` answers
`IllegalTransition` for a decision that is not pending and `Unavailable` for
one that is.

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
| `Arguments` | `s` | For `action`: the exact arguments as canonical JSON (RFC 8785), the bytes capd returned, digested and will let run. For `grant`: the proposed grant as canonical JSON, including every preapproved call with its tool, action, full canonical arguments and number of `uses`, never a bare digest. `grant_request_digest` is the SHA-256 of these bytes. Clients display them verbatim as plain text. |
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
short comment stored in the trace.

Errors: `NotFound`, `IllegalTransition` (not `pending`), `Expired`,
`BindingMismatch`, `InvalidArgument` (unknown option).

## Authorization

`Decide` is accepted only from the session user. taskd additionally requires the
caller to be a process outside any task slice (it would be anyway, since task
units have no session bus) and records the caller's unit in the trace
(`atenia-shell.service`, or the terminal scope for `atenia-ctl`). There is no
method to create, change or withdraw a decision from outside taskd.
