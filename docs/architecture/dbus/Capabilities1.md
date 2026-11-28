# org.atenia.Capabilities1 (draft)

* **Bus**: system. **Name**: `org.atenia.Capabilities1`. **Served by**:
  `atenia-capd`, running as system user `atenia-capd`.
* **Object**: `/org/atenia/Capabilities1`.
* Semantics (grant shape, check rules, audit) are defined in ADR-0005. This
  draft fixes the wire interface.

Grants are not exported as objects: the system bus is shared by all users, and
one object per grant would make every grant enumerable by introspection.

## Caller classes

capd classifies every caller from `GetConnectionCredentials` (`UnixUserID`,
`ProcessFD` → cgroup), ADR-0003:

| Class | How it is recognised |
|---|---|
| owner | `UnixUserID` equals the grant's `owner_uid` |
| in-task | cgroup inside some `app-atenia-task-*.slice` |
| tools-of(T) | cgroup is `atenia-tools-<T>.service` inside `app-atenia-task-<T>.slice` of the owner |
| routerd | cgroup is the owner's `atenia-routerd.service` |
| taskd | cgroup is the owner's `atenia-taskd.service` |
| attached(G) | the connection that called `Attach(G)` and is still connected |

If the bus returns no `ProcessFD`, every method except `Revoke`, `Get` and `List`
fails with `AccessDenied` (fail closed).

## Methods

```
Issue(in s task_id, in s grant_request_json, in a{sv} options,
      out s grant_id)
```

Creates a grant for `task_id` owned by the caller's uid.
`grant_request_json` is `atenia.grant-request/1`: scope, budget, expiry and
`preapproved` digests (ADR-0005). capd validates it, caps expiry at 24 h and
applies the administrator's limits from `/etc/atenia/capd.toml`.

* Allowed: owner, **not** in-task.
* A privileged scope (any entry in `scope.privileged`, or a path outside the
  owner's home that the administrator has not allowed) requires polkit action
  `org.atenia.capabilities.grant-privileged` (default `auth_admin_keep`). The
  option `interactive` `b` lets polkit ask for authentication; without it,
  missing authorization fails at once.
* Errors: `AccessDenied`, `InvalidArgument`, `PolicyDenied`.

```
Attach(in s grant_id, out a{sv} summary)
```

Binds the grant to the caller's connection. Returns `task_id`, `expires_at`,
`state`, and the scope summary the toolhost needs to build sandboxes
(`paths` `a(ssb)` as `(path, access, recursive)`, `hosts` `a(sq)`, `tools` `as`).

* Allowed: tools-of(the grant's task). One attachment at a time; it ends when the
  connection closes. A second `Attach` while one is live fails.
* Errors: `AccessDenied`, `NotFound`, `Expired`, `Revoked`.

```
Check(in s grant_id, in s tool, in s action, in s arguments_json, in (ss) labels,
      out s verdict, out s reason, out s args_digest, out as reasons, out s check_id)
```

Evaluates one call (ADR-0005, rules 1 to 7).

* `arguments_json` is the call's arguments exactly as they will be sent to the
  tool. capd parses it, canonicalizes it (RFC 8785), computes `args_digest`,
  and extracts the resources itself with the manifest's JSON pointers. It never
  accepts a digest or a resource list from the caller.
* `labels` is `(integrity, confidentiality)` from taskd, forwarded by the
  toolhost (ADR-0012).
* `verdict`: `allow`, `deny` or `needs_decision`. `reason`: catalog code for
  `deny` (`out_of_scope`, `budget_exhausted`, `expired`, ...). `reasons`: codes
  for `needs_decision` (`irreversible`, `private_egress`, ...). `check_id`
  identifies the audit record.
* `allow` debits one step from the budget atomically.
* Model calls use the reserved tool `atenia.model`, action `call`, arguments
  `{"provider", "model", "remote"}`; capd checks `scope.model` and the token and
  money budget. The confidentiality rule for remote calls is applied by routerd's
  privacy mode (ADR-0007), so there is one place for it.
* Allowed: attached(G) for tool calls; routerd for `atenia.model`.
* Errors: `NotAttached`, `AccessDenied`, `InvalidArgument` (bad JSON, more than
  1 MiB, unknown tool or action). Policy outcomes are verdicts, not errors.

```
Charge(in s grant_id, in a{st} amounts)
```

Adds usage: keys `input_tokens`, `output_tokens`, `money_micros`. When a
dimension is used up, the grant's state becomes `exhausted` and later checks
fail.

* Allowed: routerd.

```
RecordApproval(in s grant_id, in s args_digest, in s decision_id)
```

Records that the person approved the call with this digest. The next `Check`
with the same digest passes rule 6 once, then the approval is consumed.

* Allowed: taskd (never in-task).
* Errors: `AccessDenied`, `NotFound`, `Expired`, `InvalidArgument` (no pending
  `needs_decision` with that digest).

```
Revoke(in s grant_id, in s reason)
```

Revokes the grant immediately.

* Allowed: owner, including in-task callers: reducing authority is always safe.

```
Get(in s grant_id, out s grant_json)
```

The grant with its current usage and state (`atenia.grant/1`).

* Allowed: owner; root.

```
List(in s cursor, in u limit, out a(ssstt) grants, out s next_cursor)
```

The caller's grants: `(grant_id, task_id, state, issued_at, expires_at)`.

* Allowed: any caller, for their own uid; root sees all.

## Properties

| Name | Type | Access | Meaning |
|---|---|---|---|
| `Version` | `u` | read | Implementation revision. |
| `MaxGrantDuration` | `t` | read | Upper bound for grant expiry, in microseconds. |

## Signals

```
GrantStateChanged(s grant_id, s state, s reason)
```

Sent as a **unicast** signal (with a destination) to the attached connection
and to the owner's taskd, never broadcast: other users on the system bus learn
nothing about the grant.

## polkit actions

Shipped in `/usr/share/polkit-1/actions/org.atenia.capabilities.policy` (T019):

| Action | `allow_any` | `allow_inactive` | `allow_active` |
|---|---|---|---|
| `org.atenia.capabilities.grant-privileged` | `no` | `no` | `auth_admin_keep` |

## Audit

Every method that changes state, and every `Check`, writes a journal entry with
the fields listed in ADR-0005. Arguments are never logged.
