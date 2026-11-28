# org.atenia.Capabilities1 (draft)

* **Bus**: system. **Name**: `org.atenia.Capabilities1`. **Served by**:
  `atenia-capd`, running as system user `atenia-capd`.
* **Object**: `/org/atenia/Capabilities1`.
* Semantics (grant shape, check rules, audit) are defined in ADR-0005. This
  draft fixes the wire interface.

Grants are not exported as objects: the system bus is shared by all users, and
one object per grant would make every grant enumerable by introspection.

No process of a running task calls this interface: task units have no system
bus (ADR-0004). taskd checks every tool call on the task's behalf.

## Caller classes

capd classifies every caller from `GetConnectionCredentials` (`UnixUserID`,
`ProcessFD` → cgroup), ADR-0003, **at every call**. Classes are an allow-list of
exact units; a caller that matches none is only "owner":

| Class | How it is recognised |
|---|---|
| owner | `UnixUserID` equals the grant's `owner_uid` |
| taskd | owner, and cgroup is exactly `/user.slice/user-<uid>.slice/user@<uid>.service/app.slice/atenia-taskd.service` |
| routerd | owner, and cgroup is exactly `.../user@<uid>.service/app.slice/atenia-routerd.service` |
| in-task | cgroup inside some `app-atenia-task-*.slice`; refused every method except `Revoke` |

If the bus returns no `ProcessFD`, every method except `Revoke`, `Get` and `List`
fails with `AccessDenied` (fail closed). capd reads the cgroup from the pidfd and
then checks that the pidfd is still alive, so a reused PID cannot be misread.

## Methods

```
Issue(in s task_id, in s grant_request_json, in a{sv} options,
      out s grant_id)
```

Creates a grant for `task_id` owned by the caller's uid.
`grant_request_json` is `atenia.grant-request/1`: scope, budget, expiry and the
`preapproved` calls as full `{tool, action, arguments, uses}` entries (ADR-0005).
capd validates it, parses every `arguments` strictly (as for `Check`), caps
expiry at 24 h, applies the administrator's limits from `/etc/atenia/capd.toml`,
assigns the grant ID, and computes each preapproved call's digest itself.

* Allowed: taskd.
* Every scope path carries the `dev`, `ino` and `mount_id` taskd recorded when
  it resolved the path without following links (ADR-0005), and every
  `scope.public` entry its `dev` and `ino`; an entry without them is
  `InvalidArgument`. A path equal to or below a never-grantable protected path
  (AtenIA's own XDG directories, `~/.snapshots`) is `PolicyDenied`.
* A privileged scope (any entry in `scope.privileged`, a path outside the
  owner's home that the administrator has not allowed, or a path equal to or
  below a tier-2 protected path, such as any hidden entry of the home)
  requires polkit action
  `org.atenia.capabilities.grant-privileged` (default `auth_admin_keep`) for
  the caller's `system-bus-name`. The option `interactive` `b` lets polkit ask
  for authentication; without it, missing authorization fails at once.
* Errors: `AccessDenied`, `InvalidArgument`, `PolicyDenied`.

```
Check(in s grant_id, in s tool, in s action, in s arguments_json, in (ss) labels,
      out s verdict, out s reason, out as reasons, out b exact_match,
      out s check_id, out s args_digest, out s canonical_arguments,
      out a(ss) paths, out as journal_paths)
```

Evaluates one call (ADR-0005, rules 1 to 7).

* `arguments_json` is parsed strictly as I-JSON (RFC 7493): duplicate member
  names, invalid UTF-8, escaped lone surrogates or noncharacters, numbers
  outside the IEEE 754 double range, integers outside ±(2⁵³−1), nesting deeper
  than 32 levels and more than 1 MiB are `InvalidArgument`. capd then
  canonicalizes it (RFC 8785), computes `args_digest`, and extracts the
  resources itself with the manifest's JSON pointers. It never accepts a digest
  or a resource list from the caller.
* `canonical_arguments` are the RFC 8785 bytes capd checked and digested. On
  `allow`, taskd forwards exactly these bytes to the toolhost, which sends them
  to the tool unchanged; a decision shows the same bytes.
* `labels` is `(integrity, confidentiality)` as taskd computed them for the
  arguments (ADR-0012). Only taskd may call `Check` for tool calls, so labels
  never come from a component inside the task.
* `verdict`: `allow`, `deny` or `needs_decision`. `reason`: catalog code for
  `deny` (`out_of_scope`, `protected_path`, `budget_exhausted`, `expired`, ...). `reasons`: codes
  for `needs_decision` (`irreversible`, `private_egress`, `declassify`). `check_id`
  identifies the audit record and, for `needs_decision`, the pending call.
* `exact_match`: true only with `allow`, when the call consumed an exact match
  (ADR-0005 rules 6 and 7): a recorded approval or one use of a `preapproved`
  entry for this digest. False for an `allow` that the scope alone allowed, and
  always false for `deny` and `needs_decision`; a client refuses any other
  combination. taskd uses it to decide whether a call whose directories hold a
  repository or a direnv file goes to `Escalate` (ADR-0015 §1).
* `paths`: on `allow` and `needs_decision`, every path capd extracted from the
  canonical arguments, with its access (`read`, `write`, `create` or
  `delete`). taskd resolves each one before it forwards the call or raises a
  decision, and refuses the call if a write, create or delete path does not
  resolve without links, or if a write or create path names a file that has a
  second name through a hard link (ADR-0005 rule 5, ADR-0009). Empty for
  `deny`.
* `journal_paths`: on `allow` of a call covered by the journal, the paths taskd
  must journal before forwarding (ADR-0009). Empty otherwise.
* `allow` debits one step from the budget atomically, and consumes the recorded
  approval or one use of the `preapproved` entry it relied on.
* Model calls use the reserved tool `atenia.model`, action `call`, arguments
  `{"provider", "model", "remote"}`; capd checks `scope.model` and the token and
  money budget. `labels` are not used for them: the confidentiality rule for
  remote calls is applied by routerd's privacy mode (ADR-0007), so there is one
  place for it.
* Allowed: taskd for tool calls and `atenia.memory`; routerd for `atenia.model`
  only.
* Errors: `AccessDenied`, `NotFound`, `InvalidArgument` (bad JSON, limits, unknown
  tool or action). Policy outcomes are verdicts, not errors.

```
Charge(in s grant_id, in a{st} amounts)
```

Adds usage: keys `input_tokens`, `output_tokens`, `money_micros`. When a
dimension is used up, the grant's state becomes `exhausted` and later checks
fail.

* Allowed: routerd.

```
RecordApproval(in s grant_id, in s check_id, in s decision_id)
```

Records that the person approved the call that `check_id` answered with
`needs_decision`. capd looks up the digest it computed for that check; the next
`Check` with the same digest passes rule 6 **once**, then the approval is
consumed.

* Allowed: taskd (never in-task).
* Errors: `AccessDenied`, `NotFound`, `Expired`, `InvalidArgument` (`check_id`
  is not a pending `needs_decision` of this grant, or was already approved).

```
Escalate(in s grant_id, in s check_id, in s reason)
```

Turns the `allow` that `check_id` answered into a pending `needs_decision` with
reason `irreversible` (ADR-0015 §1). taskd calls it instead of forwarding the
call when the call has a `write` or `create` path and its walk of the call's
directories finds an entry named `.git`, `.envrc` or `.direnv` at any depth, or
reaches the walk's limit. The normal decision flow follows: taskd raises the
decision for this `check_id`, and `RecordApproval` with the same `check_id`
records the person's approval, which the agent's repeated call consumes as an
exact match.

* `reason`: `repository_in_subtree` (the only value in revision 1; any other is
  `InvalidArgument`).
* Allowed: taskd only; any other caller, owner included, is `AccessDenied`.
* Only for an `allow` of this grant that consumed no exact match
  (`exact_match` false), and only once per `check_id`: a second `Escalate` for
  the same `check_id`, a `check_id` that answered `deny` or `needs_decision`,
  and one that answered `allow` with an exact match are `InvalidArgument`. So
  `Escalate` raises a verdict and never lowers one: a `deny` stays a `deny`.
* The step the `Check` debited stays debited, and the `Check`'s audit record
  is kept; `Escalate` writes its own.
* Errors: `AccessDenied`, `NotFound`, `InvalidArgument`.

```
Revoke(in s grant_id, in s reason)
```

Revokes the grant immediately.

* Allowed: owner, including in-task callers: reducing authority is always safe.

```
Get(in s grant_id, out s grant_json)
```

The grant with its current usage and state (`atenia.grant/1`), including the
remaining `uses` of each preapproved call. taskd uses it to give the toolhost
and the egress proxy the scope they need (internal interfaces).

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

Sent as a **unicast** signal (with a destination) to the owner's taskd, never
broadcast: other users on the system bus learn nothing about the grant.

## polkit actions

Shipped in `/usr/share/polkit-1/actions/org.atenia.capabilities.policy` (T019):

| Action | `allow_any` | `allow_inactive` | `allow_active` |
|---|---|---|---|
| `org.atenia.capabilities.grant-privileged` | `no` | `no` | `auth_admin_keep` |

The action carries the annotation `org.freedesktop.policykit.owner` =
`unix-user:atenia-capd`: without it, "only root can query whether a client
running as a different user is authorized for an action" (polkit(8)), and capd
does not run as root. taskd is a user service outside any logind session; polkit
is expected to attribute such a subject to the user's display session (logind's
display-session fallback). That was **not verified** for this draft: T019 checks
it on the pinned polkit, and that the authentication dialog appears in the
person's session.

## Audit

Every method that changes state, and every `Check`, writes a journal entry with
the fields listed in ADR-0005. Arguments are never logged.
