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

A grant of another uid is `AccessDenied` to every caller but root (threat
model C23); an ID that does not exist is `NotFound`. Root sees every grant
(`Get`, `List`) and is refused, with `AccessDenied`, the methods only the
owner's taskd or routerd may call.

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
  for authentication; without it, missing authorization fails at once. If
  polkit cannot be reached or does not answer "authorized", the request is
  `AccessDenied` (fail closed).
* A host entry that is a literal address is classified as ADR-0015 §3 says:
  loopback, unspecified, link-local, multicast and broadcast addresses (also
  embedded in an IPv4-mapped, IPv4-compatible or well-known-prefix NAT64
  `64:ff9b::/96` address) are `PolicyDenied`; any other address outside the
  global unicast space needs polkit as above. An address in the local-use
  NAT64 prefix `64:ff9b:1::/48` (RFC 8215) may embed its IPv4 address under
  any RFC 6052 layout and may map to private addresses, so it is never an
  ordinary entry: it is `PolicyDenied` when the IPv4 address it embeds under
  any layout that fits the prefix (/48, /56, /64 or /96) is one of those, and
  needs polkit otherwise.
* The optional member `protected` of the request holds what taskd adds to the
  protected paths (ADR-0005 tier 2): `xdg_config_home`, `xdg_data_home`,
  `xdg_state_home` and `xdg_cache_home` when the person's XDG directories are
  not the defaults, and `paths`, the targets of links the person set up for
  protected entries. It can only add: capd computes the defaults itself from
  the owner's home in the user database, never from the request. The tier-1
  directories (`atenia` below the XDG config, data and state directories) are
  derived from both the defaults and the additions.
* Every preapproved call must be in scope, have `uses` ≥ 1 and name every
  path its action's pointers declare; capd stores its arguments in canonical
  form.
* At most `max_active_grants` active grants per uid (default 64): beyond it,
  `PolicyDenied` with a message that starts with `too_many_grants`
  (see [Limits](#limits)).
* Errors: `AccessDenied`, `InvalidArgument`, `PolicyDenied`, `Unavailable`.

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
  than 32 levels and more than 1 MiB are `InvalidArgument`. I-JSON numbers
  are doubles, so a number is an integer by its value, whatever its spelling:
  `9007199254740992`, `1e16`, `1E30` and `9007199254740991.9` (the double
  2⁵³) are all refused. Every double of magnitude 2⁵³ or more is an integer,
  so no accepted number lies outside ±(2⁵³−1), and `canonical_arguments` are
  always acceptable to `Check` itself. capd then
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
* `allow` of a tool call or an `atenia.memory` call debits one step from the
  budget atomically; a model call is charged afterwards with `Charge`. An
  `allow` consumes the exact match for its digest whenever there is one, the
  recorded approval first, else one use of the first matching `preapproved`
  entry, even when the call would have been allowed without it, and then
  reports `exact_match` true. The step that uses the last of the budget leaves
  the grant `active`, so taskd can still `Escalate` that call; the next tool
  call is `deny` (`budget_exhausted`).
* A `path` pointer that names nothing, or something other than a string with
  an absolute, normalized path, is `InvalidArgument`: capd cannot check a path
  it cannot see.
* Host entries are not checked here: the manifest format (ADR-0006) has no
  pointer for a call's host, so the egress proxy enforces `scope.hosts`
  (ADR-0005, enforcement layer 2).
* A `deny` is audited but not stored, so its `check_id` can be neither
  approved nor escalated.
* Model calls use the reserved tool `atenia.model`, action `call`, arguments
  `{"provider", "model", "remote"}`; capd checks `scope.model` and the token and
  money budget. `labels` are not used for them: the confidentiality rule for
  remote calls is applied by routerd's privacy mode (ADR-0007), so there is one
  place for it.
* Allowed: taskd for tool calls and `atenia.memory`; routerd for `atenia.model`
  only.
* Errors: `AccessDenied`, `NotFound`, `InvalidArgument` (bad JSON, limits, unknown
  tool or action), `PolicyDenied` (`rate_limited`, see [Limits](#limits)).
  Policy outcomes are verdicts, not errors.

```
Charge(in s grant_id, in a{st} amounts)
```

Adds usage: keys `input_tokens`, `output_tokens`, `money_micros`. When a
dimension that was charged reaches its budget, the grant's state becomes
`exhausted`, capd sends `GrantStateChanged`, and later checks are `deny`
(`budget_exhausted`).

* Allowed: routerd.
* Errors: `AccessDenied`, `NotFound`, `Expired`, `Revoked`, `BudgetExhausted`.

```
RecordApproval(in s grant_id, in s check_id, in s decision_id)
```

Records that the person approved the call that `check_id` answered with
`needs_decision`. capd looks up the digest it computed for that check; the next
`Check` with the same digest passes rule 6 **once**, then the approval is
consumed.

* Allowed: taskd (never in-task).
* Errors: `AccessDenied`, `NotFound`, `Expired`, `Revoked`, `BudgetExhausted`
  (the grant ended after the `Check`), `InvalidArgument` (`check_id` is not a
  pending `needs_decision` of this grant, or was already approved).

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
* An escalated check counts as a pending approval (see [Limits](#limits)).
* Errors: `AccessDenied`, `NotFound`, `Expired`, `Revoked`, `BudgetExhausted`
  (the grant ended after the `Check`), `InvalidArgument`, `PolicyDenied`
  (`rate_limited`). taskd treats any error as a refusal and never forwards the
  call (internal interfaces, `ToolCall`).

```
Revoke(in s grant_id, in s reason)
```

Revokes the grant immediately. Revoking a grant that already ended changes
nothing and is not an error.

* `reason`: empty, or at most 64 characters of `a-z`, `0-9`, `_`, `.` and `-`
  (it goes into the audit record and the signal); anything else is
  `InvalidArgument`.
* Allowed: owner, including in-task callers: reducing authority is always safe.
* Errors: `AccessDenied`, `NotFound`, `InvalidArgument`.

```
Get(in s grant_id, out s grant_json)
```

The grant with its current usage and state (`atenia.grant/1`), including the
remaining `uses` of each preapproved call. taskd uses it to give the toolhost
and the egress proxy the scope they need (internal interfaces).

* Allowed: owner (any of its processes but in-task ones); root.

```
List(in s cursor, in u limit, out a(ssstt) grants, out s next_cursor)
```

The caller's grants: `(grant_id, task_id, state, issued_at, expires_at)`.

* Allowed: any caller but in-task ones, for their own uid; root sees all.
* Ordered by grant ID; `next_cursor` is the last grant ID of the page.

## Limits

ADR-0015 §7. capd counts per uid, with the defaults below, which
`/etc/atenia/capd.toml` can change (`[limits]`):

| Limit | Default | Beyond it |
|---|---|---|
| calls to capd in any one second | 50 | every method is `PolicyDenied`, message starting with `rate_limited` |
| active grants | 64 | `Issue` is `PolicyDenied`, message starting with `too_many_grants` |
| pending approvals: `needs_decision` and escalated checks waiting for `RecordApproval`, and recorded approvals not yet used | 256 | a `Check` that would answer `needs_decision`, and `Escalate`, are `PolicyDenied`, message starting with `rate_limited` |

These are **D-Bus errors only, never a `deny` verdict** (follow-up #51): a
limit says nothing about the call, only about how much the uid asks of capd,
so `DENY_REASONS` does not include them. Other uids are unaffected. A grant
that ends frees its place at once.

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
broadcast: other users on the system bus learn nothing about the grant. The
destination is the unique name of the taskd connection that issued the grant;
capd sends it when the grant is revoked, expires or is exhausted.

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
the fields listed in ADR-0005 (`ATENIA_GRANT`, `ATENIA_TASK`, `ATENIA_TOOL`,
`ATENIA_ACTION`, `ATENIA_RESULT`, `ATENIA_REASON`, `ATENIA_ARGS_DIGEST`,
`ATENIA_CHECK`), plus `ATENIA_OPERATION` (the method, or `expire`,
`exhaust` and `rate_limit`) and `ATENIA_CALLER_UID`. Fields that do not
apply are absent. Every call to a method other than `Get` and `List` that
capd refuses once it knows the caller's uid is audited too, with
`ATENIA_RESULT=refused` and the error's catalog code (or the more specific
`rate_limited` or `too_many_grants`) as `ATENIA_REASON`; a call over the rate
limit is one `rate_limit` entry. Arguments are never logged. A reader trusts an entry when
the journal's own fields say it came from capd (`_SYSTEMD_UNIT=atenia-capd.service`
and the `_UID` of `atenia-capd`), which no client can set.
