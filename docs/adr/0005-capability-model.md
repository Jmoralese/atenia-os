---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request; security review required)
---

# ADR-0005: Capability model — grants with scope, budget and expiry, checked per call by capd

## Context and Problem Statement

OVERVIEW §1 makes "permissions per task, not per application" non-negotiable. A
task receives a grant; when the task ends, the grant ends. We need to fix what a
grant contains, who may create, use and revoke it, and what exactly "checking a
call" means, precisely enough that T019 can implement it and T025 can attack it.

## Decision Drivers

* **Default deny.** Anything not in the grant is refused.
* **Grants only shrink.** Nothing a task does can widen its own grant.
* **Deterministic checks** that are a pure function of grant, request and policy,
  so they can be property-tested.
* **Unforgeable binding** between a grant and the processes that use it.
* **Irreversibility and taint** (OVERVIEW §1.2 and §1.3) are part of the check,
  not an afterthought.
* **Auditable**: every issue, check and revoke leaves a journal record that the
  person cannot mistake for something a task wrote.

## Considered Options

1. Grants held by a broker outside the user's trust domain, checked per call
   (`atenia-capd`).
2. Static per-application permissions (the Flatpak or Android model).
3. Pure object capabilities: the broker opens files and passes file
   descriptors, and tools never see paths.
4. A general policy language (for example Cedar or Rego) evaluated per call.

## Decision Outcome

Chosen option: **1, grants held by capd and checked per call**, with the shape,
roles and semantics below.

### Grant shape

```text
Grant
  id            ULID
  task_id       ULID
  owner_uid     u32                    the person the task runs for
  issued_at     timestamp (µs, UTC)
  expires_at    timestamp (µs, UTC)    absolute; default task end, hard cap 24 h
  state         active | revoked | expired | exhausted
  scope
    paths       [ { path: absolute, access: {read, write, create, delete}, recursive: bool } ]
    hosts       [ { host: name | "*." name, port: u16 (default 443), scheme: "https" } ]
    tools       [ { tool: id, actions: [name] } ]
    model       { remote: allow | deny }
    memory      { read: bool, write: bool }
    privileged  [ polkit action id ]
  budget
    steps                u32          tool calls
    input_tokens         u64
    output_tokens        u64
    money                { micros: u64, currency: ISO 4217 }
    wall_seconds         u32          summed over active periods (ADR-0004)
    memory_max_bytes     u64          enforced by systemd on the task slice
    cpu_quota_percent    u32          enforced by systemd
    tasks_max            u32          enforced by systemd
  preapproved   [ { tool, action, args_digest } ]   irreversible calls the person approved when issuing
  undo          { snapshots: [ { config, path } ], journal: bool }   undo coverage, set by taskd (ADR-0009)
```

Two tool IDs are reserved for AtenIA itself: `atenia.model` (action `call`,
checked for routerd) and `atenia.memory` (actions `search` and `remember`,
checked against `scope.memory`).

The exact types, field names and the versioned serialization belong to
`atenia-proto` (T010).

### Who may do what

capd identifies callers by uid and by systemd unit, from the pidfd the bus
returns (ADR-0003). A caller is **in a task** if its cgroup is inside any
`app-atenia-task-*.slice`.

| Method | Allowed caller | Notes |
|---|---|---|
| `Issue` | any process of `owner_uid` **not in a task** | Privileged scopes need polkit `org.atenia.capabilities.grant-privileged` (`auth_admin_keep`). Paths outside the owner's home also count as privileged, unless the administrator allows them in `/etc/atenia/capd.toml`. |
| `Attach` | a process of `owner_uid` in `atenia-tools-<task_id>.service` | Binds the grant to the caller's unique bus name. One attachment at a time; it ends when that connection closes. |
| `Check` | the attached connection (tool calls); `atenia-routerd.service` of `owner_uid` (tool `atenia.model`) | |
| `Charge` | `atenia-routerd.service` of `owner_uid` | Tokens and money used by a model call. |
| `RecordApproval` | `atenia-taskd.service` of `owner_uid` | Records the person's approval of one pending decision digest. |
| `Revoke` | any process of `owner_uid` | Reducing authority is always safe, so it is open to the owner. |
| `Get`, `List` | any process of `owner_uid`; root | |

* A process in a task can never issue, extend or approve anything. Task units
  cannot leave their cgroup: they run with `NoNewPrivileges=`, without the session
  bus, and without write access to the cgroup file system (ADR-0004).
* Other users get `AccessDenied` for every method on grants they do not own.

### Check semantics

A check request carries: `grant_id`, `tool`, `action`, the resources the call
touches (paths with the access needed, hosts), the integrity and confidentiality
labels of the arguments (ADR-0012), and `args_digest`.

* **Reversibility is not taken from the request.** capd loads the trusted tool
  manifests itself (`/usr/share/atenia/tools/*.toml` and `/etc/atenia/tools/`,
  ADR-0006) and takes the action's effect class from there: `read_only`,
  `reversible`, `reversible_if_undo`, `irreversible` or `egress`.
* `args_digest` is SHA-256 over the RFC 8785 canonical JSON form [rfc8785] of
  `{grant_id, tool, action, arguments}`. Decisions are bound to this digest
  (T024).

Evaluation, in order; the first rule that fails decides:

1. **Grant usable**: it exists, the caller is allowed (table above), `state` is
   `active` and now < `expires_at`. Otherwise `Deny(Expired | Revoked |
   NotAttached | AccessDenied)`.
2. **Tool and action in scope.** Otherwise `Deny(OutOfScope)`.
3. **Every resource in scope.**
   * Paths are compared **lexically**: absolute, normalized (no `.`, `..`, empty
     components or NUL), compared component by component. A request path is
     covered by a scope entry that equals it, or that is a recursive prefix of it
     ending at a component boundary, and whose access set contains the access
     needed.
   * Hosts match exactly, or match a `*.` entry for subdomains only; scheme must
     be `https` and the port must match.
   * Otherwise `Deny(OutOfScope)`.
4. **Budget available** for the dimension the call consumes. A check that
   allows a tool call debits one step atomically. Otherwise
   `Deny(BudgetExhausted)`.
5. **Effect class.** `reversible_if_undo` becomes `irreversible` when the
   grant's `undo` coverage does not include every path of the call (ADR-0009).
6. **Irreversibility and taint policy** (ADR-0012):
   * `irreversible`: allowed only if a recorded approval for this
     `args_digest` exists (consumed on use), or the digest is in `preapproved`
     **and** the arguments' integrity is `user` or higher. Otherwise
     `NeedsDecision(args_digest, reasons)`.
   * `egress` with confidentiality `private` and integrity below `user`:
     `NeedsDecision`.
7. `Allow(check_id)`.

`Deny` is final for that call. After `NeedsDecision`, taskd creates a decision
(Decisions1); if the person approves, taskd calls `RecordApproval`, and the same
call with the same digest passes rule 6 once.

### Lifetime

* taskd revokes the grant when the task reaches a final state. capd also expires
  it at `expires_at`. Revocation is immediate: the next `Check` fails.
* A grant never widens. If a task needs more, taskd proposes a **new** grant,
  the person approves it, capd issues it, and taskd restarts the task's units
  with the new file-system view.
* Grants are stored in `/var/lib/atenia-capd/grants.sqlite`
  (`StateDirectory=atenia-capd`); attachments are not persisted.

### Enforcement layers

capd's lexical check is the **policy** layer. It is not the only barrier:

1. The tools unit only has the grant's paths mounted (ADR-0004).
2. Each tool server runs under bubblewrap and Landlock with the grant's paths
   (ADR-0006). Landlock rules are attached to file hierarchies opened as file
   descriptors, so symlinks and `..` cannot reach outside them [landlock-doc].
3. capd decides whether each individual call is allowed, and whether it needs the
   person.

A bug in one layer is contained by the others. In particular, the lexical
comparison in capd never has to resolve symlinks in the person's home, which it
could not do safely from another mount namespace anyway.

### Audit

Every `Issue`, `Attach`, `Check` result, `Charge`, `RecordApproval` and
`Revoke` is written to the journal with structured fields: `ATENIA_GRANT`,
`ATENIA_TASK`, `ATENIA_TOOL`, `ATENIA_ACTION`, `ATENIA_RESULT`,
`ATENIA_REASON`, `ATENIA_ARGS_DIGEST`. Arguments themselves are not logged: they
may contain private data, and the person can see them in the task's trace.
Readers trust entries whose `_SYSTEMD_UNIT=atenia-capd.service` and whose `_UID`
is the `atenia-capd` user; fields prefixed with an underscore "are implicitly
added by the journal and cannot be altered by client code" [journal-fields].

### Consequences

* Good, because default deny, monotonic grants and a pure check function make
  the core property easy to state and to property-test: no check passes outside
  the scope or after expiry.
* Good, because a task cannot authorize itself: issuing, extending and approving
  are refused for callers inside a task.
* Good, because the audit trail lives outside the user's control.
* Bad, because every tool call is a system-bus round trip; acceptable for
  agent-paced calls, and measured in T019.
* Bad, because path scopes are lexical; a grant on `~/Documents` does not follow
  a symlink that points elsewhere. This is deliberate, and documented for users.
* Bad, because rule ordering and policy are hard-coded in Rust rather than in a
  policy language, so administrators can tune only what `capd.toml` exposes.

### Confirmation

* T019 property tests: for random grants and requests, no `Allow` outside the
  scope, after expiry, after revoke, or beyond budget.
* T019: a process from another unit cannot attach to or use a grant it does not
  own; a process inside a task cannot call `Issue` or `RecordApproval`.
* T024: approving decision A cannot authorize a call with a different digest.
* T025 maps each attack to the rule that stops it.

## Pros and Cons of the Options

### 1. Grants in capd, checked per call

* Good, because it implements "permissions per task" directly and keeps the
  authority outside the task.
* Bad, because the per-call check depends on the toolhost asking. The sandbox
  layers make skipping the check useless for anything outside the grant, but a
  compromised toolhost could skip the irreversibility gate within the grant's
  paths. That is a residual risk for T003.

### 2. Static per-application permissions

* Good, because the model is well known.
* Bad, because it grants authority to programs for their whole lifetime, which
  is exactly what OVERVIEW §1 rejects.

### 3. Pure object capabilities (file descriptors only)

* Good, because it is the strongest model: no ambient path authority at all.
* Bad, because MCP tools take paths and URLs as arguments; every tool would have
  to be rewritten around descriptors, and third-party MCP servers could not run.
* Neutral, because built-in tools can move towards it later without changing the
  grant model.

### 4. A general policy language

* Good, because administrators could write rules without code changes.
* Bad, because it adds a large dependency and a second language to audit at the
  most security-critical point, before we know which rules people need.
* Neutral, because a later ADR can add one once real policies exist.

## More Information

Sources (retrieved 2026-11-28):

* [rfc8785] RFC 8785, JSON Canonicalization Scheme (JCS):
  <https://www.rfc-editor.org/rfc/rfc8785>
* [landlock-doc] "Landlock: unprivileged access control", Linux 7.2
  documentation: <https://kernel.org/doc/html/v7.2/userspace-api/landlock.html>
* [journal-fields] `systemd.journal-fields(7)`:
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html>
* D-Bus draft: [Capabilities1](../architecture/dbus/Capabilities1.md).
