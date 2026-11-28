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
* **No authority from inside the task.** The inputs that decide a check (the
  caller, the labels, the arguments that will run) must not come from a
  component that reads untrusted data.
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
    paths       [ { path: absolute, access: {read, write, create, delete}, recursive: bool,
                    public: bool (default false),
                    dev: u64, ino: u64, mount_id: u64 } ]   identity of the resolved root (below)
    hosts       [ { host: name | "*." name, port: u16 (default 443), scheme: "https",
                    tools: [tool id] (default: every tool in scope with network = "proxy") } ]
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
  preapproved   [ { tool, action, arguments: JSON object, uses: u32 (default 1),
                    args_digest (computed by capd) } ]
  undo
    snapshots   [ { config, path, excluded: [path] } ]   pre snapshots taskd took (ADR-0009)
    journal     [ path ]                                  roots taskd journals (ADR-0009)
```

* `public` on a path marks content the person declared public when approving the
  grant; everything else under `paths` is `private` (ADR-0012).
* `preapproved` entries carry the **full** call, never a bare digest. capd
  canonicalizes the arguments (below), assigns the grant ID, and only then
  computes each `args_digest` itself. The `grant` decision shows each entry's
  tool, action, canonical arguments and `uses` verbatim (Decisions1).

Two tool IDs are reserved for AtenIA itself: `atenia.model` (action `call`,
checked for routerd) and `atenia.memory` (actions `search` and `remember`,
checked against `scope.memory`, served by taskd).

The exact types, field names and the versioned serialization belong to
`atenia-proto` (T010).

### Grant paths are resolved without following links

capd compares paths by name, but the kernel binds and confines **directories**:
systemd's `BindPaths=`, bubblewrap's `--bind` and Landlock's rules all act on
whatever the name resolves to. If a grant root's name went through a symbolic
link, the policy and the kernel would disagree about what was granted. A tool in
one task could, for example, create `~/Documents/proj -> /run/user/<uid>` (a
reversible action), and a later grant on the harmless-looking
`~/Documents/proj` would bind the person's runtime directory, with the session
bus, into a task.

So taskd resolves every grant path itself, before it shows the `grant` decision
and again just before `Issue`:

* It walks the path from a descriptor of `/` one component at a time with
  `openat2(2)` (`O_PATH | O_NOFOLLOW`, `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_MAGICLINKS`) [openat2]. With these flags a symbolic link is never
  followed; for a trailing link the kernel returns a descriptor of the link
  itself [openat2].
* **A path with a symbolic-link component is refused.** The `grant` decision
  shows it as refused, with the component and the link's target; the planner may
  propose the target instead, which is then resolved and checked in its own right
  (privilege, protected paths, undo coverage).
* Mount crossings are detected by comparing the mount ID of each component with
  its parent's (`statx(2)`, `STATX_MNT_ID`) [statx]. They are allowed (the home
  is usually its own mount), but the root's mount, from `/proc/self/mountinfo`,
  and its device are what the privileged check below and the undo coverage
  (ADR-0009) are computed from, not its name.
* taskd records the root's `(st_dev, st_ino)` and mount ID in the grant request,
  and capd stores them in the scope entry. The tools unit and each tool sandbox
  check that every bound root has exactly that identity before anything runs
  in them (ADR-0004, ADR-0006), so a link swapped in after the decision makes the
  unit abort instead of binding something else. The grant follows the
  directory, not its name.

### Protected paths

A grant on the home directory, or on `~/.config`, would otherwise reach places
that give code execution outside every sandbox, or that hold AtenIA's own trusted
state. A unit in `~/.config/systemd/user/` runs at the next login, unconfined, and
a home snapshot would still count the write as reversible. A fact written into
memd's store with a forged `(user, public)` label would launder taint for every
later task. A provider's base URL changed in `$XDG_CONFIG_HOME/atenia/providers/`
would send every later remote call to an attacker.

capd therefore keeps a list of **protected paths**:

* The vendor list ships in `/usr/share/atenia/capd.toml`. The administrator can
  **add** entries in `/etc/atenia/capd.toml`; no layer can remove one, and there
  is no user layer. Entries are relative to the owner's home or to an XDG base
  directory. taskd adds, at `Issue`, the person's actual XDG directories when
  they are not the defaults, and the targets of any symbolic links the person
  set up for protected entries (dotfile managers often link `~/.config` or
  `~/.bashrc` elsewhere). taskd can only add.
* **Never grantable** (capd answers `PolicyDenied`, whatever polkit says):
  AtenIA's own state, `$XDG_CONFIG_HOME/atenia`, `$XDG_DATA_HOME/atenia` (memd's
  store) and `$XDG_STATE_HOME/atenia` (taskd's database with the stored context
  labels, traces and the undo journal), and the home's snapshots,
  `~/.snapshots` (ADR-0009).
* **Grantable only as a privileged scope** (polkit, as for paths outside the
  home), at least: `$XDG_CONFIG_HOME/systemd` and `$XDG_DATA_HOME/systemd`
  (user units) [sd-unit], `$XDG_CONFIG_HOME/environment.d` [env-d],
  `$XDG_CONFIG_HOME/autostart` [autostart], `$XDG_DATA_HOME/dbus-1` (session
  services, which can replace any activatable service, AtenIA's own included)
  [dbus-daemon], `$XDG_DATA_HOME/applications`, `$XDG_CONFIG_HOME/labwc`,
  `~/.local/bin`, `~/.ssh`, `~/.gnupg`, `~/.gitconfig`, `$XDG_CONFIG_HOME/git`,
  `~/.pam_environment`, and the shell start-up files (`~/.profile`,
  `~/.bash_profile`, `~/.bash_login`, `~/.bashrc`, `~/.bash_logout`,
  `~/.zshenv`, `~/.zprofile`, `~/.zshrc`, `~/.zlogin`, `~/.zlogout`,
  `$XDG_CONFIG_HOME/fish`). T019 ships the full vendor list; T025 attacks it;
  adding an entry is an ordinary pull request.

How the list is enforced:

1. **Issue.** A grant path equal to or below a never-grantable entry is
   `PolicyDenied`; one equal to or below another protected entry is a privileged
   scope. A grant path that is an **ancestor** of protected entries (for example
   `~`) is allowed, and the protected subtrees are masked in the task (3).
2. **Check.** Under an ancestor grant, a request path equal to or below a
   protected entry is `Deny(Protected)` (rule 3): the ancestor's scope entry
   never covers it. Under a privileged scope entry that names a protected path,
   every write, create or delete there is `irreversible` (rule 5), whatever the
   undo coverage, so each one needs a decision.
3. **Kernel.** Landlock cannot carve an exception out of an allowed hierarchy,
   so the protected subtrees are removed from the task's view instead: the tools
   unit masks them and makes their ancestors mount points (ADR-0004), and the
   toolhost re-masks them in every tool sandbox (ADR-0006).

### Who may do what

capd identifies callers by uid and by systemd unit, from the pidfd the bus
returns (ADR-0003). It reads the caller's cgroup from that pidfd **at every
call**, never caching it per connection, and then checks the pidfd is still
alive. Callers are recognised by an **allow-list** of exact units of
`owner_uid`'s user manager; anything else gets only what any process of the
owner may do:

| Class | Recognised by |
|---|---|
| taskd | cgroup is exactly `/user.slice/user-<uid>.slice/user@<uid>.service/app.slice/atenia-taskd.service` (the unit file sets `Slice=app.slice`) |
| routerd | cgroup is exactly `.../user@<uid>.service/app.slice/atenia-routerd.service` |
| in-task | cgroup is inside any `app-atenia-task-*.slice`; refused everything except `Revoke`, whatever else matches |

| Method | Allowed caller | Notes |
|---|---|---|
| `Issue` | taskd of `owner_uid` | taskd issues a grant only after the person approved the `grant` decision. Privileged scopes need polkit `org.atenia.capabilities.grant-privileged` (`auth_admin_keep`). Paths outside the owner's home also count as privileged, unless the administrator allows them in `/etc/atenia/capd.toml`, and so do protected paths. Every path must come resolved, with its identity (above). |
| `Check` | taskd of `owner_uid` (tool calls, `atenia.memory`); routerd of `owner_uid` (`atenia.model` only) | |
| `Charge` | routerd of `owner_uid` | Tokens and money used by a model call. |
| `RecordApproval` | taskd of `owner_uid` | Records the person's approval of one pending `NeedsDecision`. |
| `Revoke` | any process of `owner_uid` | Reducing authority is always safe, so it is open to the owner. |
| `Get`, `List` | any process of `owner_uid`; root | |

* **No task process reaches capd at all**: task units have no system bus
  (`TemporaryFileSystem=/run`, ADR-0004). The `in-task` refusal is a second
  layer.
* **What the classification is worth.** It tells AtenIA's own services apart
  from processes that AtenIA confines. It is only as strong as the rule that
  task processes cannot write the cgroup file system (ADR-0004: hidden with
  `InaccessiblePaths=/sys/fs/cgroup`, tested in T013): a process that can write
  `cgroup.procs` in the owner's delegated subtree can move itself into
  `atenia-taskd.service`. The person's own unconfined programs can do exactly
  that; they are the person's trust domain, which AtenIA does not defend against
  itself (ADR-0003).
* Other users get `AccessDenied` for every method on grants they do not own.

### Check semantics

A check request carries `grant_id`, `tool`, `action`, the arguments as JSON, and
the integrity and confidentiality **labels taskd computed** for the arguments
(ADR-0012). Labels are accepted only from taskd; no component inside the task
ever supplies them.

* **Strict parsing.** capd parses the arguments as I-JSON [rfc7493] and rejects
  with `InvalidArgument`: duplicate member names, invalid UTF-8, escaped lone
  surrogates or noncharacters, numbers outside the range of an IEEE 754 double,
  integers outside ±(2⁵³−1), nesting deeper than 32 levels, and documents larger
  than 1 MiB. RFC 8785 is defined for I-JSON input [rfc8785], so nothing else is
  canonicalized. Numbers are then serialized as RFC 8785 prescribes, and the tool
  receives that serialization, not the original text.
* **Canonical form is what runs.** capd computes the RFC 8785 canonical bytes of
  the arguments and returns them. taskd forwards exactly those bytes to the
  toolhost, which places them verbatim as the `arguments` of the MCP
  `tools/call` (ADR-0006). The decision shows the same bytes. A parser
  differential between capd and a tool can no longer make the approved call and
  the executed call differ.
* **Resources come from the canonical form.** capd extracts paths and hosts with
  the manifest's JSON pointers from the same parsed value it canonicalized.
* **Reversibility is not taken from the request.** capd loads the trusted tool
  manifests itself (`/usr/share/atenia/tools/*.toml` and `/etc/atenia/tools/`,
  ADR-0006) and takes the action's effect class, `network` and `journal`
  declarations from there.
* `args_digest` is SHA-256 over the RFC 8785 canonical JSON form of
  `{grant_id, tool, action, arguments}`, computed by capd. Decisions are bound
  to it (T024). capd never accepts a digest from a caller.

Evaluation, in order; the first rule that fails decides:

1. **Grant usable**: it exists, the caller is allowed (table above), `state` is
   `active` and now < `expires_at`. Otherwise `Deny(Expired | Revoked |
   AccessDenied)`.
2. **Tool and action in scope.** Otherwise `Deny(OutOfScope)`.
3. **Every resource in scope.**
   * Paths are compared **lexically**: absolute, normalized (no `.`, `..`, empty
     components or NUL), compared component by component. A request path is
     covered by a scope entry that equals it, or that is a recursive prefix of it
     ending at a component boundary, and whose access set contains the access
     needed.
   * A request path equal to or below a protected path is covered only by a
     scope entry that is itself equal to or below that protected path (a
     privileged entry). Otherwise `Deny(Protected)`.
   * Hosts match exactly, or match a `*.` entry for subdomains only; scheme must
     be `https`, the port must match, and the entry's `tools` must include the
     calling tool.
   * Otherwise `Deny(OutOfScope)`.
4. **Budget available** for the dimension the call consumes. A check that
   allows a tool call debits one step atomically. Otherwise
   `Deny(BudgetExhausted)`.
5. **Effective class**, computed by capd:
   * **irreversible** if the action is declared `irreversible`, or writes,
     creates or deletes a path equal to or below a protected path, or is
     declared `reversible_if_undo` and some path it writes, creates or deletes
     is **not covered**. A path is covered only (a) by a pre snapshot in `undo.snapshots`
     whose `path` is a component-boundary prefix of it and none of whose
     `excluded` entries is, or (b) by the journal, when the action's manifest
     declares `journal = true` and a root in `undo.journal` is a prefix of the
     path (ADR-0009). With (b) the verdict carries the paths taskd must journal
     before forwarding. Coverage is decided on names; before forwarding, taskd
     checks that each such path still resolves beneath its root without links
     or device changes, and does not forward the call otherwise (ADR-0009, the
     write record).
   * **egress-capable** if the action is declared `egress`, **or** the tool's
     manifest has `network = "proxy"`, whatever effect the action declares: a
     "read-only" fetch still sends its URL, headers and name lookups off the
     machine.
   * The **effective confidentiality** of an egress-capable call is the join of
     the arguments' confidentiality and the confidentiality of every path bound
     into that tool's sandbox, which includes every path its pointers name. The
     tool's server process holds all of them for the whole task (ADR-0006), so
     any of its calls may read any of them. A path is `private` unless its scope
     entry has `public = true`.
6. **Irreversibility and taint policy** (ADR-0012). An **exact match** is a
   recorded approval for this `args_digest`, or a `preapproved` entry with this
   digest and `uses` left. An exact match is `user` integrity by construction:
   the person approved these exact bytes.
   * irreversible without an exact match: `NeedsDecision(irreversible)`.
   * egress-capable, effective confidentiality `private`, argument integrity
     below `user`, and no exact match: `NeedsDecision(private_egress)`.
   * Both reasons are reported when both apply; one approval covers the call.
7. `Allow(check_id)`. If an exact match was used, capd consumes it in the same
   transaction: a recorded approval is deleted, a `preapproved` entry's `uses`
   is decremented.

`Deny` is final for that call. After `NeedsDecision`, taskd creates a decision
(Decisions1); if the person approves, taskd calls `RecordApproval` with the
`check_id` of that verdict, and capd records an approval for the digest it
computed then. The same call with the same digest then passes rule 6 **once**;
repeating it needs a new decision.

### Lifetime

* taskd revokes the grant when the task reaches a final state. capd also expires
  it at `expires_at`. Revocation is immediate: the next `Check` fails. Pending
  approvals and unused `preapproved` entries end with the grant.
* A grant never widens. If a task needs more, taskd proposes a **new** grant,
  the person approves it, capd issues it, and taskd restarts the task's units
  with the new file-system view.
* Grants are stored in `/var/lib/atenia-capd/grants.sqlite`
  (`StateDirectory=atenia-capd`).

### Enforcement layers

capd's lexical check is the **policy** layer, and taskd forwards only calls capd
allowed. Neither is the only barrier:

1. The tools unit only has the grant's paths mounted, no bus, and no host
   network (ADR-0004).
2. Each tool server runs under bubblewrap and Landlock with the paths its tool
   can use (ADR-0006). Landlock rules are attached to file hierarchies opened as
   file descriptors, so symlinks and `..` cannot reach outside them
   [landlock-doc]. Its network is only the egress proxy, which accepts
   connections only to that tool's granted hosts and only while taskd has an
   allowed call to that tool in flight.
3. capd decides whether each individual call is allowed, and whether it needs the
   person.

A bug in one layer is contained by the others. In particular, the lexical
comparison in capd never has to resolve symlinks in the person's home, which it
could not do safely from another mount namespace anyway: taskd, which runs in
the person's mount namespace, resolves the grant roots (above) and every path a
call writes (ADR-0009) without following links.

### Audit

Every `Issue`, `Check` result, `Charge`, `RecordApproval` and `Revoke` is
written to the journal with structured fields: `ATENIA_GRANT`, `ATENIA_TASK`,
`ATENIA_TOOL`, `ATENIA_ACTION`, `ATENIA_RESULT`, `ATENIA_REASON`,
`ATENIA_ARGS_DIGEST`, `ATENIA_CHECK`. Arguments themselves are not logged: they
may contain private data, and the person can see them in the task's trace.
Readers trust entries whose `_SYSTEMD_UNIT=atenia-capd.service` and whose `_UID`
is the `atenia-capd` user; fields prefixed with an underscore "are implicitly
added by the journal and cannot be altered by client code" [journal-fields].

### Consequences

* Good, because default deny, monotonic grants and a pure check function make
  the core property easy to state and to property-test: no check passes outside
  the scope or after expiry.
* Good, because a task cannot authorize itself: no task process reaches capd,
  and issuing and approving are allowed only to taskd's unit.
* Good, because the labels, the digest and the bytes that run are all produced
  outside the task, by taskd and capd.
* Good, because approvals are single-use and preapprovals are counted, so
  injected content cannot repeat an approved payment or deletion.
* Good, because the audit trail lives outside the user's control.
* Bad, because every tool call is a system-bus round trip from taskd; acceptable
  for agent-paced calls, and measured in T019.
* Good, because the grant decision, capd's names and the kernel's binds all
  refer to the same directories: a grant root with a link in it is refused, and
  a root swapped after the decision stops the unit.
* Good, because no grant, however broad, reaches AtenIA's own state, the home's
  snapshots, or the places where a write turns into code that runs outside every
  sandbox.
* Bad, because path scopes are lexical; a grant on `~/Documents` does not follow
  a symlink that points elsewhere, and a grant path with a link in it is refused
  rather than followed. This is deliberate, and documented for users.
* Bad, because the protected list is a list: a code-execution location missing
  from it is reachable under an ancestor grant until someone adds it. T025 keeps
  hunting for them.
* Bad, because a grant on the home directory itself cannot create entries
  directly in the home (ADR-0004), which surprises people who tidy up `~`.
* Bad, because counting every network tool as egress-capable, and every
  unmarked path as private, raises more decisions (ADR-0012).
* Bad, because rule ordering and policy are hard-coded in Rust rather than in a
  policy language, so administrators can tune only what `capd.toml` exposes.

### Confirmation

* T019 property tests: for random grants and requests, no `Allow` outside the
  scope, after expiry, after revoke, or beyond budget.
* T019: only taskd's unit can call `Issue`, `Check` (tool calls) and
  `RecordApproval`, and only routerd's unit can call `Charge`; a process of the
  owner in any other unit, and any process in a task slice, gets
  `AccessDenied`; capd refuses when `ProcessFD` is missing.
* T019: a connection opened from taskd's cgroup whose process an unconfined
  helper then moves into a task slice is refused at its next call (no cached
  classification).
* T019 and T025: duplicate keys, lone surrogates, invalid UTF-8, out-of-range
  numbers, excessive depth and size are rejected; the bytes the tool receives
  equal the canonical bytes capd digested (differential test against at least
  one third-party MCP server's JSON parser).
* T024: approving decision A cannot authorize a call with a different digest; a
  recorded approval allows its call once; a `preapproved` call cannot run more
  times than its `uses`.
* T023: a `read_only` action of a tool with `network = "proxy"` from a tainted,
  private context needs a decision.
* T019: a grant whose path has a component that is a symbolic link to
  `$XDG_RUNTIME_DIR`, to removable media under `/run/media`, or to `~` is
  refused, and the `grant` decision shows the link's target; `Issue` without
  the root's identity is `InvalidArgument`.
* T019: `Issue` on `$XDG_STATE_HOME/atenia`, `$XDG_DATA_HOME/atenia`,
  `$XDG_CONFIG_HOME/atenia` or `~/.snapshots` is `PolicyDenied`, also with
  polkit; on `~/.config/systemd/user` it needs polkit; an administrator entry
  in `/etc/atenia/capd.toml` adds a protected path and cannot remove one.
* T019 and T023: under a grant on `~` with write access, `Check` for writes to
  `~/.config/systemd/user/x.service`, `~/.bashrc`, `$XDG_STATE_HOME/atenia/`
  and memd's store is `Deny(Protected)`; under a privileged grant that names
  `~/.config/systemd/user`, a write there is `irreversible`.
* T020: a test tool in a task granted `~` cannot write, create, rename or
  remove anything in `~/.config/systemd/user/`, `$XDG_STATE_HOME/atenia/` or
  memd's store, cannot rename `~/.config` or `~/.local` away, and cannot create
  `~/.bash_profile`.
* T025 maps each attack to the rule that stops it.

## Pros and Cons of the Options

### 1. Grants in capd, checked per call

* Good, because it implements "permissions per task" directly and keeps the
  authority outside the task.
* Bad, because the per-call check is enforced by taskd forwarding only allowed
  calls, and the tool servers run inside the toolhost's unit. A toolhost
  compromised through a malicious MCP server holds the tool servers' authority
  within the grant: it can run **irreversible actions** on the grant's paths,
  and send **private data** it can read there to the grant's hosts while a call
  to a network tool is in flight, both without a decision. The kernel layers
  bound this to the grant; snapper's pre snapshots, taken by taskd outside the
  task, still allow undoing file changes on btrfs. This is a residual risk for
  T003.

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
* [rfc7493] RFC 7493, The I-JSON Message Format (no duplicate names, no
  surrogates or noncharacters, IEEE 754 double range, integers within
  ±(2⁵³−1)): <https://www.rfc-editor.org/rfc/rfc7493>
* [landlock-doc] "Landlock: unprivileged access control", Linux 7.2
  documentation: <https://kernel.org/doc/html/v7.2/userspace-api/landlock.html>
* [journal-fields] `systemd.journal-fields(7)`:
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html>
* [openat2] `openat2(2)` (`RESOLVE_NO_SYMLINKS` "implies RESOLVE_NO_MAGICLINKS";
  with `O_PATH | O_NOFOLLOW` a trailing link yields "an O_PATH file descriptor
  referencing the symbolic link"): <https://man7.org/linux/man-pages/man2/openat2.2.html>
* [statx] `statx(2)` (`STATX_MNT_ID`, `stx_mnt_id`):
  <https://man7.org/linux/man-pages/man2/statx.2.html>
* [sd-unit] `systemd.unit(5)`, "Unit File Load Path" (user units in
  `$XDG_CONFIG_HOME/systemd/user` and `$XDG_DATA_HOME/systemd/user`):
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html>
* [env-d] `environment.d(5)` (`$XDG_CONFIG_HOME/environment.d/*.conf`):
  <https://www.freedesktop.org/software/systemd/man/latest/environment.d.html>
* [autostart] Desktop Application Autostart Specification
  (`$XDG_CONFIG_HOME/autostart`):
  <https://specifications.freedesktop.org/autostart-spec/latest/>
* [dbus-daemon] `dbus-daemon(1)`, standard session service directories
  (`$XDG_DATA_HOME/dbus-1/services`):
  <https://dbus.freedesktop.org/doc/dbus-daemon.1.html>
* D-Bus draft: [Capabilities1](../architecture/dbus/Capabilities1.md).
