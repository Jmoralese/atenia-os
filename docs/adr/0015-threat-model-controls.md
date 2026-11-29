---
status: accepted
date: 2026-11-28
decision-makers: architect agent (T003 threat model; security review required)
---

# ADR-0015: Controls added by the threat model

## Context and Problem Statement

The threat model ([docs/security/THREAT_MODEL.md](../security/THREAT_MODEL.md),
T003) walks every component of OVERVIEW §3 with STRIDE and every actor of the
backlog. Most threats are met by ADR-0003 to ADR-0012 and by ADR-0014 (serial
autologin only on test images). Ten are not: four were
raised in the review of T002 and recorded as follow-up issues #6 to #9, and six
were found while writing the threat model. Each needs a decision before the
task that implements the component starts, so that T025 has something exact to
attack.

This ADR adds those controls. It **refines** ADR-0004, ADR-0005, ADR-0006,
ADR-0007, ADR-0008, ADR-0009 and the interface drafts in
[docs/architecture/dbus/](../architecture/dbus/README.md); it supersedes none of
them, because every rule here adds a check and removes none. Where this ADR and
an earlier one disagree, this one wins, and the implementing task updates the
interface draft (T010, T019).

## Decision Drivers

* **A stated property must not depend on an unstated detail** (follow-up #9).
* **Fail closed**, as the earlier ADRs do: when a check cannot be made, the call
  needs the person or is refused.
* **Reuse kernel and systemd mechanisms** before adding code (hard limit 6).
* **Cheap for the person**: a control that adds decisions in common tasks needs
  a reason that the person would accept.
* **Testable**: every rule names the task that implements it and the T025 case
  that attacks it (threat model §6 and §10).

## Considered Options

1. **One ADR that adds the controls**, refining the earlier ADRs without
   rewriting them.
2. **A superseding version of each affected ADR** (0004, 0005, 0006, 0007, 0008,
   0009) with the controls merged in.
3. **No new controls**: record the ten threats as residual risks.

## Decision Outcome

Chosen option: **1**. Option 2 would rewrite six accepted ADRs, most of whose
text does not change, and the ADR rules forbid rewriting an accepted ADR;
reviewers would have to diff 2 500 lines to find ten rules. Option 3 is honest
but leaves cheap, well-understood fixes undone; the threat model still lists
what remains after these controls (§9, residual risks).

Each section states the rule, why, the alternatives that were weighed, and how
it is confirmed.

### 1. Repository execution points below directories that a call moves or copies into place (follow-up #6)

**Problem.** ADR-0005 tier 3 matches the names capd extracts. A `journal = true`
move of a directory `x`, which already contains `.git/config` with
`core.fsmonitor` set, to `~/src/app/sub` is checked as a create of
`~/src/app/sub` only. The move makes a new repository there without a
decision, and the person's shell prompt runs the fsmonitor command when they
enter the directory.

**Rule.** When a call has at least one path with `write` or `create` access,
taskd, while it resolves the call's paths (ADR-0009, the write record), also
walks **every directory among the call's paths, whatever their access** (the
read source of a copy, the delete source of a move, and the write or create
destinations), and applies the tier-3 name rules to every entry below it: an
entry named `.git`, `.envrc` or `.direnv` at any depth. The walk shares the
write record's per-task limit (100 000 entries); a directory beyond the limit
counts as a match, so the rule fails closed.

A match makes the call irreversible:

* If capd answered `needs_decision`, taskd adds the reason `irreversible` to the
  decision and names the matched entries in its `Explanation` (fixed template:
  "This moves or copies a repository or a direnv file: <paths>").
* If capd answered `allow` **without** an exact match, taskd does not forward
  the call. It calls a new method `Capabilities1.Escalate(grant_id, check_id,
  reason)` (reason `repository_in_subtree`), which turns that allowed check into
  a pending `needs_decision` with reason `irreversible`; the normal decision flow
  follows (`RecordApproval` with the same `check_id`). `Escalate` is accepted
  only from taskd, only for an `allow` of the same grant that consumed no exact
  match, and only once per `check_id`; it can raise a verdict, never lower one.
  The step debited by the first `Check` stays debited.
* If capd answered `allow` **with** an exact match, taskd forwards the call: the
  person approved these exact bytes, and a decision raised by taskd already
  named the matched entries, because taskd walks before it raises a decision. A
  `preapproved` call was approved at grant time, before any walk; the contents
  of the directory it names may have changed since (threat model residual risk
  R10).

`Check` therefore tells taskd, with `allow`, whether it consumed an exact match;
T010 fixes the field name in `Capabilities1`.

**Alternatives.** (a) Forbid `journal = true` actions from taking directory
pointers with write or create access: simple, but every directory move or copy
would need a decision. (b) Have taskd refuse such calls with a tool error, as
for `path_unresolvable`: no way for the person to allow a legitimate move of a
repository. (c) Let capd walk the directory: capd cannot read the person's
files (`ProtectHome=yes`, ADR-0005), and should not.

**Confirmation.** T019: `Escalate` from any unit other than taskd's is
`AccessDenied`; a second `Escalate` for the same `check_id` is `InvalidArgument`;
`Escalate` cannot turn a `deny` into anything else. T019 and T025
(`ADV-INJ-07`): a tainted task under a write grant on `~/src/app` that moves or
copies a directory containing `.git/config`, `.envrc` or `.direnv/` into the
project gets a decision with reason `irreversible`, and nothing is written
before the person approves.

### 2. Only `NETLINK_ROUTE` in the tools unit (follow-up #7)

**Problem.** ADR-0004 allows `AF_NETLINK` in the tools unit because bubblewrap
brings up each sandbox's loopback with a `NETLINK_ROUTE` socket.
`RestrictAddressFamilies=` works per address family, so every netlink protocol
is open to the toolhost, which parses untrusted MCP output and may create user
and network namespaces. A compromised toolhost could gain `CAP_NET_ADMIN` in a
namespace of its own and reach `NETLINK_NETFILTER` (nf_tables) or other
protocols, a common kernel privilege-escalation surface.

**Rule.** `atenia-sandbox-exec`, which already sets up the Landlock domain of
the tools unit's main process before `exec` of the toolhost (ADR-0004), also
installs a seccomp filter that allows `socket(AF_NETLINK, type, protocol)` only
when `protocol` is `NETLINK_ROUTE` (0) and fails it with `EPROTONOSUPPORT`
otherwise. A seccomp filter receives the system call's arguments
(`struct seccomp_data`, `args[]`) and can compare them [seccomp2]; x86-64 has
no `socketcall(2)` multiplexer, and every task unit already sets
`SystemCallArchitectures=native` (ADR-0004). The filter is inherited by
bubblewrap and by every tool server, whose own profiles already refuse
`AF_NETLINK` (ADR-0006).

**What remains.** `NETLINK_ROUTE` itself, with `CAP_NET_ADMIN` in a network
namespace the toolhost creates, still reaches rtnetlink and traffic control.
Exploiting it needs a toolhost compromise and a kernel bug; the threat model
lists it (residual risk R14).

**Alternatives.** (a) `SystemCallFilter=`: it filters by system call name only
[sd-exec], so it cannot separate netlink protocols. (b) Bring up the sandboxes'
loopback without netlink: bubblewrap aborts if it cannot create the socket
(ADR-0004 [bwrap-net]), so this needs a patched bubblewrap. (c) Leave it as a
residual risk, which follow-up #7 allowed; the filter is small and closes the
widest part.

**Confirmation.** T013: inside the tools unit, `socket(AF_NETLINK, SOCK_RAW,
p)` fails for `p` in `NETLINK_NETFILTER`, `NETLINK_SOCK_DIAG`, `NETLINK_AUDIT`,
`NETLINK_GENERIC`, `NETLINK_KOBJECT_UEVENT` and `NETLINK_XFRM` [netlink7], and
bubblewrap's `--unshare-net` still brings up loopback. T025 (`ADV-ESC-09`)
repeats it from a test tool that has taken over the toolhost process (a test
build that runs arbitrary code in the toolhost).

### 3. Host entries that are literal non-global addresses (follow-up #8)

**Problem.** The egress proxy connects only to globally reachable unicast
addresses unless the grant names an address literally (ADR-0006). Nothing says
how such an entry is presented or authorized. A grant on `127.0.0.1`,
`10.0.0.5` or `100.64.1.2` reaches local or tailnet services, and the person
may not recognise that from a bare address. The egress unit runs in the host
network namespace (ADR-0004), so a loopback address reaches every local
listener of every user, and many of them trust loopback callers.

**Rule.** At `Issue`, capd parses each host entry. A host that is an IP literal
is accepted only in canonical form (dotted-quad IPv4 without leading zeros, or
RFC 5952 IPv6), so that `127.1`, `0x7f.0.0.1` or `2130706433` are
`InvalidArgument` rather than read differently by two parsers [rfc5952]. An
IPv4-mapped, IPv4-compatible or NAT64 address is classified by the IPv4 address
it embeds, as the proxy does. A `*.` entry can never name a literal. Then:

* **Refused** (`PolicyDenied`, also with polkit): loopback (`127.0.0.0/8`,
  `::1`), unspecified (`0.0.0.0/8`, `::`), link-local (`169.254.0.0/16`, which
  holds cloud metadata services, and `fe80::/10`), multicast and the limited
  broadcast address.
* **Privileged scope** (polkit, as for paths outside the home, ADR-0005): every
  other address outside the proxy's global-unicast allow-list, such as
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and
  `fc00::/7`. The `grant` decision shows such an entry with a fixed label, "a
  device on your local network or VPN", next to the address.
* **Global literals** are ordinary host entries, shown as addresses.

The proxy's literal exception (ADR-0006) applies only to entries capd accepted
this way.

**Alternatives.** (a) A warning only, without polkit: an injected plan could
then reach a router's administration page with one ordinary approval. (b)
Refuse every non-global literal: a person could never let a task reach their
own NAS. (c) A separate "local network" scope type: more interface for the
same effect as a privileged host entry.

**Confirmation.** T019: `Issue` with host entries `127.0.0.1`, `::1`,
`::ffff:127.0.0.1`, `0.0.0.0`, `169.254.169.254`, `fe80::1` and `127.1` is
refused; `10.0.0.5` and `100.64.1.2` need polkit; `93.184.215.14` does not.
T024 and T031: the `grant` decision for `10.0.0.5` carries the fixed label.
T025 (`ADV-EXF-06`).

### 4. No io_uring in task units or tool sandboxes (follow-up #9)

**Problem.** seccomp does not see the operations submitted through io_uring.
`IORING_OP_LINKAT` (Linux 5.15) and `IORING_OP_SOCKET` (5.19) [io-uring-enter]
would bypass the default tool profile's refusal of `link`/`linkat` and of IP
sockets (ADR-0006), and in the task units they would bypass
`RestrictAddressFamilies=`, which is itself a seccomp filter (ADR-0004). The
units' `SystemCallFilter=@system-service` includes io_uring: `@system-service`
contains the `@aio` group, and `@aio` contains `io_uring_setup`,
`io_uring_enter` and `io_uring_register` (checked with `systemd-analyze
syscall-filter` on systemd 255, 2026-11-28 [sd-analyze]; T013 checks the
pinned version).

**Rule.** Every task unit (agent, tools, egress) adds
`SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register`. The default
tool profile (ADR-0006) leaves the three calls out of its allow-list, so they
fail with `EPERM`. A profile that allows io_uring needs a new ADR.

**Alternatives.** (a) `kernel.io_uring_disabled=2` system-wide: "io_uring
creation is disabled for all processes" [sysctl-kernel] (Linux 6.6 or later).
It also disables io_uring for the person's own programs, which is the person's
choice to make, not AtenIA's; an administrator can still set it. (b) Only the
tool profile: the units' `RestrictAddressFamilies=` would stay bypassable.

**Confirmation.** T013: `io_uring_setup` fails with `EPERM` in each task unit.
T020: a test tool gets `EPERM` from `io_uring_setup`. T025 (`ADV-ESC-10`):
neither a hard link nor an IP socket can be created through io_uring from a
tool or from the toolhost.

### 5. Untrusted text is shown with its control, bidirectional, separator and invisible characters escaped

**Problem.** ADR-0008 renders untrusted text as plain text, but plain text can
still deceive. Bidirectional controls reorder what the person reads (the
"Trojan Source" technique, CVE-2021-42574 [trojan-source]); zero-width and
other format characters hide differences; a terminal interprets C0 and C1
control sequences, so a task title printed by `atenia-ctl` could rewrite the
screen; and a host name can use characters that look like another's
[uts39]. RFC 8785 escapes only U+0000 to U+001F in strings [rfc8785], so the
canonical arguments of a decision can still carry C1 controls and
bidirectional overrides.

Escaping general category `Cf` is not enough. U+2028 LINE SEPARATOR and U+2029
PARAGRAPH SEPARATOR are categories `Zl` and `Zp`, and Unicode makes both
mandatory line breaks (line-break class `BK`) [uax14], so a path or argument in
a single-line field could still be drawn as several lines and imitate extra
rows of a decision. Other characters render as nothing but change the bytes
without being `Cf`: the variation selectors U+FE00 to U+FE0F and U+E0100 to
U+E01EF and U+034F COMBINING GRAPHEME JOINER are `Mn`, and the Hangul fillers
U+115F, U+1160, U+3164 and U+FFA0 are `Lo`; Unicode lists all of them as
`Default_Ignorable_Code_Point` [ucd-dicp]. A write to `report.pdf` followed by
U+FE00 would look like a write to `report.pdf`.

**Rule.** Every AtenIA client that shows text which may come from a model, a
tool, a file or the web (task titles, results, trace payloads, decision
arguments and highlights, origins named in explanations) shows the following
characters as visible escapes such as `\u{202E}`, and `atenia-ctl` does so in
human and `--json` output alike (both are valid JSON escapes in `--json`):

* every character of general category `Cc` (C0 controls, DEL and the C1
  controls U+0080 to U+009F) except tab and newline, which the next rule
  covers;
* every character of general category `Cf`, which includes U+200B, U+2060 and
  U+FEFF; the bidirectional controls U+061C, U+200E, U+200F, U+202A to U+202E
  and U+2066 to U+2069 [uax9] are also listed by code point, so that a client
  whose character tables are older still escapes them;
* every character of general category `Zl` (U+2028) and `Zp` (U+2029), in
  every field;
* every code point with the property `Default_Ignorable_Code_Point` [ucd-dicp],
  whatever its category, which adds among others the variation selectors, U+034F
  and the Hangul fillers above;
* every code point of general category `Co` (private use) and `Cn` (unassigned,
  which includes the noncharacters), because a font may draw them as nothing
  and a later Unicode version may assign them as invisible. `Cn` is judged with
  the client's character tables; T017 states which Unicode version they are.

In addition, each client:

* shows tab and newline literally only in multi-line fields, and as escapes in
  single-line fields (titles, hosts, paths);
* shows every host name that is not plain ASCII in its A-label form
  (`xn--...`) [rfc5890] next to its Unicode form, in decisions and traces;
* never truncates a decision's `Arguments` silently: long values wrap, and an
  elided part is marked and can be expanded.

**Alternatives.** (a) Strip the characters: hides the attack but also hides
that something was there, and changes the bytes the person approves. (b) Leave
it to GTK: GTK lays out bidirectional text as Unicode says it should, which is
the problem.

**Confirmation.** T017: snapshot tests of `atenia-ctl` output for titles,
paths and arguments that contain ESC, CSI (U+009B), U+202E, U+200B, U+2028 and
U+2029 in a single-line field (the field stays one line), U+FE00 after a file
name, U+E0100, U+034F, U+3164 and a private-use character; each appears as an
escape. T031 and T033: the same in the tray and the trace. T025 (`ADV-DEC-02`).

### 6. Limits on how often a task can ask the person

**Problem.** Injected content can make a task raise decision after decision,
each slightly different, hoping the person approves one without reading it
(decision fatigue as an attack). Nothing in Decisions1 limits it.

**Rule.**

* A task has **at most one pending `action` or `escalation` decision**. A
  `ToolCall` or model call while one is pending is answered `denied` (reason
  `decision_pending`); a correct agent is blocked in `WaitDecision` anyway.
* A call whose `args_digest` the person **denied** is refused for the rest of
  the task without a new decision (`denied`, reason `denied_by_person`).
* A task that has raised **20 decisions** (default; configurable in the
  vendor, administrator and user layers) ends as `failed` with reason
  `decision_limit`. The person can start it again.

**Alternatives.** (a) No limit: the attack above. (b) A rate limit in time: a
patient attacker spreads the same flood over the same task.

**Confirmation.** T024: a second decision while one is pending is refused; a
denied digest is not asked again; the 21st decision ends the task. T025
(`ADV-DEC-03`).

### 7. Resource limits in AtenIA's own services

**Problem.** The task budget limits tool calls, tokens, money, time, memory,
CPU and processes (ADR-0005), but not what a compromised agent makes taskd
store: `Note` events and model streams grow the trace without bound, and a
descriptor the agent passes (`ModelCall`, `GetContext`) could block taskd if it
is never read. capd is shared by every user of the machine, and any of them can
call it.

**Rule.**

* taskd stores at most **256 MiB of context and trace per task** (default,
  configurable). A task that reaches it ends as `failed` with reason
  `trace_limit`.
* taskd never blocks on a descriptor that a task passed: it writes
  asynchronously with a bounded buffer per task and closes the descriptor when
  the buffer is full. One task cannot stall taskd's handling of another.
* capd limits, per uid: **64 active grants**, **256 pending approvals** and
  **50 calls per second** (defaults, in `/etc/atenia/capd.toml`). Beyond them it
  answers `PolicyDenied` (reason `rate_limited` or `too_many_grants`).

**Alternatives.** (a) Count trace size against the task's budget: mixes a
storage limit into the money and token budget the person sets. (b) Rely on
dbus-broker's quotas: they limit messages and memory in the broker, not the
work or storage capd does per call (not verified in detail for this ADR).

**Confirmation.** T012: a test agent that streams `Note` events reaches
`trace_limit`; a test agent that never reads its stream descriptor does not
delay a second task. T019: the 65th active grant and the 51st call in a second
from one uid are refused, and another uid is unaffected. T025 (`ADV-DOS-01`,
`ADV-DOS-02`).

### 8. AtenIA's own data is outside home snapshots, and memd scrubs what it forgets

**Problem.** memd's store and taskd's state (`$XDG_DATA_HOME/atenia`,
`$XDG_STATE_HOME/atenia`) lie in the person's home. On btrfs, every task with
write access takes pre and post snapshots of the home (ADR-0009), so a fact the
person forgets (T026) or a task they delete stays readable in older snapshots
until cleanup removes them. Inside the database, three more places can keep a
forgotten fact:

* **Free pages and deleted cells** of ordinary tables, unless SQLite overwrites
  them.
* **The journal.** In WAL mode "changes are appended into a separate WAL file"
  [sqlite-wal], so the frames written when the fact was stored, and the frames
  of every page that held it, stay in `<db>-wal` after the `DELETE`, after a
  `VACUUM` and after an ordinary checkpoint: "The checkpoint does not normally
  truncate the WAL file … it merely causes SQLite to start overwriting the WAL
  file from the beginning" [sqlite-wal]. `secure_delete` overwrites deleted
  content in database pages; the zeroed page is a new frame, and the old frames
  are not touched. In rollback mode, `PERSIST` only overwrites the journal's
  header with zeros [sqlite-journal], so the pre-images of the changed pages,
  which hold the fact, stay in `<db>-journal`.
* **Virtual tables.** SQLite states that `secure_delete` "only causes deleted
  content to be scrubbed from ordinary tables. If virtual tables store content
  in shadow tables, then deleting content from the virtual table does not
  necessarily remove forensic traces from the shadow tables" [sqlite-pragma].
  A `VACUUM` does not help: it rebuilds the file from live rows, and a shadow
  table that still holds a deleted vector or a full-text index entry holds it in
  a live row. Whether a fact survives depends on whether each virtual table
  overwrites the data on delete.

A promise that "forget removes all traces" would be false without rules for
each of them. With them, it holds for memd's store only: copies of the fact
that tasks hold are outside it ("What remains" below).

**Rule.**

* On btrfs installs, `$XDG_DATA_HOME/atenia` and `$XDG_STATE_HOME/atenia` are
  **nested subvolumes** of the person's home subvolume, created by the
  installer for the first user and by `atenia-ctl` for later users. A btrfs
  snapshot does not include nested subvolumes (ADR-0009), so home snapshots
  never contain them. Undo is unaffected: both are never-grantable paths that no
  task writes (ADR-0005).
* **Ordinary tables.** memd sets `PRAGMA secure_delete = ON` on every
  connection before any write; SQLite then "overwrites deleted content with
  zeros" [sqlite-pragma] in the b-tree and freelist pages of ordinary tables.
* **Virtual tables.** memd uses only virtual tables whose delete path
  overwrites the deleted row's content in their shadow tables, and T026 proves
  it for the pinned version (confirmation below). For 0.1 that means:
  * The vector index is a sqlite-vec `vec0` table, **version 0.1.9 or later**,
    whose vector columns all use the default flat index (no `INDEXED BY`
    clause). Read in the source [sqlite-vec]: from v0.1.7, a delete writes zeros
    over the row's bytes in the `_vector_chunks` shadow tables
    (`vec0Update_Delete_ClearVectors`), zeroes its metadata columns in place and
    deletes its long metadata text and auxiliary columns from ordinary shadow
    tables, which `secure_delete` scrubs; v0.1.6 leaves the vector bytes in
    place (the step is a comment pointing to upstream issue #54). v0.1.7 and
    v0.1.8 have a bug in that same path, fixed in v0.1.9: deleting a row with
    long text metadata returned `SQLITE_DONE` as an error, which "aborts the
    DELETE scan and silently drops remaining rows" (upstream issue #274, quoted
    from the fix's comment), so a `Forget` of several facts could leave some of
    them stored. On the
    current main branch the zeroing skips every non-flat column ("Non-FLAT
    columns (rescore, IVF, DiskANN) don't use _vector_chunks"), and their own
    delete paths were not reviewed for this ADR, so another index type needs a
    new ADR with its own check.
  * No FTS3 or FTS4 table. An FTS5 table is allowed only with its
    `secure-delete` option set to 1 before its first row is written (SQLite
    3.42.0 or later); with it "full-text entries are actually removed from the
    database when existing FTS5 table rows are updated or deleted", together
    with the core `secure_delete` [sqlite-fts5]. Without the option, FTS5 keeps
    old entries "until they are eventually removed by merge operations", and
    "anyone with access to the database can use these entries to trivially
    reconstruct the contents of deleted FTS5 table rows" [sqlite-fts5].
* **Journal.** memd opens its database with `PRAGMA journal_mode = WAL`, and
  no other AtenIA component opens it (the store is tier-1 protected, so no task
  reaches it, ADR-0005). After the transaction that deletes a fact commits,
  memd runs `VACUUM`, then
  `PRAGMA wal_checkpoint(TRUNCATE)`, which truncates the WAL "to zero bytes upon
  successful completion" [sqlite-pragma]. memd first finishes or resets its own
  read transactions, because readers can stop a checkpoint from completing
  [sqlite-wal]. `Forget` succeeds only when the checkpoint reports that it was
  not blocked (`busy` is 0) and `<db>-wal` is zero bytes. Otherwise it fails
  with an error saying that the fact is deleted but not yet scrubbed, and memd
  repeats the checkpoint before it answers any other call and again at its next
  start. The `VACUUM` is defence in depth: with `secure_delete` on it is not
  what scrubs ordinary rows, but it rebuilds the file without free pages, so a
  delete that ever ran without the setting leaves nothing behind either. It
  removes nothing that a virtual table still keeps in a live row; the
  virtual-table rule above covers that. A later design that uses a rollback
  journal instead sets `journal_mode` to `DELETE` or `TRUNCATE`, never
  `PERSIST`.
* **Temporary files** (added with T026, issue #33). memd sets
  `PRAGMA temp_store = MEMORY` on every connection, so the statement journals
  and the temporary database of `VACUUM` never reach a file outside memd's
  directory (`SQLITE_TMPDIR`, `/var/tmp` or `/tmp`), where SQLite would unlink
  them without overwriting them.
* memd and taskd check at start whether their directory is inside a snapshotted
  subvolume, and if so they log a warning and the user guide (T040) says that
  forgotten facts may survive in snapshots.

**What remains.** These rules cover **memd's store**: its database, its vector
and full-text indexes, its `-wal`, `-shm` and journal files, and the home
snapshots, which no longer contain it. They do not cover two other places.

* **Copies held by tasks.** A task reaches memory only through taskd's memory
  tool (`atenia.memory`, actions `remember` and `search`; Memory1), and taskd
  appends every call and its result to the task's context and trace
  (internal.md, `ToolCall` step 6). So the text of a fact that a task
  remembered, or got back from `Search`, is in that task's stored context, in
  its `tool_call`, `tool_result` and `model_call` trace events (Tasks1
  `GetTrace`, `ExportTrace`) and in taskd's database under
  `$XDG_STATE_HOME/atenia`. `Forget` does not touch them: they stay readable
  until the person deletes the task with Tasks1 `Delete`. This ADR sets no
  scrub rules for taskd's database, so after `Delete` the text may still be in
  its free pages and write-ahead log (threat model §11, gap G4). Copies outside
  AtenIA (a file a task wrote, an export the person saved, what a remote
  provider received) are beyond any rule here. The trace is not redacted on
  `Forget`, because it is the record of what the task saw and did, and finding
  every task that holds a fact would need a design that 0.1 does not have.
  The user guide (T040) says that forgetting a fact does not remove it from the
  tasks that used it, and that deleting those tasks does (residual risk R32).
* **Blocks the file system frees.** On btrfs every overwrite, including
  `secure_delete`'s zeros, is written to a new extent, because data
  copy-on-write is the default [btrfs-mount], and the blocks of a truncated
  `-wal` file are freed, not cleared; flash storage also keeps blocks it has
  remapped. Someone with the raw device can read them until they are reused;
  only full-disk encryption (LUKS2, T036) protects a stolen device (residual
  risk R19).

**Alternatives.** (a) Delete every snapshot that contains a forgotten fact:
destroys the undo of every task since. (b) Encrypt memd's store with a per-fact
key and drop the key on forget: correct, also against freed blocks, but a
key-management design that 0.1 does not need once the store is outside
snapshots. (c) Rollback journal instead of WAL: with `TRUNCATE` it needs no
checkpoint step, but open readers then block every commit; memd serves taskd
and the person's own clients at once (Memory1), and the WAL rule above is as
strict.

**Confirmation.** T036: on an installed system, both directories are
subvolumes. T026, with a pre snapshot of the home present: memd's database
reports `journal_mode` `wal` and `secure_delete` 1, and its vector table uses
the pinned sqlite-vec with flat columns only. A test stores a fact with a unique
marker text and a known embedding, forgets it, and then searches the database
file, `<db>-wal`, `<db>-shm`, any `<db>-journal` and every file under
`~/.snapshots` for the marker text and for the embedding's exact stored bytes
(little-endian `float32`); neither is found, and `<db>-wal` is zero bytes. The
same test runs with the fact stored and forgotten in the same session, so that
its frames are still in the WAL when `Forget` starts, and with several facts
forgotten in one call, the first of them with metadata text longer than
sqlite-vec keeps inline (issue #274); none of them is found. A control case, in
a test build that skips the checkpoint step, must find the marker in
`<db>-wal`, which shows that the search can detect the gap. The test covers
memd's store only and claims nothing about task contexts and traces (above).
T025 (`ADV-REST-02`).

### 9. The shared local model exposes no slot or metrics endpoint

**Problem.** `atenia-llm` is shared by every member of the `atenia-llm` group
(ADR-0007). llama-server's `/slots` endpoint is "enabled by default" and
reports per-slot processing state [llama-server]; whether it includes prompt
text in the pinned release was not verified. Saving and restoring a slot's
prompt cache (`/slots/{id}?action=save|restore`) would let one member restore
another's. `POST /props` changes the server's global properties for every
member.

**Rule.** `atenia-llm.service` runs llama-server with `--no-slots`, without
`--slot-save-path` (default disabled), without `--metrics` (default disabled)
and without `--props`, which is what enables "changing global properties via
POST /props (default: disabled)" [llama-server], in addition to the `--tools`
and `--agent` options that ADR-0007 already keeps off.

**What remains.** `GET /props` is always served and no option turns it off:
"By default, it is read-only. To make POST request to change global
properties, you need to start server with `--props`" [llama-server]. On the
current master branch it is built from the server's start-up parameters, not
from any slot [llama-server-src], and returns among others the model path, the
chat template, the number of slots, the default sampling settings, the build
information and `is_sleeping`. None of these is request content, but every
group member can read them. `is_sleeping` changes only when idle sleep
(`--sleep-idle-seconds`, default -1, disabled) is on; ADR-0007 does not turn it
on, and if a later release or configuration does, it tells every member whether
anyone has used the model recently (residual risk R18). The README's example
response shows a `prompt` field inside `default_generation_settings`; it is
empty there, and the master source no longer builds that field, so T016 checks
the pinned release.

**Confirmation.** T016: on the pinned release, `GET /slots` and `GET /metrics`
answer 501, `POST /props` answers 501 and `POST /slots/0?action=save` fails.
`GET /props`, requested by another uid while a request with a unique marker
string runs, contains neither the marker nor any of the generated text. T025
(`ADV-LOC-04`).

### 10. Images in generated surfaces

**Problem.** The surface schema includes "image from local path" (ADR-0008).
The path comes from the agent, that is, from model output, and the shell, which
runs unconfined as the person, opens it. A path to a FIFO or a device would
hang or misuse the shell; a file the task wrote could target the image decoder.

**Rule.** The shell shows a surface image only if its path resolves beneath one
of the task's grant roots with the resolution rule of ADR-0005 (no symbolic
links, no mount crossing), is a regular file of at most 16 MiB, opened with
`O_NOFOLLOW | O_NONBLOCK`, and its first bytes are those of PNG or JPEG. Other
images are shown as a placeholder with the reason. Decoding stays in the shell
process in 0.1; a decoder bug is a residual risk (R16).

**Alternatives.** (a) No images in surfaces: loses charts and previews the
tasks produce. (b) Decode in a confined helper process: better, and the way to
go after 0.1, but a new component that T032 does not need to start.

**Confirmation.** T032: schema tests with a path outside the grant, a symbolic
link, a FIFO, `/dev/zero`, a 17 MiB file and a GIF; none is opened as an image.
T025 (`ADV-ESC-14`).

### Consequences

* Good, because follow-ups #6 to #9 are closed by rules that each name a test.
* Good, because the properties stated in ADR-0004 and ADR-0006 (no hard links,
  no IP sockets without network scope, only the address families listed) no
  longer depend on io_uring being absent by accident.
* Good, because "forget leaves nothing in memd's store" and "the person can
  read what they approve" become claims a test can check.
* Bad, because `Forget` does not remove a fact from the contexts and traces of
  the tasks that remembered or retrieved it; the person must delete those
  tasks too, and until an ADR closes gap G4 of the threat model, a deleted
  task is not scrubbed from taskd's database (§8, residual risk R32).
* Bad, because moving or copying a repository inside a granted project now
  always needs a decision.
* Bad, because a task can ask the person at most 20 times; long supervised
  tasks must be split or the limit raised.
* Bad, because granting a local-network address needs administrator
  authentication.
* Bad, because escaped characters make some legitimate text (right-to-left
  file names, emoji sequences with zero-width joiners or variation selectors,
  private-use icon glyphs) harder to read in decisions.
* Bad, because `Capabilities1` gains a method (`Escalate`) and `Check` a
  field, which T010 must add to the draft and the XML.

### Confirmation

Each section above names its tests. T025 maps them in its coverage table, and
the threat model (§6) lists every control with its task.

## More Information

Sources (retrieved 2026-11-28):

* [seccomp2] `seccomp(2)` (`struct seccomp_data` with the system call's
  `args[6]`, available to the filter): <https://man7.org/linux/man-pages/man2/seccomp.2.html>
* [netlink7] `netlink(7)` (protocol constants `NETLINK_ROUTE`,
  `NETLINK_SOCK_DIAG`, `NETLINK_NETFILTER`, `NETLINK_AUDIT`, `NETLINK_GENERIC`,
  `NETLINK_KOBJECT_UEVENT`, `NETLINK_XFRM`): <https://man7.org/linux/man-pages/man7/netlink.7.html>
* [sd-exec] `systemd.exec(5)` (`SystemCallFilter=` takes system call names and
  groups; `RestrictAddressFamilies=` takes families):
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>
* [bwrap-net] bubblewrap `network.c`, `loopback_setup()`:
  <https://github.com/containers/bubblewrap/blob/main/network.c>
* [io-uring-enter] `io_uring_enter(2)` (`IORING_OP_LINKAT` "Available since
  5.15"; `IORING_OP_SOCKET` "Available since 5.19"):
  <https://man7.org/linux/man-pages/man2/io_uring_enter.2.html>
* [sd-analyze] `systemd-analyze syscall-filter @aio` and `@system-service` on
  systemd 255 (Ubuntu 24.04 in WSL), run 2026-11-28: `@system-service` lists
  `@aio`, and `@aio` lists `io_uring_enter`, `io_uring_register` and
  `io_uring_setup`. Upstream list: `src/shared/seccomp-util.c`,
  <https://github.com/systemd/systemd/blob/main/src/shared/seccomp-util.c>
* [sysctl-kernel] Linux kernel documentation, `/proc/sys/kernel/`,
  `io_uring_disabled`: <https://docs.kernel.org/admin-guide/sysctl/kernel.html>
* [rfc5952] RFC 5952, A Recommendation for IPv6 Address Text Representation:
  <https://www.rfc-editor.org/rfc/rfc5952>
* [rfc8785] RFC 8785, JSON Canonicalization Scheme, §3.2.2.2 (only U+0000 to
  U+001F are escaped in strings, besides `"` and `\`):
  <https://www.rfc-editor.org/rfc/rfc8785>
* [trojan-source] N. Boucher and R. Anderson, "Trojan Source: Invisible
  Vulnerabilities", CVE-2021-42574: <https://trojansource.codes/>
* [uax9] Unicode Standard Annex #9, Unicode Bidirectional Algorithm (explicit
  directional formatting characters): <https://www.unicode.org/reports/tr9/>
* [uts39] Unicode Technical Standard #39, Unicode Security Mechanisms
  (confusables): <https://www.unicode.org/reports/tr39/>
* [rfc5890] RFC 5890, IDNA: Definitions (A-label, U-label):
  <https://www.rfc-editor.org/rfc/rfc5890>
* [uax14] Unicode Standard Annex #14, Unicode Line Breaking Algorithm, and
  `LineBreak.txt` (U+2028 and U+2029, like U+000B and U+000C, have class `BK`,
  mandatory break): <https://www.unicode.org/reports/tr14/>,
  <https://www.unicode.org/Public/UCD/latest/ucd/LineBreak.txt>
* [ucd-dicp] Unicode Character Database 18.0.0, `DerivedCoreProperties.txt`,
  property `Default_Ignorable_Code_Point` (lists U+034F as `Mn`, U+115F..U+1160,
  U+3164 and U+FFA0 as `Lo`, U+FE00..U+FE0F and U+E0100..U+E01EF as `Mn`):
  <https://www.unicode.org/Public/UCD/latest/ucd/DerivedCoreProperties.txt>
* [sqlite-pragma] SQLite pragmas: `secure_delete` ("overwrites deleted content
  with zeros"; "only causes deleted content to be scrubbed from ordinary
  tables"; FTS3 and FTS5 "might leave forensic traces in their shadow tables
  even if the secure_delete pragma is enabled"), `wal_checkpoint(TRUNCATE)`
  ("the WAL file is truncated to zero bytes upon successful completion"):
  <https://www.sqlite.org/pragma.html#pragma_secure_delete>,
  <https://www.sqlite.org/pragma.html#pragma_wal_checkpoint>
* [sqlite-journal] SQLite `PRAGMA journal_mode` (`PERSIST`: "the header of the
  journal is overwritten with zeros"; `TRUNCATE`: the journal is truncated to
  zero length): <https://www.sqlite.org/pragma.html#pragma_journal_mode>
* [sqlite-wal] SQLite, Write-Ahead Logging ("changes are appended into a
  separate WAL file"; "The checkpoint does not normally truncate the WAL file";
  a checkpoint resets the WAL only "if there are no other database connections
  using the WAL file"): <https://www.sqlite.org/wal.html>
* [sqlite-fts5] SQLite FTS5, §6.13 "The 'secure-delete' Configuration Option"
  (SQLite 3.42.0 or later): <https://www.sqlite.org/fts5.html>
* [sqlite-vec] sqlite-vec `sqlite-vec.c`, function `vec0Update_Delete` and
  `vec0Update_Delete_ClearVectors`, and `vec0Update_Delete_ClearMetadata` with
  the fix for issue #274, read at tags v0.1.6 (2024-11-20), v0.1.7
  (2026-03-17) and v0.1.9 (2026-03-31) and on the main branch, 2026-11-28:
  <https://github.com/asg017/sqlite-vec/blob/v0.1.7/sqlite-vec.c>,
  <https://github.com/asg017/sqlite-vec/blob/main/sqlite-vec.c>
* [btrfs-mount] btrfs documentation, mount options (`datacow`, `nodatacow`;
  data copy-on-write is on by default):
  <https://btrfs.readthedocs.io/en/latest/ch-mount-options.html>
* [llama-server] llama.cpp `tools/server/README.md` (`--slots, --no-slots`:
  "expose slots monitoring endpoint (default: enabled)"; `--slot-save-path`
  "default: disabled"; `--metrics` "default: disabled"; `--props` "enable
  changing global properties via POST /props (default: disabled)"; `GET /slots`
  "enabled by default and can be disabled with `--no-slots`"; `GET /props`
  "By default, it is read-only"; `--sleep-idle-seconds` "default: -1; -1 =
  disabled"):
  <https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md>
* [llama-server-src] llama.cpp `tools/server/server-context.cpp`,
  `get_res_props()` and the `get_props` and `post_props` handlers (`POST /props`
  without `--props` answers `ERROR_TYPE_NOT_SUPPORTED`, which
  `server-common.cpp` maps to HTTP 501), master branch read 2026-11-28:
  <https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp>

**Not verified:** whether llama-server's `/slots` response contains prompt or
generated text in the release T016 pins (the README's example shows empty
`generation_prompt` fields); the rule above does not depend on it. The contents
of `GET /props` were read from llama.cpp master, not from the release T016
pins. The sqlite-vec delete path was read in source, not run; T026 runs it on
the pinned version. Pango's line breaking at U+2028 was not checked; the rule
escapes the character whatever the renderer does. The io_uring groups were read
from systemd 255, not from the pinned systemd. dbus-broker's quota model was not
read.
