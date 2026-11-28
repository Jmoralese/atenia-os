---
status: accepted
date: 2026-11-28
decision-makers: architect agent (reviewed in the T002 pull request; security review required)
---

# ADR-0009: btrfs with snapper for undo, and a copy-before-write journal where btrfs is absent

## Context and Problem Statement

"Irreversibility is a system concept" (OVERVIEW §1.2): reversible actions run
and can be undone. For file changes, "reversible" must be backed by a real
mechanism, and undo must restore what the task changed without destroying what
the person changed at the same time. What is the storage layout, what takes the
snapshots, and what happens on file systems without snapshots?

## Decision Drivers

* **Undo must be exact** for the files a task touched (checksums match, T022).
* **Undo must not revert the person's own concurrent work.**
* **Reuse proven tools** for snapshots instead of writing our own.
* **Work everywhere**, including the live ISO and non-btrfs installs, with an
  honest downgrade: what cannot be undone is treated as irreversible.
* **Bounded space**: snapshots and journals have limits and a cleanup policy.

## Considered Options

* btrfs subvolumes with snapper, plus a journal fallback
* btrfs subvolume snapshots managed directly by AtenIA, plus a journal fallback
* LVM thin snapshots
* Journal only (copy before write), on any file system

## Decision Outcome

Chosen option: **btrfs with snapper, plus a copy-before-write undo journal as the
fallback**.

### Layout on installed systems (T036)

| Subvolume | Mount point | Snapshotted by |
|---|---|---|
| `@` | `/` | snapper config `root` (system changes, privileged tasks) |
| `@home` | `/home` | not directly |
| `@home/<user>` | `/home/<user>` | snapper config `home-<user>` |
| `@snapshots` | `/.snapshots` | — (holds `root` snapshots) |
| `@var_log` | `/var/log` | excluded from `root` snapshots, so undo never rewinds logs |
| `@var_cache_pkg` | `/var/cache/pacman/pkg` | excluded |

* **Each person's home is its own subvolume** with its own snapper config,
  created by the installer for the first user and by `atenia-ctl` for later
  users. `ALLOW_USERS` names the users "allowed to operate with the config"
  [snapper-configs], and snapper "allows root and non-root users to view older
  versions of files and revert changes" [snapper-readme].
* Timeline snapshots are **off** for `home-<user>` (`TIMELINE_CREATE=no`; AtenIA
  creates snapshots per task); cleanup uses the `number` and `empty-pre-post`
  algorithms [snapper8] with `NUMBER_LIMIT`, `SPACE_LIMIT` and `FREE_LIMIT` set
  by T022 [snapper-configs].

### Snapshots per task

* Before a task whose grant includes write, create or delete access runs, taskd
  (through `atenia-undo`) asks snapper, over its D-Bus service, for a **pre**
  snapshot of each affected config; after the task ends, a **post** snapshot.
  snapper's types are exactly this: "pre snapshots should always have a
  corresponding post snapshot" [snapper8].
* The snapshot numbers are stored with the task, so `atenia-ctl task undo <id>`
  knows the pair.
* **Undo is limited to the task's write scope.** `snapper undochange pre..post`
  "undo[es] changes done between snapshot number1 and number2" and accepts a list
  of files [snapper8]. `atenia-undo` passes only the paths the task actually
  changed (from the trace and the snapshot diff), intersected with the grant's
  write scope. The person's own changes elsewhere in the home are not touched.
* **Conflict check**: a file the task changed that was changed again after the
  post snapshot is not silently overwritten. Undo stops and creates a decision
  listing those files (keep current, restore task's original, or skip).
* System-level rollback (`snapper rollback`) is not used for task undo; it is a
  separate, administrator-level operation.

### Fallback: undo journal

Where the path is not on a snapper-managed btrfs subvolume (the live ISO,
ext4 installs, removable media), undo relies on a copy-before-write journal.
**The journal is written by taskd, outside every task unit, never by a tool**:

* A tool cannot be trusted to journal. A third-party tool may keep no journal at
  all, and anything written from inside a tool sandbox can be truncated or
  forged by the code it is meant to undo. Nor can a tool reach the journal
  directory: the tools unit and the tool sandboxes see only the grant's paths
  (ADR-0004, ADR-0006), and `$XDG_STATE_HOME/atenia/undo/` is bound into no task
  unit.
* Journal coverage applies only to actions whose manifest declares
  `journal = true` ("this action changes only the paths its pointers name",
  ADR-0006). For such a call, capd's `Allow` lists the paths to journal
  (ADR-0005 rule 5). Before forwarding the call, taskd (through `atenia-undo`)
  copies each of them into `$XDG_STATE_HOME/atenia/undo/<task>/`, with a
  manifest entry: original path, SHA-256, mode, owner, timestamps, and the
  action. A path that does not exist yet is recorded so undo can remove what the
  call creates.
* taskd opens each path relative to a directory descriptor of the grant's scope
  entry with `openat2(2)` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` [openat2],
  so a symlink planted by a tool cannot make taskd copy a file from outside the
  grant into the journal. A path it cannot open that way is not journaled, and
  the call is not forwarded (tool error `undo_unavailable`).
* The journal has a per-task size limit (default 1 GiB, configurable). taskd
  refuses to forward a call that would exceed it (tool error `undo_capacity`),
  so nothing irreversible happens silently. The model can then use the
  explicitly irreversible variant of the action (for example
  `delete_permanently`), which needs a decision.
* Every other `reversible_if_undo` call on a path without a snapshot is
  **irreversible** and needs a decision: in particular any action whose manifest
  does not declare `journal = true`, whatever the grant says.
* Undo restores from the journal and verifies each file against the SHA-256
  that taskd recorded when it copied it; the same conflict check applies.

### How this feeds the capability check

The manifest declares `reversible_if_undo` for actions such as write, move and
delete (ADR-0006). When taskd asks capd to issue a grant, it declares the grant's
`undo` coverage (ADR-0005), **per path**:

* `snapshots`: for each snapper config it will snapshot, the subvolume's path
  and, as `excluded`, every nested subvolume and other mount below it (from
  `/proc/self/mountinfo` and the btrfs subvolume list), because a btrfs snapshot
  does not include nested subvolumes;
* `journal`: the grant's write roots that are not covered by a snapshot.

taskd takes the pre snapshots after the grant is issued and **before** starting
the task's units; if a snapshot fails, the units are not started. At check time
capd treats a `reversible_if_undo` call as reversible only if every path it
writes, creates or deletes is covered by a snapshot, or by the journal for an
action declared `journal = true`; otherwise it is irreversible and needs a
decision. Anything that leaves the machine (sending, publishing, paying) is
`irreversible` or egress-capable: no snapshot can bring it back.

Snapshots are taken and deleted only by taskd, over the system bus. No task unit
can reach snapperd (ADR-0004), so a compromised tool cannot delete the pre
snapshots that make its own changes reversible.

### Consequences

* Good, because btrfs snapshots are instantaneous and space-efficient, and
  snapper is a mature, documented tool with a D-Bus service and non-root access.
* Good, because scoping undo to the task's changed paths keeps the person's
  concurrent work safe.
* Good, because the fallback keeps undo working on the live ISO and on ext4, with
  an honest downgrade to "irreversible" when it cannot.
* Good, because the journal is written by a component the task cannot reach,
  and only actions whose manifest promises to change only the named paths count
  as covered by it.
* Bad, because the journal only covers the paths a call names. A tool that
  breaks its manifest's `journal = true` promise, or a compromised toolhost
  (ADR-0005, residual risk), can change other grant paths that no journal
  covers; on btrfs the snapshot still covers them, elsewhere it does not.
* Bad, because per-user home subvolumes are a less common layout; tools that
  expect `/home` as one subvolume (for example some backup scripts) need care.
* Bad, because undo cannot restore state outside the file system (sent mail,
  remote APIs, running processes). That is why those actions are irreversible.
* Bad, because snapshots of a home that changes a lot during a long task can grow;
  space limits and cleanup are required, not optional.

### Confirmation

* T022: VM scenario on btrfs: a task writes and deletes files, undo restores
  exactly (checksums); the same scenario on ext4 with the journal.
* T022: a test where the person edits another file during the task proves undo
  does not revert it; a test where the person edits a task-changed file proves
  undo stops with a decision.
* T022: on ext4, a third-party tool whose `delete` is `reversible_if_undo`
  without `journal = true` gets `NeedsDecision`; with `journal = true`, taskd's
  journal restores the file even though the tool kept no journal; a symlink in
  the grant pointing outside it is not copied.
* T022: on btrfs, a path inside a nested subvolume of the home is treated as not
  covered.

## Pros and Cons of the Options

### btrfs + snapper + journal fallback

* Good, because of the reasons above.
* Bad, because it ties the best experience to btrfs.

### btrfs snapshots managed directly by AtenIA

* Good, because there is no dependency on snapper.
* Bad, because we would reimplement snapshot bookkeeping, cleanup, comparison and
  non-root access that snapper already provides.

### LVM thin snapshots

* Good, because snapper supports them and they work under any file system
  [snapper8].
* Bad, because they snapshot whole volumes, which is heavier for per-task,
  per-user snapshots, and they complicate the installer.

### Journal only

* Good, because it works on any file system.
* Bad, because copying before every write is slow and space-hungry for large
  files, where btrfs snapshots cost nothing.

## More Information

Sources (retrieved 2026-11-28):

* [snapper8] `snapper(8)` manual source (snapshot types, `undochange`, cleanup
  algorithms, supported file systems: "btrfs and ext4 (discontinued) as well as
  snapshots of LVM logical volumes with thin-provisioning"):
  <https://github.com/openSUSE/snapper/blob/master/doc/snapper.xml.in>
* [snapper-readme] <https://github.com/openSUSE/snapper/blob/master/README.md>
* [openat2] `openat2(2)` (`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`):
  <https://man7.org/linux/man-pages/man2/openat2.2.html>
* [snapper-configs] `snapper-configs(5)` manual source (`ALLOW_USERS`: "List of
  users allowed to operate with the config"; `NUMBER_LIMIT`, `SPACE_LIMIT`,
  `FREE_LIMIT`, `TIMELINE_CREATE`):
  <https://github.com/openSUSE/snapper/blob/master/doc/snapper-configs.xml.in>
