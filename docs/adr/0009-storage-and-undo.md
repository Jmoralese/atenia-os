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
* The person can read the snapshots of their own home: snapper requires that
  non-root users of a config "be able to read and access the `.snapshots`
  directory", and `SYNC_ACL=yes` makes snapper set that access from
  `ALLOW_USERS` [snapper8] [snapper-configs]. The installer sets it for each
  `home-<user>` config.
* What undo restores, and when it stops instead, is decided from the task's
  **write record** (below), never from the snapshot diff alone: the diff
  `pre..post` also contains what the person and other programs changed while
  the task ran.
* System-level rollback (`snapper rollback`) is not used for task undo; it is a
  separate, administrator-level operation.

### The write record

Undo must tell the task's own changes apart from everyone else's, over the whole
time the task ran, not only after it ended. taskd keeps, per task, a **write
record**, written outside every task unit:

* The **write set** is the set of paths the task's forwarded calls write,
  create or delete: for each call, the paths capd extracted with write, create
  or delete access and returned with its verdict (ADR-0005), whatever the
  action's effect class.
* For each such path, taskd records its **state** immediately **before**
  forwarding the call and immediately **after** the call returns: the file type,
  mode, size and SHA-256 of a regular file's content, the target of a symbolic
  link (never followed), or `absent`. For a directory, the state is that of every
  entry below it, up to a per-task limit (default 100 000 entries and 4 GiB
  read); entries beyond the limit are recorded as `unrecorded`. The mtime is
  recorded as well and shown to the person, but it is not compared: a `touch`
  that changes nothing is not a conflict.
* taskd reads each path relative to a descriptor of the grant root it lies under,
  with the resolution rule of ADR-0005 (`openat2(2)` with `RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` [openat2], and
  the same device as the root). It hashes through the descriptor it opened and
  compares `fstat` before and after hashing; if the file changed meanwhile, it
  hashes again, and after three attempts records `unstable`.
* A path is **`unresolvable`** when it cannot be resolved that way (a component
  is a symbolic link, a mount point or on another device), when its final
  component is a symbolic link and the access is write, create or delete, or,
  for write or create access, when it is an existing non-directory whose link
  count (`st_nlink`) is above one. For a directory with write or create access,
  the same holds for each entry below it, and a directory with more entries
  than the record's limit is `unresolvable` for those accesses. A hard link is
  a second name of the same file, so a write through `notes.txt` can change
  `.git/config` while capd checked only `notes.txt`, and undo, which replaces
  directory entries, would restore only `notes.txt`. Delete access alone is not
  affected by the link count: removing one name changes no other.
* **taskd never forwards a call with an `unresolvable` write, create or delete
  path**, whatever capd's class for it and whether the person approved it (tool
  error `path_unresolvable`, with the reason). Every one of capd's name rules
  (protected paths, repository execution points, public directories, undo
  coverage) was decided for the path's name, and an unresolvable name may lead
  to another file. taskd resolves the paths of a `needs_decision` verdict the
  same way before it raises the decision, so the person is not asked about a
  call that cannot run; it resolves them again at `allow`, and a call refused
  then has spent its approval.
* taskd resolves the call's **read** paths the same way. A read path that is
  unresolvable, or that is a non-directory with more than one link, makes the
  call's result `private` whatever else applies (ADR-0012). Read paths are not
  hashed or recorded.

The record makes the task's history of each path a chain: the state in the pre
snapshot (or, with the journal, the copy), then before and after each call, then
the post snapshot, then the current file. Every link the task did not produce
must be unchanged.

### What undo restores, and when it stops

Undo runs only when the task is final and taskd has confirmed with the user
manager that none of its units is running, so no task code can change a path
while undo works on it.

1. **Paths in the write set.** A path is restored to its pre-task state only if
   its chain is unbroken:
   * on btrfs, the pre snapshot's state equals the state before the task's first
     call to it; on the journal, that first copy *is* the before state;
   * the state before each later call equals the state after the previous one;
   * the state after the task's last call to it equals the post snapshot's
     (btrfs) and the current state.
   Any break means that someone other than the task's recorded calls changed the
   path while the task ran or after it ended. The path is **not** restored; it is
   listed in an `undo_conflict` decision with what changed and when it was
   detected (before the task first wrote it, between two of its calls, after its
   last call, after the task ended). An `unrecorded`, `unstable` or
   `unresolvable` state is a break too.
2. **Paths that changed but are not in the write set.** On btrfs, `atenia-undo`
   asks snapper for the comparison `pre..post` [snapper8] and intersects it with
   the grant's write scope. A path in it that no recorded call wrote (and that is
   not below a directory that one wrote) was changed during the task by an
   **unknown writer**: the person, another program, or a compromised toolhost
   (ADR-0005, residual risk). It is never reverted silently; it is listed in the
   same `undo_conflict` decision, with "keep current" as the recommended option.
   On the journal there is no comparison, so such paths are not touched at all.
3. The person's options per listed path are: keep the current file, restore the
   pre-task state anyway, or skip. Paths without a conflict are restored at once.

**Residual risk.** A change by another writer that lands inside the window
between the task's write and taskd's after-call hash (or between taskd's
before-call hash and the task's write) is indistinguishable from the task's own
write, and undo reverts it. The window is the time of one hash, milliseconds for
small files and longer for large ones. T003 lists it.

### Applying undo without following links

Every path a task could write may have been replaced by the task before it ended:
a tool server holds the whole bind for the task and can change grant paths
outside any call. Undo is done by taskd (through `atenia-undo`) as the person,
outside every sandbox, so it must not follow anything the task left behind:

* For each grant root, `atenia-undo` resolves the root again with the rule of
  ADR-0005 and checks that its `(st_dev, st_ino)` still equals the identity
  recorded at `Issue`. If not, every path under it goes into the `undo_conflict`
  decision and nothing under it is changed.
* Each path's parent is opened from the root's descriptor one component at a
  time with `openat2(2)` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`, and each component must be on the
  root's device. A component that is now a symbolic link, a mount point or on
  another device is not traversed; the path goes into the `undo_conflict`
  decision ("path changed shape").
* The final component is acted on only through the parent's descriptor: the
  chain check above reads it with `O_NOFOLLOW`; a restore writes a new file with
  `O_CREAT | O_EXCL | O_NOFOLLOW` in the parent, then moves it into place with
  `renameat2(2)` (which replaces a symbolic link rather than following it); a
  removal uses `unlinkat(2)`, which removes a link, not its target; a directory
  is removed bottom-up through directory descriptors.
* The pre-task content comes from the journal copy or from the read-only pre
  snapshot of the home (`<home>/.snapshots/<n>/snapshot/...`), opened with the
  same rule. For `home-<user>` configs, `atenia-undo` does **not** call
  `snapper undochange`: snapperd would apply the change as root on a live tree
  the task controlled, and snapper's manual says nothing about how it treats
  symbolic links there [snapper8]. Restoring as the person, with the rule above,
  can never exceed the person's own rights or leave the grant.
* For the `root` config (privileged tasks), only root can restore, so
  `atenia-undo` applies the same checks to each path in the live tree and only
  then passes the paths that passed to `snapper undochange pre..post`; a path
  that fails goes into the decision. With no task code running, only the
  person's own programs and the administrator could change the tree between the
  check and snapper's action.

### Fallback: undo journal

Where the path is not on a snapper-managed btrfs subvolume (the live ISO,
ext4 installs, removable media), undo relies on a copy-before-write journal.
**The journal is written by taskd, outside every task unit, never by a tool**:

* A tool cannot be trusted to journal. A third-party tool may keep no journal at
  all, and anything written from inside a tool sandbox can be truncated or
  forged by the code it is meant to undo. Nor can a tool reach the journal
  directory: `$XDG_STATE_HOME/atenia/` is a **protected path** (ADR-0005) that no
  grant can name, and it is masked in the tools unit and every tool sandbox
  even when a grant covers an ancestor such as the home directory (ADR-0004,
  ADR-0006).
* Journal coverage applies only to actions whose manifest declares
  `journal = true` ("this action changes only the paths its pointers name",
  ADR-0006). For such a call, capd's `Allow` lists the paths to journal
  (ADR-0005 rule 5). Before forwarding the call, taskd (through `atenia-undo`)
  copies each of them into `$XDG_STATE_HOME/atenia/undo/<task>/`, with a
  manifest entry: original path, SHA-256, mode, owner, timestamps, and the
  action. A path that does not exist yet is recorded so undo can remove what the
  call creates.
* taskd opens each path relative to a directory descriptor of the grant root
  with the resolution rule of ADR-0005 (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`) [openat2], so a symlink planted by a
  tool cannot make taskd copy a file from outside the grant into the journal. A
  path it cannot open that way is `unresolvable` (above): it is not journaled,
  and the call is not forwarded (tool error `path_unresolvable`). The copy is also the call's before state in
  the write record; the after state is recorded as for btrfs.
* The journal has a per-task size limit (default 1 GiB, configurable). taskd
  refuses to forward a call that would exceed it (tool error `undo_capacity`),
  so nothing irreversible happens silently. The model can then use the
  explicitly irreversible variant of the action (for example
  `delete_permanently`), which needs a decision.
* Every other `reversible_if_undo` call on a path without a snapshot is
  **irreversible** and needs a decision: in particular any action whose manifest
  does not declare `journal = true`, whatever the grant says.
* Undo restores the **earliest** copy of each path, after verifying it against
  the SHA-256 that taskd recorded when it copied it, and only if the path's
  chain in the write record is unbroken; restores and removals follow the rules
  in "Applying undo without following links".

### How this feeds the capability check

The manifest declares `reversible_if_undo` for actions such as write, move and
delete (ADR-0006). When taskd asks capd to issue a grant, it declares the grant's
`undo` coverage (ADR-0005), **per path**:

* `snapshots`: for each snapper config it will snapshot, the subvolume's path
  and, as `excluded`, every nested subvolume and other mount below it (from
  `/proc/self/mountinfo` and the btrfs subvolume list), because a btrfs snapshot
  does not include nested subvolumes;
* `journal`: the grant's write roots that are not covered by a snapshot.

Coverage is computed on the **resolved** roots (ADR-0005: no root has a symbolic
link component, and each root's mount and device are recorded), so a root that
looks like part of the home but lies on removable media or in a nested
subvolume is not counted as covered by the home's snapshot. Inside a root, capd
compares names; taskd closes the gap per call, because the write record resolves
each written path without links, device changes or second names through hard
links before the call is forwarded, and refuses the call otherwise (above).

taskd takes the pre snapshots after the grant is issued and **before** starting
the task's units; if a snapshot fails, the units are not started. At check time
capd treats a call that writes, creates or deletes paths, whatever effect its
action declares (ADR-0005 rule 5), as reversible only if its action declares
`journal = true` and every path it writes, creates or deletes is covered by a
snapshot or by the journal; otherwise it is irreversible and needs a decision.
An action declared `reversible` or `read_only` never skips this: the manifest
loader rejects either on an action with write, create or delete pointers, and
capd classifies by the pointers anyway. A snapshot would undo a write by an action without `journal = true`
too, but such an action may change entries capd never sees by name, including
repository execution points that run code before any undo (ADR-0005, protected
paths, tier 3), so capd does not count it as reversible. Anything that leaves the machine (sending, publishing, paying) is
`irreversible` or egress-capable: no snapshot can bring it back.

Snapshots are taken and deleted only by taskd, over the system bus. No task unit
can reach snapperd (ADR-0004), so a compromised tool cannot delete the pre
snapshots that make its own changes reversible.

### Consequences

* Good, because btrfs snapshots are instantaneous and space-efficient, and
  snapper is a mature, documented tool with a D-Bus service and non-root access.
* Good, because undo restores only paths whose whole history in the write record
  is the task's own, so the person's concurrent edits, to the same files or to
  others in the grant, are never reverted silently: they come back as a
  decision. The one exception is the hash window stated as a residual risk.
* Good, because undo never follows a link or crosses a mount the task left
  behind, and restores as the person, so pressing Undo cannot write or delete
  outside the grant.
* Good, because the fallback keeps undo working on the live ISO and on ext4, with
  an honest downgrade to "irreversible" when it cannot.
* Good, because the journal is written by a component the task cannot reach,
  and only actions whose manifest promises to change only the named paths count
  as covered by it.
* Bad, because the journal only covers the paths a call names. A tool that
  breaks its manifest's `journal = true` promise, or a compromised toolhost
  (ADR-0005, residual risk), can change other grant paths that no journal
  covers; on btrfs the snapshot still holds them and undo lists them as changed
  by an unknown writer, so the person can restore them; elsewhere nothing does.
* Bad, because taskd reads every written path before and after each call to hash
  it, which costs I/O for large files and large directories; T022 measures it,
  and paths beyond the per-task limit end up in a decision instead of being
  restored.
* Bad, because on the journal there is no record of paths that no call named,
  so changes by an unknown writer there are neither detected nor undone.
* Bad, because per-user home subvolumes are a less common layout; tools that
  expect `/home` as one subvolume (for example some backup scripts) need care.
* Bad, because undo cannot restore state outside the file system (sent mail,
  remote APIs, running processes). That is why those actions are irreversible.
* Bad, because snapshots of a home that changes a lot during a long task can grow;
  space limits and cleanup are required, not optional.

### Confirmation

* T022: VM scenario on btrfs: a task writes and deletes files, undo restores
  exactly (checksums); the same scenario on ext4 with the journal.
* T022, on btrfs and on ext4: the person edits a file the task writes (a)
  before the task's first write to it, (b) between two of the task's writes,
  (c) after the task's last write but before the task ends, and (d) after the
  task ends; in each case undo does not restore that file and lists it in an
  `undo_conflict` decision, and the person's edit is still there.
* T022, on btrfs: the person edits a file inside the grant's write scope that
  the task never writes, during the task; undo does not revert it and lists it
  as changed by an unknown writer. A test tool that writes a path outside any
  call gets the same result. On ext4, the same file is left untouched.
* T022, on btrfs (snapshot restore) and on ext4 (journal): a test tool that,
  after its last call, replaces the parent of a path it wrote with a symbolic
  link to a directory outside the grant (for example a stand-in for `~/.ssh`)
  cannot make undo create, overwrite or delete anything outside the grant; the
  path is listed as "path changed shape". The same with the parent replaced by a
  mount point, and with the grant root itself replaced. The same scenario for a
  privileged task on the `root` config shows that no path that fails the check
  reaches `snapper undochange`.
* T022: a task granted the home directory cannot read or write
  `$XDG_STATE_HOME/atenia/undo/` (ADR-0005 protected paths).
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

* [snapper8] `snapper(8)` manual source (snapshot types, `undochange`,
  comparisons, cleanup algorithms, supported file systems: "btrfs and ext4
  (discontinued) as well as snapshots of LVM logical volumes with
  thin-provisioning"; PERMISSIONS: non-root users "must also be able to read and
  access the .snapshots directory inside the subvolume"; the manual does not say
  how `undochange` treats symbolic links):
  <https://github.com/openSUSE/snapper/blob/master/doc/snapper.xml.in>
* [snapper-readme] <https://github.com/openSUSE/snapper/blob/master/README.md>
* [openat2] `openat2(2)` (`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, which
  "implies RESOLVE_NO_MAGICLINKS", `RESOLVE_NO_XDEV`: "Disallow traversal of
  mount points during path resolution (including all bind mounts)"):
  <https://man7.org/linux/man-pages/man2/openat2.2.html>
* [snapper-configs] `snapper-configs(5)` manual source (`ALLOW_USERS`: "List of
  users allowed to operate with the config"; `SYNC_ACL`: sync the users and
  groups from `ALLOW_USERS` and `ALLOW_GROUPS` "to the ACL of the .snapshots
  directory"; `NUMBER_LIMIT`, `SPACE_LIMIT`, `FREE_LIMIT`, `TIMELINE_CREATE`):
  <https://github.com/openSUSE/snapper/blob/master/doc/snapper-configs.xml.in>
* `rename(2)`, `unlink(2)` (`renameat2`, `unlinkat` act on the directory entry,
  not on a link's target): <https://man7.org/linux/man-pages/man2/rename.2.html>,
  <https://man7.org/linux/man-pages/man2/unlink.2.html>

**Not verified first-hand:** whether `snapper undochange` follows symbolic links
in the live tree; the design above does not depend on it. T022 verifies that
`SYNC_ACL=yes` gives the person read access to the pre snapshot's files.
