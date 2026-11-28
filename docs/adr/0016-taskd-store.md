---
status: proposed
date: 2026-11-28
decision-makers: implementer agent (T012); review by the architect and security reviewer agents
---

# ADR-0016: taskd keeps tasks in one SQLite store, scrubs it on Delete and bounds what a task can make it hold

## Context and Problem Statement

taskd (T012) stores every task, its trace and its decisions, and must survive
being killed at any instant (ADR-0004: tasks whose units were alive become
`interrupted` at the next start). Four questions are open:

* **Format and durability.** ADR-0003 and OVERVIEW §3 place the state under
  `$XDG_STATE_HOME/atenia` but fix no format.
* **Scrubbing on `Delete`.** ADR-0015 §8 sets scrub rules for memd's store only
  and leaves taskd's as gap G4 (threat model, residual risk R32; follow-up
  #39): after `Tasks1.Delete` a request, a fact a task remembered or a tool
  result could stay readable in free pages and in the write-ahead log.
* **Payloads too large to send.** An event over the document limit (1 MiB,
  `atenia_proto::document`) cannot be returned by `GetTrace`; before this ADR
  the proto layer reported that as the caller's `InvalidArgument` (follow-up
  #43).
* **What ADR-0015 §7 means for a store.** "At most 256 MiB of context and
  trace per task" needs a rule for what is counted and what happens to the
  events that record how the task ended.

## Decision Drivers

* A kill at any instant leaves the store consistent and every reported
  transition durable.
* `Delete` keeps its promise for the store itself, as `Forget` does for memd's.
* No event the store holds can make a read fail; no stored event can be
  attributed to the wrong source (C63).
* A compromised agent cannot exhaust the disk or block taskd (C40).

## Considered Options

1. **One SQLite database, WAL journal**, `synchronous = FULL`, scrubbed with
   `secure_delete` and a truncating checkpoint after each `Delete`.
2. The same, plus a **`VACUUM`** after each `Delete` (memd's rule in
   ADR-0015 §8).
3. **One file per task** (JSON Lines), deleted on `Delete`.
4. SQLite with a **rollback journal** (`journal_mode = DELETE`).

## Decision Outcome

Option 1.

### The store

* `$XDG_STATE_HOME/atenia/tasks.sqlite`, through the system SQLite library
  (the Arch `sqlite` package; no bundled copy). taskd creates the directory
  with mode `0700` and tightens an existing one, and creates the file with mode
  `0600` and `O_NOFOLLOW`, so a planted symbolic link is refused.
* `PRAGMA application_id` is `0x41544B44` ("ATKD") and `user_version` is the
  schema version. Migrations run forward, one transaction each; a database of
  another program or of a newer taskd is refused, never changed.
* `journal_mode = WAL`, `synchronous = FULL`, `foreign_keys = ON`,
  `trusted_schema = OFF`. Every change of state is one transaction together
  with its trace events, so a kill leaves either all of it or none.
* At start, taskd checkpoints the log and runs crash recovery before it
  exports any object or takes a bus name: `planning` and `running` tasks, and
  waiting tasks that still had units, become `interrupted` with reason
  `taskd_stopped`; their pending decisions are withdrawn (ADR-0004 and the
  state machine in `atenia_proto::task`).

### Scrub on `Delete` (closes gap G4 for the store)

* `PRAGMA secure_delete = ON` and `PRAGMA temp_store = MEMORY` on the only
  connection, before any write. SQLite then overwrites deleted content with
  zeros in table and freelist pages [sqlite-pragma], and sort or temporary
  data never reaches a temporary file.
* `Delete` deletes the task, its trace and its decisions in one transaction,
  then runs `PRAGMA wal_checkpoint(TRUNCATE)`. It succeeds only when the
  checkpoint was not blocked (`busy` is 0) and `-wal` is zero bytes
  afterwards. Otherwise the rows are gone but the call fails with
  `ScrubPending`, and taskd repeats the checkpoint before its next operation
  and at its next start, as memd does for `Forget`.
* The store has no virtual tables, so the virtual-table caveat of ADR-0015 §8
  does not apply. A later full-text or vector index needs a new ADR.
* Snapshots: `$XDG_STATE_HOME/atenia` is a nested subvolume on btrfs installs
  (ADR-0015 §8), and taskd logs a warning at start when its directory is
  inside a snapshotted subvolume.
* Logs never carry content (follow-up #41): taskd logs task and decision IDs,
  states and sizes only, at every level, so the journal holds no copy of what
  `Delete` removes. That includes a stored value that no longer parses: the
  error names what was read and the kind and position of the fault, never
  the parser's message, which quotes the value.

### Limits and sources (C40, C63, follow-up #43)

* Each task counts the bytes of its stored trace payloads (T013 adds its
  context to the same count). The limit is 256 MiB by default
  (`trace_limit_bytes` in `taskd.toml`, at least 64 KiB). An event that would
  pass it is not stored; the task becomes `failed` with reason `trace_limit`.
* taskd's own lifecycle events (`state`, `decision`) are always stored, also
  past the limit, so every trace ends with how its task ended. They are few
  and small: one per transition, and ADR-0015 §6 bounds decisions to 20 per
  task.
* An event whose payload is over the 1 MiB document limit is never stored.
  taskd stores a `note` from `taskd` in its place, naming the kind, the source
  and the size, so every stored event can be read and sent. A stored value the
  service still cannot send is the service's failure,
  `org.freedesktop.DBus.Error.Failed`, never the caller's `InvalidArgument`.
* The `source` of an event is what taskd knows about who handed it over (its
  own observation, or the agent's channel), never a field of the payload. The
  agent may report only `note` and `plan` events; `state` and `decision`
  events come only from taskd's own transitions.
* `ExportTrace` writes in a task of its own, in chunks of at most 1 MiB, with
  the descriptor non-blocking; at most 16 exports write at once. It accepts a
  pipe, a socket or a regular file, and refuses other descriptors (a terminal
  or a device could block a thread). When the reader makes no room for
  `export_stall_timeout_ms` (30 s by default), taskd closes the descriptor. A
  descriptor the person passes gets that grace, because a truncated export of
  a slow reader is a worse outcome than a short wait that blocks nothing else.
  For descriptors a *task* passes (T013), ADR-0015 §7 stands as written.

### Consequences

* Good: one file, one transaction per change, durable across a kill; `Delete`
  leaves no copy of the task in the database, its log or its shared-memory
  index; a compromised agent can neither fill the disk through one task nor
  pass its notes off as taskd's.
* Good: no `VACUUM`, so `Delete` costs the deleted rows and one checkpoint,
  not a rewrite of every other task's trace (up to 256 MiB each).
* Bad: `synchronous = FULL` syncs on every commit; a busy task's trace costs
  one `fsync` per event. Batching events is left to T013 if it measures a
  problem.
* Bad: `secure_delete` writes zeros over every deleted cell, also when a task
  is cancelled but not deleted; the extra writes are bounded by what is
  deleted.
* Bad: what a task copied elsewhere (exports, files it wrote, remote
  providers, swap) is outside the store and outside this rule, as ADR-0015 §8
  says for memd.

### Confirmation

T012's tests:

* `crates/atenia-taskd/tests/scrub.rs`: a marker in a request is found in the
  store files before `Delete` and in none of `tasks.sqlite`, `-wal` and `-shm`
  after it; `-wal` is zero bytes.
* `crates/atenia-taskd/tests/crash_recovery.rs`: SIGKILL while a task runs and
  writes its trace; after the restart the task is `interrupted`
  (`taskd_stopped`), its trace has no gap, the other tasks are unchanged and
  `PRAGMA integrity_check` is `ok`.
* `crates/atenia-taskd/src/store/tests.rs`: the trace limit, the oversized
  payload, the agent's kinds, migrations, a database of another program, a
  symbolic link in place of the store; a stored value that does not parse
  is reported without any of its text.
* `crates/atenia-taskd/tests/dbus_service.rs`: a reader that never reads does
  not delay other calls and is closed after the stall timeout; logs at
  `trace` level hold no request text, also when a stored payload no longer
  parses and taskd logs the store failure.
* `crates/atenia-proto/tests/dbus_interfaces.rs`: an oversized trace payload
  is `org.freedesktop.DBus.Error.Failed`, and so are an oversized grant in
  `Capabilities1.Get` and an oversized routing decision in
  `Router1.GetRoutingDecision`, the other servers of follow-up #43.

T025 attacks the store (`ADV-DOS-01`, `ADV-REST-*`).

## Pros and Cons of the Options

### 1. SQLite, WAL, secure_delete and a truncating checkpoint

* Good: readers (listing, `GetTrace`) never block the writer; one transaction
  per change; the scrub is two settings and one statement.
* Bad: three files (`tasks.sqlite`, `-wal`, `-shm`) to reason about; the
  scrub test checks all three.

### 2. Option 1 plus `VACUUM`

* Good: defence in depth against a delete that ever ran without
  `secure_delete`.
* Bad: every `Delete` rewrites the whole store. taskd sets `secure_delete` on
  its only connection before its first write, and no other program opens the
  file, so there is no such delete to defend against.

### 3. One file per task

* Good: `Delete` is an `unlink`.
* Bad: `unlink` frees blocks without overwriting them, and on btrfs
  copy-on-write keeps older extents anyway; listing and counting need an index
  that is a database by another name; a kill mid-append needs its own recovery.

### 4. Rollback journal

* Good: no `-wal` file to truncate.
* Bad: readers block the writer; `PERSIST` would keep page images in the
  journal (ADR-0015 §8), so only `DELETE` or `TRUNCATE` modes would be safe,
  with the `unlink` caveat of option 3 for the journal file.

## More Information

* [sqlite-pragma] SQLite, "Pragma statements": `secure_delete`,
  `wal_checkpoint(TRUNCATE)`, `temp_store`, `application_id`. Quoted as in
  ADR-0015 §8; not fetched again for this ADR.
* [sqlite-wal] SQLite, "Write-Ahead Logging", as cited in ADR-0015 §8.
* Not verified for this ADR: that the wal-index in `-shm` never holds page
  content in general. The scrub test checks it for the deleted task's text.
* Follow-ups: #39 (scrub on Delete), #43 (oversized payloads), #41 (taskd
  logs), #50 (the reason codes `decision_pending`, `denied_by_person`,
  `decision_limit` and `trace_limit`).
