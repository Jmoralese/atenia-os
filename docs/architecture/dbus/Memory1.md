# org.atenia.Memory1

* **Bus**: session. **Name**: `org.atenia.Memory1`. **Served by**: `atenia-memd`
  (T026; user unit `atenia-memd.service`, started by D-Bus activation).
* **Object**: `/org/atenia/Memory1`.
* Store: SQLite with vector search (sqlite-vec) in
  `$XDG_DATA_HOME/atenia/memory/memory.sqlite`; behaviour for the person in
  [docs/reference/memd.md](../../reference/memd.md).

Memory holds **entities** (people, projects, documents, decisions) and
**facts** about them. Every fact has provenance: source, time, and the
`(integrity, confidentiality)` label of the content it came from (ADR-0012).
The person can see, export and forget everything memd stores; copies that
tasks hold are outside memd (see `Forget`).

## Access from tasks

Task processes have no session bus (ADR-0004). An agent reaches memory only
through its memory tool (T027), which taskd serves: taskd checks the grant's
`memory` scope with capd (`Check`, tool `atenia.memory`, actions `search` and
`remember`), then calls this interface with the task's ID and labels. Facts
returned to a task keep their labels, so taint from memory propagates like taint
from any tool.

## Methods

```
Search(in s query, in a{sv} options, out a(sdsa{sv}) results)
```

Semantic and keyword search. Each result is `(fact_id, score, text, metadata)`;
`metadata` has `kind` `s`, `entity_ids` `as`, `source` `s`, `created_at` `t`,
`labels` `(ss)`, `task_id` `s` (empty if the person added it): every key, for
every fact. Options: `limit` `u` (default 10, maximum 100), `kinds` `as` (at
most 32), `entity_id` `s`, `min_score` `d` (a finite number), `task_id` `s`
(set by taskd for audit).

A fact's `score`, from 0 to 1, is the higher of the share of the query's words
found in its text (case-insensitive) and the cosine similarity of its
embedding to the query's, when both exist for the current model (a negative
similarity counts as 0). Facts with score 0 or below `min_score` are left
out; results are sorted by score, newer first on a tie. While the local model
gives no embeddings (`Status` `degraded`) search is by keyword only.

The current model is the one the local runtime serves now. When it changes
(another model, or other dimensions), memd notices at the next search or
within about 30 seconds, rebuilds its vector index for it and embeds every fact
again in the background: `Status` is `indexing` until that is done, and only
facts already embedded with the new model are compared by meaning meanwhile.

* Errors: `InvalidArgument` (an empty or oversized query, a malformed option).

```
Remember(in s text, in a{sv} metadata, out s fact_id)
```

Stores a fact. `text`: 1 to 16 KiB of UTF-8. `metadata`: `kind` `s`
(default `fact`; 1 to 64 of `a-z`, `0-9`, `.`, `_` and `-`),
`entity_ids` `as` (existing entities, no repeats, at most 64), `source` `s`
(not empty, at most 2048 bytes), `labels` `(ss)`, `task_id` `s`.

* A fact the person enters directly (no `task_id`) defaults to
  `(user, private)` and source `person`.
* A fact written for a task (`task_id` set) **must** carry the label taskd
  gives it: `task_id` without `labels` is `InvalidArgument`, so a caller that
  forgets the label cannot store task content as the person's own (issue
  #48). Its source defaults to `task`.

The call returns once the fact is committed. Embeddings come from the local
runtime (`atenia-llm`) afterwards, in the background: `Status` is `indexing`
until every fact has its vector. If the runtime is unavailable the fact is
stored and indexed later. A text the runtime refuses to embed (while it embeds
others) is set aside and found by keyword only.

* Errors: `InvalidArgument` (empty or oversized text, a malformed key, an
  unknown key, an unknown entity, `task_id` without `labels`).

```
GetFact(in s fact_id, out s text, out a{sv} metadata)
```

`metadata` as in `Search`. Errors: `InvalidArgument` (a malformed ID),
`NotFound`.

```
ListEntities(in s kind, in s cursor, in u limit,
             out a(sss) entities, out s next_cursor)
```

`(entity_id, kind, name)`, in creation order. Entity kinds are `person`,
`project`, `document` and `decision` (the entities of T026); any other kind
is `InvalidArgument`. `cursor` is empty for the first page or the
`next_cursor` of the previous one; `limit` 0 means the default (100),
larger values are capped at 100. `next_cursor` is empty on the last page.

```
CreateEntity(in s kind, in s name, in a{sv} metadata, out s entity_id)
```

`name`: 1 to 1024 bytes. Revision 1 defines no `metadata` keys, so any key is
`InvalidArgument`; the argument exists for compatible additions.

```
Forget(in as fact_ids)
```

Hard delete of the facts, their embeddings and index entries (T026 tests that
no copy remains in memd's store: its database, indexes, write-ahead log and
journal files, and home snapshots). At most 1024 IDs per call; an ID memd does
not hold is ignored, so `Forget` is idempotent. Returns when the deletion is
committed and the database and its write-ahead log are scrubbed (ADR-0015
§8: `secure_delete`, `VACUUM`, then a `wal_checkpoint(TRUNCATE)` that must
leave the write-ahead log empty).

If the scrub cannot complete (another program holds a read transaction on the
store), memd tries 5 times, waiting 50 ms, 100 ms, 200 ms and 400 ms between
attempts, then fails the call with `ScrubPending` although the facts are
already deleted. The scrub then stays pending, and memd reports it:

* `Status` is `scrub_pending` until it completes;
* memd tries again before it answers any other call, every 10 seconds, and at
  its next start (the pending mark is stored, so a crash does not lose it);
* other calls are answered normally meanwhile.

A client reads `ScrubPending` as "forgotten, not yet scrubbed": calling
`Forget` again for the same IDs is not needed (issue #40).

* Errors: `InvalidArgument` (a malformed fact ID, too many IDs),
  `ScrubPending`.

`Forget` reaches memd's store only. A task that remembered a fact or got it
back from `Search` keeps its text in that task's context and trace (Tasks1
`GetTrace`, `ExportTrace`) until the person deletes the task with Tasks1
`Delete`, which scrubs taskd's database the same way (ADR-0016, proposed;
threat model R32 and gap G4).

```
ForgetEntity(in s entity_id, in b with_facts)
```

Deletes the entity; with `with_facts`, every fact about it too (as `Forget`
would), otherwise those facts stay and only lose their link to it. The store is
scrubbed exactly as for `Forget`, with the same retries and the same
`ScrubPending` error: an entity's name is personal data like a fact's text
(issue #38). An unknown entity is ignored.

* Errors: `InvalidArgument` (a malformed ID), `ScrubPending`.

```
Export(in h fd, in a{sv} options)
```

Writes everything as JSON Lines (`atenia.memory-export/1`) to `fd`: a header
line (schema, time, embedding model and dimensions), then every entity, then
every fact with all its provenance, in the order they were stored. Options:
`include_embeddings` `b` (default false); with it, each fact that has a vector
carries it as the base64 of its little-endian float32 bytes, so the export
reads back bit for bit. The format is documented in the `atenia_memd::export`
module, which also parses it.

An export holds what memd stored when the call began, less what is forgotten
before the export reaches it; entities and facts stored while it is written
are left for the next export. So every entity a fact names has its line, and
a vector is written only while it is of the model and dimensions the header
names (a fact whose vector was replaced by another model's meanwhile is
written without one).

The call returns once memd has taken the descriptor; the export is written in
the background (at most 4 at a time), a bounded chunk at a time, without ever
blocking memd, and memd closes `fd` when it is done. `fd` must be the write end
of a pipe, a socket or a regular file; a reader that makes no room for 30
seconds ends the export early. Revision 1 has no `Import`.

* Errors: `InvalidArgument` (another kind of descriptor, a malformed option).

## Properties

| Name | Type | Access | Meaning |
|---|---|---|---|
| `Version` | `u` | read | Implementation revision (1). |
| `FactCount` | `t` | read | Number of stored facts. |
| `EmbeddingModel` | `s` | read | Embedding model ID; empty if none available. |
| `Status` | `s` | read | `ready`; `indexing` (facts wait for their vector); `degraded` (no embeddings: keyword search only); `scrub_pending` (a `Forget` or `ForgetEntity` deleted data that is not scrubbed yet; takes precedence over the others). |

## Signals

None beyond `PropertiesChanged` for `FactCount`, `EmbeddingModel` and
`Status`. Memory content is never sent in signals, nor written to the journal
(issue #41).

## Authorization

Session user for all methods. Tasks only through taskd, as above.
