# org.atenia.Memory1 (draft)

* **Bus**: session. **Name**: `org.atenia.Memory1`. **Served by**: `atenia-memd`.
* **Object**: `/org/atenia/Memory1`.
* Store: SQLite with vector search (T026) under `$XDG_DATA_HOME/atenia/memory/`.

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
`labels` `(ss)`, `task_id` `s` (empty if the person added it). Options: `limit`
`u` (default 10, maximum 100), `kinds` `as`, `entity_id` `s`, `min_score` `d`,
`task_id` `s` (set by taskd for audit).

```
Remember(in s text, in a{sv} metadata, out s fact_id)
```

Stores a fact. `metadata`: `kind` `s`, `entity_ids` `as`, `source` `s`,
`labels` `(ss)`, `task_id` `s`. Facts written for a task carry the label taskd
gives them; a fact the person enters directly is `(user, private)`. Embeddings
come from the local runtime (`atenia-llm`); if it is unavailable the fact is
stored and indexed later. Errors: `InvalidArgument`.

```
GetFact(in s fact_id, out s text, out a{sv} metadata)
```

```
ListEntities(in s kind, in s cursor, in u limit,
             out a(sss) entities, out s next_cursor)
```

`(entity_id, kind, name)`. Entity kinds are `person`, `project`, `document`
and `decision` (the entities of T026); any other kind is `InvalidArgument`.

```
CreateEntity(in s kind, in s name, in a{sv} metadata, out s entity_id)
```

Revision 1 defines no `metadata` keys, so any key is `InvalidArgument`; the
argument exists for compatible additions.

```
Forget(in as fact_ids)
```

Hard delete of the facts, their embeddings and index entries (T026 tests that no
copy remains in memd's store: its database, indexes, write-ahead log and
journal files, and home snapshots). Returns when the deletion is committed and the database and its
write-ahead log are scrubbed (ADR-0015 §8). If the scrub cannot complete, the
call fails with `ScrubPending` although the facts are already deleted, and memd
repeats the scrub before it answers any other call and again at its next start.
A client reads `ScrubPending` as "forgotten, not yet scrubbed": calling
`Forget` again for the same IDs is not needed. How many times memd retries, and
how it reports a scrub that stays pending, is left to T026 (follow-up #40).

* Errors: `InvalidArgument` (a malformed fact ID), `ScrubPending`.

`Forget` reaches memd's store only. A task that remembered a fact or got it
back from `Search` keeps its text in that task's context and trace (Tasks1
`GetTrace`, `ExportTrace`) until the person deletes the task with Tasks1
`Delete`; whether `Delete` also scrubs taskd's database, as `Forget` scrubs
memd's, is not decided yet (ADR-0015 §8, threat model R32 and gap G4).

```
ForgetEntity(in s entity_id, in b with_facts)
```

```
Export(in h fd, in a{sv} options)
```

Writes everything as JSON Lines (`atenia.memory-export/1`) to `fd`. Options:
`include_embeddings` `b` (default false).

## Properties

| Name | Type | Access | Meaning |
|---|---|---|---|
| `Version` | `u` | read | Implementation revision. |
| `FactCount` | `t` | read | Number of stored facts. |
| `EmbeddingModel` | `s` | read | Embedding model ID; empty if none available. |
| `Status` | `s` | read | `ready`, `indexing`, `degraded` (no embeddings). |

## Signals

None beyond `PropertiesChanged`. Memory content is never sent in signals.

## Authorization

Session user for all methods. Tasks only through taskd, as above.
