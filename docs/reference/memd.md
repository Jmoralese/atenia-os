# atenia-memd: the personal memory

**Pre-alpha.** atenia-memd keeps what the person and their tasks remember:
**entities** (people, projects, documents, decisions) and **facts** about
them, each with its provenance. It serves `org.atenia.Memory1` on the session
bus ([the interface](../architecture/dbus/Memory1.md)) and runs as the person,
in their user manager. Installed as `/usr/share/doc/atenia/memd.md`.

## Packages and files

| Path | What |
| --- | --- |
| `/usr/bin/atenia-memd` | The service (package `atenia-memd`). |
| `/usr/lib/systemd/user/atenia-memd.service` | Its user unit, started by D-Bus activation on the first call. |
| `/usr/share/dbus-1/services/org.atenia.Memory1.service` | The activation file. |
| `/usr/share/dbus-1/interfaces/org.atenia.Memory1.xml` | The interface. |
| `memd.toml` (three layers) | Where embeddings come from ([configuration.md](configuration.md#memdtoml)). |
| `$XDG_DATA_HOME/atenia/memory/memory.sqlite` | The store, with its `-wal` and `-shm` files: directory `0700`, files `0600`. |

`atenia-memd-testkit` holds the stand-in embedding server and the store
scanner of the `memd` VM scenario; only test images install it.

## What a fact keeps

Every fact has its text, a kind, the entities it is about, and its
provenance: where it came from (`source`), when it was stored, the label of
its content (ADR-0012) and the task that wrote it, if one did. A fact the
person enters is labelled `(user, private)`. A fact a task writes keeps the
label taskd gives it; a write for a task without a label is refused, so task
content can never pass as the person's own. Search returns the labels with
the facts, so content from memory is tainted like content from any tool.

## Search and embeddings

memd searches by meaning and by keyword. Embeddings come from the local model
(atenia-llm, ADR-0007) over its UNIX socket, through llama-server's
`/v1/embeddings`; nothing leaves the machine, and the unit cannot open a
network socket at all (`RestrictAddressFamilies=AF_UNIX`). The person must be
in the group `atenia-llm` to reach the socket.

`Status` says what search can do:

* `ready`: every fact has its vector of the model memd last saw serving;
* `indexing`: facts wait for theirs (they are embedded in the background,
  so `Remember` never waits for the model);
* `degraded`: the local model gives no embeddings; search is by keyword only,
  and the facts are embedded once it does;
* `scrub_pending`: see below.

memd learns which model the local model serves from every embedding it gets:
for a search, for a fact, and from a short probe every 30 seconds while it
has nothing else to embed. When the model changes (another model, or the same
one with another number of dimensions), memd rebuilds its vector index for the
new one and embeds every fact again: `Status` is `indexing` until each fact
has its new vector, and meanwhile search by meaning finds only the facts
already embedded again. So a change of model is noticed at the next search or
within about 30 seconds, even when no fact is added.

**Today's atenia-llm serves no embeddings**: llama-server answers
`/v1/embeddings` only when it is started with `--embeddings`, which
atenia-llm does not pass yet. Until it does, memd reports `degraded` and
searches by keyword.

## Forgetting

`Forget` and `ForgetEntity` delete for good. The store keeps no copy of what
was forgotten: memd deletes with SQLite's `secure_delete`, keeps temporary data
in memory, uses no full-text index and only the flat columns of sqlite-vec
(which overwrite a deleted vector), then rewrites the database (`VACUUM`) and
empties the write-ahead log before the call returns (ADR-0015 §8).

If another program holds the store open in a read transaction, the rewrite
cannot finish. memd tries 5 times within about a second, then answers
`ScrubPending`: the data is deleted but its bytes may still be in the store's
files. `Status` stays `scrub_pending`, memd tries again every 10 seconds and
before each call, and again at its next start, until the scrub completes.

Forgetting reaches memd's store only. A task that used a fact keeps it in its
own record until the task is deleted, and an export or a file a task wrote is
outside memd (threat model R32).

### Snapshots

A home snapshot taken before a fact was forgotten would still hold it. On
btrfs installs `$XDG_DATA_HOME/atenia` is a nested subvolume, which btrfs
snapshots of the home leave out (ADR-0015 §8). At start memd checks this and
logs a warning when the store is inside a subvolume that home snapshots
include. On another file system no such check is possible: snapshots made by
other tools are the person's to manage.

## Export

`Export` writes everything memd holds, entities and facts with all their
provenance, as JSON Lines (`atenia.memory-export/1`) to a descriptor the
caller passes; with `include_embeddings` it also writes each fact's vector,
exactly as stored. The export is written in the background and never blocks
memd. It holds what memd stored when it began: what you add while it is
written goes into the next export. An export is a copy outside memd:
forgetting a fact later does not reach it.

## Logs

memd logs IDs, counts and sizes, never a fact's text, an entity's name, a
source, a kind or a query, at any level, so the journal holds no copy of what
`Forget` removes. A core dump would, so the unit disables them
(`LimitCORE=0`).
