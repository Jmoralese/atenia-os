-- memd's store, schema version 1 (T026). Ordinary tables only; the vector
-- index (`fact_vectors`, a sqlite-vec vec0 table) is created when the first
-- embedding arrives, because its dimensions come from the model.

-- `seq` of entities and facts is AUTOINCREMENT, so a number is never given
-- again after its row is deleted: an export uses the highest numbers at its
-- start as its end (`Store::export_scope`), and a reused number would let a
-- later row into it.

-- People, projects, documents and decisions (Memory1 `CreateEntity`).
CREATE TABLE entities (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    id         TEXT    NOT NULL UNIQUE,
    kind       TEXT    NOT NULL CHECK (kind IN ('person', 'project', 'document', 'decision')),
    name       TEXT    NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX entities_by_kind ON entities (kind, id);

-- Facts with their provenance: source, time and label (ADR-0012). `seq` is
-- also the rowid of the fact's vector in `fact_vectors`. `indexed` is 0 while
-- the fact waits for a vector of the current index (`embedding_index`), 1
-- when it has one, and 2 when the model refused its text.
CREATE TABLE facts (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    id              TEXT    NOT NULL UNIQUE,
    kind            TEXT    NOT NULL,
    text            TEXT    NOT NULL,
    source          TEXT    NOT NULL CHECK (source <> ''),
    created_at      INTEGER NOT NULL,
    integrity       TEXT    NOT NULL CHECK (integrity IN ('untrusted', 'user', 'system')),
    confidentiality TEXT    NOT NULL CHECK (confidentiality IN ('public', 'private')),
    task_id         TEXT,
    indexed         INTEGER NOT NULL DEFAULT 0 CHECK (indexed IN (0, 1, 2))
) STRICT;

CREATE INDEX facts_pending ON facts (indexed, seq);

-- Which entities a fact is about, in the order the writer gave them.
CREATE TABLE fact_entities (
    fact_seq   INTEGER NOT NULL REFERENCES facts (seq) ON DELETE CASCADE,
    entity_seq INTEGER NOT NULL REFERENCES entities (seq) ON DELETE CASCADE,
    position   INTEGER NOT NULL,
    PRIMARY KEY (fact_seq, entity_seq)
) STRICT, WITHOUT ROWID;

CREATE INDEX fact_entities_by_entity ON fact_entities (entity_seq);

-- The model and dimensions of the vectors in `fact_vectors`, if it exists.
CREATE TABLE embedding_index (
    only  INTEGER PRIMARY KEY CHECK (only = 1),
    model TEXT    NOT NULL,
    dims  INTEGER NOT NULL CHECK (dims > 0)
) STRICT;

-- A row here means a Forget or ForgetEntity committed and its scrub (VACUUM,
-- then a checkpoint that empties the write-ahead log) has not completed yet;
-- memd runs it again at its next start (ADR-0015 section 8). The row is
-- removed only after that checkpoint, so a crash at any point of the scrub
-- leaves it.
CREATE TABLE scrub_pending (
    only INTEGER PRIMARY KEY CHECK (only = 1)
) STRICT;
