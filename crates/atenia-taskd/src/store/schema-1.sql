-- Schema version 1 of taskd's store (ADR-0016). Applied once, in one
-- transaction, by store::migrate; never edited after it ships: a change is a
-- new schema-<n>.sql.

-- One row per task. The columns of `Task` (atenia-proto) plus what taskd
-- keeps next to it.
CREATE TABLE tasks (
    id              TEXT PRIMARY KEY NOT NULL,
    parent          TEXT,
    title           TEXT NOT NULL,
    request         TEXT NOT NULL,
    class           TEXT NOT NULL,
    state           TEXT NOT NULL,
    state_reason    TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    finished_at     INTEGER,
    grant_id        TEXT,
    -- `Budget` as JSON, once a grant is proposed.
    budget_json     TEXT,
    -- `Usage` as JSON.
    usage_json      TEXT NOT NULL,
    -- The context label (ADR-0012); only ever joined, never lowered.
    integrity       TEXT NOT NULL,
    confidentiality TEXT NOT NULL,
    undo            TEXT NOT NULL,
    -- `atenia.plan/1`, once planning produced one.
    plan_json       TEXT,
    -- `atenia.surface/1`, once the task finished with a result.
    result_json     TEXT,
    -- `Create` options kept for the later phases of the task.
    privacy_mode    TEXT,
    plan_only       INTEGER NOT NULL,
    -- The task's units while they exist (ADR-0004).
    unit_slice      TEXT,
    unit_agent      TEXT,
    unit_tools      TEXT,
    -- Bytes of context and trace stored for the task (ADR-0015 section 7).
    stored_bytes    INTEGER NOT NULL,
    -- Sequence number of the last trace event.
    last_seq        INTEGER NOT NULL
) STRICT;

CREATE INDEX tasks_by_state ON tasks (state, id);

-- The trace of each task, in order, without gaps.
CREATE TABLE trace (
    task_id TEXT NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    seq     INTEGER NOT NULL,
    at      INTEGER NOT NULL,
    source  TEXT NOT NULL,
    kind    TEXT NOT NULL,
    -- The payload document, `atenia.trace/<kind>/1`, at most 1 MiB.
    payload TEXT NOT NULL,
    PRIMARY KEY (task_id, seq)
) STRICT;

-- Decisions, each kept whole as the JSON of `Decision` (atenia-proto), with
-- the columns the listings filter on.
CREATE TABLE decisions (
    id       TEXT PRIMARY KEY NOT NULL,
    task_id  TEXT NOT NULL REFERENCES tasks (id) ON DELETE CASCADE,
    state    TEXT NOT NULL,
    document TEXT NOT NULL
) STRICT;

CREATE INDEX decisions_by_task ON decisions (task_id, state);
CREATE INDEX decisions_by_state ON decisions (state, id);
