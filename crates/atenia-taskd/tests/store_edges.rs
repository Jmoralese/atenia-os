//! Edges of the store (ADR-0016, threat model C40, C63, issue #39, #43) that
//! the unit tests do not reach: every trace kind against both sources, the
//! exact boundaries of the trace limit and of the document limit, the byte
//! limit of a trace page, a `Delete` whose checkpoint is blocked, and a
//! database that taskd refuses.
//!
//! The payload samples are atenia-proto's own (its `tests/common`), so no
//! type is redefined here.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::too_many_lines,
    reason = "each test walks one scenario step by step"
)]

#[path = "../../atenia-proto/tests/common/mod.rs"]
mod samples;

use std::path::Path;

use atenia_proto::Code;
use atenia_proto::capability::{NeedsDecisionReason, Verdict};
use atenia_proto::decision::{DecisionKind, DecisionState};
use atenia_proto::document::MAX_DOCUMENT_BYTES;
use atenia_proto::id::TaskId;
use atenia_proto::label::Label;
use atenia_proto::task::{TaskClass, TaskState};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{
    CheckEvent, DecisionEvent, ModelCallEvent, NoteEvent, PlanEvent, RoutingEvent, StateEvent,
    ToolCallEvent, ToolResultEvent, TraceKind, TracePayload, TraceSource,
};
use atenia_taskd::id::IdGenerator;
use atenia_taskd::store::{
    Appended, FILE_NAME, MAX_TRACE_PAGE_BYTES, NewTask, SCHEMA_VERSION, Store, StoreError,
};
use rusqlite::Connection;

const MARKER: &[u8] = b"EDGE-MARKER-93d1";

fn ts(s: u64) -> Timestamp {
    Timestamp::from_micros(1_700_000_000_000_000 + s * 1_000_000).unwrap()
}

fn new_task(ids: &IdGenerator, request: &str) -> NewTask {
    NewTask {
        id: ids.task_id().unwrap(),
        request: request.to_owned(),
        title: "title".to_owned(),
        class: TaskClass::Plan,
        parent: None,
        labels: Label::USER_PRIVATE,
        privacy_mode: None,
        plan_only: false,
    }
}

fn running_task(store: &mut Store, ids: &IdGenerator, request: &str) -> TaskId {
    let id = store
        .insert_task(&new_task(ids, request), ts(1))
        .unwrap()
        .id;
    for (i, s) in [
        TaskState::Planning,
        TaskState::AwaitingApproval,
        TaskState::Running,
    ]
    .into_iter()
    .enumerate()
    {
        store
            .transition(&id, s, None, ts(2 + u64::try_from(i).unwrap()))
            .unwrap();
    }
    id
}

fn note(text: &str) -> TracePayload {
    TracePayload::Note(NoteEvent {
        text: text.to_owned(),
    })
}

/// Bytes a note's stored document takes besides its text.
fn note_overhead() -> usize {
    note("").to_json().unwrap().len()
}

/// One payload of every kind, from atenia-proto's samples.
fn payloads() -> Vec<TracePayload> {
    use samples::{
        call_id, capability, check_id, decision_id, digest, plan, routing_decision, tool_call,
        tool_results,
    };
    vec![
        TracePayload::Plan(PlanEvent { plan: plan() }),
        TracePayload::ModelCall(ModelCallEvent {
            call_id: call_id(),
            class: TaskClass::Summarise,
            label: Label::USER_PRIVATE,
            messages: 4,
        }),
        TracePayload::Routing(RoutingEvent {
            decision: routing_decision(),
        }),
        TracePayload::ToolCall(ToolCallEvent { call: tool_call() }),
        TracePayload::ToolResult(ToolResultEvent {
            check_id: Some(check_id()),
            result: tool_results().remove(0),
        }),
        TracePayload::Check(CheckEvent {
            check_id: check_id(),
            capability: capability(),
            verdict: Verdict::NeedsDecision {
                reasons: vec![NeedsDecisionReason::Irreversible],
            },
            args_digest: digest('d'),
        }),
        TracePayload::Decision(DecisionEvent {
            decision_id: decision_id(),
            kind: DecisionKind::Action,
            state: DecisionState::Approved,
            chosen: Some("approve".into()),
            caller_unit: Some("atenia-shell.service".into()),
            note: Some("fine".into()),
        }),
        TracePayload::State(StateEvent {
            from: TaskState::Running,
            to: TaskState::Done,
            reason: None,
        }),
        TracePayload::Note(NoteEvent {
            text: "plain text".into(),
        }),
    ]
}

/// The store's files that contain `marker`.
fn files_with(path: &Path, marker: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let file = format!("{}{suffix}", path.display());
        if let Ok(bytes) = std::fs::read(&file)
            && bytes.windows(marker.len()).any(|w| w == marker)
        {
            found.push(file);
        }
    }
    found
}

fn wal_len(store: &Store) -> u64 {
    std::fs::metadata(store.wal_path()).map_or(0, |m| m.len())
}

// ---------------------------------------------------------------------
// Sources and kinds (C63)

#[test]
fn every_kind_is_checked_against_its_source() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join(FILE_NAME), 1024 * 1024).unwrap();
    let ids = IdGenerator::new();
    let id = running_task(&mut store, &ids, "kinds");
    let all = payloads();
    assert_eq!(
        all.iter().map(TracePayload::kind).collect::<Vec<_>>(),
        TraceKind::ALL,
        "the samples cover every trace kind"
    );
    let mut expected = Vec::new();
    for payload in &all {
        let kind = payload.kind();
        for source in [TraceSource::Agent, TraceSource::Taskd] {
            let allowed = match kind {
                // Only taskd's own transitions and decisions write these.
                TraceKind::State | TraceKind::Decision => false,
                // The agent reports notes and plans and nothing else.
                TraceKind::Note | TraceKind::Plan => true,
                _ => source == TraceSource::Taskd,
            };
            let result = store.append(&id, source, payload, ts(10));
            if allowed {
                assert!(
                    matches!(result, Ok(Appended::Stored { kind: k, .. }) if k == kind),
                    "{kind} from {source}: {result:?}"
                );
                expected.push((kind, source, payload.clone()));
            } else {
                assert!(
                    matches!(result, Err(StoreError::Invalid(_))),
                    "{kind} from {source} must be refused: {result:?}"
                );
            }
        }
    }
    // What was stored reads back exactly, with the source taskd was given,
    // after the three state events of the set-up.
    let page = store.trace_page(&id, 3, 100).unwrap();
    let stored: Vec<_> = page
        .events
        .iter()
        .map(|e| (e.payload.kind(), e.source, e.payload.clone()))
        .collect();
    assert_eq!(stored, expected);
    // A refused event changed nothing: no gap in the sequence numbers.
    for (i, e) in page.events.iter().enumerate() {
        assert_eq!(e.seq, 4 + u64::try_from(i).unwrap());
    }
    assert_eq!(
        store.task(&id).unwrap().last_seq,
        3 + u64::try_from(expected.len()).unwrap()
    );
}

// ---------------------------------------------------------------------
// The trace limit (C40) and the document limit (#43)

#[test]
fn the_trace_limit_takes_an_event_that_reaches_it_exactly_and_not_one_byte_more() {
    const LIMIT: u64 = 64 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join(FILE_NAME), LIMIT).unwrap();
    let ids = IdGenerator::new();
    let id = running_task(&mut store, &ids, "limit");
    let used = store.task(&id).unwrap().stored_bytes;
    assert!(used > 0, "the state events are counted");
    let text = "x".repeat(usize::try_from(LIMIT - used).unwrap() - note_overhead());
    assert!(matches!(
        store
            .append(&id, TraceSource::Agent, &note(&text), ts(10))
            .unwrap(),
        Appended::Stored { .. }
    ));
    assert_eq!(store.task(&id).unwrap().stored_bytes, LIMIT);
    assert_eq!(
        store.task(&id).unwrap().task.state,
        TaskState::Running,
        "reaching the limit exactly is within it"
    );
    let reached = store
        .append(&id, TraceSource::Agent, &note(""), ts(11))
        .unwrap();
    let Appended::LimitReached(t) = reached else {
        panic!("one more event must pass the limit: {reached:?}");
    };
    assert_eq!((t.from, t.to), (TaskState::Running, TaskState::Failed));
    let record = store.task(&id).unwrap();
    assert_eq!(record.task.state_reason, Some(Code::TraceLimit));
    // The refused note is not in the trace; the state event is.
    let page = store.trace_page(&id, 0, 100).unwrap();
    assert_eq!(page.events.len(), 5);
    assert!(matches!(
        page.events.last().unwrap().payload,
        TracePayload::State(StateEvent {
            from: TaskState::Running,
            to: TaskState::Failed,
            reason: Some(Code::TraceLimit),
        })
    ));
    // The counter is the sum of what is stored.
    drop(store);
    let conn = Connection::open(dir.path().join(FILE_NAME)).unwrap();
    let (counted, summed): (i64, i64) = conn
        .query_row(
            "SELECT t.stored_bytes, (SELECT sum(length(CAST(payload AS BLOB))) FROM trace \
             WHERE task_id = t.id) FROM tasks t WHERE t.id = ?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(counted, summed);
}

#[test]
fn a_payload_of_exactly_the_document_limit_is_kept_and_one_byte_more_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join(FILE_NAME), 8 * 1024 * 1024).unwrap();
    let ids = IdGenerator::new();
    let id = running_task(&mut store, &ids, "document limit");
    let exact = "y".repeat(MAX_DOCUMENT_BYTES - note_overhead());
    assert_eq!(note(&exact).to_json().unwrap().len(), MAX_DOCUMENT_BYTES);
    assert_eq!(
        store
            .append(&id, TraceSource::Agent, &note(&exact), ts(10))
            .unwrap(),
        Appended::Stored {
            seq: 4,
            kind: TraceKind::Note
        }
    );
    let over = format!("{exact}y");
    let replaced = store
        .append(&id, TraceSource::Agent, &note(&over), ts(11))
        .unwrap();
    assert_eq!(
        replaced,
        Appended::Replaced {
            seq: 5,
            omitted: TraceKind::Note,
            bytes: MAX_DOCUMENT_BYTES + 1,
        }
    );
    // Both read back and fit on the wire.
    let page = store.trace_page(&id, 3, 10).unwrap();
    assert_eq!(page.events.len(), 2);
    assert_eq!(page.events[0].payload, note(&exact));
    assert_eq!(page.events[0].source, TraceSource::Agent);
    assert_eq!(page.events[1].source, TraceSource::Taskd);
    for e in &page.events {
        e.to_wire().unwrap();
    }
}

#[test]
fn an_oversized_plan_from_the_agent_is_replaced_and_named_as_the_agents() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join(FILE_NAME), 8 * 1024 * 1024).unwrap();
    let ids = IdGenerator::new();
    let id = running_task(&mut store, &ids, "plan");
    let mut plan = samples::plan();
    plan.summary = "p".repeat(MAX_DOCUMENT_BYTES);
    let replaced = store
        .append(
            &id,
            TraceSource::Agent,
            &TracePayload::Plan(PlanEvent { plan }),
            ts(10),
        )
        .unwrap();
    assert!(
        matches!(
            replaced,
            Appended::Replaced {
                omitted: TraceKind::Plan,
                ..
            }
        ),
        "{replaced:?}"
    );
    let event = &store.trace_page(&id, 3, 10).unwrap().events[0];
    assert_eq!(event.source, TraceSource::Taskd);
    let TracePayload::Note(NoteEvent { text }) = &event.payload else {
        panic!("{event:?}");
    };
    assert!(text.contains("plan event from agent"), "{text}");
    assert!(!text.contains("ppppp"));
}

#[test]
fn a_trace_page_stops_at_its_byte_limit_and_paging_covers_every_event() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join(FILE_NAME), 64 * 1024 * 1024).unwrap();
    let ids = IdGenerator::new();
    let id = running_task(&mut store, &ids, "pages");
    // Ten events just under the document limit: 10 MB in all.
    let text = "z".repeat(1_000_000);
    for i in 0..10 {
        store
            .append(&id, TraceSource::Agent, &note(&text), ts(10 + i))
            .unwrap();
    }
    let mut seqs = Vec::new();
    let mut after = 0;
    let mut pages = 0;
    loop {
        let page = store.trace_page(&id, after, 1000).unwrap();
        assert!(!page.events.is_empty(), "a page always carries an event");
        let bytes: usize = page
            .events
            .iter()
            .map(|e| e.payload.to_json().unwrap().len())
            .sum();
        assert!(
            bytes <= MAX_TRACE_PAGE_BYTES,
            "a page of {bytes} bytes is over the limit"
        );
        seqs.extend(page.events.iter().map(|e| e.seq));
        pages += 1;
        match page.next_seq {
            Some(n) => {
                assert_eq!(n, *seqs.last().unwrap());
                after = n;
            }
            None => break,
        }
    }
    assert!(pages >= 2, "10 MB did not need a second page");
    assert_eq!(seqs, (1..=13).collect::<Vec<u64>>());
    // Past the end: nothing, and no next page.
    let end = store.trace_page(&id, 13, 10).unwrap();
    assert_eq!(end.events.len(), 0);
    assert_eq!(end.next_seq, None);
}

// ---------------------------------------------------------------------
// Delete when the checkpoint is blocked (ADR-0016, #39)

#[test]
fn a_blocked_checkpoint_leaves_the_scrub_pending_until_a_retry_completes_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE_NAME);
    let mut store = Store::open(&path, 8 * 1024 * 1024).unwrap();
    let ids = IdGenerator::new();
    let marker = std::str::from_utf8(MARKER).unwrap();
    let id = running_task(&mut store, &ids, &format!("{marker} request"));
    store
        .append(
            &id,
            TraceSource::Agent,
            &note(&format!("{marker} note ").repeat(500)),
            ts(10),
        )
        .unwrap();
    store
        .transition(&id, TaskState::Cancelled, Some(Code::Cancelled), ts(11))
        .unwrap();
    let keep = running_task(&mut store, &ids, "keep");
    assert!(!files_with(&path, MARKER).is_empty(), "control");

    // Another reader holds a snapshot from before the delete, so the
    // truncating checkpoint cannot finish.
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let n: i64 = reader
        .query_row("SELECT count(*) FROM tasks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);

    let deleted = store.delete(&id).unwrap();
    assert!(
        matches!(deleted.scrubbed, Err(StoreError::ScrubIncomplete { .. })),
        "{:?}",
        deleted.scrubbed
    );
    assert!(store.scrub_pending());
    // The rows are gone all the same.
    assert!(matches!(store.task(&id), Err(StoreError::TaskNotFound(_))));
    // While the reader stays, a retry fails and the scrub stays pending.
    assert!(store.retry_scrub().is_err());
    assert!(store.scrub_pending());

    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    store.retry_scrub().unwrap();
    assert!(!store.scrub_pending());
    assert_eq!(wal_len(&store), 0);
    assert_eq!(files_with(&path, MARKER), Vec::<String>::new());
    assert!(store.task(&keep).is_ok());
    assert_eq!(store.integrity_check().unwrap(), "ok");
}

// ---------------------------------------------------------------------
// A database taskd refuses is left as it was (ADR-0016)

/// The bytes of the database and whether a `-wal` file exists.
fn snapshot(path: &Path) -> (Vec<u8>, bool) {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    (std::fs::read(path).unwrap(), Path::new(&wal).exists())
}

#[test]
fn a_database_of_another_program_is_refused_without_being_changed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE_NAME);
    {
        // Another program's database, in SQLite's default rollback-journal
        // mode.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE other (x TEXT); INSERT INTO other VALUES ('theirs'); \
             PRAGMA user_version = 3;",
        )
        .unwrap();
        conn.pragma_update(None, "application_id", 7).unwrap();
    }
    let before = snapshot(&path);
    assert!(!before.1);
    let err = Store::open(&path, 1024 * 1024).unwrap_err();
    assert!(matches!(err, StoreError::NotOurs(7)), "{err:?}");
    let after = snapshot(&path);
    let journal: String = Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        journal, "delete",
        "taskd switched the other program's database to WAL"
    );
    assert!(
        after == before,
        "taskd changed a database it refused (header bytes 18-19 are the journal mode)"
    );
}

#[test]
fn a_database_without_an_application_id_is_refused_unless_it_is_empty() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    // A program that sets neither application_id nor user_version, and one
    // that sets only application_id.
    for (name, setup) in [
        (
            "tables",
            "CREATE TABLE other (x TEXT); INSERT INTO other VALUES ('theirs');",
        ),
        ("id-only", "PRAGMA application_id = 7;"),
    ] {
        let path = dir.path().join(name);
        Connection::open(&path)
            .unwrap()
            .execute_batch(setup)
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let before = snapshot(&path);
        let err = Store::open(&path, 1024 * 1024).unwrap_err();
        assert!(matches!(err, StoreError::NotOurs(_)), "{name}: {err:?}");
        assert!(snapshot(&path) == before, "{name}: taskd changed it");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "{name}: taskd changed its permissions");
    }

    // An empty file is a new database: taskd takes it and tightens it.
    let path = dir.path().join("empty");
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let store = Store::open(&path, 1024 * 1024).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        i64::try_from(SCHEMA_VERSION).unwrap()
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_database_of_a_newer_taskd_is_refused_without_being_changed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE_NAME);
    {
        let mut store = Store::open(&path, 1024 * 1024).unwrap();
        store
            .insert_task(&new_task(&IdGenerator::new(), "from a newer taskd"), ts(1))
            .unwrap();
    }
    {
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", 2).unwrap();
    }
    let before = snapshot(&path);
    let err = Store::open(&path, 1024 * 1024).unwrap_err();
    assert!(matches!(err, StoreError::Newer { found: 2, .. }), "{err:?}");
    assert!(snapshot(&path) == before, "taskd changed a newer database");
}

#[test]
fn a_file_that_is_not_a_database_is_refused_without_being_changed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE_NAME);
    let garbage: Vec<u8> = (0..8192_u32)
        .map(|i| u8::try_from(i * 7 % 251).unwrap())
        .collect();
    std::fs::write(&path, &garbage).unwrap();
    assert!(Store::open(&path, 1024 * 1024).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), garbage);
}
