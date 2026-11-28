//! Unit tests of the store: schema, lifecycle, recovery, traces, labels,
//! decisions and deletion.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use atenia_proto::Code;
use atenia_proto::capability::Sha256Digest;
use atenia_proto::dbus::tasks::TaskUnits;
use atenia_proto::decision::{
    APPROVE, Binding, DENY, Decision, DecisionOption, DecisionReason, DecisionState,
};
use atenia_proto::id::TaskId;
use atenia_proto::label::{Confidentiality, Label};
use atenia_proto::task::{TaskClass, TaskState};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{NoteEvent, StateEvent, TraceKind, TracePayload, TraceSource};
use rusqlite::Connection;

use super::{APPLICATION_ID, Appended, FILE_NAME, NewTask, SCHEMA_VERSION, Store, StoreError};
use crate::id::IdGenerator;

const LIMIT: u64 = 1024 * 1024;

fn ts(s: u64) -> Timestamp {
    Timestamp::from_micros(1_700_000_000_000_000 + s * 1_000_000).unwrap()
}

fn open(dir: &Path) -> Store {
    Store::open(&dir.join(FILE_NAME), LIMIT).unwrap()
}

fn new_task(ids: &IdGenerator, request: &str) -> NewTask {
    NewTask {
        id: ids.task_id().unwrap(),
        request: request.to_owned(),
        title: request.to_owned(),
        class: TaskClass::Plan,
        parent: None,
        labels: Label::USER_PRIVATE,
        privacy_mode: None,
        plan_only: false,
    }
}

fn insert(store: &mut Store, ids: &IdGenerator) -> TaskId {
    let new = new_task(ids, "Summarise the notes");
    store.insert_task(&new, ts(1)).unwrap().id
}

/// Drives a task along the state machine.
fn drive(store: &mut Store, id: &TaskId, states: &[TaskState]) {
    for (i, s) in states.iter().enumerate() {
        store
            .transition(id, *s, None, ts(10 + u64::try_from(i).unwrap()))
            .unwrap();
    }
}

const TO_RUNNING: &[TaskState] = &[
    TaskState::Planning,
    TaskState::AwaitingApproval,
    TaskState::Running,
];

fn note(text: &str) -> TracePayload {
    TracePayload::Note(NoteEvent {
        text: text.to_owned(),
    })
}

fn pending_decision(ids: &IdGenerator, task: &TaskId) -> Decision {
    let option = |id: &str, recommended| DecisionOption {
        id: id.to_owned(),
        label: id.to_owned(),
        description: id.to_owned(),
        recommended,
    };
    Decision {
        id: ids.decision_id().unwrap(),
        task_id: task.clone(),
        state: DecisionState::Pending,
        created_at: ts(20),
        expires_at: ts(20 + 86_400),
        decided_at: None,
        irreversible: false,
        title: "Approve the plan?".into(),
        explanation: "The plan needs a grant".into(),
        reasons: vec![DecisionReason::GrantApproval],
        options: vec![option(APPROVE, false), option(DENY, true)],
        recommendation: DENY.into(),
        binding: Binding::Grant {
            grant_request_digest: Sha256Digest::parse(&"a".repeat(64)).unwrap(),
        },
        arguments: "{}".into(),
        highlights: Vec::new(),
        chosen: None,
    }
}

fn kinds(store: &Store, id: &TaskId) -> Vec<TraceKind> {
    store
        .trace_page(id, 0, 100)
        .unwrap()
        .events
        .iter()
        .map(|e| e.payload.kind())
        .collect()
}

// ---------------------------------------------------------------------
// Schema

#[test]
fn a_new_store_is_private_and_at_the_current_schema() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    assert_eq!(
        store.schema_version().unwrap(),
        i64::try_from(SCHEMA_VERSION).unwrap()
    );
    let mode = std::fs::metadata(dir.path().join(FILE_NAME))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(store.integrity_check().unwrap(), "ok");
    drop(store);
    // Reopening applies nothing twice.
    assert_eq!(
        open(dir.path()).schema_version().unwrap(),
        i64::try_from(SCHEMA_VERSION).unwrap()
    );
}

#[test]
fn a_store_from_a_newer_taskd_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    drop(open(dir.path()));
    let conn = Connection::open(dir.path().join(FILE_NAME)).unwrap();
    conn.pragma_update(None, "user_version", 99).unwrap();
    drop(conn);
    let err = Store::open(&dir.path().join(FILE_NAME), LIMIT).unwrap_err();
    assert!(
        matches!(err, StoreError::Newer { found: 99, .. }),
        "{err:?}"
    );
}

#[test]
fn a_database_of_another_program_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let conn = Connection::open(dir.path().join(FILE_NAME)).unwrap();
    conn.execute_batch("CREATE TABLE other (x); PRAGMA user_version = 1;")
        .unwrap();
    conn.pragma_update(None, "application_id", 7).unwrap();
    drop(conn);
    let err = Store::open(&dir.path().join(FILE_NAME), LIMIT).unwrap_err();
    assert!(matches!(err, StoreError::NotOurs(7)), "{err:?}");
    assert_ne!(APPLICATION_ID, 7);
}

#[cfg(unix)]
#[test]
fn a_symlinked_store_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere.sqlite");
    std::fs::write(&elsewhere, b"").unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.path().join(FILE_NAME)).unwrap();
    assert!(Store::open(&dir.path().join(FILE_NAME), LIMIT).is_err());
}

// ---------------------------------------------------------------------
// Tasks and the state machine

#[test]
fn a_new_task_is_created_and_listed_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let created: Vec<TaskId> = (0..5).map(|_| insert(&mut store, &ids)).collect();
    let record = store.task(&created[0]).unwrap();
    assert_eq!(record.task.state, TaskState::Created);
    assert_eq!(record.task.labels, Label::USER_PRIVATE);
    assert_eq!(record.last_seq, 0);

    let first = store.list_tasks(&[], None, 2).unwrap();
    assert_eq!(
        first.items.iter().map(|t| &t.id).collect::<Vec<_>>(),
        [&created[4], &created[3]]
    );
    let cursor: TaskId = first.next_cursor.unwrap().parse().unwrap();
    let second = store.list_tasks(&[], Some(&cursor), 2).unwrap();
    assert_eq!(second.items[0].id, created[2]);
    let last = store.list_tasks(&[], Some(&second.items[1].id), 2).unwrap();
    assert_eq!(last.items.len(), 1);
    assert_eq!(last.next_cursor, None);

    store
        .transition(
            &created[1],
            TaskState::Cancelled,
            Some(Code::Cancelled),
            ts(5),
        )
        .unwrap();
    let cancelled = store
        .list_tasks(&[TaskState::Cancelled], None, 100)
        .unwrap();
    assert_eq!(cancelled.items.len(), 1);
    assert_eq!(cancelled.items[0].id, created[1]);
    assert_eq!(store.count_tasks(&[TaskState::Created]).unwrap(), 4);
}

#[test]
fn a_missing_task_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path());
    let id = IdGenerator::new().task_id().unwrap();
    assert!(matches!(store.task(&id), Err(StoreError::TaskNotFound(_))));
}

#[test]
fn a_parent_must_exist_and_its_label_is_inherited() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();

    let mut orphan = new_task(&ids, "follow-up");
    orphan.parent = Some(ids.task_id().unwrap());
    assert!(matches!(
        store.insert_task(&orphan, ts(1)),
        Err(StoreError::Invalid(_))
    ));

    let parent = insert(&mut store, &ids); // (user, private)
    let mut child = new_task(&ids, "follow-up");
    child.parent = Some(parent.clone());
    child.labels = Label::USER_PUBLIC;
    let child = store.insert_task(&child, ts(2)).unwrap();
    assert_eq!(child.parent, Some(parent));
    assert_eq!(child.labels.confidentiality, Confidentiality::Private);
}

#[test]
fn transitions_follow_the_state_machine_and_are_traced() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);

    // created -> running skips planning and the approval: refused, and
    // nothing changes.
    let err = store
        .transition(&id, TaskState::Running, None, ts(2))
        .unwrap_err();
    assert!(matches!(err, StoreError::IllegalTransition(_)));
    assert_eq!(store.task(&id).unwrap().task.state, TaskState::Created);
    assert_eq!(kinds(&store, &id), Vec::<TraceKind>::new());

    drive(&mut store, &id, TO_RUNNING);
    let t = store
        .transition(&id, TaskState::Done, None, ts(30))
        .unwrap();
    assert_eq!((t.from, t.to), (TaskState::Running, TaskState::Done));
    let record = store.task(&id).unwrap();
    assert_eq!(record.task.finished_at, Some(ts(30)));
    assert_eq!(record.last_seq, 4);

    let page = store.trace_page(&id, 0, 100).unwrap();
    let states: Vec<_> = page
        .events
        .iter()
        .map(|e| match &e.payload {
            TracePayload::State(StateEvent { from, to, .. }) => (*from, *to),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        states,
        [
            (TaskState::Created, TaskState::Planning),
            (TaskState::Planning, TaskState::AwaitingApproval),
            (TaskState::AwaitingApproval, TaskState::Running),
            (TaskState::Running, TaskState::Done),
        ]
    );
    assert!(page.events.iter().all(|e| e.source == TraceSource::Taskd));

    // A final task moves no more.
    assert!(matches!(
        store.transition(&id, TaskState::Cancelled, Some(Code::Cancelled), ts(31)),
        Err(StoreError::IllegalTransition(_))
    ));
}

#[test]
fn a_final_task_has_no_units() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    drive(&mut store, &id, &[TaskState::Planning]);
    let units = TaskUnits {
        slice: Some("atenia-task-x.slice".into()),
        agent: Some("atenia-agent@x.service".into()),
        tools: None,
    };
    store.set_units(&id, &units, ts(20)).unwrap();
    assert_eq!(store.task(&id).unwrap().units, units);
    store
        .transition(&id, TaskState::Failed, None, ts(21))
        .unwrap();
    assert_eq!(store.task(&id).unwrap().units, TaskUnits::default());
    assert!(matches!(
        store.set_units(&id, &units, ts(22)),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn labels_are_sticky() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let mut new = new_task(&ids, "public request");
    new.labels = Label::USER_PUBLIC;
    let id = store.insert_task(&new, ts(1)).unwrap().id;

    let joined = store
        .join_label(&id, Label::UNTRUSTED_PRIVATE, ts(2))
        .unwrap();
    assert_eq!(joined, Label::UNTRUSTED_PRIVATE);
    // Joining a more trusted, public label changes nothing.
    let again = store.join_label(&id, Label::SYSTEM, ts(3)).unwrap();
    assert_eq!(again, Label::UNTRUSTED_PRIVATE);
    assert_eq!(
        store.task(&id).unwrap().task.labels,
        Label::UNTRUSTED_PRIVATE
    );
}

// ---------------------------------------------------------------------
// Recovery

#[test]
fn recovery_interrupts_exactly_the_tasks_whose_units_may_have_lived() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let units = TaskUnits {
        slice: Some("atenia-task-x.slice".into()),
        agent: None,
        tools: None,
    };

    let created = insert(&mut store, &ids);
    let planning = insert(&mut store, &ids);
    drive(&mut store, &planning, &[TaskState::Planning]);
    let running = insert(&mut store, &ids);
    drive(&mut store, &running, TO_RUNNING);
    let waiting_live = insert(&mut store, &ids);
    drive(&mut store, &waiting_live, &TO_RUNNING[..2]);
    store.set_units(&waiting_live, &units, ts(20)).unwrap();
    let waiting_stopped = insert(&mut store, &ids);
    drive(&mut store, &waiting_stopped, &TO_RUNNING[..2]);
    let done = insert(&mut store, &ids);
    drive(&mut store, &done, TO_RUNNING);
    drive(&mut store, &done, &[TaskState::Done]);
    let decision = pending_decision(&ids, &running);
    store.insert_decision(&decision, ts(25)).unwrap();
    let kept = pending_decision(&ids, &waiting_stopped);
    store.insert_decision(&kept, ts(25)).unwrap();

    let recovered = store.recover(ts(100)).unwrap();
    let mut interrupted: Vec<_> = recovered.iter().map(|t| t.task.clone()).collect();
    interrupted.sort();
    let mut expected = vec![planning.clone(), running.clone(), waiting_live.clone()];
    expected.sort();
    assert_eq!(interrupted, expected);

    for id in &expected {
        let task = store.task(id).unwrap().task;
        assert_eq!(task.state, TaskState::Interrupted);
        assert_eq!(task.state_reason, Some(Code::TaskdStopped));
        assert_eq!(store.task(id).unwrap().units, TaskUnits::default());
    }
    assert_eq!(store.task(&created).unwrap().task.state, TaskState::Created);
    assert_eq!(
        store.task(&waiting_stopped).unwrap().task.state,
        TaskState::AwaitingApproval
    );
    assert_eq!(store.task(&done).unwrap().task.state, TaskState::Done);

    // The interrupted task's decision is withdrawn; the waiting task keeps
    // its own.
    assert_eq!(
        store.decision(&decision.id).unwrap().state,
        DecisionState::Withdrawn
    );
    let t = recovered.iter().find(|t| t.task == running).unwrap();
    assert_eq!(t.withdrawn, std::slice::from_ref(&decision.id));
    assert_eq!(
        store.decision(&kept.id).unwrap().state,
        DecisionState::Pending
    );
    assert_eq!(store.count_pending_decisions().unwrap(), 1);

    // A second recovery finds nothing more to do.
    assert_eq!(store.recover(ts(101)).unwrap(), Vec::new());
}

// ---------------------------------------------------------------------
// Traces

#[test]
fn only_taskd_writes_state_and_decision_events_and_the_agent_only_notes_and_plans() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    let state = TracePayload::State(StateEvent {
        from: TaskState::Created,
        to: TaskState::Done,
        reason: None,
    });
    for source in [TraceSource::Taskd, TraceSource::Agent] {
        assert!(matches!(
            store.append(&id, source, &state, ts(2)),
            Err(StoreError::Invalid(_))
        ));
    }
    assert_eq!(
        store
            .append(&id, TraceSource::Agent, &note("thinking"), ts(2))
            .unwrap(),
        Appended::Stored {
            seq: 1,
            kind: TraceKind::Note
        }
    );
}

#[test]
fn an_oversized_payload_is_replaced_by_a_note_naming_its_size() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join(FILE_NAME), 8 * LIMIT).unwrap();
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    let big = "SECRET-CONTENT ".repeat(80_000); // > 1 MiB
    let appended = store
        .append(&id, TraceSource::Agent, &note(&big), ts(2))
        .unwrap();
    let Appended::Replaced {
        seq,
        omitted,
        bytes,
    } = appended
    else {
        panic!("{appended:?}");
    };
    assert_eq!((seq, omitted), (1, TraceKind::Note));
    assert!(bytes > 1024 * 1024);
    let event = &store.trace_page(&id, 0, 10).unwrap().events[0];
    assert_eq!(event.source, TraceSource::Taskd);
    let TracePayload::Note(NoteEvent { text }) = &event.payload else {
        panic!("{event:?}");
    };
    assert!(text.contains(&bytes.to_string()), "{text}");
    assert!(!text.contains("SECRET-CONTENT"));
}

/// A stored value that does not parse is reported, in the error that taskd
/// logs and in the D-Bus error built from it, without any of its text
/// (ADR-0016, issue #41): `serde_json` and `atenia_proto` quote what they
/// refuse.
#[test]
fn a_stored_value_that_does_not_parse_is_reported_without_its_text() {
    const MARKER: &str = "PRIVATE-MARKER-5d1c";
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    drive(&mut store, &id, &TO_RUNNING[..2]);
    store
        .append(&id, TraceSource::Agent, &note("fine"), ts(20))
        .unwrap();
    let d = pending_decision(&ids, &id);
    store.insert_decision(&d, ts(25)).unwrap();

    let assert_without_text = |result: Result<(), StoreError>, what: &str| {
        let e = result.unwrap_err();
        assert!(
            matches!(&e, StoreError::Corrupt { what: w, .. } if *w == what),
            "{e:?}"
        );
        let logged = e.to_string();
        let debug = format!("{e:?}");
        let replied = atenia_proto::Error::from(e).to_string();
        for shown in [&logged, &debug, &replied] {
            assert!(!shown.contains(MARKER), "content in {shown:?}");
        }
        assert!(logged.contains(what), "{logged}");
    };
    let set = |sql: &str, value: &str| {
        store.conn.execute(sql, [value]).unwrap();
    };

    // A member the schema does not define: serde names it.
    let payload = note("fine").to_json().unwrap();
    set(
        "UPDATE trace SET payload = ?1 WHERE kind = 'note'",
        &format!(r#"{{"{MARKER}":1,{}"#, &payload[1..]),
    );
    assert_without_text(store.trace_page(&id, 0, 10).map(|_| ()), "trace payload");
    // A schema this taskd does not know: atenia-proto quotes it.
    set(
        "UPDATE trace SET payload = ?1 WHERE kind = 'note'",
        &format!(r#"{{"schema":"{MARKER}","text":"fine"}}"#),
    );
    assert_without_text(store.trace_page(&id, 0, 10).map(|_| ()), "trace payload");
    // A string where the type wants an object: serde quotes the string.
    set(
        "UPDATE decisions SET document = ?1",
        &format!(r#""{MARKER}""#),
    );
    assert_without_text(store.decision(&d.id).map(|_| ()), "decision");
    // A stored enumeration that is not one: its parser quotes it.
    set("UPDATE tasks SET state = ?1", MARKER);
    assert_without_text(store.task(&id).map(|_| ()), "task state");
}

#[test]
fn the_trace_limit_fails_the_task_and_still_records_how_it_ended() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(&dir.path().join(FILE_NAME), 64 * 1024).unwrap();
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    drive(&mut store, &id, TO_RUNNING);
    let decision = pending_decision(&ids, &id);
    store.insert_decision(&decision, ts(25)).unwrap();

    let chunk = "x".repeat(4000);
    let mut stored = 0;
    let t = loop {
        match store
            .append(&id, TraceSource::Agent, &note(&chunk), ts(30))
            .unwrap()
        {
            Appended::Stored { .. } => stored += 1,
            Appended::LimitReached(t) => break t,
            other @ Appended::Replaced { .. } => panic!("{other:?}"),
        }
        assert!(stored < 100, "the limit never applied");
    };
    assert!(stored >= 10);
    assert_eq!((t.from, t.to), (TaskState::Running, TaskState::Failed));
    assert_eq!(t.withdrawn, std::slice::from_ref(&decision.id));
    let record = store.task(&id).unwrap();
    assert_eq!(record.task.state, TaskState::Failed);
    assert_eq!(record.task.state_reason, Some(Code::TraceLimit));
    // The last events say how the task ended, beyond the limit.
    let all = kinds(&store, &id);
    assert_eq!(
        all[all.len() - 2..],
        [TraceKind::State, TraceKind::Decision]
    );
    // A final task at its limit takes nothing more.
    assert!(matches!(
        store.append(&id, TraceSource::Taskd, &note(&chunk), ts(31)),
        Err(StoreError::TraceLimit { .. })
    ));
}

#[test]
fn trace_pages_and_exports_cover_every_event_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    for i in 0..250 {
        store
            .append(&id, TraceSource::Taskd, &note(&format!("n{i}")), ts(2))
            .unwrap();
    }
    let mut seqs = Vec::new();
    let mut after = 0;
    loop {
        let page = store.trace_page(&id, after, 100).unwrap();
        seqs.extend(page.events.iter().map(|e| e.seq));
        match page.next_seq {
            Some(n) => after = n,
            None => break,
        }
    }
    assert_eq!(seqs, (1..=250).collect::<Vec<u64>>());

    let mut lines = Vec::new();
    let mut after = 0;
    loop {
        let (bytes, next) = store.export_chunk(&id, after, 1000).unwrap();
        lines.extend(String::from_utf8(bytes).unwrap().lines().map(str::to_owned));
        match next {
            Some(n) => after = n,
            None => break,
        }
    }
    assert_eq!(lines.len(), 250);

    // Past the largest sequence number SQLite can hold, nothing follows.
    for after in [250, u64::MAX / 2 + 1, u64::MAX] {
        let page = store.trace_page(&id, after, 100).unwrap();
        assert_eq!((page.events.len(), page.next_seq), (0, None), "{after}");
        let (bytes, next) = store.export_chunk(&id, after, 1000).unwrap();
        assert_eq!((bytes.len(), next), (0, None), "{after}");
    }

    let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["kind"], "note");
    assert_eq!(first["source"], "taskd");
    assert_eq!(first["payload"]["text"], "n0");
}

// ---------------------------------------------------------------------
// Decisions and deletion

#[test]
fn decisions_are_stored_listed_and_refused_for_final_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    drive(&mut store, &id, &TO_RUNNING[..2]);
    let d = pending_decision(&ids, &id);
    let (seq, kind) = store.insert_decision(&d, ts(25)).unwrap();
    assert_eq!(kind, TraceKind::Decision);
    assert_eq!(seq, store.task(&id).unwrap().last_seq);
    assert_eq!(store.decision(&d.id).unwrap(), d);
    assert!(matches!(
        store.insert_decision(&d, ts(26)),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(
        store.pending_decisions(&id).unwrap(),
        std::slice::from_ref(&d.id)
    );
    let page = store
        .list_decisions(&[DecisionState::Pending], None, 10)
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].task_id, id);

    store
        .transition(&id, TaskState::Cancelled, Some(Code::Cancelled), ts(30))
        .unwrap();
    let late = pending_decision(&ids, &id);
    assert!(matches!(
        store.insert_decision(&late, ts(31)),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn delete_takes_only_final_tasks_with_their_trace_and_decisions() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path());
    let ids = IdGenerator::new();
    let id = insert(&mut store, &ids);
    let other = insert(&mut store, &ids);
    drive(&mut store, &id, &TO_RUNNING[..2]);
    let d = pending_decision(&ids, &id);
    store.insert_decision(&d, ts(25)).unwrap();

    assert!(matches!(store.delete(&id), Err(StoreError::NotFinal(_))));
    store
        .transition(&id, TaskState::Cancelled, Some(Code::Cancelled), ts(30))
        .unwrap();
    let deleted = store.delete(&id).unwrap();
    assert_eq!(deleted.decisions, std::slice::from_ref(&d.id));
    assert!(deleted.scrubbed.is_ok());
    assert!(!store.scrub_pending());
    assert!(matches!(store.task(&id), Err(StoreError::TaskNotFound(_))));
    assert!(matches!(
        store.decision(&d.id),
        Err(StoreError::DecisionNotFound(_))
    ));
    assert_eq!(
        std::fs::metadata(store.wal_path()).map_or(0, |m| m.len()),
        0
    );
    assert!(store.task(&other).is_ok());
    assert_eq!(store.integrity_check().unwrap(), "ok");
}
