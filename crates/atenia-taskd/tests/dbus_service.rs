//! `org.atenia.Tasks1` and `org.atenia.Decisions1` as clients see them: the
//! real `atenia-taskd` binary on a private `dbus-daemon`.
//!
//! The trace-limit test runs taskd in this process instead, because only
//! taskd itself appends trace events until task execution exists (T013).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::too_many_lines,
    reason = "each test walks one scenario step by step"
)]
#![allow(
    clippy::similar_names,
    reason = "proxies and their paths are named after the same object"
)]

mod common;

use std::collections::HashMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atenia_proto::Code;
use atenia_proto::dbus::decisions::{Decision1Proxy, Decisions1Proxy, decision_path};
use atenia_proto::dbus::tasks::{CreateOptions, Task1Proxy, Tasks1Proxy, task_path};
use atenia_proto::dbus::{Dict, string_value};
use atenia_proto::id::TaskId;
use atenia_proto::label::Label;
use atenia_proto::task::{TaskClass, TaskState};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{NoteEvent, TracePayload, TraceSource};
use atenia_taskd::config::Config;
use atenia_taskd::daemon::{self, Bus as DaemonBus, Options};
use atenia_taskd::id::IdGenerator;
use atenia_taskd::store::{Appended, NewTask, Store};
use common::{Bus, Home, Taskd, code, pending_decision};
use futures_util::{Stream, StreamExt};
use zbus::Connection;
use zbus::fdo::{IntrospectableProxy, ObjectManagerProxy, PropertiesProxy};
use zbus::proxy::CacheProperties;

/// The next item of a signal stream, failing the test after 10 s.
async fn next<S: Stream + Unpin>(stream: &mut S) -> S::Item {
    tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .expect("no signal within 10 s")
        .expect("the signal stream ended")
}

async fn tasks_proxy(conn: &Connection) -> Tasks1Proxy<'static> {
    Tasks1Proxy::builder(conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap()
}

async fn task_proxy(conn: &Connection, id: &TaskId) -> Task1Proxy<'static> {
    Task1Proxy::builder(conn)
        .path(task_path(id).unwrap())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap()
}

fn option(key: &str, value: zbus::OwnedVariant) -> Dict {
    HashMap::from([(key.to_owned(), value)])
}

/// Opens the store of `home` with the library, to set up state the bus
/// cannot create yet (trace events, decisions).
fn library_store(home: &Home) -> Store {
    std::fs::create_dir_all(home.state_dir()).unwrap();
    Store::open(&home.store(), Config::default().trace_limit_bytes).unwrap()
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

#[tokio::test(flavor = "multi_thread")]
async fn tasks_are_created_listed_cancelled_and_deleted_with_signals() {
    let bus = Bus::start();
    let home = Home::new();
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let manager = ObjectManagerProxy::builder(&conn)
        .destination(atenia_proto::dbus::tasks::BUS_NAME)
        .path(atenia_proto::dbus::tasks::ROOT_PATH)
        .build()
        .await
        .unwrap();
    let mut added = manager.receive_interfaces_added().await.unwrap();
    let mut removed = manager.receive_interfaces_removed().await.unwrap();
    let mut state_changes = tasks.receive_task_state_changed().await.unwrap();

    assert_eq!(tasks.version().await.unwrap(), 1);

    // Create: the object exists, and InterfacesAdded announced it, before
    // the reply.
    let (path, id) = tasks
        .create("  \nSummarise my notes\nfrom yesterday", &Dict::new())
        .await
        .unwrap();
    let id: TaskId = id.parse().unwrap();
    assert_eq!(path, task_path(&id).unwrap());
    let signal = next(&mut added).await;
    assert_eq!(signal.args().unwrap().object_path().as_str(), path.as_str());
    let task = task_proxy(&conn, &id).await;
    assert_eq!(task.state().await.unwrap(), "created");
    assert_eq!(task.title().await.unwrap(), "Summarise my notes");
    assert_eq!(
        task.request().await.unwrap(),
        "  \nSummarise my notes\nfrom yesterday"
    );
    assert_eq!(task.class().await.unwrap(), "plan");
    assert_eq!(
        task.labels().await.unwrap(),
        ("user".to_owned(), "private".to_owned())
    );
    assert_eq!(task.state_reason().await.unwrap(), "");
    assert_eq!(task.finished_at().await.unwrap(), 0);
    assert_eq!(task.pending_decisions().await.unwrap().len(), 0);
    assert_eq!(task.units().await.unwrap().len(), 0);

    let public = CreateOptions {
        public_request: true,
        class: Some(TaskClass::Draft),
        ..CreateOptions::default()
    };
    let (_, second) = tasks
        .create("Draft a public note", &public.to_dict().unwrap())
        .await
        .unwrap();
    let second: TaskId = second.parse().unwrap();
    let second_proxy = task_proxy(&conn, &second).await;
    assert_eq!(
        second_proxy.labels().await.unwrap(),
        ("user".to_owned(), "public".to_owned())
    );
    assert_eq!(second_proxy.class().await.unwrap(), "draft");
    // A follow-up of a private task stays private (ADR-0012).
    let follow_up = CreateOptions {
        public_request: true,
        parent: Some(id.clone()),
        ..CreateOptions::default()
    };
    let (_, third) = tasks
        .create("Follow up", &follow_up.to_dict().unwrap())
        .await
        .unwrap();
    let third: TaskId = third.parse().unwrap();
    assert_eq!(
        task_proxy(&conn, &third).await.labels().await.unwrap(),
        ("user".to_owned(), "private".to_owned())
    );

    // Refused requests.
    assert_eq!(
        code(tasks.create(" \n\t", &Dict::new()).await),
        Code::InvalidArgument
    );
    let orphan = CreateOptions {
        parent: Some(IdGenerator::new().task_id().unwrap()),
        ..CreateOptions::default()
    };
    assert_eq!(
        code(tasks.create("x", &orphan.to_dict().unwrap()).await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(
            tasks
                .create("x", &option("colour", string_value("red")))
                .await
        ),
        Code::InvalidArgument
    );
    let huge = "x".repeat(atenia_proto::document::MAX_DOCUMENT_BYTES + 1);
    assert_eq!(
        code(tasks.create(&huge, &Dict::new()).await),
        Code::InvalidArgument
    );

    // List: newest first, paged, filtered.
    let (page, cursor) = tasks.list(&[], "", 2).await.unwrap();
    assert_eq!(
        page.iter().map(|t| t.0.as_str()).collect::<Vec<_>>(),
        [third.as_str(), second.as_str()]
    );
    let (rest, end) = tasks.list(&[], &cursor, 2).await.unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].0, id.as_str());
    assert_eq!(rest[0].1, path);
    assert_eq!(rest[0].2, "created");
    assert_eq!(rest[0].3, "Summarise my notes");
    assert_eq!(end, "");
    assert_eq!(
        code(tasks.list(&[], "not-a-cursor", 2).await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(tasks.list(&["sleeping"], "", 0).await),
        Code::InvalidArgument
    );
    assert_eq!(tasks.list(&["cancelled"], "", 0).await.unwrap().0.len(), 0);

    assert_eq!(tasks.get(id.as_str()).await.unwrap(), path);
    let unknown = IdGenerator::new().task_id().unwrap();
    assert_eq!(code(tasks.get(unknown.as_str()).await), Code::NotFound);

    // Cancel: TaskStateChanged, PropertiesChanged and a state event.
    let props = PropertiesProxy::builder(&conn)
        .destination(atenia_proto::dbus::tasks::BUS_NAME)
        .path(path.clone())
        .build()
        .await
        .unwrap();
    let mut prop_changes = props.receive_properties_changed().await.unwrap();
    task.cancel().await.unwrap();
    let change = next(&mut state_changes).await;
    let args = change.args().unwrap();
    assert_eq!(
        (args.task_id(), args.old_state(), args.new_state()),
        (&id.as_str(), &"created", &"cancelled")
    );
    let mut changed = Vec::new();
    while !changed.iter().any(|n: &String| n == "State") {
        let signal = next(&mut prop_changes).await;
        let args = signal.args().unwrap();
        assert_eq!(args.interface_name().as_str(), "org.atenia.Task1");
        changed.extend(args.changed_properties().keys().map(ToString::to_string));
    }
    assert_eq!(task.state().await.unwrap(), "cancelled");
    assert_eq!(task.state_reason().await.unwrap(), "cancelled");
    assert_ne!(task.finished_at().await.unwrap(), 0);
    assert_eq!(code(task.cancel().await), Code::IllegalTransition);

    let (events, next_seq) = task.get_trace(0, 0).await.unwrap();
    assert_eq!(next_seq, 0);
    assert_eq!(events.len(), 1);
    let (seq, kind, _, source, payload) = &events[0];
    assert_eq!(
        (*seq, kind.as_str(), source.as_str()),
        (1, "state", "taskd")
    );
    assert!(payload.contains("cancelled"));

    // Methods that need task execution or a final state.
    assert_eq!(task.get_result().await.unwrap(), "");
    assert_eq!(code(task.resume().await), Code::IllegalTransition);
    assert_eq!(code(task.undo(&Dict::new()).await), Code::Unavailable);
    assert_eq!(
        code(second_proxy.get_result().await),
        Code::IllegalTransition
    );
    assert_eq!(
        code(second_proxy.undo(&Dict::new()).await),
        Code::IllegalTransition
    );
    assert_eq!(code(second_proxy.delete().await), Code::IllegalTransition);

    // Delete: the object goes, with InterfacesRemoved.
    task.delete().await.unwrap();
    let signal = next(&mut removed).await;
    assert_eq!(signal.args().unwrap().object_path().as_str(), path.as_str());
    assert_eq!(code(tasks.get(id.as_str()).await), Code::NotFound);
    assert!(task.state().await.is_err());

    assert_eq!(tasks.running_count().await.unwrap(), 0);
    assert_eq!(tasks.waiting_count().await.unwrap(), 0);

    // SIGTERM stops taskd cleanly.
    assert!(taskd.stop().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn both_services_introspect_with_their_interfaces() {
    let bus = Bus::start();
    let home = Home::new();
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    for (name, path, interface) in [
        (
            atenia_proto::dbus::tasks::BUS_NAME,
            atenia_proto::dbus::tasks::ROOT_PATH,
            "org.atenia.Tasks1",
        ),
        (
            atenia_proto::dbus::decisions::BUS_NAME,
            atenia_proto::dbus::decisions::ROOT_PATH,
            "org.atenia.Decisions1",
        ),
    ] {
        let xml = IntrospectableProxy::builder(&conn)
            .destination(name)
            .path(path)
            .build()
            .await
            .unwrap()
            .introspect()
            .await
            .unwrap();
        for expected in [interface, "org.freedesktop.DBus.ObjectManager"] {
            assert!(
                xml.contains(&format!("<interface name=\"{expected}\"")),
                "{name}: {expected} missing"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn decisions_are_served_and_withdrawn_when_their_task_ends() {
    let bus = Bus::start();
    let home = Home::new();
    let ids = IdGenerator::new();
    // A task waiting for approval whose units were stopped: it keeps its
    // pending decision across taskd's start.
    let (task_id, decision) = {
        let mut store = library_store(&home);
        let now = Timestamp::now().unwrap();
        let id = store.insert_task(&new_task(&ids, "plan"), now).unwrap().id;
        for s in [TaskState::Planning, TaskState::AwaitingApproval] {
            store.transition(&id, s, None, now).unwrap();
        }
        let d = pending_decision(ids.decision_id().unwrap(), &id, now);
        store.insert_decision(&d, now).unwrap();
        (id, d)
    };
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let decisions = Decisions1Proxy::builder(&conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(decisions.version().await.unwrap(), 1);
    assert_eq!(decisions.pending_count().await.unwrap(), 1);
    let (items, cursor) = decisions.list(&["pending"], "", 0).await.unwrap();
    assert_eq!(cursor, "");
    assert_eq!(items.len(), 1);
    let path = decision_path(&decision.id).unwrap();
    assert_eq!(items[0].0, path);
    assert_eq!(items[0].2, task_id.as_str());
    assert_eq!(items[0].3, "grant");
    assert_eq!(
        decisions.list(&["approved"], "", 0).await.unwrap().0.len(),
        0
    );

    let tasks = tasks_proxy(&conn).await;
    assert_eq!(tasks.waiting_count().await.unwrap(), 1);
    let task = task_proxy(&conn, &task_id).await;
    assert_eq!(
        task.pending_decisions().await.unwrap(),
        std::slice::from_ref(&path)
    );

    let object = Decision1Proxy::builder(&conn)
        .path(path.clone())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(object.state().await.unwrap(), "pending");
    assert_eq!(object.kind().await.unwrap(), "grant");
    assert_eq!(object.task_id().await.unwrap(), task_id.as_str());
    assert_eq!(object.recommendation().await.unwrap(), "deny");
    let digest = "a".repeat(64);
    // The real binary answers no decision on this test bus: it accepts
    // `ANONYMOUS`, so the bus cannot say who calls, and `Decide` fails
    // closed (the decision flow is tested in decision_flow.rs).
    assert_eq!(
        code(object.decide("approve", &digest, &Dict::new()).await),
        Code::AccessDenied
    );
    assert_eq!(object.state().await.unwrap(), "pending");

    // Cancelling the task withdraws its decision.
    let root_props = PropertiesProxy::builder(&conn)
        .destination(atenia_proto::dbus::decisions::BUS_NAME)
        .path(atenia_proto::dbus::decisions::ROOT_PATH)
        .build()
        .await
        .unwrap();
    let mut counts = root_props.receive_properties_changed().await.unwrap();
    task.cancel().await.unwrap();
    assert_eq!(object.state().await.unwrap(), "withdrawn");
    assert_ne!(object.decided_at().await.unwrap(), 0);
    assert_eq!(decisions.pending_count().await.unwrap(), 0);
    assert_eq!(task.pending_decisions().await.unwrap().len(), 0);
    let changed = next(&mut counts).await;
    let args = changed.args().unwrap();
    assert_eq!(args.interface_name().as_str(), "org.atenia.Decisions1");
    let count = args.changed_properties().get("PendingCount").unwrap();
    assert_eq!(u32::try_from(count).unwrap(), 0);
    assert_eq!(tasks.waiting_count().await.unwrap(), 0);
    // The caller is checked first, whatever the decision's state.
    assert_eq!(
        code(object.decide("approve", &digest, &Dict::new()).await),
        Code::AccessDenied
    );
    let (events, _) = task.get_trace(0, 0).await.unwrap();
    let kinds: Vec<&str> = events.iter().map(|e| e.1.as_str()).collect();
    assert_eq!(kinds, ["state", "state", "decision", "state", "decision"]);

    // Deleting the task removes the decision object too.
    task.delete().await.unwrap();
    assert!(object.state().await.is_err());
    assert_eq!(decisions.list(&[], "", 0).await.unwrap().0.len(), 0);
}

/// A pipe as two descriptors: (read end, write end).
fn pipe() -> (OwnedFd, OwnedFd) {
    rustix::pipe::pipe().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn export_trace_writes_json_lines_and_a_stuck_reader_blocks_nothing() {
    let bus = Bus::start();
    let home = Home::new();
    home.write_config("export_stall_timeout_ms = 500\n");
    let ids = IdGenerator::new();
    let big = {
        let mut store = library_store(&home);
        let now = Timestamp::now().unwrap();
        let id = store.insert_task(&new_task(&ids, "long"), now).unwrap().id;
        let text = "n".repeat(1000);
        for _ in 0..300 {
            let payload = TracePayload::Note(NoteEvent { text: text.clone() });
            store
                .append(&id, TraceSource::Taskd, &payload, now)
                .unwrap();
        }
        id
    };
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let task = task_proxy(&conn, &big).await;

    // A reader that reads everything gets every event as one JSON line.
    let (read, write) = pipe();
    task.export_trace(zbus::Fd::from(write)).await.unwrap();
    let mut all = String::new();
    tokio::task::spawn_blocking(move || {
        std::fs::File::from(read).read_to_string(&mut all).unwrap();
        all
    })
    .await
    .map(|text| {
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 300);
        for (i, line) in lines.iter().enumerate() {
            assert_eq!(line["seq"], i + 1);
            assert_eq!(line["kind"], "note");
            assert_eq!(line["source"], "taskd");
            assert!(line["at"].as_u64().unwrap() > 0);
            assert_eq!(line["payload"]["text"].as_str().unwrap().len(), 1000);
        }
    })
    .unwrap();

    // A reader that never reads: ExportTrace returns at once, other calls
    // are answered meanwhile, and taskd closes the descriptor after the
    // stall timeout.
    let (stuck_read, stuck_write) = pipe();
    let started = Instant::now();
    task.export_trace(zbus::Fd::from(stuck_write))
        .await
        .unwrap();
    let tasks = tasks_proxy(&conn).await;
    for _ in 0..20 {
        tasks.list(&[], "", 0).await.unwrap();
        task.get_trace(0, 10).await.unwrap();
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "calls were delayed by a stuck export"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !taskd.log().contains("trace export closed early") {
        assert!(
            Instant::now() < deadline,
            "the stuck export was not closed:\n{}",
            taskd.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The write end is closed: reading reaches the end instead of waiting.
    let partial = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            std::fs::File::from(stuck_read)
                .read_to_end(&mut buf)
                .unwrap();
            buf.len()
        }),
    )
    .await
    .expect("the stuck export's descriptor stayed open")
    .unwrap();
    assert!(partial < 300 * 1000, "the whole trace fitted in the pipe");

    // A descriptor taskd cannot write without blocking is refused.
    let device = std::fs::File::open("/dev/null").unwrap();
    assert_eq!(
        code(
            task.export_trace(zbus::Fd::from(OwnedFd::from(device)))
                .await
        ),
        Code::InvalidArgument
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_carry_no_content_even_at_trace_level() {
    const MARKER: &str = "PRIVATE-MARKER-7f3a";
    let bus = Bus::start();
    let home = Home::new();
    let taskd = Taskd::start(&home, &bus, "trace").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let (_, id) = tasks
        .create(
            &format!("{MARKER} in the title\nand {MARKER} below"),
            &Dict::new(),
        )
        .await
        .unwrap();
    let id: TaskId = id.parse().unwrap();
    let task = task_proxy(&conn, &id).await;
    let _ = task.title().await.unwrap();
    task.cancel().await.unwrap();
    let _ = task.get_trace(0, 0).await.unwrap();
    let _ = code(
        tasks
            .create(
                &format!("{MARKER}\n"),
                &option("parent", string_value("bad")),
            )
            .await,
    );
    task.delete().await.unwrap();
    let log = taskd.log();
    assert!(taskd.stop().success());
    assert!(log.contains("task created"), "nothing was logged:\n{log}");
    assert!(log.contains(id.as_str()));
    assert!(!log.contains(MARKER), "content in the log:\n{log}");
}

/// A stored payload that a stricter taskd no longer accepts is the
/// service's failure, and the journal line about it names no content
/// (ADR-0016, issue #41).
#[tokio::test(flavor = "multi_thread")]
async fn a_corrupt_stored_payload_is_logged_without_its_text() {
    const MARKER: &str = "PRIVATE-MARKER-c0a9";
    let bus = Bus::start();
    let home = Home::new();
    let ids = IdGenerator::new();
    let note = TracePayload::Note(NoteEvent {
        text: "fine".into(),
    });
    let id = {
        let mut store = library_store(&home);
        let now = Timestamp::now().unwrap();
        let id = store
            .insert_task(&new_task(&ids, "corrupt"), now)
            .unwrap()
            .id;
        store
            .transition(&id, TaskState::Planning, None, now)
            .unwrap();
        store.append(&id, TraceSource::Agent, &note, now).unwrap();
        id
    };
    // A member the schema does not define, as a later atenia-proto might
    // refuse in a row an earlier taskd wrote; serde's message names it.
    let payload = note.to_json().unwrap();
    rusqlite::Connection::open(home.store())
        .unwrap()
        .execute(
            "UPDATE trace SET payload = ?1 WHERE kind = 'note'",
            [format!(r#"{{"{MARKER}":1,{}"#, &payload[1..])],
        )
        .unwrap();
    let taskd = Taskd::start(&home, &bus, "trace").await;
    let conn = bus.connect().await;
    let task = task_proxy(&conn, &id).await;
    let failure = task.get_trace(0, 0).await.unwrap_err();
    assert!(
        matches!(&failure, atenia_proto::Error::ZBus(zbus::Error::FDO(e))
            if matches!(**e, zbus::fdo::Error::Failed(_))),
        "{failure:?}"
    );
    assert!(!failure.to_string().contains(MARKER), "{failure}");
    let log = taskd.log();
    assert!(taskd.stop().success());
    assert!(
        log.contains("task store failure") && log.contains("trace payload"),
        "the failure was not logged:\n{log}"
    );
    assert!(!log.contains(MARKER), "content in the log:\n{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_trace_limit_fails_the_task_with_signals() {
    let bus = Bus::start();
    let home = Home::new();
    let config = Config {
        trace_limit_bytes: atenia_taskd::config::MIN_TRACE_LIMIT_BYTES,
        ..Config::default()
    };
    let running = daemon::start(Options {
        state_dir: home.state_dir(),
        config,
        bus: DaemonBus::Address(bus.address.clone()),
    })
    .await
    .unwrap();
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let mut state_changes = tasks.receive_task_state_changed().await.unwrap();
    let (_, id) = tasks.create("limit", &Dict::new()).await.unwrap();
    let id: TaskId = id.parse().unwrap();
    let task = task_proxy(&conn, &id).await;
    let mut appended = task.receive_trace_appended().await.unwrap();
    for s in [
        TaskState::Planning,
        TaskState::AwaitingApproval,
        TaskState::Running,
    ] {
        running.taskd.transition(&id, s, None).await.unwrap();
    }
    for _ in 0..3 {
        next(&mut state_changes).await;
    }
    assert_eq!(tasks.running_count().await.unwrap(), 1);
    let text = "x".repeat(4000);
    let reached = loop {
        let payload = TracePayload::Note(NoteEvent { text: text.clone() });
        match running
            .taskd
            .append_trace(&id, TraceSource::Agent, payload)
            .await
            .unwrap()
        {
            Appended::Stored { .. } => {}
            Appended::LimitReached(t) => break t,
            other @ Appended::Replaced { .. } => panic!("{other:?}"),
        }
    };
    assert_eq!(reached.to, TaskState::Failed);
    let change = next(&mut state_changes).await;
    let args = change.args().unwrap();
    assert_eq!(
        (args.old_state(), args.new_state()),
        (&"running", &"failed")
    );
    assert_eq!(task.state().await.unwrap(), "failed");
    assert_eq!(task.state_reason().await.unwrap(), "trace_limit");
    assert_eq!(tasks.running_count().await.unwrap(), 0);
    // TraceAppended arrived for the first events (the rest within the rate
    // limit, or later).
    let first = next(&mut appended).await;
    assert_eq!(*first.args().unwrap().kind(), "state");
    running.taskd.shut_down();
}
