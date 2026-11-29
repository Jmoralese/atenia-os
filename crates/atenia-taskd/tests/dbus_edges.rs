//! Edges of `org.atenia.Tasks1` and `org.atenia.Decisions1` that the main
//! service test does not walk: concurrent clients, restarts, the scrub of
//! trace and decision text, `Delete` while the store cannot be scrubbed yet,
//! trace paging and exports to every kind of descriptor, the `TraceAppended`
//! rate limit, read-only labels, and a start that must fail.
//!
//! Most tests run the real `atenia-taskd` binary on a private `dbus-daemon`;
//! the rate-limit test runs taskd in this process, because only taskd itself
//! appends trace events until task execution exists (T013).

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

use std::collections::HashSet;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atenia_proto::Code;
use atenia_proto::dbus::Dict;
use atenia_proto::dbus::decisions::{Decision1Proxy, Decisions1Proxy, decision_path};
use atenia_proto::dbus::tasks::{Task1Proxy, Tasks1Proxy, task_path};
use atenia_proto::id::TaskId;
use atenia_proto::label::Label;
use atenia_proto::task::{TaskClass, TaskState};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{NoteEvent, TracePayload, TraceSource};
use atenia_taskd::config::Config;
use atenia_taskd::daemon::{self, Bus as DaemonBus, Options};
use atenia_taskd::id::IdGenerator;
use atenia_taskd::service::{MAX_REQUEST_BYTES, MAX_TITLE_CHARS, TRACE_SIGNALS_PER_SECOND};
use atenia_taskd::store::{NewTask, Store};
use common::{Bus, Home, Taskd, code, pending_decision};
use futures_util::{Stream, StreamExt};
use zbus::Connection;
use zbus::fdo::{IntrospectableProxy, ObjectManagerProxy, PropertiesProxy};
use zbus::proxy::CacheProperties;

const MARKER: &[u8] = b"DBUS-EDGE-MARKER-c27e";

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

fn library_store(home: &Home) -> Store {
    std::fs::create_dir_all(home.state_dir()).unwrap();
    Store::open(&home.store(), Config::default().trace_limit_bytes).unwrap()
}

fn new_task(ids: &IdGenerator, request: &str) -> NewTask {
    NewTask {
        id: ids.task_id().unwrap(),
        request: request.to_owned(),
        title: "stored by the library".to_owned(),
        class: TaskClass::Plan,
        parent: None,
        labels: Label::USER_PRIVATE,
        privacy_mode: None,
        plan_only: false,
    }
}

fn note(text: &str) -> TracePayload {
    TracePayload::Note(NoteEvent {
        text: text.to_owned(),
    })
}

/// Stores a task with `n` notes of `bytes` bytes each, in state `created`.
fn task_with_notes(home: &Home, n: usize, bytes: usize) -> TaskId {
    let mut store = library_store(home);
    let ids = IdGenerator::new();
    let now = Timestamp::now().unwrap();
    let id = store.insert_task(&new_task(&ids, "notes"), now).unwrap().id;
    let text = "n".repeat(bytes);
    for _ in 0..n {
        store
            .append(&id, TraceSource::Taskd, &note(&text), now)
            .unwrap();
    }
    id
}

/// The store's files that contain [`MARKER`].
fn files_with_marker(home: &Home) -> Vec<String> {
    let mut found = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let path = format!("{}{suffix}", home.store().display());
        if let Ok(bytes) = std::fs::read(&path)
            && bytes.windows(MARKER.len()).any(|w| w == MARKER)
        {
            found.push(path);
        }
    }
    found
}

fn wal_len(home: &Home) -> u64 {
    std::fs::metadata(format!("{}-wal", home.store().display())).map_or(0, |m| m.len())
}

fn marker() -> &'static str {
    std::str::from_utf8(MARKER).unwrap()
}

// ---------------------------------------------------------------------
// Concurrency

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_clients_get_distinct_tasks_and_exactly_one_cancel_wins() {
    let bus = Bus::start();
    let home = Home::new();
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let manager = ObjectManagerProxy::builder(&conn)
        .destination(atenia_proto::dbus::tasks::BUS_NAME)
        .path(atenia_proto::dbus::tasks::ROOT_PATH)
        .build()
        .await
        .unwrap();
    let mut added = manager.receive_interfaces_added().await.unwrap();

    // Four connections create 40 tasks at once.
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(tasks_proxy(&bus.connect().await).await);
    }
    let mut calls = Vec::new();
    for i in 0..40 {
        let client = clients[i % 4].clone();
        calls.push(tokio::spawn(async move {
            client
                .create(&format!("task {i}"), &Dict::new())
                .await
                .unwrap()
        }));
    }
    let mut ids = HashSet::new();
    for call in calls {
        let (path, id) = call.await.unwrap();
        let id: TaskId = id.parse().unwrap();
        assert_eq!(path, task_path(&id).unwrap());
        assert!(ids.insert(id), "an ID was handed out twice");
    }
    let tasks = tasks_proxy(&conn).await;
    let (listed, cursor) = tasks.list(&[], "", 0).await.unwrap();
    assert_eq!(cursor, "");
    assert_eq!(listed.len(), 40);
    let listed_ids: HashSet<TaskId> = listed.iter().map(|t| t.0.parse().unwrap()).collect();
    assert_eq!(listed_ids, ids);
    let mut announced = HashSet::new();
    while announced.len() < 40 {
        let signal = next(&mut added).await;
        announced.insert(signal.args().unwrap().object_path().to_string());
    }

    // Eight clients cancel the same task at once: one wins, the others are
    // told the transition is illegal, and the trace has one state event.
    let id = ids.iter().next().unwrap().clone();
    let mut state_changes = tasks.receive_task_state_changed().await.unwrap();
    let mut cancels = Vec::new();
    for _ in 0..8 {
        let c = bus.connect().await;
        let id = id.clone();
        cancels.push(tokio::spawn(async move {
            task_proxy(&c, &id).await.cancel().await
        }));
    }
    let mut won = 0;
    for c in cancels {
        match c.await.unwrap() {
            Ok(()) => won += 1,
            Err(e) => assert_eq!(e.code(), Some(Code::IllegalTransition), "{e:?}"),
        }
    }
    assert_eq!(won, 1);
    let change = next(&mut state_changes).await;
    assert_eq!(*change.args().unwrap().task_id(), id.as_str());
    assert!(
        tokio::time::timeout(Duration::from_millis(500), state_changes.next())
            .await
            .is_err(),
        "a second TaskStateChanged for one cancellation"
    );
    let (events, _) = task_proxy(&conn, &id).await.get_trace(0, 0).await.unwrap();
    assert_eq!(events.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn sequential_creates_list_newest_first_across_pages() {
    let bus = Bus::start();
    let home = Home::new();
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let mut made = Vec::new();
    for i in 0..30 {
        let (_, id) = tasks.create(&format!("t{i}"), &Dict::new()).await.unwrap();
        made.push(id);
    }
    made.reverse();
    let mut listed = Vec::new();
    let mut cursor = String::new();
    loop {
        let (page, next_cursor) = tasks.list(&[], &cursor, 7).await.unwrap();
        assert!(page.len() <= 7);
        listed.extend(page.into_iter().map(|t| t.0));
        if next_cursor.is_empty() {
            break;
        }
        cursor = next_cursor;
    }
    assert_eq!(listed, made);
    // A limit above 100 is capped to it.
    for _ in 0..80 {
        tasks.create("more", &Dict::new()).await.unwrap();
    }
    let (page, next_cursor) = tasks.list(&[], "", 5000).await.unwrap();
    assert_eq!(page.len(), 100);
    assert_ne!(next_cursor, "");
}

// ---------------------------------------------------------------------
// Restarts

#[tokio::test(flavor = "multi_thread")]
async fn tasks_decisions_and_traces_survive_a_clean_restart() {
    let bus = Bus::start();
    let home = Home::new();
    let ids = IdGenerator::new();
    // A task waiting for approval without units keeps its decision.
    let (waiting, decision) = {
        let mut store = library_store(&home);
        let now = Timestamp::now().unwrap();
        let id = store.insert_task(&new_task(&ids, "wait"), now).unwrap().id;
        for s in [TaskState::Planning, TaskState::AwaitingApproval] {
            store.transition(&id, s, None, now).unwrap();
        }
        let d = pending_decision(ids.decision_id().unwrap(), &id, now);
        store.insert_decision(&d, now).unwrap();
        (id, d)
    };
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let (_, kept) = tasks.create("kept as created", &Dict::new()).await.unwrap();
    let kept: TaskId = kept.parse().unwrap();
    let (_, cancelled) = tasks.create("cancelled", &Dict::new()).await.unwrap();
    let cancelled: TaskId = cancelled.parse().unwrap();
    task_proxy(&conn, &cancelled).await.cancel().await.unwrap();
    let before = tasks.list(&[], "", 0).await.unwrap();
    let trace_before = task_proxy(&conn, &cancelled)
        .await
        .get_trace(0, 0)
        .await
        .unwrap();
    assert!(taskd.stop().success());

    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    assert_eq!(tasks.list(&[], "", 0).await.unwrap(), before);
    let k = task_proxy(&conn, &kept).await;
    assert_eq!(k.state().await.unwrap(), "created");
    assert_eq!(k.request().await.unwrap(), "kept as created");
    let c = task_proxy(&conn, &cancelled).await;
    assert_eq!(c.state().await.unwrap(), "cancelled");
    assert_eq!(c.state_reason().await.unwrap(), "cancelled");
    assert_eq!(c.get_trace(0, 0).await.unwrap(), trace_before);
    let w = task_proxy(&conn, &waiting).await;
    assert_eq!(w.state().await.unwrap(), "awaiting_approval");
    let decisions = Decisions1Proxy::builder(&conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(decisions.pending_count().await.unwrap(), 1);
    let d = Decision1Proxy::builder(&conn)
        .path(decision_path(&decision.id).unwrap())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(d.state().await.unwrap(), "pending");
    assert_eq!(tasks.waiting_count().await.unwrap(), 1);
}

// ---------------------------------------------------------------------
// Scrubbing (#39)

#[tokio::test(flavor = "multi_thread")]
async fn delete_scrubs_trace_and_decision_text_and_signals_the_removal() {
    let bus = Bus::start();
    let home = Home::new();
    let ids = IdGenerator::new();
    let m = marker();
    // The marker is in the trace and the decision, not in the request.
    let (id, decision) = {
        let mut store = library_store(&home);
        let now = Timestamp::now().unwrap();
        let id = store
            .insert_task(&new_task(&ids, "plain request"), now)
            .unwrap()
            .id;
        for s in [TaskState::Planning, TaskState::AwaitingApproval] {
            store.transition(&id, s, None, now).unwrap();
        }
        store
            .append(
                &id,
                TraceSource::Agent,
                &note(&format!("{m} in a note ").repeat(300)),
                now,
            )
            .unwrap();
        let mut d = pending_decision(ids.decision_id().unwrap(), &id, now);
        d.explanation = format!("{m} in the explanation");
        store.insert_decision(&d, now).unwrap();
        (id, d)
    };
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    tasks.create("keep me", &Dict::new()).await.unwrap();
    assert!(!files_with_marker(&home).is_empty(), "control");

    let decision_manager = ObjectManagerProxy::builder(&conn)
        .destination(atenia_proto::dbus::decisions::BUS_NAME)
        .path(atenia_proto::dbus::decisions::ROOT_PATH)
        .build()
        .await
        .unwrap();
    let mut removed = decision_manager.receive_interfaces_removed().await.unwrap();
    let decision_props = PropertiesProxy::builder(&conn)
        .destination(atenia_proto::dbus::decisions::BUS_NAME)
        .path(decision_path(&decision.id).unwrap())
        .build()
        .await
        .unwrap();
    let mut decision_changes = decision_props.receive_properties_changed().await.unwrap();

    let task = task_proxy(&conn, &id).await;
    task.cancel().await.unwrap();
    // The withdrawal is signalled on the decision object.
    let mut changed = Vec::new();
    while !changed.iter().any(|n: &String| n == "State") {
        let signal = next(&mut decision_changes).await;
        let args = signal.args().unwrap();
        assert_eq!(args.interface_name().as_str(), "org.atenia.Decision1");
        changed.extend(args.changed_properties().keys().map(ToString::to_string));
    }
    task.delete().await.unwrap();
    let signal = next(&mut removed).await;
    assert_eq!(
        signal.args().unwrap().object_path().as_str(),
        decision_path(&decision.id).unwrap().as_str()
    );
    assert_eq!(files_with_marker(&home), Vec::<String>::new());
    assert_eq!(wal_len(&home), 0);
    assert!(taskd.stop().success());
    assert_eq!(files_with_marker(&home), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_answers_scrub_pending_while_a_reader_blocks_the_checkpoint() {
    let bus = Bus::start();
    let home = Home::new();
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let m = marker();
    let (_, id) = tasks
        .create(
            &format!("{m}\n{}", format!("{m} ").repeat(1000)),
            &Dict::new(),
        )
        .await
        .unwrap();
    let id: TaskId = id.parse().unwrap();
    let task = task_proxy(&conn, &id).await;
    task.cancel().await.unwrap();
    assert!(!files_with_marker(&home).is_empty(), "control");

    // Another process holds a read snapshot of the store.
    let reader = rusqlite::Connection::open(home.store()).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM tasks", [], |r| r.get(0))
        .unwrap();

    assert_eq!(code(task.delete().await), Code::ScrubPending);
    // The task is gone all the same, and a retry deletes nothing more.
    assert_eq!(code(tasks.get(id.as_str()).await), Code::NotFound);

    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    // The next operation repeats the scrub.
    tasks.list(&[], "", 0).await.unwrap();
    assert_eq!(files_with_marker(&home), Vec::<String>::new());
    assert_eq!(wal_len(&home), 0);
    assert!(
        taskd.log().contains("deleted task not yet scrubbed"),
        "{}",
        taskd.log()
    );
}

// ---------------------------------------------------------------------
// Traces over the bus

#[tokio::test(flavor = "multi_thread")]
async fn get_trace_pages_are_capped_and_cover_the_trace() {
    let bus = Bus::start();
    let home = Home::new();
    let id = task_with_notes(&home, 250, 10);
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let task = task_proxy(&conn, &id).await;

    let (first, next_seq) = task.get_trace(0, 0).await.unwrap();
    assert_eq!(first.len(), 100, "limit 0 is the default, 100");
    assert_eq!(next_seq, 100);
    let (capped, _) = task.get_trace(0, 5000).await.unwrap();
    assert_eq!(capped.len(), 100, "a limit above 100 is capped");
    let mut seqs = Vec::new();
    let mut after = 0;
    loop {
        let (events, next_seq) = task.get_trace(after, 30).await.unwrap();
        seqs.extend(events.iter().map(|e| e.0));
        if next_seq == 0 {
            break;
        }
        after = next_seq;
    }
    assert_eq!(seqs, (1..=250).collect::<Vec<u64>>());
    let (end, next_seq) = task.get_trace(250, 0).await.unwrap();
    assert_eq!(end.len(), 0);
    assert_eq!(next_seq, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn get_trace_after_the_largest_sequence_number_is_not_a_server_failure() {
    let bus = Bus::start();
    let home = Home::new();
    let id = task_with_notes(&home, 3, 10);
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let task = task_proxy(&conn, &id).await;
    // u64::MAX is a valid `t` the caller may send. Past the end of the
    // trace is an empty page; it is not taskd's failure
    // (org.freedesktop.DBus.Error.Failed), and it logs no store error.
    match task.get_trace(u64::MAX, 0).await {
        Ok((events, next_seq)) => {
            assert_eq!(events.len(), 0);
            assert_eq!(next_seq, 0);
        }
        Err(e) => assert_eq!(
            e.code(),
            Some(Code::InvalidArgument),
            "an after_seq past i64::MAX is answered as a server failure: {e:?}"
        ),
    }
    assert!(
        !taskd.log().contains("task store failure"),
        "a caller's argument was logged as a store failure:\n{}",
        taskd.log()
    );
}

/// Reads `file` until it ends with a line for every one of `n` events.
fn wait_for_lines(path: &Path, n: usize) -> Vec<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let text = std::fs::read_to_string(path).unwrap();
        if text.lines().count() == n && text.ends_with('\n') {
            return text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        }
        assert!(
            Instant::now() < deadline,
            "{} lines after 20 s",
            text.lines().count()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn export_trace_writes_to_a_regular_file_and_a_socket_and_refuses_a_read_end() {
    let bus = Bus::start();
    let home = Home::new();
    let id = task_with_notes(&home, 300, 1000);
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let task = task_proxy(&conn, &id).await;

    // A regular file.
    let path = home.path().join("export.jsonl");
    let file = std::fs::File::create(&path).unwrap();
    task.export_trace(zbus::Fd::from(OwnedFd::from(file)))
        .await
        .unwrap();
    let lines = tokio::task::spawn_blocking(move || wait_for_lines(&path, 300))
        .await
        .unwrap();
    for (i, line) in lines.iter().enumerate() {
        assert_eq!(line["seq"], i + 1);
        assert_eq!(line["source"], "taskd");
    }

    // A stream socket.
    let (mut mine, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    task.export_trace(zbus::Fd::from(OwnedFd::from(theirs)))
        .await
        .unwrap();
    let text = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            mine.read_to_string(&mut s).unwrap();
            s
        }),
    )
    .await
    .expect("the socket export did not end")
    .unwrap();
    assert_eq!(text.lines().count(), 300);

    // The read end of a pipe cannot be written to.
    let (read, _write) = rustix::pipe::pipe().unwrap();
    assert_eq!(
        code(task.export_trace(zbus::Fd::from(read)).await),
        Code::InvalidArgument
    );

    // A reader that closes its end at once: the export ends, taskd stays.
    let (read, write) = rustix::pipe::pipe().unwrap();
    drop(read);
    task.export_trace(zbus::Fd::from(write)).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !taskd.log().contains("trace export closed early") {
        assert!(Instant::now() < deadline, "{}", taskd.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(task.state().await.unwrap(), "created");
    assert!(taskd.stop().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn sixteen_stuck_exports_delay_a_seventeenth_by_no_more_than_the_stall_timeout() {
    let bus = Bus::start();
    let home = Home::new();
    home.write_config("export_stall_timeout_ms = 500\n");
    let id = task_with_notes(&home, 300, 1000);
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let task = task_proxy(&conn, &id).await;
    let mut stuck = Vec::new();
    for _ in 0..16 {
        let (read, write) = rustix::pipe::pipe().unwrap();
        task.export_trace(zbus::Fd::from(write)).await.unwrap();
        stuck.push(read);
    }
    let started = Instant::now();
    let (read, write) = rustix::pipe::pipe().unwrap();
    task.export_trace(zbus::Fd::from(write)).await.unwrap();
    let text = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            std::fs::File::from(read).read_to_string(&mut s).unwrap();
            s
        }),
    )
    .await
    .expect("the seventeenth export never finished")
    .unwrap();
    assert_eq!(text.lines().count(), 300);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "waited {:?}",
        started.elapsed()
    );
    // Every stuck descriptor was closed.
    for read in stuck {
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || {
                let mut buf = Vec::new();
                std::fs::File::from(read).read_to_end(&mut buf).unwrap();
            }),
        )
        .await
        .expect("a stuck export's descriptor stayed open")
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn trace_appended_is_rate_limited_and_the_newest_event_is_still_signalled() {
    let bus = Bus::start();
    let home = Home::new();
    let running = daemon::start(Options {
        state_dir: home.state_dir(),
        config: Config::default(),
        bus: DaemonBus::Address(bus.address.clone()),
    })
    .await
    .unwrap();
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let (_, id) = tasks.create("rate", &Dict::new()).await.unwrap();
    let id: TaskId = id.parse().unwrap();
    let task = task_proxy(&conn, &id).await;
    let mut appended = task.receive_trace_appended().await.unwrap();
    let started = Instant::now();
    let mut last = 0;
    for i in 0..150 {
        let a = running
            .taskd
            .append_trace(&id, TraceSource::Taskd, note(&format!("n{i}")))
            .await
            .unwrap();
        let atenia_taskd::store::Appended::Stored { seq, .. } = a else {
            panic!("{a:?}");
        };
        last = seq;
    }
    let mut seen = Vec::new();
    while seen.last() != Some(&last) {
        let signal = next(&mut appended).await;
        let args = signal.args().unwrap();
        assert_eq!(*args.kind(), "note");
        seen.push(*args.seq());
    }
    let windows = u32::try_from(started.elapsed().as_secs()).unwrap() + 2;
    assert!(
        u32::try_from(seen.len()).unwrap() <= TRACE_SIGNALS_PER_SECOND * windows,
        "{} signals in {:?}",
        seen.len(),
        started.elapsed()
    );
    assert!(seen.len() < 150, "no signal was held back");
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "{seen:?}");
    running.taskd.shut_down();
}

// ---------------------------------------------------------------------
// Creating

#[tokio::test(flavor = "multi_thread")]
async fn titles_are_cut_by_characters_and_the_request_limit_is_inclusive() {
    let bus = Bus::start();
    let home = Home::new();
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let title = |request: String| {
        let tasks = tasks.clone();
        let conn = conn.clone();
        async move {
            let (_, id) = tasks.create(&request, &Dict::new()).await.unwrap();
            task_proxy(&conn, &id.parse().unwrap())
                .await
                .title()
                .await
                .unwrap()
        }
    };
    let long = "a".repeat(200);
    let t = title(format!("\n   \n  {long}  \nsecond line")).await;
    assert_eq!(t.chars().count(), MAX_TITLE_CHARS);
    assert!(t.ends_with('…'));
    assert!(t.starts_with("aaa"));
    // Multi-byte characters are counted, not bytes, and never split.
    let t = title("é".repeat(100)).await;
    assert_eq!(t.chars().count(), MAX_TITLE_CHARS);
    assert_eq!(t, format!("{}…", "é".repeat(MAX_TITLE_CHARS - 1)));
    let exact = "b".repeat(MAX_TITLE_CHARS);
    assert_eq!(title(exact.clone()).await, exact);

    // A request of exactly the limit is taken whole.
    let request = "r".repeat(MAX_REQUEST_BYTES);
    let (_, id) = tasks.create(&request, &Dict::new()).await.unwrap();
    let task = task_proxy(&conn, &id.parse().unwrap()).await;
    assert_eq!(task.request().await.unwrap().len(), MAX_REQUEST_BYTES);
    let over = "r".repeat(MAX_REQUEST_BYTES + 1);
    assert_eq!(
        code(tasks.create(&over, &Dict::new()).await),
        Code::InvalidArgument
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_property_of_a_task_or_a_decision_can_be_written() {
    let bus = Bus::start();
    let home = Home::new();
    let ids = IdGenerator::new();
    let decision = {
        let mut store = library_store(&home);
        let now = Timestamp::now().unwrap();
        let id = store.insert_task(&new_task(&ids, "wait"), now).unwrap().id;
        for s in [TaskState::Planning, TaskState::AwaitingApproval] {
            store.transition(&id, s, None, now).unwrap();
        }
        let d = pending_decision(ids.decision_id().unwrap(), &id, now);
        store.insert_decision(&d, now).unwrap();
        d
    };
    let _taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = tasks_proxy(&conn).await;
    let (path, _) = tasks.create("private", &Dict::new()).await.unwrap();
    for (name, path, interface) in [
        (
            atenia_proto::dbus::tasks::BUS_NAME,
            path.to_string(),
            "org.atenia.Task1",
        ),
        (
            atenia_proto::dbus::decisions::BUS_NAME,
            decision_path(&decision.id).unwrap().to_string(),
            "org.atenia.Decision1",
        ),
        (
            atenia_proto::dbus::tasks::BUS_NAME,
            atenia_proto::dbus::tasks::ROOT_PATH.to_owned(),
            "org.atenia.Tasks1",
        ),
    ] {
        let xml = IntrospectableProxy::builder(&conn)
            .destination(name)
            .path(path.as_str())
            .build()
            .await
            .unwrap()
            .introspect()
            .await
            .unwrap();
        assert!(xml.contains(&format!("<interface name=\"{interface}\"")));
        assert!(
            !xml.contains("access=\"readwrite\"") && !xml.contains("access=\"write\""),
            "{interface} has a writable property:\n{xml}"
        );
    }
    // Setting the label of a task is refused, and the label stays.
    let props = PropertiesProxy::builder(&conn)
        .destination(atenia_proto::dbus::tasks::BUS_NAME)
        .path(path.clone())
        .build()
        .await
        .unwrap();
    let public = atenia_proto::dbus::string_value("public");
    assert!(
        props
            .set("org.atenia.Task1".try_into().unwrap(), "Labels", &public)
            .await
            .is_err()
    );
    let task = Task1Proxy::builder(&conn)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(
        task.labels().await.unwrap(),
        ("user".to_owned(), "private".to_owned())
    );
}

// ---------------------------------------------------------------------
// Starting

/// Runs the binary in `home` and returns its exit status and log, failing
/// the test if it is still running after 20 s.
fn run_to_exit(home: &Home, bus: &Bus) -> (std::process::ExitStatus, String) {
    run_to_exit_on(home, bus, &bus.address)
}

/// [`run_to_exit`] with `ATENIA_TASKD_BUS_ADDRESS` set to `address`.
fn run_to_exit_on(home: &Home, bus: &Bus, address: &str) -> (std::process::ExitStatus, String) {
    let log = home.path().join("start.log");
    let mut child = home
        .command(bus)
        .env("ATENIA_TASKD_BUS_ADDRESS", address)
        .env("ATENIA_LOG", "info")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("atenia-taskd kept running");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    (status, std::fs::read_to_string(&log).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_configuration_stops_taskd_before_it_serves() {
    let bus = Bus::start();
    for (toml, key) in [
        ("trace_limit_bytes = 10\n", "trace_limit_bytes"),
        ("export_stall_timeout_ms = 0\n", "export_stall_timeout_ms"),
        ("trace_limit = 1\n", "trace_limit"),
    ] {
        let home = Home::new();
        home.write_config(toml);
        let (status, log) = run_to_exit(&home, &bus);
        assert!(!status.success(), "{toml}: {status}");
        assert!(
            log.contains(key),
            "{toml}: the log does not name {key}:\n{log}"
        );
        assert!(!home.store().exists(), "{toml}: a store was created");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_tightens_the_modes_of_an_existing_store() {
    let bus = Bus::start();
    let home = Home::new();
    drop(library_store(&home));
    std::fs::set_permissions(home.state_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(home.store(), std::fs::Permissions::from_mode(0o644)).unwrap();
    let taskd = Taskd::start(&home, &bus, "info").await;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&home.state_dir()), 0o700);
    assert_eq!(mode(&home.store()), 0o600);
    let conn = bus.connect().await;
    tasks_proxy(&conn)
        .await
        .create("x", &Dict::new())
        .await
        .unwrap();
    for suffix in ["-wal", "-shm"] {
        let p = format!("{}{suffix}", home.store().display());
        if let Ok(m) = std::fs::metadata(&p) {
            assert_eq!(
                m.permissions().mode() & 0o077,
                0,
                "{p} is readable by others"
            );
        }
    }
    assert!(taskd.stop().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_symbolic_link_in_place_of_the_store_stops_taskd_and_its_target_is_untouched() {
    let bus = Bus::start();
    let home = Home::new();
    std::fs::create_dir_all(home.state_dir()).unwrap();
    let target = home.path().join("elsewhere");
    std::fs::write(&target, b"not yours").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&target, home.store()).unwrap();
    let (status, log) = run_to_exit(&home, &bus);
    assert!(!status.success(), "{status}\n{log}");
    assert_eq!(std::fs::read(&target).unwrap(), b"not yours");
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

/// `ATENIA_TASKD_BUS_ADDRESS` authenticates with `ANONYMOUS`, which a bus
/// configured like dbus's stock `session.conf` refuses: the variable cannot
/// connect taskd to a bus that requires the caller's identity.
#[tokio::test(flavor = "multi_thread")]
async fn the_test_bus_address_is_refused_by_a_bus_that_accepts_only_external() {
    let bus = Bus::start_external_only();
    let home = Home::new();
    let (status, log) = run_to_exit(&home, &bus);
    assert!(!status.success(), "{status}\n{log}");
    assert!(
        log.contains("ANONYMOUS rejected by the server"),
        "the log does not say why:\n{log}"
    );
}

/// The release binary takes `ATENIA_TASKD_BUS_ADDRESS` only for a socket in
/// a directory of its own user with mode 0700 (issue #92): a TCP or abstract
/// address, or the test bus once its directory is open to others, stops it
/// before it serves, with the reason in the log.
#[tokio::test(flavor = "multi_thread")]
async fn the_test_bus_address_must_be_a_private_socket() {
    let bus = Bus::start();
    let home = Home::new();
    for (address, reason) in [
        (
            "tcp:host=127.0.0.1,port=1",
            "not a single unix:path= address",
        ),
        (
            "unix:abstract=atenia-taskd-test",
            "not a single unix:path= address",
        ),
    ] {
        let (status, log) = run_to_exit_on(&home, &bus, address);
        assert!(!status.success(), "{address}: {status}\n{log}");
        assert!(log.contains(reason), "{address}: {log}");
    }

    let socket = bus
        .address
        .strip_prefix("unix:path=")
        .and_then(|rest| rest.split(',').next())
        .expect("dbus-daemon listens on unix:path=");
    let dir = Path::new(socket).parent().unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (status, log) = run_to_exit(&home, &bus);
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!status.success(), "{status}\n{log}");
    assert!(log.contains("with mode 0700"), "{log}");

    // The same bus, private again, is served.
    let taskd = Taskd::start(&home, &bus, "info").await;
    drop(taskd);
}
