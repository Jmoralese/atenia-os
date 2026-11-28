//! Crash recovery (ADR-0004): taskd is killed with SIGKILL while a task runs
//! and writes its trace; the next taskd marks the task `interrupted` and the
//! store is intact.
//!
//! The process that is killed is this test binary itself, re-run as a child
//! that serves taskd in-process and appends trace events in a loop, so the
//! kill lands in the middle of writes. The restart is the real binary.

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

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use atenia_proto::Code;
use atenia_proto::dbus::Dict;
use atenia_proto::dbus::decisions::{Decision1Proxy, Decisions1Proxy, decision_path};
use atenia_proto::dbus::tasks::{Task1Proxy, TaskUnits, Tasks1Proxy, task_path};
use atenia_proto::id::{DecisionId, TaskId};
use atenia_proto::task::TaskState;
use atenia_proto::trace::{NoteEvent, StateEvent, TraceEvent, TracePayload, TraceSource};
use atenia_taskd::config::Config;
use atenia_taskd::daemon::{self, Bus as DaemonBus, Options};
use atenia_taskd::store::Store;
use common::{Bus, Home, Taskd};
use zbus::proxy::CacheProperties;

const CHILD_HOME: &str = "ATENIA_TASKD_TEST_CHILD_HOME";
const CHILD_BUS: &str = "ATENIA_TASKD_TEST_CHILD_BUS";

/// The file in which the child names its tasks once they are set up:
/// running, done, created, then the waiting task whose units were alive and
/// its decision, and the waiting task without units and its decision, one
/// per line.
fn ready_file(home: &std::path::Path) -> PathBuf {
    home.join("child-ready")
}

/// The child: serves taskd in this process, sets up three tasks, and then
/// appends notes to the running one until it is killed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run as a child process by kill_9_during_a_running_task_leaves_it_interrupted"]
async fn child_serves_taskd_until_killed() {
    let (Some(home), Some(bus)) = (std::env::var_os(CHILD_HOME), std::env::var(CHILD_BUS).ok())
    else {
        return;
    };
    let home = PathBuf::from(home);
    let running = daemon::start(Options {
        state_dir: home.join("state/atenia"),
        config: Config::default(),
        bus: DaemonBus::Address(bus),
    })
    .await
    .unwrap();
    let taskd = &running.taskd;
    let options = atenia_proto::dbus::tasks::CreateOptions::default();
    let busy = taskd
        .create_task("busy".into(), options.clone())
        .await
        .unwrap();
    for s in [
        TaskState::Planning,
        TaskState::AwaitingApproval,
        TaskState::Running,
    ] {
        taskd.transition(&busy, s, None).await.unwrap();
    }
    taskd
        .set_units(
            &busy,
            TaskUnits {
                slice: Some(format!("atenia-task-{busy}.slice")),
                agent: Some(format!("atenia-agent@{busy}.service")),
                tools: Some(format!("atenia-tools@{busy}.service")),
            },
        )
        .await
        .unwrap();
    let done = taskd
        .create_task("done".into(), options.clone())
        .await
        .unwrap();
    for s in [
        TaskState::Planning,
        TaskState::AwaitingApproval,
        TaskState::Running,
        TaskState::Done,
    ] {
        taskd.transition(&done, s, None).await.unwrap();
    }
    let idle = taskd
        .create_task("idle".into(), options.clone())
        .await
        .unwrap();
    // Two tasks waiting for approval with a pending decision: one whose
    // units were alive (interrupted by the crash, decision withdrawn) and
    // one whose units were already stopped (keeps both).
    let now = atenia_proto::time::Timestamp::now().unwrap();
    let mut waiting = Vec::new();
    for live in [true, false] {
        let id = taskd
            .create_task(format!("waiting {live}"), options.clone())
            .await
            .unwrap();
        for s in [TaskState::Planning, TaskState::AwaitingApproval] {
            taskd.transition(&id, s, None).await.unwrap();
        }
        if live {
            taskd
                .set_units(
                    &id,
                    TaskUnits {
                        slice: Some(format!("atenia-task-{id}.slice")),
                        agent: Some(format!("atenia-agent@{id}.service")),
                        tools: None,
                    },
                )
                .await
                .unwrap();
        }
        let d = common::pending_decision(taskd.ids().decision_id().unwrap(), &id, now);
        let decision = d.id.clone();
        taskd.insert_decision(d).await.unwrap();
        waiting.push(format!("{id}\n{decision}\n"));
    }
    let note = |i: u64| {
        TracePayload::Note(NoteEvent {
            text: format!("step {i} {}", "y".repeat(2000)),
        })
    };
    for i in 0..20 {
        taskd
            .append_trace(&busy, TraceSource::Agent, note(i))
            .await
            .unwrap();
    }
    std::fs::write(
        ready_file(&home),
        format!("{busy}\n{done}\n{idle}\n{}", waiting.concat()),
    )
    .unwrap();
    let mut i = 20;
    loop {
        taskd
            .append_trace(&busy, TraceSource::Agent, note(i))
            .await
            .unwrap();
        i += 1;
    }
}

async fn whole_trace(task: &Task1Proxy<'_>) -> Vec<TraceEvent> {
    let mut all = Vec::new();
    let mut after = 0;
    loop {
        let (events, next) = task.get_trace(after, 0).await.unwrap();
        all.extend(events.iter().map(|e| TraceEvent::from_wire(e).unwrap()));
        if next == 0 {
            return all;
        }
        after = next;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_9_during_a_running_task_leaves_it_interrupted() {
    let bus = Bus::start();
    let home = Home::new();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_serves_taskd_until_killed",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_HOME, home.path())
        .env(CHILD_BUS, &bus.address)
        .env("ATENIA_LOG", "warn")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let ids = loop {
        if let Ok(text) = std::fs::read_to_string(ready_file(home.path()))
            && text.lines().count() == 7
        {
            break text.lines().map(str::to_owned).collect::<Vec<_>>();
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "the child exited early"
        );
        assert!(
            Instant::now() < deadline,
            "the child did not set up its tasks"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let task_ids: Vec<TaskId> = [0, 1, 2, 3, 5]
        .iter()
        .map(|&i| ids[i].parse().unwrap())
        .collect();
    let (busy, done, idle, waiting_live, waiting_stopped) = (
        &task_ids[0],
        &task_ids[1],
        &task_ids[2],
        &task_ids[3],
        &task_ids[4],
    );
    let live_decision: DecisionId = ids[4].parse().unwrap();
    let kept_decision: DecisionId = ids[6].parse().unwrap();
    // Let it write for a while, then kill it mid-write.
    tokio::time::sleep(Duration::from_millis(300)).await;
    child.kill().unwrap(); // SIGKILL
    let status = child.wait().unwrap();
    assert!(!status.success(), "the child was not killed: {status}");

    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let task = |id: &TaskId| {
        let path = task_path(id).unwrap();
        let conn = conn.clone();
        async move {
            Task1Proxy::builder(&conn)
                .path(path)
                .cache_properties(CacheProperties::No)
                .build()
                .await
                .unwrap()
        }
    };

    // The running task is interrupted, and its units are forgotten.
    let busy_proxy = task(busy).await;
    assert_eq!(busy_proxy.state().await.unwrap(), "interrupted");
    assert_eq!(
        busy_proxy.state_reason().await.unwrap(),
        Code::TaskdStopped.name()
    );
    assert_eq!(busy_proxy.units().await.unwrap().len(), 0);

    // Its trace is whole: contiguous sequence numbers, and the
    // interruption is the last event.
    let trace = whole_trace(&busy_proxy).await;
    assert!(
        trace.len() > 25,
        "the child wrote only {} events",
        trace.len()
    );
    for (i, e) in trace.iter().enumerate() {
        assert_eq!(e.seq, u64::try_from(i).unwrap() + 1, "gap in the trace");
    }
    assert!(matches!(
        trace.last().unwrap().payload,
        TracePayload::State(StateEvent {
            from: TaskState::Running,
            to: TaskState::Interrupted,
            reason: Some(Code::TaskdStopped),
        })
    ));
    assert_eq!(trace.last().unwrap().source, TraceSource::Taskd);

    // The other tasks are as they were.
    let done_proxy = task(done).await;
    assert_eq!(done_proxy.state().await.unwrap(), "done");
    assert_eq!(whole_trace(&done_proxy).await.len(), 4);
    assert_eq!(task(idle).await.state().await.unwrap(), "created");
    let tasks = Tasks1Proxy::builder(&conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(tasks.list(&[], "", 0).await.unwrap().0.len(), 5);
    assert_eq!(tasks.running_count().await.unwrap(), 0);

    // The waiting task whose units were alive is interrupted and its
    // decision withdrawn; the one without units keeps its state and its
    // decision (ADR-0004).
    let decision = |id: &DecisionId| {
        let path = decision_path(id).unwrap();
        let conn = conn.clone();
        async move {
            Decision1Proxy::builder(&conn)
                .path(path)
                .cache_properties(CacheProperties::No)
                .build()
                .await
                .unwrap()
        }
    };
    let live = task(waiting_live).await;
    assert_eq!(live.state().await.unwrap(), "interrupted");
    assert_eq!(live.units().await.unwrap().len(), 0);
    assert_eq!(live.pending_decisions().await.unwrap().len(), 0);
    assert_eq!(
        decision(&live_decision).await.state().await.unwrap(),
        "withdrawn"
    );
    let stopped = task(waiting_stopped).await;
    assert_eq!(stopped.state().await.unwrap(), "awaiting_approval");
    assert_eq!(
        decision(&kept_decision).await.state().await.unwrap(),
        "pending"
    );
    assert_eq!(tasks.waiting_count().await.unwrap(), 1);
    let decisions = Decisions1Proxy::builder(&conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(decisions.pending_count().await.unwrap(), 1);

    // Resume is refused only for want of task execution (T013), not by the
    // state machine; Cancel works.
    assert_eq!(common::code(busy_proxy.resume().await), Code::Unavailable);
    busy_proxy.cancel().await.unwrap();
    assert_eq!(busy_proxy.state().await.unwrap(), "cancelled");
    assert_eq!(
        common::code(tasks.create("", &Dict::new()).await),
        Code::InvalidArgument
    );

    // The store passes SQLite's integrity check.
    assert!(taskd.stop().success());
    let store = Store::open(&home.store(), Config::default().trace_limit_bytes).unwrap();
    assert_eq!(store.integrity_check().unwrap(), "ok");
    drop(store);

    // The counters next to each task agree with its rows: no event was
    // counted without being stored, or stored without being counted.
    let db = rusqlite::Connection::open(home.store()).unwrap();
    let mut stmt = db
        .prepare(
            "SELECT t.id, t.last_seq, t.stored_bytes, \
             (SELECT count(*) FROM trace WHERE task_id = t.id), \
             (SELECT coalesce(max(seq), 0) FROM trace WHERE task_id = t.id), \
             (SELECT coalesce(sum(length(CAST(payload AS BLOB))), 0) FROM trace \
              WHERE task_id = t.id) \
             FROM tasks t",
        )
        .unwrap();
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 5);
    for (id, last_seq, stored, count, max, summed) in rows {
        assert_eq!((last_seq, last_seq), (count, max), "task {id}: sequence");
        assert_eq!(stored, summed, "task {id}: stored bytes");
    }
}
