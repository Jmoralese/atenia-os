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
use atenia_proto::dbus::tasks::{Task1Proxy, TaskUnits, Tasks1Proxy, task_path};
use atenia_proto::id::TaskId;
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
/// running, done, created, one per line.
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
    let idle = taskd.create_task("idle".into(), options).await.unwrap();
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
    std::fs::write(ready_file(&home), format!("{busy}\n{done}\n{idle}\n")).unwrap();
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
            && text.lines().count() == 3
        {
            break text
                .lines()
                .map(|l| l.parse::<TaskId>().unwrap())
                .collect::<Vec<_>>();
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
    let (busy, done, idle) = (&ids[0], &ids[1], &ids[2]);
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
    assert_eq!(tasks.list(&[], "", 0).await.unwrap().0.len(), 3);
    assert_eq!(tasks.running_count().await.unwrap(), 0);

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
}
