//! The `atenia-agent` program itself, with one end of a socket pair as its
//! standard input and output, as taskd starts it (ADR-0004): its exit
//! status is its outcome, and `SIGTERM` stops it at once.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::Duration;

use atenia_agent::protocol::FinishOutcome;
use atenia_proto::catalog::Code;
use common::{FakeTaskd, ModelStep, mock_call, mock_text, task_info};
use serde_json::json;
use tokio::process::{Child, Command};

/// Starts the program on a new socket pair served by `fake`.
async fn start(fake: &FakeTaskd) -> (Child, zbus::Connection) {
    let (taskd_end, agent_end) = UnixStream::pair().unwrap();
    let out: OwnedFd = agent_end.try_clone().unwrap().into();
    let child = Command::new(env!("CARGO_BIN_EXE_atenia-agent"))
        .env_clear()
        .env("ATENIA_LOG", "warn")
        .stdin(Stdio::from(OwnedFd::from(agent_end)))
        .stdout(Stdio::from(out))
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let server = fake.serve(taskd_end).await;
    (child, server)
}

async fn status(mut child: Child) -> Option<i32> {
    tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .unwrap()
        .unwrap()
        .code()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_done_task_exits_0() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call("c1", "read", &json!({}), 5)))
        .model(ModelStep::Mock(mock_text("Done.")));
    let (child, _server) = start(&fake).await;
    assert_eq!(status(child).await, Some(0));
    assert_eq!(fake.finished().unwrap().0, FinishOutcome::Done);
    assert_eq!(fake.calls().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exhausted_budget_exits_with_its_catalog_number() {
    let mut info = task_info();
    info.budget.as_mut().unwrap().steps = 1;
    let fake = FakeTaskd::new(info);
    // The second answer comes after the last step (a model call needs
    // none); its tool call is the one the budget stops.
    fake.model(ModelStep::Mock(mock_call("c1", "read", &json!({}), 5)))
        .model(ModelStep::Mock(mock_call("c2", "read", &json!({}), 5)));
    let (child, _server) = start(&fake).await;
    assert_eq!(
        status(child).await,
        Some(i32::from(Code::StepsExhausted.number()))
    );
    assert_eq!(fake.calls().len(), 1);
    assert_eq!(
        fake.finished().unwrap().0,
        FinishOutcome::Failed(Code::StepsExhausted)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_stops_the_agent_at_once() {
    let fake = FakeTaskd::new(task_info()).with_model_delay(Duration::from_secs(60));
    fake.model(ModelStep::Mock(mock_text("never")));
    let (child, _server) = start(&fake).await;
    // Wait until the agent is inside its first model call.
    for _ in 0..200 {
        if !fake.requests().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(fake.requests().len(), 1);
    let pid = child.id().unwrap();
    let killed = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    assert_eq!(status(child).await, Some(143));
    assert!(fake.finished().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn taskd_going_away_ends_the_agent() {
    let fake = FakeTaskd::new(task_info()).with_model_delay(Duration::from_secs(60));
    fake.model(ModelStep::Mock(mock_text("never")));
    let (child, server) = start(&fake).await;
    for _ in 0..200 {
        if !fake.requests().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    server.close().await.unwrap();
    assert_eq!(
        status(child).await,
        Some(i32::from(Code::TaskdStopped.number()))
    );
}
