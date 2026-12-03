//! Snapshots of the help text of every command, and checks that the help
//! stays in step with `atenia-proto`.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_ctl::cli::{self, Cli};
use clap::CommandFactory as _;
use common::{Run, Scripted, snapshot};

/// Every command path: `[]`, `["task"]`, `["task", "run"]`, ...
fn paths(command: &clap::Command, prefix: &[String], out: &mut Vec<Vec<String>>) {
    out.push(prefix.to_vec());
    for sub in command.get_subcommands() {
        if sub.get_name() == "help" {
            continue;
        }
        let mut path = prefix.to_vec();
        path.push(sub.get_name().to_owned());
        paths(sub, &path, out);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn help_of_every_command() {
    let mut all = Vec::new();
    paths(&Cli::command(), &[], &mut all);
    assert!(all.len() >= 25, "{} command paths", all.len());
    for path in all {
        let mut run = Run::new(None, Scripted::default());
        let mut args: Vec<&str> = path.iter().map(String::as_str).collect();
        args.push("--help");
        let status = run.run(&args).await;
        assert_eq!(status, 0, "{path:?}");
        assert_eq!(run.err.text(), "", "{path:?}");
        let name = if path.is_empty() {
            "atenia-ctl".to_owned()
        } else {
            format!("atenia-ctl-{}", path.join("-"))
        };
        snapshot(&format!("help/{name}.txt"), &run.out.text());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn short_help_and_version() {
    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&["-h"]).await, 0);
    snapshot("help/short.txt", &run.out.text());

    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&["--version"]).await, 0);
    assert_eq!(
        run.out.text(),
        format!("atenia-ctl {} (pre-alpha)\n", env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn usage_errors_exit_2_with_a_clear_message() {
    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&[]).await, 2);
    snapshot("usage/no-command.txt", &run.err.text());

    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&["task", "rnu"]).await, 2);
    snapshot("usage/misspelt.txt", &run.err.text());

    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&["task", "list", "--state", "finished"]).await, 2);
    snapshot("usage/bad-state.txt", &run.err.text());

    let mut run = Run::new(None, Scripted::default());
    assert_eq!(
        run.run(&["task", "run", "x", "--no-wait", "--timeout", "5"])
            .await,
        2
    );
    snapshot("usage/conflict.txt", &run.err.text());

    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&["task", "show", "not-an-id"]).await, 2);
    snapshot("usage/bad-id.txt", &run.err.text());
}

#[test]
fn value_lists_match_the_protocol() {
    use atenia_proto::decision::DecisionState;
    use atenia_proto::routing::PrivacyMode;
    use atenia_proto::task::{TaskClass, TaskState};
    let names = |v: Vec<&'static str>| v;
    assert_eq!(
        cli::TASK_STATES.to_vec(),
        names(TaskState::ALL.iter().map(|s| s.as_str()).collect())
    );
    assert_eq!(
        cli::TASK_CLASSES.to_vec(),
        names(TaskClass::ALL.iter().map(|s| s.as_str()).collect())
    );
    assert_eq!(
        cli::PRIVACY_MODES.to_vec(),
        names(PrivacyMode::ALL.iter().map(|s| s.as_str()).collect())
    );
    assert_eq!(
        cli::DECISION_STATES.to_vec(),
        names(DecisionState::ALL.iter().map(|s| s.as_str()).collect())
    );
}
