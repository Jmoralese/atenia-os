//! `--json`: standard output is exactly one JSON document for every
//! command, also when the command fails, and the error document carries the
//! exit status the process returns (docs/reference/atenia-ctl.md, Output).

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_proto::task::TaskState;
use common::{Bus, Run, Script, Scripted, decision_id, grant_decision, serve, task_id, ts, world};
use serde_json::Value;

/// `text` parsed as one JSON document followed by one newline, and nothing
/// else.
fn one_document(text: &str) -> Value {
    assert!(
        text.ends_with("}\n"),
        "not one document ending in a newline:\n{text}"
    );
    let mut docs = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    let first = docs
        .next()
        .unwrap_or_else(|| panic!("no JSON document:\n{text}"))
        .unwrap_or_else(|e| panic!("not JSON ({e}):\n{text}"));
    assert!(
        docs.next().is_none(),
        "more than one JSON document:\n{text}"
    );
    first
}

/// The error document of a failed `--json` command: its `status` is the
/// exit status, and it has exactly the four documented fields.
fn error_document(run: &Run, status: u8) -> Value {
    let doc = one_document(&run.out.text());
    let error = doc["error"]
        .as_object()
        .unwrap_or_else(|| panic!("no error object: {doc}"));
    let mut keys: Vec<&str> = error.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["code", "hint", "message", "status"], "{doc}");
    assert_eq!(doc.as_object().unwrap().len(), 1, "{doc}");
    assert_eq!(error["status"], u64::from(status), "{doc}");
    assert!(
        error["code"].as_str().is_some_and(|c| !c.is_empty()),
        "{doc}"
    );
    assert!(
        error["message"].as_str().is_some_and(|m| !m.is_empty()),
        "{doc}"
    );
    assert!(
        error["hint"].is_null() || error["hint"].is_string(),
        "{doc}"
    );
    // People still read the error on standard error.
    let message = error["message"].as_str().unwrap();
    assert!(
        run.err.text().contains(message),
        "standard error lacks the message:\n{}",
        run.err.text()
    );
    doc
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_task_and_decision_command_prints_one_document() {
    let bus = Bus::start();
    let w = world();
    w.lock()
        .unwrap()
        .decisions
        .push(grant_decision(decision_id(1), &task_id(9), ts(1)));
    w.lock().unwrap().script = Script::Finish;
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "run", "Finish it"]).await, 0);
    let doc = one_document(&run.out.text());
    let first = doc["task"]["id"].as_str().unwrap().to_owned();

    w.lock().unwrap().script = Script::Stay;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "run", "--no-wait", "Stay"])
            .await,
        0
    );
    let doc = one_document(&run.out.text());
    assert_eq!(doc["title"], "Stay", "{doc}");
    let second = doc["id"].as_str().unwrap().to_owned();
    // With --no-wait nothing is followed, so nothing is said on stderr.
    assert_eq!(run.err.text(), "");

    let d = decision_id(1);
    for args in [
        vec!["--json", "task", "list"],
        vec!["--json", "task", "list", "--state", "done", "--limit", "1"],
        vec!["--json", "task", "show", &first],
        vec!["--json", "task", "show", &second],
        vec!["--json", "task", "trace", &first],
        vec!["--json", "task", "trace", "--follow", &first],
        vec!["--json", "decision", "list"],
        vec!["--json", "decision", "list", "--all"],
        vec!["--json", "decision", "show", d.as_str()],
        vec!["--json", "task", "cancel", &second],
    ] {
        let mut run = Run::new(Some(conn.clone()), Scripted::default());
        let status = run.run(&args).await;
        assert_eq!(status, 0, "{args:?}: {}", run.err.text());
        let doc = one_document(&run.out.text());
        assert!(doc.get("error").is_none(), "{args:?}: {doc}");
    }
    assert_eq!(w.lock().unwrap().tasks[1].task.state, TaskState::Cancelled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_task_that_is_not_done_has_no_result_and_a_done_one_has_it() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::Finish;
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "Finish it"]).await, 0);
    w.lock().unwrap().script = Script::Stay;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "--no-wait", "Stay"]).await, 0);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "show", task_id(2).as_str()])
            .await,
        0
    );
    let doc = one_document(&run.out.text());
    assert_eq!(doc["state"], "created");
    assert!(doc["result"].is_null(), "{doc}");
    assert!(doc["finished_at_us"].is_null(), "{doc}");
    assert!(doc["grant_id"].is_null(), "{doc}");

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "show", task_id(1).as_str()])
            .await,
        0
    );
    let doc = one_document(&run.out.text());
    assert_eq!(doc["state"], "done");
    assert_eq!(doc["result"]["schema"], "atenia.surface/1", "{doc}");
    assert!(doc["finished_at_us"].is_u64(), "{doc}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errors_found_after_parsing_are_one_document_with_the_exit_status() {
    let bus = Bus::start();
    let w = world();
    w.lock()
        .unwrap()
        .decisions
        .push(grant_decision(decision_id(1), &task_id(9), ts(1)));
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    // A request of blanks: usage, nothing created.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "run", "  ", "\t"]).await, 2);
    let doc = error_document(&run, 2);
    assert_eq!(doc["error"]["code"], "usage");
    assert!(doc["error"]["hint"].is_string(), "{doc}");
    assert!(w.lock().unwrap().tasks.is_empty());

    // A task ID that is not one: usage.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "cancel", "x"]).await, 2);
    assert_eq!(error_document(&run, 2)["error"]["code"], "usage");

    // The timeout: status 4, and the hint says how to stop the task.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "run", "--timeout", "1", "Wait"])
            .await,
        4
    );
    let doc = error_document(&run, 4);
    assert_eq!(doc["error"]["code"], "timeout");
    assert!(
        doc["error"]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("atenia-ctl task cancel")),
        "{doc}"
    );

    // Approving without a terminal and without --yes: usage, nothing
    // decided; the decision is still shown on standard error.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "decision", "approve", decision_id(1).as_str()])
            .await,
        2
    );
    assert_eq!(error_document(&run, 2)["error"]["code"], "usage");
    assert_eq!(w.lock().unwrap().decide_calls, []);

    // A decision that does not exist.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "decision", "show", decision_id(77).as_str()])
            .await,
        1
    );
    assert_eq!(error_document(&run, 1)["error"]["code"], "not_found");

    // taskd refuses: the catalog code is passed on.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "run", "--no-wait", "x"]).await,
        0
    );
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "undo", task_id(1).as_str()])
            .await,
        1
    );
    assert_eq!(error_document(&run, 1)["error"]["code"], "unavailable");

    // No routerd: status 3, and the hint names the unit.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "provider", "list"]).await, 3);
    let doc = error_document(&run, 3);
    assert_eq!(doc["error"]["code"], "unreachable");
    assert!(
        doc["error"]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("atenia-routerd.service")),
        "{doc}"
    );
}

/// The reference says that with `--json` standard output is one JSON
/// document "also for errors", and exit status 2 is "the command line is
/// wrong". A command line that clap rejects is such an error.
#[tokio::test(flavor = "current_thread")]
async fn usage_errors_of_the_parser_are_one_document_too() {
    for args in [
        vec!["--json", "task", "rnu"],
        vec!["--json", "task", "list", "--state", "finished"],
        vec!["--json", "task", "run", "x", "--no-wait", "--timeout", "5"],
        vec!["task", "list", "--limit", "many", "--json"],
    ] {
        let mut run = Run::new(None, Scripted::default());
        assert_eq!(run.run(&args).await, 2, "{args:?}");
        let doc = error_document(&run, 2);
        assert_eq!(doc["error"]["code"], "usage", "{args:?}: {doc}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn help_and_version_are_not_errors_with_json() {
    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&["--json", "--version"]).await, 0);
    assert!(run.out.text().starts_with("atenia-ctl "));
    let mut run = Run::new(None, Scripted::default());
    assert_eq!(run.run(&["--json", "task", "--help"]).await, 0);
    assert_eq!(run.err.text(), "");
}
