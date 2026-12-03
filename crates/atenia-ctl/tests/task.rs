//! `atenia-ctl task` against a fake taskd on a private bus.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_proto::task::TaskState;
use common::{Bus, Run, Script, Scripted, serve, snapshot, world};

fn terminal(lines: &[&str]) -> Scripted {
    Scripted {
        terminal: true,
        lines: lines.iter().map(|l| (*l).to_owned()).collect(),
        ..Scripted::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_prints_the_result_and_the_trace() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::Finish;
    let _services = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    let status = run
        .run(&["task", "run", "Summarise", "my", "meeting", "notes"])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    snapshot("task/run.out.txt", &run.out.text());
    // Progress goes to standard error; which intermediate states it shows
    // depends on timing, so only its ends are checked.
    let err = run.err.text();
    assert!(
        err.starts_with(
            "Created task 01jdq3v6m8x9k2c4t7w0yz0001: Summarise my meeting notes
"
        ),
        "{err}"
    );
    assert!(
        err.ends_with(
            "Task 01jdq3v6m8x9k2c4t7w0yz0001: done
"
        ),
        "{err}"
    );
    let t = w.lock().unwrap().tasks[0].task.clone();
    assert_eq!(t.request, "Summarise my meeting notes");
    assert_eq!(t.state, TaskState::Done);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_json_is_one_document() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::Finish;
    let _services = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    let status = run
        .run(&[
            "--json",
            "task",
            "run",
            "--class",
            "summarise",
            "--public",
            "Look it up",
        ])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    let out = run.out.text();
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["task"]["state"], "done");
    assert_eq!(doc["task"]["class"], "summarise");
    assert!(
        !out.contains('\u{202E}'),
        "the bidi override reached the output"
    );
    snapshot("task/run.json", &out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_reads_the_request_from_stdin() {
    let bus = Bus::start();
    let w = world();
    let _services = serve(&bus, &w, true, false).await;
    let input = Scripted {
        all: b"Line one\nline two\n".to_vec(),
        ..Scripted::default()
    };
    let mut run = Run::new(Some(bus.connect().await), input);
    let status = run.run(&["task", "run", "--no-wait", "-"]).await;
    assert_eq!(status, 0, "{}", run.err.text());
    assert_eq!(
        run.out.text(),
        "Created task 01jdq3v6m8x9k2c4t7w0yz0001: Line one\n\
         Follow it with: atenia-ctl task trace --follow 01jdq3v6m8x9k2c4t7w0yz0001\n"
    );
    assert_eq!(
        w.lock().unwrap().tasks[0].task.request,
        "Line one\nline two\n"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_asks_for_approval_and_sends_the_bound_digest() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::NeedsApproval;
    let _services = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), terminal(&["approve"]));
    let status = run.run(&["task", "run", "Summarise my notes"]).await;
    assert_eq!(status, 0, "{}", run.err.text());
    // The decision as it was put to the person, up to the answer.
    let err = run.err.text();
    let start = err.find("Decision ").unwrap();
    let end = err.find("Answered decision").unwrap();
    snapshot("task/run-approve.err.txt", &err[start..end]);
    assert!(
        err.ends_with(
            "Task 01jdq3v6m8x9k2c4t7w0yz0001: done
"
        ),
        "{err}"
    );
    let w = w.lock().unwrap();
    let d = &w.decisions[0];
    assert_eq!(w.decide_calls.len(), 1);
    assert_eq!(w.decide_calls[0].1, "approve");
    assert_eq!(
        w.decide_calls[0].2,
        common::sha256_hex(d.arguments.as_bytes())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_denied_fails_with_status_1() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::NeedsApproval;
    let _services = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), terminal(&["deny"]));
    let status = run.run(&["task", "run", "Summarise my notes"]).await;
    assert_eq!(status, 1, "{}", run.err.text());
    assert_eq!(w.lock().unwrap().tasks[0].task.state, TaskState::Failed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_failed_task_exits_1() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::Fail;
    let _services = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    let status = run.run(&["task", "run", "Do it"]).await;
    assert_eq!(status, 1);
    snapshot("task/run-failed.out.txt", &run.out.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_times_out_with_status_4() {
    let bus = Bus::start();
    let w = world();
    let _services = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    let status = run.run(&["task", "run", "--timeout", "1", "Wait"]).await;
    assert_eq!(status, 4, "{}", run.err.text());
    assert!(
        run.err.text().contains("after 1 s; it is created"),
        "{}",
        run.err.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_show_trace_and_cancel() {
    let bus = Bus::start();
    let w2 = world();
    w2.lock().unwrap().script = Script::Finish;
    let _services = serve(&bus, &w2, true, false).await;
    let conn = bus.connect().await;

    // Make two tasks through the service so they have objects.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "Finish \u{202E}me"]).await, 0);
    w2.lock().unwrap().script = Script::Stay;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "--no-wait", "Stay   "]).await, 0);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "list"]).await, 0);
    snapshot("task/list.txt", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "list"]).await, 0);
    snapshot("task/list.json", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "list", "--state", "done"]).await, 0);
    assert!(!run.out.text().contains("Stay"), "{}", run.out.text());

    let first = "01jdq3v6m8x9k2c4t7w0yz0001";
    let second = "01jdq3v6m8x9k2c4t7w0yz0002";
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "show", first]).await, 0);
    snapshot("task/show.txt", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "show", first]).await, 0);
    snapshot("task/show.json", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "trace", first]).await, 0);
    snapshot("task/trace.txt", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "trace", first]).await, 0);
    snapshot("task/trace.json", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "cancel", second]).await, 0);
    snapshot("task/cancel.txt", &run.out.text());
    assert_eq!(w2.lock().unwrap().tasks[1].task.state, TaskState::Cancelled);

    // Cancelling again is refused by taskd and reported clearly.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "cancel", second]).await, 1);
    snapshot("task/cancel-again.err.txt", &run.err.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "show", "01jdq3v6m8x9k2c4t7w0yz9999"])
            .await,
        1
    );
    snapshot("task/show-missing.json", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "undo", first]).await, 1);
    snapshot("task/undo.err.txt", &run.err.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_service_is_status_3_with_a_hint() {
    let bus = Bus::start();
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    assert_eq!(run.run(&["task", "list"]).await, 3);
    snapshot("task/unreachable.err.txt", &run.err.text());

    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "list"]).await, 3);
    snapshot("task/unreachable.json", &run.out.text());
}

/// A service that owns its name but never answers does not make atenia-ctl
/// wait for ever: the connection's method timeout ends the call, and the
/// error says the service did not answer, not that it is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_that_never_answers_is_status_3_after_the_method_timeout() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().list_never_answers = true;
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus
        .connect_with_timeout(std::time::Duration::from_millis(300))
        .await;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    let status = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        run.run(&["task", "list"]),
    )
    .await
    .expect("atenia-ctl waited for a reply that never comes");
    assert_eq!(status, 3);
    let err = run.err.text();
    assert!(
        err.starts_with("atenia-ctl: cannot list tasks: atenia-taskd did not answer in time"),
        "{err}"
    );
    assert!(
        err.contains("journalctl --user -u atenia-taskd.service"),
        "{err}"
    );

    let mut run = Run::new(Some(conn), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "list"]).await, 3);
    let doc: serde_json::Value = serde_json::from_str(&run.out.text()).unwrap();
    assert_eq!(doc["error"]["code"], "unreachable", "{doc}");
    assert_eq!(doc["error"]["status"], 3, "{doc}");
}
