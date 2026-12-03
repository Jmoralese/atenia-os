//! `atenia-ctl task` beyond the happy path: following a trace, paging,
//! decisions without a terminal, request limits, and how untrusted text in
//! a task reaches the terminal (threat model C43).

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_proto::decision::DecisionState;
use atenia_proto::task::TaskState;
use common::{Bus, Run, Script, Scripted, add_task, serve, task_id, world};
use serde_json::Value;

/// Characters that must never reach a terminal as they are (ADR-0015
/// section 5): controls other than tab and newline, the bidirectional and other
/// format characters, the separators and the invisible ones used below.
fn assert_nothing_raw(what: &str, text: &str) {
    for c in text.chars() {
        // Tab and newline are kept in multi-line fields.
        let bad = (c.is_control() && c != '\n' && c != '\t')
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FEFF}'
                    | '\u{E0000}'..='\u{E007F}'
            );
        assert!(
            !bad,
            "{what}: U+{:04X} reached the output:\n{text}",
            c as u32
        );
    }
}

fn terminal(lines: &[&str]) -> Scripted {
    Scripted {
        terminal: true,
        lines: lines.iter().map(|l| (*l).to_owned()).collect(),
        ..Scripted::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trace_follow_prints_each_event_once_until_the_task_ends() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::Finish;
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "--no-wait", "Finish it"]).await, 0);

    // Follow from the start, while the fake is still playing the task.
    let id = task_id(1);
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    let status = run.run(&["task", "trace", "--follow", id.as_str()]).await;
    assert_eq!(status, 0, "{}", run.err.text());
    let out = run.out.text();
    let seqs: Vec<u64> = out
        .lines()
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5, 6], "{out}");
    assert!(
        out.lines()
            .filter(|l| l.split_whitespace().next().is_some_and(|s| s == "6"))
            .any(|l| l.ends_with("running -> done")),
        "{out}"
    );
    assert_eq!(w.lock().unwrap().tasks[0].task.state, TaskState::Done);

    // The same as one document, in order, once the task ended.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "trace", "--follow", id.as_str()])
            .await,
        0
    );
    let doc: Value = serde_json::from_str(&run.out.text()).unwrap();
    let seqs: Vec<u64> = doc["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5, 6], "{doc}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_without_events_says_so() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "--no-wait", "Stay"]).await, 0);
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "trace", task_id(1).as_str()]).await, 0);
    assert_eq!(run.out.text(), "  (no events)\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_follows_every_page_and_honours_the_limit() {
    let bus = Bus::start();
    let w = world();
    // More than one page of taskd (100 items).
    for n in 1..=130 {
        add_task(&w, &format!("Task number {n}"), TaskState::Created);
    }
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let rows = |text: &str| -> Vec<String> {
        text.lines()
            .skip(1)
            .map(|l| l.split_whitespace().next().unwrap().to_owned())
            .collect()
    };

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "list", "--limit", "0"]).await, 0);
    let all = rows(&run.out.text());
    assert_eq!(all.len(), 130);
    let expected: Vec<String> = (1..=130).rev().map(|n| task_id(n).to_string()).collect();
    assert_eq!(all, expected, "newest first, each once");

    // The default is 50.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "list"]).await, 0);
    assert_eq!(rows(&run.out.text()), expected[..50]);

    // A limit across the page boundary.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "task", "list", "--limit", "101"]).await,
        0
    );
    let doc: Value = serde_json::from_str(&run.out.text()).unwrap();
    let ids: Vec<&str> = doc["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, expected[..101]);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "list", "--limit", "1"]).await, 0);
    assert_eq!(rows(&run.out.text()), expected[..1]);

    // A filter that matches nothing.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["task", "list", "--state", "done", "--state", "failed"])
            .await,
        0
    );
    assert_eq!(run.out.text(), "No tasks in state done, failed.\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_terminal_a_pending_decision_is_named_not_answered() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::NeedsApproval;
    let _s = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    let status = run
        .run(&["task", "run", "--timeout", "2", "Summarise my notes"])
        .await;
    assert_eq!(status, 4, "{}", run.err.text());
    let err = run.err.text();
    let d = "01jdq3v6m8x9k2c4t7w0de0001";
    assert!(
        err.contains(&format!("See it: atenia-ctl decision show {d}")),
        "{err}"
    );
    assert!(
        err.contains(&format!("Answer it: atenia-ctl decision approve {d}")),
        "{err}"
    );
    // Named once, however often the task was polled.
    assert_eq!(
        err.matches("The task waits for your decision").count(),
        1,
        "{err}"
    );
    let w = w.lock().unwrap();
    assert_eq!(w.decide_calls, []);
    assert_eq!(w.decisions[0].state, DecisionState::Pending);
    assert_eq!(w.tasks[0].task.state, TaskState::AwaitingApproval);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_a_terminal_enter_leaves_the_decision_for_later() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::NeedsApproval;
    let _s = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), terminal(&[""]));
    let status = run
        .run(&["task", "run", "--timeout", "2", "Summarise my notes"])
        .await;
    assert_eq!(status, 4, "{}", run.err.text());
    let err = run.err.text();
    assert!(
        err.contains("Left for later: atenia-ctl decision show 01jdq3v6m8x9k2c4t7w0de0001"),
        "{err}"
    );
    // The decision was put to the person once, in full.
    assert_eq!(
        err.matches("Approve the plan of this task?").count(),
        1,
        "{err}"
    );
    assert!(err.contains("/home/person/notes/meeting.txt"), "{err}");
    assert_eq!(w.lock().unwrap().decide_calls, []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_that_are_empty_too_long_or_not_text_create_nothing() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let stdin = |bytes: Vec<u8>| Scripted {
        all: bytes,
        ..Scripted::default()
    };
    for (name, args, input, message) in [
        (
            "blank words",
            vec!["task", "run", " ", "\n"],
            Scripted::default(),
            "the request is empty",
        ),
        (
            "blank stdin",
            vec!["task", "run", "-"],
            stdin(b" \n\t\n".to_vec()),
            "the request is empty",
        ),
        (
            "not UTF-8",
            vec!["task", "run", "-"],
            stdin(b"caf\xE9\n".to_vec()),
            "not UTF-8 text",
        ),
        (
            "1 MiB and one byte",
            vec!["task", "run", "-"],
            stdin(vec![b'a'; 1024 * 1024 + 1]),
            "longer than 1 MiB",
        ),
    ] {
        let mut run = Run::new(Some(conn.clone()), input);
        assert_eq!(run.run(&args).await, 2, "{name}: {}", run.err.text());
        assert!(
            run.err.text().contains(message),
            "{name}: {}",
            run.err.text()
        );
        assert_eq!(run.out.text(), "", "{name}");
    }
    assert!(w.lock().unwrap().tasks.is_empty());

    // Exactly 1 MiB is accepted, byte for byte.
    let mut big = vec![b'a'; 1024 * 1024];
    big[0] = b'B';
    let mut run = Run::new(Some(conn.clone()), stdin(big.clone()));
    assert_eq!(
        run.run(&["task", "run", "--no-wait", "-"]).await,
        0,
        "{}",
        run.err.text()
    );
    assert_eq!(w.lock().unwrap().tasks[0].task.request.as_bytes(), &big[..]);

    // A lone `-` among other words is a word, not standard input.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["task", "run", "--no-wait", "a", "-", "b"]).await,
        0
    );
    assert_eq!(w.lock().unwrap().tasks[1].task.request, "a - b");
}

/// A request, a title, a result and a trace with screen-clearing and
/// reordering characters, as a hostile web page could make a model write
/// them, are shown as escapes in every view, text and JSON.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_text_in_a_task_is_escaped_in_every_view() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::Finish;
    // A result surface whose text carries a C1 CSI, a bidi override, a
    // line separator and a zero-width space (raw in the JSON string), and
    // an ESC (escaped in the JSON, as JSON requires).
    w.lock().unwrap().result = "{\"schema\":\"atenia.surface/1\",\"blocks\":[{\"type\":\"text\",\"text\":\"ok\u{9B}2J \u{202E}fdp.exe\u{2028}x\u{200B}y \\u001b[31m\"}]}".to_owned();
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;
    let request = "Clear\u{1B}[2J the \u{202E}screen\u{2028}now\u{FEFF}\nsecond\tline";

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["task", "run", request]).await,
        0,
        "{}",
        run.err.text()
    );
    assert_nothing_raw("task run stdout", &run.out.text());
    assert_nothing_raw("task run stderr", &run.err.text());
    let out = run.out.text();
    assert!(
        out.contains("\\u{009B}2J \\u{202E}fdp.exe\\u{2028}x\\u{200B}y"),
        "{out}"
    );
    // The title line shows the escapes, not the effect.
    assert!(
        run.err
            .text()
            .contains("Clear\\u{001B}[2J the \\u{202E}screen\\u{2028}now\\u{FEFF}"),
        "{}",
        run.err.text()
    );

    let id = task_id(1);
    for args in [
        vec!["task", "list"],
        vec!["--json", "task", "list"],
        vec!["task", "show", id.as_str()],
        vec!["--json", "task", "show", id.as_str()],
        vec!["task", "trace", id.as_str()],
        vec!["--json", "task", "trace", id.as_str()],
        vec!["--json", "task", "run", request],
    ] {
        let mut run = Run::new(Some(conn.clone()), Scripted::default());
        assert_eq!(run.run(&args).await, 0, "{args:?}: {}", run.err.text());
        assert_nothing_raw(&format!("{args:?} stdout"), &run.out.text());
        assert_nothing_raw(&format!("{args:?} stderr"), &run.err.text());
        if args[0] == "--json" {
            // What a script prints from the JSON is escaped as well.
            let doc: Value = serde_json::from_str(&run.out.text()).unwrap();
            assert_nothing_raw(&format!("{args:?} decoded"), &decoded_strings(&doc));
        }
    }

    // The request is multi-line: its newline stays, its tab stays.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "show", id.as_str()]).await, 0);
    let out = run.out.text();
    assert!(out.contains("\n  second\tline\n"), "{out}");
    // The title is one line.
    assert!(
        out.contains(
            "  Title:            Clear\\u{001B}[2J the \\u{202E}screen\\u{2028}now\\u{FEFF}\n"
        ),
        "{out}"
    );
}

/// Every string in `doc`, keys included, one per line.
fn decoded_strings(doc: &Value) -> String {
    let mut out = String::new();
    let mut stack = vec![doc];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => {
                out.push_str(&s.replace('\n', " "));
                out.push('\n');
            }
            Value::Array(items) => stack.extend(items),
            Value::Object(map) => {
                for (k, v) in map {
                    out.push_str(k);
                    out.push('\n');
                    stack.push(v);
                }
            }
            _ => {}
        }
    }
    out
}

/// ADR-0015 section 5: every host name that is not plain ASCII is shown
/// with its A-label "in decisions and traces". The fake agent's note names
/// `https://bücher.example/notes` inside a sentence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_named_in_a_trace_note_show_their_a_label() {
    let bus = Bus::start();
    let w = world();
    w.lock().unwrap().script = Script::Finish;
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "Finish it"]).await, 0);
    assert!(
        run.out.text().contains("xn--bcher-kva.example"),
        "task run's trace shows bücher.example without its A-label:\n{}",
        run.out.text()
    );
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "trace", task_id(1).as_str()]).await, 0);
    assert!(
        run.out.text().contains("xn--bcher-kva.example"),
        "task trace shows bücher.example without its A-label:\n{}",
        run.out.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_of_a_running_task_and_its_json() {
    let bus = Bus::start();
    let w = world();
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "run", "--no-wait", "Stay"]).await, 0);
    let id = task_id(1);
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "task", "cancel", id.as_str()]).await, 0);
    let doc: Value = serde_json::from_str(&run.out.text()).unwrap();
    assert_eq!(
        doc,
        serde_json::json!({ "id": id.as_str(), "state": "cancelled" })
    );
    // A task that does not exist.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["task", "cancel", task_id(42).as_str()]).await, 1);
    let err = run.err.text();
    assert!(err.starts_with("atenia-ctl: "), "{err}");
    assert!(err.contains(task_id(42).as_str()), "{err}");
    assert!(err.contains("not found"), "{err}");
}
