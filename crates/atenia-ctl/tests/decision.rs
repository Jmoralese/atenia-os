//! `atenia-ctl decision` against a fake taskd: what is shown, and that an
//! answer quotes the digest of exactly what was shown.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_proto::capability::Sha256Digest;
use atenia_proto::decision::{Binding, Decision, DecisionState};
use common::{
    Bus, Run, Scripted, Shared, decision_id, grant_decision, serve, sha256_hex, snapshot, task_id,
    ts, world,
};

fn seed(w: &Shared, d: Decision) {
    w.lock().unwrap().decisions.push(d);
}

fn terminal(lines: &[&str]) -> Scripted {
    Scripted {
        terminal: true,
        lines: lines.iter().map(|l| (*l).to_owned()).collect(),
        ..Scripted::default()
    }
}

/// A pending irreversible `action` decision whose digest is the one capd
/// computes.
fn action_decision() -> Decision {
    let arguments = r#"{"body":"Hello","to":"ana@bücher.example"}"#;
    let call = format!(
        r#"{{"action":"send","arguments":{arguments},"grant_id":"01jdq3v6m8x9k2c4t7w0gr0001","tool":"mail"}}"#
    );
    let mut d = grant_decision(decision_id(2), &task_id(1), ts(10));
    d.irreversible = true;
    d.title = "Send this e-mail?".into();
    d.explanation = "The task wants to send an e-mail.".into();
    d.arguments = arguments.into();
    d.binding = Binding::Action {
        grant_id: "01jdq3v6m8x9k2c4t7w0gr0001".parse().unwrap(),
        tool: "mail".parse().unwrap(),
        action: "send".parse().unwrap(),
        args_digest: Sha256Digest::parse(&sha256_hex(call.as_bytes())).unwrap(),
        check_id: "01jdq3v6m8x9k2c4t7w0ck0001".parse().unwrap(),
    };
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_and_show() {
    let bus = Bus::start();
    let w = world();
    seed(&w, grant_decision(decision_id(1), &task_id(1), ts(1)));
    seed(&w, action_decision());
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "list"]).await,
        0,
        "{}",
        run.err.text()
    );
    snapshot("decision/list.txt", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "decision", "list"]).await, 0);
    snapshot("decision/list.json", &run.out.text());

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "show", decision_id(2).as_str()])
            .await,
        0
    );
    let out = run.out.text();
    assert!(out.contains("xn--bcher-kva.example"), "{out}");
    snapshot("decision/show-action.txt", &out);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "decision", "show", decision_id(2).as_str()])
            .await,
        0
    );
    snapshot("decision/show-action.json", &run.out.text());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approve_quotes_the_digest_of_what_was_shown() {
    let bus = Bus::start();
    let w = world();
    let d = grant_decision(decision_id(1), &task_id(1), ts(1));
    let expected = sha256_hex(d.arguments.as_bytes());
    seed(&w, d);
    let _s = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), terminal(&["y"]));
    let status = run
        .run(&["decision", "approve", decision_id(1).as_str()])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    assert!(
        run.err.text().ends_with("Answer 'approve'? [y/N] "),
        "{}",
        run.err.text()
    );
    snapshot("decision/approve.out.txt", &run.out.text());
    let w = w.lock().unwrap();
    assert_eq!(
        w.decide_calls,
        [(decision_id(1).to_string(), "approve".to_owned(), expected)]
    );
    assert_eq!(w.decisions[0].state, DecisionState::Approved);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approving_needs_a_terminal_or_yes() {
    let bus = Bus::start();
    let w = world();
    seed(&w, grant_decision(decision_id(1), &task_id(1), ts(1)));
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    let status = run
        .run(&["decision", "approve", decision_id(1).as_str()])
        .await;
    assert_eq!(status, 2);
    snapshot("decision/approve-no-terminal.err.txt", &run.err.text());

    let mut run = Run::new(Some(conn.clone()), terminal(&["n"]));
    let status = run
        .run(&["decision", "approve", decision_id(1).as_str()])
        .await;
    assert_eq!(status, 1);
    assert_eq!(w.lock().unwrap().decide_calls, []);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    let status = run
        .run(&[
            "--json",
            "decision",
            "approve",
            "--yes",
            decision_id(1).as_str(),
        ])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    snapshot("decision/approve-yes.json", &run.out.text());
    // The decision was still printed, on standard error with --json.
    assert!(run.err.text().contains("Approve the plan of this task?"));

    // Answering twice is refused before asking taskd.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    let status = run
        .run(&["decision", "approve", "--yes", decision_id(1).as_str()])
        .await;
    assert_eq!(status, 1);
    snapshot("decision/approve-twice.err.txt", &run.err.text());
    assert_eq!(w.lock().unwrap().decide_calls.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn irreversible_actions_need_yes_typed_out() {
    let bus = Bus::start();
    let w = world();
    let d = action_decision();
    let Binding::Action { args_digest, .. } = &d.binding else {
        unreachable!()
    };
    let expected = args_digest.as_str().to_owned();
    seed(&w, d);
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), terminal(&["y"]));
    assert_eq!(
        run.run(&["decision", "approve", decision_id(2).as_str()])
            .await,
        1
    );
    assert!(run.err.text().contains("Type yes"), "{}", run.err.text());
    assert_eq!(w.lock().unwrap().decide_calls, []);

    let mut run = Run::new(Some(conn.clone()), terminal(&["yes"]));
    assert_eq!(
        run.run(&["decision", "approve", decision_id(2).as_str()])
            .await,
        0,
        "{}",
        run.err.text()
    );
    assert_eq!(w.lock().unwrap().decide_calls[0].2, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_digest_that_does_not_match_what_is_shown_is_refused() {
    let bus = Bus::start();
    let w = world();
    // taskd binds the decision to one grant but shows other arguments.
    let mut d = grant_decision(decision_id(1), &task_id(1), ts(1));
    d.arguments = r#"{"scope":{"tools":["fs","net"]}}"#.into();
    seed(&w, d);
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    let status = run
        .run(&["decision", "approve", "--yes", decision_id(1).as_str()])
        .await;
    assert_eq!(status, 1);
    snapshot("decision/mismatch.err.txt", &run.err.text());
    assert_eq!(w.lock().unwrap().decide_calls, []);

    // Denying allows nothing, so it still goes through.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    let status = run
        .run(&[
            "decision",
            "deny",
            "--note",
            "not now",
            decision_id(1).as_str(),
        ])
        .await;
    assert_eq!(status, 0, "{}", run.err.text());
    let w = w.lock().unwrap();
    assert_eq!(w.decide_calls[0].1, "deny");
    assert_eq!(w.decisions[0].state, DecisionState::Denied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_checks_the_option() {
    let bus = Bus::start();
    let w = world();
    seed(&w, grant_decision(decision_id(1), &task_id(1), ts(1)));
    let _s = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    let status = run
        .run(&[
            "decision",
            "answer",
            "--yes",
            decision_id(1).as_str(),
            "maybe",
        ])
        .await;
    assert_eq!(status, 2);
    snapshot("decision/bad-option.err.txt", &run.err.text());
}
