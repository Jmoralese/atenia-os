//! What a decision shows before it is answered (threat model C43, C29):
//! the arguments whole and escaped, host names with their A-label, and an
//! answer that quotes the digest of the bytes that were shown, for every
//! kind of decision.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_proto::decision::{Binding, Decision, DecisionState, Highlight};
use common::{
    Bus, Run, Scripted, Shared, decision_id, grant_decision, serve, sha256_hex, task_id, ts, world,
};
use serde_json::Value;

fn seed(w: &Shared, d: Decision) {
    w.lock().unwrap().decisions.push(d);
}

/// `d` with `arguments`, bound to them as a grant.
fn with_grant_arguments(mut d: Decision, arguments: &str) -> Decision {
    arguments.clone_into(&mut d.arguments);
    d.binding = Binding::Grant {
        grant_request_digest: atenia_proto::capability::Sha256Digest::parse(&sha256_hex(
            arguments.as_bytes(),
        ))
        .unwrap(),
    };
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_arguments_are_shown_whole() {
    let bus = Bus::start();
    let w = world();
    // 300 000 characters in one value, with a marker at the very end.
    let long = format!("{}END-OF-VALUE", "x".repeat(300_000));
    let arguments =
        format!(r#"{{"scope":{{"paths":[{{"access":"read","path":"/home/person/{long}"}}]}}}}"#);
    seed(
        &w,
        with_grant_arguments(
            grant_decision(decision_id(1), &task_id(1), ts(1)),
            &arguments,
        ),
    );
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "show", decision_id(1).as_str()])
            .await,
        0
    );
    let out = run.out.text();
    assert!(
        out.contains(&format!("  {arguments}\n")),
        "the arguments are not shown whole"
    );
    assert!(
        !out.contains('\u{2026}') && !out.contains("..."),
        "an ellipsis was printed"
    );

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "decision", "show", decision_id(1).as_str()])
            .await,
        0
    );
    let doc: Value = serde_json::from_str(&run.out.text()).unwrap();
    assert_eq!(doc["arguments"].as_str().unwrap(), arguments);

    // What was shown in full is what is approved.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "approve", "--yes", decision_id(1).as_str()])
            .await,
        0,
        "{}",
        run.err.text()
    );
    assert_eq!(
        w.lock().unwrap().decide_calls[0].2,
        sha256_hex(arguments.as_bytes())
    );
}

/// RFC 8785 leaves C1 controls, bidirectional overrides and separators raw
/// in strings, so the canonical arguments can carry them. They are shown
/// as escapes, while the digest stays that of the raw bytes taskd bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_characters_in_a_decision_are_escaped_and_the_digest_is_unchanged() {
    let bus = Bus::start();
    let w = world();
    let arguments = "{\"scope\":{\"paths\":[{\"access\":\"write\",\"path\":\"/home/person/report\u{202E}fdp.exe\"},{\"access\":\"write\",\"path\":\"/home/person/a\u{9B}2J\u{2028}b\u{FE0F}\"}]}}";
    let mut d = with_grant_arguments(
        grant_decision(decision_id(1), &task_id(1), ts(1)),
        arguments,
    );
    d.title = "Approve\u{1B}[2J this\nplan\u{202E}?".into();
    d.explanation = "Line one\u{2029}still one\u{200B}.\nLine two.".into();
    d.options[0].label = "Approve\u{202E}".into();
    d.options[0].description = "Go\u{9B}.".into();
    seed(&w, d);
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    for args in [
        vec!["decision", "show", decision_id(1).as_str()],
        vec!["--json", "decision", "show", decision_id(1).as_str()],
        vec!["decision", "list"],
        vec!["--json", "decision", "list"],
    ] {
        let mut run = Run::new(Some(conn.clone()), Scripted::default());
        assert_eq!(run.run(&args).await, 0, "{args:?}: {}", run.err.text());
        let out = run.out.text();
        for c in [
            '\u{202E}', '\u{9B}', '\u{1B}', '\u{2028}', '\u{2029}', '\u{200B}', '\u{FE0F}',
        ] {
            assert!(
                !out.contains(c),
                "{args:?}: U+{:04X} reached the output:\n{out}",
                c as u32
            );
        }
    }
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "show", decision_id(1).as_str()])
            .await,
        0
    );
    let out = run.out.text();
    // The title is one line, its newline shown.
    assert!(
        out.starts_with(
            "Decision 01jdq3v6m8x9k2c4t7w0de0001: Approve\\u{001B}[2J this\\u{000A}plan\\u{202E}?\n"
        ),
        "{out}"
    );
    assert!(out.contains("report\\u{202E}fdp.exe"), "{out}");
    assert!(out.contains("a\\u{009B}2J\\u{2028}b\\u{FE0F}"), "{out}");

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "approve", "--yes", decision_id(1).as_str()])
            .await,
        0,
        "{}",
        run.err.text()
    );
    let w = w.lock().unwrap();
    assert_eq!(w.decide_calls[0].2, sha256_hex(arguments.as_bytes()));
    assert_eq!(w.decisions[0].state, DecisionState::Approved);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escalation_and_undo_conflict_quote_the_digest_of_the_arguments() {
    let bus = Bus::start();
    let w = world();
    let escalation_args = r#"{"messages":[{"content":"Summarise the attached notes","role":"user"}],"model":"small-1","provider":"example"}"#;
    let mut e = grant_decision(decision_id(1), &task_id(1), ts(1));
    e.title = "Send this to example?".into();
    e.arguments = escalation_args.into();
    e.binding = Binding::Escalation {
        provider: atenia_proto::routing::ProviderId::parse("example").unwrap(),
        model: "small-1".into(),
        call_id: "01jdq3v6m8x9k2c4t7w0ca0001".parse().unwrap(),
    };
    seed(&w, e);
    let undo_args = r#"{"paths":["/home/person/notes/meeting.txt"]}"#;
    let mut u = grant_decision(decision_id(2), &task_id(2), ts(2));
    u.title = "Restore over a newer change?".into();
    u.arguments = undo_args.into();
    u.binding = Binding::UndoConflict;
    u.options[0].id = "restore".into();
    seed(&w, u);
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "show", decision_id(1).as_str()])
            .await,
        0
    );
    assert!(
        run.out
            .text()
            .contains("What would be sent to the remote provider:\n"),
        "{}",
        run.out.text()
    );

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "approve", "--yes", decision_id(1).as_str()])
            .await,
        0,
        "{}",
        run.err.text()
    );
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&[
            "decision",
            "answer",
            "--yes",
            decision_id(2).as_str(),
            "restore"
        ])
        .await,
        0,
        "{}",
        run.err.text()
    );
    let w = w.lock().unwrap();
    assert_eq!(
        w.decide_calls,
        [
            (
                decision_id(1).to_string(),
                "approve".to_owned(),
                sha256_hex(escalation_args.as_bytes())
            ),
            (
                decision_id(2).to_string(),
                "restore".to_owned(),
                sha256_hex(undo_args.as_bytes())
            ),
        ]
    );
    assert!(
        w.decisions
            .iter()
            .all(|d| d.state == DecisionState::Approved)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_in_highlights_show_their_a_label() {
    let bus = Bus::start();
    let w = world();
    let mut d = grant_decision(decision_id(1), &task_id(1), ts(1));
    d.highlights = vec![
        Highlight {
            json_pointer: "/scope/paths/0/path".into(),
            origin: "https://\u{0430}\u{0440}\u{0440}\u{04CF}\u{0435}.com/page".into(),
        },
        Highlight {
            json_pointer: "/budget/steps".into(),
            origin: "münchen.example".into(),
        },
    ];
    seed(&w, d);
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "show", decision_id(1).as_str()])
            .await,
        0
    );
    let out = run.out.text();
    assert!(out.contains("xn--80ak6aa92e.com"), "{out}");
    assert!(out.contains("xn--mnchen-3ya.example"), "{out}");

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "decision", "show", decision_id(1).as_str()])
            .await,
        0
    );
    let doc: Value = serde_json::from_str(&run.out.text()).unwrap();
    let labels: Vec<&str> = doc["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["a_label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, ["xn--80ak6aa92e.com", "xn--mnchen-3ya.example"]);
}

/// ADR-0015 section 5 lists "origins named in explanations" among the
/// untrusted text, and asks for the A-label of every non-ASCII host "in
/// decisions and traces".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_named_in_the_explanation_show_their_a_label() {
    let bus = Bus::start();
    let w = world();
    let mut d = grant_decision(decision_id(1), &task_id(1), ts(1));
    d.explanation = "The plan follows instructions found on https://bücher.example/offer.".into();
    seed(&w, d);
    let _s = serve(&bus, &w, true, false).await;
    let mut run = Run::new(Some(bus.connect().await), Scripted::default());
    assert_eq!(
        run.run(&["decision", "show", decision_id(1).as_str()])
            .await,
        0
    );
    assert!(
        run.out.text().contains("xn--bcher-kva.example"),
        "the explanation names bücher.example without its A-label:\n{}",
        run.out.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_filters_by_state_and_limit() {
    let bus = Bus::start();
    let w = world();
    let mut approved = grant_decision(decision_id(1), &task_id(1), ts(1));
    approved.state = DecisionState::Approved;
    approved.chosen = Some("approve".into());
    approved.decided_at = Some(ts(2));
    seed(&w, approved);
    seed(&w, grant_decision(decision_id(2), &task_id(2), ts(3)));
    seed(&w, grant_decision(decision_id(3), &task_id(3), ts(4)));
    let _s = serve(&bus, &w, true, false).await;
    let conn = bus.connect().await;

    let ids = |run: &Run| -> Vec<String> {
        let doc: Value = serde_json::from_str(&run.out.text()).unwrap();
        doc["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let id = |n| decision_id(n).to_string();

    // Pending only, by default.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "decision", "list"]).await, 0);
    assert_eq!(ids(&run), [id(3), id(2)]);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(run.run(&["--json", "decision", "list", "--all"]).await, 0);
    assert_eq!(ids(&run), [id(3), id(2), id(1)]);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "decision", "list", "--state", "approved"])
            .await,
        0
    );
    assert_eq!(ids(&run), [id(1)]);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["--json", "decision", "list", "--all", "--limit", "2"])
            .await,
        0
    );
    assert_eq!(ids(&run), [id(3), id(2)]);

    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "list", "--state", "expired"]).await,
        0
    );
    assert_eq!(run.out.text(), "No decisions in state expired.\n");

    // Answering a decision that is no longer pending asks taskd nothing.
    let mut run = Run::new(Some(conn.clone()), Scripted::default());
    assert_eq!(
        run.run(&["decision", "deny", decision_id(1).as_str()])
            .await,
        1
    );
    assert_eq!(w.lock().unwrap().decide_calls, []);
}
