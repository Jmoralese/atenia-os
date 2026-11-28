//! Every routing decision is recorded and journaled, and no record or
//! journal line holds content (threat model C52, ADV-AUD-02).
//!
//! One test in its own binary, on a current-thread runtime, so the
//! subscriber that captures every log line at `TRACE` sees every task of
//! the router and no other test races with it for tracing's callsite cache.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::too_many_lines,
    reason = "one scenario, so one subscriber sees every task"
)]

mod common;

use std::collections::HashSet;

use atenia_proto::capability::RemotePolicy;
use atenia_proto::document::Document;
use atenia_proto::label::Label;
use atenia_proto::model::ModelEvent;
use atenia_proto::routing::{LocalStatus, PrivacyMode};
use atenia_proto::task::TaskClass;
use atenia_routerd::provider::mock::MockReply;
use common::{bad_local, capture_logs, fixture, request, run, test_router};

#[tokio::test(flavor = "current_thread")]
async fn every_decision_is_recorded_and_journaled_without_content() {
    const PROMPT: &str = "prompt-marker-do-not-log";
    const LOCAL_ANSWER: &str = "local-answer-marker-do-not-log";
    let (_guard, logs) = capture_logs();
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;

    let mut all = Vec::new();
    // Local and relayed.
    t.local.mock().push(MockReply::text(LOCAL_ANSWER, 5, 2));
    all.push(
        run(
            &t.router,
            request(TaskClass::Classify, Label::USER_PRIVATE, PROMPT),
        )
        .await
        .unwrap(),
    );
    // Local, failing its schema with content, then remote.
    let mut r = request(TaskClass::Extract, Label::USER_PUBLIC, PROMPT);
    r.response_schema = Some(serde_json::json!({"type": "object"}));
    t.local.mock().push(MockReply::text(LOCAL_ANSWER, 5, 2));
    t.local.mock().push(MockReply::text(LOCAL_ANSWER, 5, 2));
    t.transport.reply(200, fixture("anthropic/text.sse"));
    all.push(run(&t.router, r).await.unwrap());
    // Local failing, then a decision is needed.
    t.local.mock().push(bad_local());
    t.local.mock().push(bad_local());
    all.push(
        run(
            &t.router,
            request(TaskClass::Draft, Label::USER_PRIVATE, PROMPT),
        )
        .await
        .unwrap(),
    );
    // Refused before it starts (no local model, the grant denies remote):
    // no stream, but a journal line.
    t.local.set_status(LocalStatus::Absent);
    let journal_before = logs.text().matches("routing decision").count();
    let t2 = test_router(PrivacyMode::PreferLocal, RemotePolicy::Deny, true).await;
    t2.local.set_status(LocalStatus::Absent);
    assert!(
        run(
            &t2.router,
            request(TaskClass::Draft, Label::USER_PRIVATE, PROMPT)
        )
        .await
        .is_err()
    );
    let text = logs.text();
    assert_eq!(text.matches("routing decision").count(), journal_before + 1);
    assert!(
        text.contains("rule=\"prefer_local.grant_denies_remote\"")
            || text.contains("rule=prefer_local.grant_denies_remote"),
        "{text}"
    );

    // Every call's last routing event is its stored record; every routing
    // event was journaled.
    let mut ids = HashSet::new();
    let mut routing_events = 0;
    for events in &all {
        let decisions: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                ModelEvent::Routing { decision } => Some(decision.clone()),
                _ => None,
            })
            .collect();
        routing_events += decisions.len();
        let lastd = decisions.last().unwrap();
        assert!(ids.insert(lastd.call_id.clone()), "call IDs are unique");
        let stored = t.router.routing_decision(&lastd.call_id).unwrap();
        assert_eq!(stored.outcome, lastd.outcome);
        assert_eq!(stored.rule, lastd.rule);
        let json = stored.to_json().unwrap();
        assert!(
            !json.contains(PROMPT) && !json.contains(LOCAL_ANSWER),
            "{json}"
        );
        for d in &decisions {
            assert!(
                text.contains(&format!("atenia_call={}", d.call_id)),
                "{} not journaled",
                d.call_id
            );
        }
    }
    assert!(text.matches("routing decision").count() >= routing_events);
    // The journal holds no content: not the prompt, not the unchecked local
    // answer, not the remote answer.
    assert!(!text.contains(PROMPT), "{text}");
    assert!(!text.contains(LOCAL_ANSWER), "{text}");
    assert!(!text.contains("world."), "{text}");
}
