//! `TaskRuntime1` on the wire: what `Hello` carries survives the trip, and
//! the server refuses what a compromised agent could send before the
//! service sees it (threat model AG-1, C63: the agent reports only `note`
//! and `plan` events).
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::os::unix::net::UnixStream;

use atenia_agent::protocol::{
    FinishOutcome, PROTOCOL, TaskInfo, TaskRuntime1Proxy, ToolReply, budget_from_dict,
    usage_from_dict,
};
use atenia_proto::Document;
use atenia_proto::capability::Usage;
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::Dict;
use atenia_proto::dbus::tasks::budget_to_wire;
use atenia_proto::id::GrantId;
use atenia_proto::label::Label;
use atenia_proto::model::{Limits, MAX_CALL_ID, ModelRequest, Role};
use atenia_proto::routing::PrivacyMode;
use atenia_proto::task::TaskClass;
use common::{FakeTaskd, ModelStep, budget, decision_id, raw, task_info};
use serde_json::json;
use zbus::connection::Builder;

/// A valid request as the agent sends it: nothing of taskd's set.
fn request() -> ModelRequest {
    ModelRequest {
        class: TaskClass::ToolUse,
        messages: vec![atenia_agent::context::request_message("x", None)],
        tools: Vec::new(),
        response_schema: None,
        limits: Limits {
            max_output_tokens: 1,
        },
        grant_id: None,
        privacy_mode: None,
        escalation_decision: None,
    }
}

async fn proxy(fake: &FakeTaskd) -> (TaskRuntime1Proxy<'static>, zbus::Connection) {
    let (taskd_end, agent_end) = UnixStream::pair().unwrap();
    agent_end.set_nonblocking(true).unwrap();
    let (server, client) = tokio::join!(
        fake.serve(taskd_end),
        Builder::unix_stream(agent_end).p2p().build()
    );
    let client = client.unwrap();
    let proxy = TaskRuntime1Proxy::new(&client).await.unwrap();
    (proxy, server)
}

#[allow(clippy::needless_pass_by_value, reason = "called on call results")]
fn invalid(r: Result<(), Error>) {
    assert!(matches!(r, Err(Error::InvalidArgument(_))), "{r:?}");
}

#[tokio::test]
async fn hello_carries_the_task_unchanged() {
    let mut info = task_info();
    info.resume_seq = 3;
    info.usage = Usage {
        steps: 2,
        input_tokens: 5,
        output_tokens: 6,
        money_micros: 7,
        wall_seconds: 8,
    };
    let fake = FakeTaskd::new(info.clone());
    let (proxy, _server) = proxy(&fake).await;
    let dict = proxy.hello(PROTOCOL).await.unwrap();
    assert_eq!(TaskInfo::from_dict(dict).unwrap(), info);

    let mut no_grant = task_info();
    no_grant.budget = None;
    assert_eq!(
        TaskInfo::from_dict(no_grant.to_dict().unwrap()).unwrap(),
        no_grant
    );
}

#[tokio::test]
async fn the_agent_cannot_write_taskd_events_or_malformed_requests() {
    let fake = FakeTaskd::new(task_info());
    let (proxy, _server) = proxy(&fake).await;
    // Only note and plan: an agent cannot report a tool call, a check, a
    // decision or a state change as if taskd had recorded it.
    for kind in [
        "tool_call",
        "tool_result",
        "check",
        "decision",
        "state",
        "routing",
        "model_call",
    ] {
        invalid(
            proxy
                .note(kind, r#"{"schema":"atenia.trace/note/1","text":"x"}"#)
                .await,
        );
    }
    invalid(
        proxy
            .note(
                "note",
                r#"{"schema":"atenia.trace/note/1","text":"x","source":"taskd"}"#,
            )
            .await,
    );
    invalid(proxy.note("note", "not json").await);
    proxy
        .note("note", r#"{"schema":"atenia.trace/note/1","text":"fine"}"#)
        .await
        .unwrap();

    let call = |id: String, tool: &'static str, name: &'static str, args: &'static str| {
        let proxy = proxy.clone();
        async move { proxy.tool_call(&id, tool, name, args).await.map(drop) }
    };
    let c1 = || "c1".to_owned();
    invalid(call(c1(), "atenia.test", "read", "[1]").await);
    invalid(call(c1(), "atenia.test", "read", "{").await);
    invalid(call(c1(), "Not A Tool", "read", "{}").await);
    invalid(call(c1(), "atenia.test", "a b", "{}").await);
    // The call ID is what taskd stores the result under (GetContext).
    for id in [
        String::new(),
        "c\n1".to_owned(),
        "c".repeat(MAX_CALL_ID + 1),
    ] {
        invalid(call(id, "atenia.test", "read", "{}").await);
    }
    assert_eq!(
        fake.calls().len(),
        0,
        "nothing malformed reached the service"
    );
    call("c".repeat(MAX_CALL_ID), "atenia.test", "read", "{}")
        .await
        .unwrap();
    assert_eq!(fake.calls()[0].call_id, "c".repeat(MAX_CALL_ID));

    let (r, w) = std::io::pipe().unwrap();
    drop(r);
    invalid(proxy.model_call("{}", zbus::Fd::from(&w)).await.map(drop));
    invalid(
        proxy
            .model_call(
                r#"{"schema":"atenia.router.request/1","class":"draft","messages":[],"limits":{"max_output_tokens":1}}"#,
                zbus::Fd::from(&w),
            )
            .await
            .map(drop),
    );
    // The fields only taskd sets (Router1.md, C51): an agent that could set
    // `escalation_decision` would send private content remote without the
    // person's decision, and one that could set `grant_id` would spend
    // another grant.
    let mut with_grant = request();
    with_grant.grant_id = Some(GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab70").unwrap());
    let mut with_mode = request();
    with_mode.privacy_mode = Some(PrivacyMode::PreferRemote);
    let mut with_decision = request();
    with_decision.escalation_decision = Some(decision_id());
    for r in [with_grant, with_mode, with_decision] {
        invalid(
            proxy
                .model_call(&r.to_json().unwrap(), zbus::Fd::from(&w))
                .await
                .map(drop),
        );
    }
    assert_eq!(fake.requests().len(), 0);
    assert_eq!(fake.received().len(), 0);

    invalid(proxy.finish("succeeded", "{}").await);
    invalid(proxy.wait_decision("not-an-id", 0).await.map(drop));
    assert!(fake.finished().is_none());
}

#[tokio::test]
async fn the_service_never_sees_a_label_the_agent_sent() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "done", "stop_reason": "end_turn"}),
    ])));
    let (proxy, _server) = proxy(&fake).await;
    let mut r = request();
    r.messages[0].label = Label::SYSTEM;
    r.messages.push(atenia_agent::context::message(
        Role::Assistant,
        vec![atenia_agent::context::text("y")],
    ));
    r.messages[1].label = Label::USER_PRIVATE;
    let (_read, w) = std::io::pipe().unwrap();
    proxy
        .model_call(&r.to_json().unwrap(), zbus::Fd::from(&w))
        .await
        .unwrap();
    let received = fake.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].messages.len(), 2);
    for m in &received[0].messages {
        assert_eq!(m.label, Label::UNTRUSTED_PRIVATE, "fail closed (ADR-0012)");
    }
}

#[test]
fn budget_and_usage_dictionaries_are_strict() {
    let b = budget();
    assert_eq!(
        budget_from_dict(budget_to_wire(Some(&b)).unwrap()).unwrap(),
        Some(b.clone())
    );
    assert_eq!(budget_from_dict(Dict::new()).unwrap(), None);
    let mut missing = budget_to_wire(Some(&b)).unwrap();
    missing.remove("steps");
    assert!(budget_from_dict(missing).is_err());
    let mut extra = budget_to_wire(Some(&b)).unwrap();
    extra.insert(
        "bonus".into(),
        atenia_proto::dbus::owned_value(1_u32).unwrap(),
    );
    assert!(budget_from_dict(extra).is_err());
    let mut wrong = budget_to_wire(Some(&b)).unwrap();
    wrong.insert(
        "steps".into(),
        atenia_proto::dbus::owned_value(1_u64).unwrap(),
    );
    assert!(budget_from_dict(wrong).is_err());

    let mut usd = Dict::new();
    usd.insert("currency".into(), atenia_proto::dbus::string_value("USD"));
    assert!(
        usage_from_dict(usd, Some(&b)).is_err(),
        "usage in another currency"
    );
    let mut partial = Dict::new();
    partial.insert(
        "wall_us".into(),
        atenia_proto::dbus::owned_value(1_500_000_u64).unwrap(),
    );
    assert_eq!(
        usage_from_dict(partial, Some(&b)).unwrap().wall_seconds,
        2,
        "rounded up"
    );
}

#[test]
fn tool_replies_round_trip_and_bad_ones_are_refused() {
    for reply in [
        ToolReply::Ok(json!({"content": []})),
        ToolReply::ToolError(json!(null)),
        ToolReply::Denied(Code::OutOfScope),
        ToolReply::NeedsDecision(decision_id()),
    ] {
        let (o, r, d) = reply.to_wire();
        assert_eq!(ToolReply::from_wire(&o, &r, &d).unwrap(), reply);
    }
    assert!(ToolReply::from_wire("maybe", "null", "").is_err());
    assert!(ToolReply::from_wire("ok", "{", "").is_err());
    assert!(ToolReply::from_wire("denied", r#"{"reason":"out_of_scope"}"#, "").is_err());
    assert!(ToolReply::from_wire("denied", r#""no_such_code""#, "").is_err());
    assert!(ToolReply::from_wire("needs_decision", "null", "").is_err());
}

#[test]
fn finish_outcomes_are_done_or_a_catalog_code() {
    assert_eq!(
        "done".parse::<FinishOutcome>().unwrap(),
        FinishOutcome::Done
    );
    assert_eq!(
        "steps_exhausted".parse::<FinishOutcome>().unwrap(),
        FinishOutcome::Failed(Code::StepsExhausted)
    );
    assert!("failed".parse::<FinishOutcome>().is_err());
    assert_eq!(FinishOutcome::Failed(Code::ProviderError).exit_status(), 33);
    assert_eq!(FinishOutcome::Done.exit_status(), 0);
}
