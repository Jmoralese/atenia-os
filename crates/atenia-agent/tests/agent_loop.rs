//! The agent loop against a stand-in for taskd over real peer-to-peer
//! D-Bus, with model calls through routerd's router and its mock provider
//! (T014 acceptance: success, tool error, budget exhaustion, malformed
//! model output; threat model C30, ADV-BUD-01 for the agent's part).
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::time::Duration;

use atenia_agent::agent::Limits;
use atenia_agent::protocol::{FinishOutcome, ToolReply};
use atenia_proto::capability::{Currency, Money, Usage};
use atenia_proto::catalog::Code;
use atenia_proto::decision::DecisionState;
use atenia_proto::model::{ContentBlock, Role};
use atenia_proto::trace::{TraceKind, TraceSource};
use common::{
    FakeTaskd, ModelStep, budget, decision_id, mcp_text, mock_call, mock_text, model_name, raw,
    run_agent, run_agent_with, surface_text, task_info,
};
use serde_json::{Value, json};

/// The tool results of the last user message of a request.
fn results(request: &atenia_proto::model::ModelRequest) -> Vec<(String, String, bool)> {
    let last = request.messages.last().unwrap();
    assert_eq!(last.role, Role::User);
    last.content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::ToolResult {
                call_id,
                content,
                is_error,
            } => Some((call_id.clone(), content.clone(), *is_error)),
            _ => None,
        })
        .collect()
}

/// The text blocks of the last message of a request.
fn last_texts(request: &atenia_proto::model::ModelRequest) -> Vec<String> {
    request
        .messages
        .last()
        .unwrap()
        .content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::Text { text } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_task_completes_with_a_tool_call_and_a_final_answer() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call(
        "c1",
        "read",
        &json!({"path": "/home/p/notes.txt"}),
        7,
    )))
    .model(ModelStep::Mock(mock_text("The notes say hello.")))
    .tool_reply(ToolReply::Ok(mcp_text("hello")));

    let ending = run_agent(&fake).await;

    assert_eq!(ending.outcome, FinishOutcome::Done);
    assert!(ending.finished);
    assert_eq!(ending.outcome.exit_status(), 0);
    let (outcome, surface) = fake.finished().unwrap();
    assert_eq!(outcome, FinishOutcome::Done);
    assert_eq!(surface_text(&surface), "The notes say hello.");

    // The call reached taskd once, as the model wrote it, for the granted
    // tool and action behind the model's name.
    let calls = fake.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].tool.as_str(), calls[0].action.as_str()),
        ("atenia.test", "read")
    );
    assert_eq!(calls[0].arguments, r#"{"path":"/home/p/notes.txt"}"#);

    // The first request: instructions with the grant summary, the request,
    // the tools under their model names.
    let requests = fake.requests();
    assert_eq!(requests.len(), 2);
    let first = &requests[0];
    assert_eq!(first.messages.len(), 2);
    assert_eq!(first.messages[0].role, Role::System);
    let ContentBlock::Text { text: system } = &first.messages[0].content[0] else {
        panic!("system text")
    };
    assert!(system.contains("10 tool calls"), "{system}");
    assert!(system.contains(&model_name("read")), "{system}");
    assert_eq!(
        first
            .tools
            .iter()
            .map(|t| t.name.clone())
            .collect::<Vec<_>>(),
        [model_name("read"), model_name("delete")]
    );
    // The second carries the call and its result back.
    let second = &requests[1];
    assert_eq!(second.messages.len(), 4);
    assert_eq!(second.messages[2].role, Role::Assistant);
    assert!(matches!(
        &second.messages[2].content[0],
        ContentBlock::ToolCall { id, name, .. } if id == "c1" && *name == model_name("read")
    ));
    assert_eq!(
        results(second),
        [("c1".to_owned(), "hello".to_owned(), false)]
    );
    // The mock model behind the router saw the same conversation.
    assert_eq!(fake.model_saw().len(), 2);

    // Every step is in the trace: taskd's records of each call and the
    // agent's note for each model call and each tool call.
    let trace = fake.trace();
    let kinds: Vec<(TraceSource, TraceKind)> =
        trace.iter().map(|r| (r.source, r.payload.kind())).collect();
    for k in [
        (TraceSource::Taskd, TraceKind::ModelCall),
        (TraceSource::Taskd, TraceKind::Routing),
        (TraceSource::Taskd, TraceKind::ToolCall),
        (TraceSource::Taskd, TraceKind::ToolResult),
    ] {
        assert!(kinds.contains(&k), "{k:?} in {kinds:?}");
    }
    assert_eq!(
        fake.notes(),
        [
            "model call 1: 1 tool call(s), 0 rejected",
            "tool call atenia.test.read: ok",
            "model call 2: final answer",
        ]
    );
}

#[tokio::test]
async fn a_tool_error_goes_back_to_the_model_which_can_recover() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call("c1", "read", &json!({"path": "/missing"}), 5)))
        .model(ModelStep::Mock(mock_call("c2", "read", &json!({"path": "/etc"}), 5)))
        .model(ModelStep::Mock(mock_call("c3", "delete", &json!({"path": "/x"}), 5)))
        .model(ModelStep::Mock(mock_text("Could not read the notes.")))
        .tool_reply(ToolReply::ToolError(json!({
            "content": [{"type": "text", "text": "no such file"}], "isError": true
        })))
        // taskd refused to forward the call (path_unresolvable).
        .tool_reply(ToolReply::ToolError(Value::Null))
        .tool_reply(ToolReply::Denied(Code::OutOfScope));

    let ending = run_agent(&fake).await;

    assert_eq!(ending.outcome, FinishOutcome::Done);
    let r = fake.requests();
    assert_eq!(
        results(&r[1]),
        [("c1".to_owned(), "no such file".to_owned(), true)]
    );
    assert_eq!(
        results(&r[2]),
        [(
            "c2".to_owned(),
            "The call was refused before it reached the tool.".to_owned(),
            true
        )]
    );
    assert_eq!(
        results(&r[3]),
        [(
            "c3".to_owned(),
            "The call was refused: out_of_scope.".to_owned(),
            true
        )]
    );
    assert_eq!(fake.calls().len(), 3);
    assert!(
        fake.notes()
            .contains(&"tool call atenia.test.read: tool_error".to_owned())
    );
    assert!(
        fake.notes()
            .contains(&"tool call atenia.test.delete: denied".to_owned())
    );
}

#[tokio::test]
async fn taskd_refusing_one_call_is_a_refusal_the_model_sees() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call("c1", "read", &json!({}), 5)))
        .model(ModelStep::Mock(mock_text("Done anyway.")))
        .tool_error(Code::InvalidArgument);
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Done);
    assert_eq!(
        results(&fake.requests()[1]),
        [(
            "c1".to_owned(),
            "The call was refused: invalid_argument.".to_owned(),
            true
        )]
    );
}

#[tokio::test]
async fn the_step_budget_stops_the_loop_before_the_next_call() {
    let mut info = task_info();
    info.budget.as_mut().unwrap().steps = 2;
    let fake = FakeTaskd::new(info);
    for i in 0..3 {
        fake.model(ModelStep::Mock(mock_call(
            &format!("c{i}"),
            "read",
            &json!({}),
            5,
        )));
    }

    let ending = run_agent(&fake).await;

    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::StepsExhausted));
    assert_eq!(ending.outcome.exit_status(), 36);
    assert!(ending.finished);
    assert_eq!(fake.calls().len(), 2, "no call after the budget is used up");
    // A model call needs no step (ADR-0005 rule 4): after the second call
    // the model may still answer, and the tool call it asks for instead is
    // the one that is not made.
    assert_eq!(
        fake.requests().len(),
        3,
        "one model call after the last step, and no tool call after it"
    );
    let (outcome, surface) = fake.finished().unwrap();
    assert_eq!(outcome, FinishOutcome::Failed(Code::StepsExhausted));
    assert_eq!(surface_text(&surface), "The task stopped: steps_exhausted.");
    assert_eq!(fake.notes().last().unwrap(), "budget: steps_exhausted");
}

#[tokio::test]
async fn one_answer_cannot_overspend_the_step_budget() {
    let mut info = task_info();
    info.budget.as_mut().unwrap().steps = 1;
    let fake = FakeTaskd::new(info);
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "tool_call", "id": "a", "name": model_name("read"), "arguments": {}}),
        json!({"type": "tool_call", "id": "b", "name": model_name("read"), "arguments": {}}),
        json!({"type": "done", "stop_reason": "tool_use"}),
    ])));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::StepsExhausted));
    assert_eq!(fake.calls().len(), 1);
}

#[tokio::test]
async fn the_token_budget_stops_the_loop() {
    let mut info = task_info();
    info.budget.as_mut().unwrap().output_tokens = 100;
    let fake = FakeTaskd::new(info);
    fake.model(ModelStep::Mock(mock_call("c1", "read", &json!({}), 100)));

    let ending = run_agent(&fake).await;

    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::TokensExhausted));
    assert_eq!(ending.outcome.exit_status(), 37);
    assert_eq!(fake.requests().len(), 1);
    // The output limit asked for never exceeds what the budget has left.
    assert_eq!(fake.requests()[0].limits.max_output_tokens, 100);
    // The budget is checked before each tool call too: the call of the
    // answer that used the last tokens is not made.
    assert_eq!(fake.calls().len(), 0);
}

#[tokio::test]
async fn the_money_budget_stops_the_loop() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "tool_call", "id": "c1", "name": model_name("read"), "arguments": {}}),
        json!({"type": "usage", "usage": {"input_tokens": 10, "output_tokens": 10,
            "estimated_cost": {"micros": 1_000_000, "currency": "EUR"}}}),
        json!({"type": "done", "stop_reason": "tool_use"}),
    ])));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::MoneyExhausted));
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn a_cost_in_another_currency_fails_closed() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "tool_call", "id": "c1", "name": model_name("read"), "arguments": {}}),
        json!({"type": "usage", "usage": {"input_tokens": 1, "output_tokens": 1,
            "estimated_cost": {"micros": 1, "currency": "USD"}}}),
        json!({"type": "done", "stop_reason": "tool_use"}),
    ])));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::MoneyExhausted));
}

#[tokio::test]
async fn wall_time_used_in_earlier_periods_counts() {
    let mut info = task_info();
    info.usage = Usage {
        wall_seconds: 60,
        ..Usage::default()
    };
    let fake = FakeTaskd::new(info);
    let ending = run_agent(&fake).await;
    assert_eq!(
        ending.outcome,
        FinishOutcome::Failed(Code::WallTimeExceeded)
    );
    assert_eq!(fake.requests().len(), 0, "no model call without time left");
}

#[tokio::test]
async fn a_model_call_longer_than_the_time_left_ends_the_task() {
    let mut info = task_info();
    info.budget.as_mut().unwrap().wall_seconds = 1;
    let fake = FakeTaskd::new(info).with_model_delay(Duration::from_secs(3));
    fake.model(ModelStep::Mock(mock_text("too late")));
    let started = std::time::Instant::now();
    let ending = run_agent(&fake).await;
    assert_eq!(
        ending.outcome,
        FinishOutcome::Failed(Code::WallTimeExceeded)
    );
    assert_eq!(ending.outcome.exit_status(), 35);
    assert_eq!(fake.requests().len(), 1, "the call was made");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(900),
        "it used its second: {took:?}"
    );
    assert!(
        took < Duration::from_secs(3),
        "it did not wait for the call: {took:?}"
    );
}

#[tokio::test]
async fn capd_refusing_for_budget_ends_the_task() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call("c1", "read", &json!({}), 5)))
        .tool_reply(ToolReply::Denied(Code::BudgetExhausted));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::StepsExhausted));
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn the_router_refusing_for_budget_ends_the_task() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Fail(Code::BudgetExhausted));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::BudgetExhausted));

    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "error", "code": "budget_exhausted", "message": "m"}),
    ])));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::BudgetExhausted));
    assert_eq!(fake.requests().len(), 1);
}

#[tokio::test]
async fn an_unknown_tool_or_bad_arguments_never_reach_taskd() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "delta", "text": "Let me try."}),
        json!({"type": "tool_call", "id": "x1", "name": "shell__exec", "arguments": {"cmd": "rm -rf ~"}}),
        json!({"type": "tool_call", "id": "x2", "name": model_name("read"), "arguments": ["not", "an", "object"]}),
        json!({"type": "tool_call", "id": "", "name": model_name("read"), "arguments": {}}),
        json!({"type": "done", "stop_reason": "tool_use"}),
    ])))
    .model(ModelStep::Raw(raw(&[
        json!({"type": "tool_call", "id": "ok", "name": model_name("read"), "arguments": {"path": "/a"}}),
        json!({"type": "tool_call", "id": "ok", "name": model_name("read"), "arguments": {"path": "/b"}}),
        json!({"type": "tool_call", "id": "y", "name": "atenia.test__read", "arguments": {}}),
        json!({"type": "done", "stop_reason": "tool_use"}),
    ])))
    .model(ModelStep::Mock(mock_text("Read /a.")));

    let ending = run_agent(&fake).await;

    assert_eq!(ending.outcome, FinishOutcome::Done);
    // Only the one valid call of the second answer reached taskd.
    let calls = fake.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].arguments, r#"{"path":"/a"}"#);
    let r = fake.requests();
    // After the first answer: its text kept, and the model told why.
    assert_eq!(r[1].messages[2].role, Role::Assistant);
    let told = last_texts(&r[1]).join("");
    assert!(
        told.contains("call 1: no tool of that name is offered"),
        "{told}"
    );
    assert!(
        told.contains("call 2 (atenia_test__read): the arguments are not a JSON object"),
        "{told}"
    );
    assert!(
        told.contains("call 3: its ID is invalid or repeated"),
        "{told}"
    );
    assert!(
        !told.contains("rm -rf"),
        "the model's arguments are not echoed"
    );
    // After the second: the result of the valid call, then the reasons.
    let third = &r[2];
    assert_eq!(results(third), [("ok".to_owned(), "ok".to_owned(), false)]);
    let told = last_texts(third).join("");
    assert!(
        told.contains("call 2: its ID is invalid or repeated"),
        "{told}"
    );
    assert!(
        told.contains("call 3: no tool of that name is offered"),
        "{told}"
    );
    assert_eq!(fake.notes()[0], "model call 1: 0 tool call(s), 3 rejected");
}

#[tokio::test]
async fn broken_streams_are_unusable_answers() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw("this is not an event\n".to_owned()))
        .model(ModelStep::Raw(raw(&[
            json!({"type": "delta", "text": "no end"}),
        ])))
        .model(ModelStep::Mock(mock_text("Recovered.")));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Done);
    let notes = fake.notes();
    assert!(
        notes[0].starts_with("model call 1: broken stream (line 1 of the stream is not valid"),
        "{notes:?}"
    );
    assert!(
        notes[1].contains("the stream ended without a last event"),
        "{notes:?}"
    );
}

#[tokio::test]
async fn repeated_unusable_answers_fail_the_task() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "tool_call", "id": "a", "name": "nope", "arguments": {}}),
        json!({"type": "done", "stop_reason": "tool_use"}),
    ])))
    .model(ModelStep::Raw(raw(&[
        json!({"type": "done", "stop_reason": "end_turn"}),
    ])))
    .model(ModelStep::Raw(raw(&[
        json!({"type": "delta", "text": "partial"}),
        json!({"type": "done", "stop_reason": "max_tokens"}),
    ])));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::ProviderError));
    assert_eq!(ending.outcome.exit_status(), 33);
    assert_eq!(fake.calls().len(), 0);
    assert_eq!(fake.requests().len(), 3);
    let r = fake.requests();
    assert!(last_texts(&r[2])[0].starts_with("Your answer was empty."));
}

#[tokio::test]
async fn too_many_calls_in_one_answer_are_unusable() {
    let fake = FakeTaskd::new(task_info());
    let mut lines: Vec<_> = (0..17)
        .map(|i| json!({"type": "tool_call", "id": format!("c{i}"), "name": model_name("read"), "arguments": {}}))
        .collect();
    lines.push(json!({"type": "done", "stop_reason": "tool_use"}));
    fake.model(ModelStep::Raw(raw(&lines)))
        .model(ModelStep::Mock(mock_text("Fine.")));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Done);
    assert_eq!(fake.calls().len(), 0, "none of the 17 calls was made");
}

#[tokio::test]
async fn a_provider_error_is_retried_then_fails() {
    let fake = FakeTaskd::new(task_info());
    for _ in 0..3 {
        fake.model(ModelStep::Raw(raw(&[
            json!({"type": "error", "code": "provider_error", "message": "m"}),
        ])));
    }
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::ProviderError));
    assert_eq!(fake.requests().len(), 3);
}

#[tokio::test]
async fn a_refusal_by_the_model_fails_the_task() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Raw(raw(&[
        json!({"type": "done", "stop_reason": "refusal"}),
    ])));
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::ProviderError));
}

#[tokio::test]
async fn an_approved_decision_repeats_the_call_once() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call(
        "c1",
        "delete",
        &json!({"path": "/x"}),
        5,
    )))
    .model(ModelStep::Mock(mock_text("Deleted.")))
    .tool_reply(ToolReply::NeedsDecision(decision_id()))
    .tool_reply(ToolReply::Ok(mcp_text("deleted")))
    .decision(DecisionState::Approved);
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Done);
    let calls = fake.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0], calls[1], "the same call, byte for byte");
    assert_eq!(fake.waited()[0].0, decision_id());
    assert_eq!(fake.waited()[0].1, Limits::default().max_decision_wait);
    assert_eq!(
        results(&fake.requests()[1]),
        [("c1".to_owned(), "deleted".to_owned(), false)]
    );
}

#[tokio::test]
async fn a_denied_decision_is_a_refusal_and_an_expired_one_ends_the_task() {
    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call(
        "c1",
        "delete",
        &json!({"path": "/x"}),
        5,
    )))
    .model(ModelStep::Mock(mock_text("Not deleted.")))
    .tool_reply(ToolReply::NeedsDecision(decision_id()))
    .decision(DecisionState::Denied);
    assert_eq!(run_agent(&fake).await.outcome, FinishOutcome::Done);
    assert_eq!(fake.calls().len(), 1, "a denied call is not repeated");
    assert_eq!(
        results(&fake.requests()[1]),
        [(
            "c1".to_owned(),
            "The person denied this call.".to_owned(),
            true
        )]
    );

    let fake = FakeTaskd::new(task_info());
    fake.model(ModelStep::Mock(mock_call("c1", "delete", &json!({}), 5)))
        .tool_reply(ToolReply::NeedsDecision(decision_id()))
        .decision(DecisionState::Expired);
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::DecisionExpired));
}

#[tokio::test]
async fn waiting_for_a_decision_is_not_active_time() {
    let mut info = task_info();
    info.budget.as_mut().unwrap().wall_seconds = 2;
    let fake = FakeTaskd::new(info);
    fake.model(ModelStep::Mock(mock_call("c1", "delete", &json!({}), 5)))
        .model(ModelStep::Mock(mock_text("Done.")))
        .tool_reply(ToolReply::NeedsDecision(decision_id()))
        .tool_reply(ToolReply::Ok(mcp_text("ok")))
        .decision(DecisionState::Approved);
    // The double answers WaitDecision at once, so this checks the limits
    // passed: the wait is bounded by max_decision_wait, not by the 2 s left.
    let limits = Limits {
        max_decision_wait: Duration::from_secs(600),
        ..Limits::default()
    };
    assert_eq!(
        run_agent_with(&fake, limits).await.outcome,
        FinishOutcome::Done
    );
    assert_eq!(fake.waited()[0].1, Duration::from_secs(600));
}

#[tokio::test]
async fn a_protocol_mismatch_ends_the_agent_without_finish() {
    let fake = FakeTaskd::new(task_info()).with_protocol(2);
    let ending = run_agent(&fake).await;
    assert_eq!(
        ending.outcome,
        FinishOutcome::Failed(Code::ProtocolMismatch)
    );
    assert_eq!(ending.outcome.exit_status(), 42);
    assert!(!ending.finished);
    assert!(fake.finished().is_none());
    assert_eq!(fake.requests().len(), 0);
}

#[tokio::test]
async fn a_task_without_a_budget_does_not_run() {
    let mut info = task_info();
    info.budget = None;
    let fake = FakeTaskd::new(info);
    let ending = run_agent(&fake).await;
    assert_eq!(ending.outcome, FinishOutcome::Failed(Code::Internal));
    assert_eq!(fake.requests().len(), 0);
}

#[tokio::test]
async fn a_resumed_agent_repeats_the_pending_calls_of_the_stored_context() {
    let mut info = task_info();
    info.resume_seq = 7;
    let stored = vec![
        atenia_agent::context::system_message(
            &budget(),
            &atenia_agent::tools::Toolbox::new(&info.tools),
        ),
        atenia_agent::context::request_message(&info.request, None),
        atenia_agent::context::message(
            Role::Assistant,
            vec![ContentBlock::ToolCall {
                id: "c9".into(),
                name: model_name("delete"),
                arguments: json!({"path": "/x"}),
            }],
        ),
    ];
    let fake = FakeTaskd::new(info).with_context(stored);
    fake.model(ModelStep::Mock(mock_text("Deleted after approval.")))
        .tool_reply(ToolReply::Ok(mcp_text("deleted")));

    let ending = run_agent(&fake).await;

    assert_eq!(ending.outcome, FinishOutcome::Done);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].action.as_str(), calls[0].arguments.as_str()),
        ("delete", r#"{"path":"/x"}"#)
    );
    let r = fake.requests();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].messages.len(), 4);
    assert_eq!(
        results(&r[0]),
        [("c9".to_owned(), "deleted".to_owned(), false)]
    );
}

/// A stored context in the layout of `GetContext`: the request, then an
/// answer with `calls`, then (when `results` is not empty) one user
/// message with the stored results.
fn stored_answer(
    calls: &[(&str, &str, Value)],
    results: &[(&str, &str)],
) -> Vec<atenia_proto::model::Message> {
    let info = task_info();
    let mut stored = vec![
        atenia_agent::context::system_message(
            &budget(),
            &atenia_agent::tools::Toolbox::new(&info.tools),
        ),
        atenia_agent::context::request_message(&info.request, None),
        atenia_agent::context::message(
            Role::Assistant,
            calls
                .iter()
                .map(|(id, name, arguments)| ContentBlock::ToolCall {
                    id: (*id).into(),
                    name: (*name).into(),
                    arguments: arguments.clone(),
                })
                .collect(),
        ),
    ];
    if !results.is_empty() {
        stored.push(atenia_agent::context::message(
            Role::User,
            results
                .iter()
                .map(|(id, content)| ContentBlock::ToolResult {
                    call_id: (*id).into(),
                    content: (*content).into(),
                    is_error: false,
                })
                .collect(),
        ));
    }
    stored
}

fn resumed_with(stored: Vec<atenia_proto::model::Message>) -> FakeTaskd {
    let mut info = task_info();
    info.resume_seq = 7;
    FakeTaskd::new(info).with_context(stored)
}

/// Every result block of `request`, wherever it is.
fn every_result(request: &atenia_proto::model::ModelRequest) -> Vec<String> {
    request
        .messages
        .iter()
        .flat_map(|m| m.content.iter())
        .filter_map(|b| match b {
            ContentBlock::ToolResult { call_id, .. } => Some(call_id.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_resumed_agent_makes_only_the_calls_without_a_stored_result() {
    // ADR-0004: c1 ran and taskd stored its result; c2 waited for a decision,
    // taskd stopped the unit, and the person approved. Only c2 runs again,
    // so a call with a side effect never runs twice, and the next request
    // carries exactly one result for each call.
    let stored = stored_answer(
        &[
            ("c1", &model_name("read"), json!({"path": "/a"})),
            ("c2", &model_name("delete"), json!({"path": "/x"})),
        ],
        &[("c1", "contents of a")],
    );
    let fake = resumed_with(stored);
    fake.model(ModelStep::Mock(mock_text("Deleted after approval.")))
        .tool_reply(ToolReply::Ok(mcp_text("deleted")));

    let ending = run_agent(&fake).await;

    assert_eq!(ending.outcome, FinishOutcome::Done);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1, "c1 is not repeated");
    assert_eq!(
        (
            calls[0].call_id.as_str(),
            calls[0].action.as_str(),
            calls[0].arguments.as_str()
        ),
        ("c2", "delete", r#"{"path":"/x"}"#)
    );
    let r = fake.requests();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].messages.len(), 4, "the results share one message");
    assert_eq!(
        results(&r[0]),
        [
            ("c1".to_owned(), "contents of a".to_owned(), false),
            ("c2".to_owned(), "deleted".to_owned(), false),
        ]
    );
    assert_eq!(every_result(&r[0]), ["c1", "c2"]);
}

#[tokio::test]
async fn a_resumed_agent_with_every_result_stored_repeats_nothing() {
    let stored = stored_answer(
        &[
            ("c1", &model_name("read"), json!({"path": "/a"})),
            ("c2", &model_name("delete"), json!({"path": "/x"})),
        ],
        &[("c1", "contents of a"), ("c2", "deleted")],
    );
    let fake = resumed_with(stored);
    fake.model(ModelStep::Mock(mock_text("Done.")));
    assert_eq!(run_agent(&fake).await.outcome, FinishOutcome::Done);
    assert_eq!(fake.calls().len(), 0);
    assert_eq!(every_result(&fake.requests()[0]), ["c1", "c2"]);
}

#[tokio::test]
async fn a_resumed_agent_whose_latest_answer_is_in_the_request_repeats_nothing() {
    // The latest model call waited for an escalation decision, so taskd
    // stored only its request: the last answer there already has its
    // results, sent with the agent's explanation of a skipped call.
    let mut stored = stored_answer(
        &[("c1", &model_name("read"), json!({"path": "/a"}))],
        &[("c1", "contents of a")],
    );
    stored.last_mut().unwrap().content.push(ContentBlock::Text {
        text: "These tool calls were not made: call 2: ...".into(),
    });
    let fake = resumed_with(stored);
    fake.model(ModelStep::Mock(mock_text("Done.")));
    assert_eq!(run_agent(&fake).await.outcome, FinishOutcome::Done);
    assert_eq!(fake.calls().len(), 0);
    let r = &fake.requests()[0];
    assert_eq!(r.messages.len(), 4);
    assert_eq!(every_result(r), ["c1"]);
}

#[tokio::test]
async fn a_resumed_answer_is_checked_like_a_fresh_one() {
    // taskd stores the answer as the model gave it; a call the agent
    // rejects is not made, is dropped from the answer and is explained.
    let stored = stored_answer(
        &[
            ("c1", &model_name("read"), json!({"path": "/a"})),
            ("c2", "shell__exec", json!({"cmd": "rm"})),
        ],
        &[],
    );
    let fake = resumed_with(stored);
    fake.model(ModelStep::Mock(mock_text("Done.")))
        .tool_reply(ToolReply::Ok(mcp_text("contents of a")));
    assert_eq!(run_agent(&fake).await.outcome, FinishOutcome::Done);
    let calls = fake.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].call_id, "c1");
    let r = &fake.requests()[0];
    let answer = &r.messages[2];
    assert_eq!(answer.role, Role::Assistant);
    assert_eq!(
        answer.content,
        [ContentBlock::ToolCall {
            id: "c1".into(),
            name: model_name("read"),
            arguments: json!({"path": "/a"}),
        }]
    );
    assert_eq!(every_result(r), ["c1"]);
    let last = r.messages.last().unwrap();
    assert!(
        last.content.iter().any(|b| matches!(
            b,
            ContentBlock::Text { text } if text.contains("call 2: no tool of that name is offered")
        )),
        "{last:?}"
    );
}

#[tokio::test]
async fn a_stored_context_of_another_layout_is_not_continued() {
    // A stored result for a call the answer does not have, or two results
    // for one call: the agent cannot tell which calls ran, so none is made.
    for results in [
        vec![("c7", "?")],
        vec![("c1", "contents of a"), ("c1", "contents of a")],
    ] {
        let stored = stored_answer(
            &[
                ("c1", &model_name("read"), json!({"path": "/a"})),
                ("c2", &model_name("delete"), json!({"path": "/x"})),
            ],
            &results,
        );
        let fake = resumed_with(stored);
        let ending = run_agent(&fake).await;
        assert_eq!(ending.outcome, FinishOutcome::Failed(Code::Internal));
        assert!(ending.finished);
        assert_eq!(fake.calls().len(), 0);
        assert_eq!(fake.requests().len(), 0);
    }
}

#[tokio::test]
async fn labels_from_the_agent_are_the_fail_closed_default() {
    // The agent claims nothing about where text came from (ADR-0012, TD-3);
    // the double relabels like taskd, so check what the agent sent through
    // the server's parsed request before relabelling: every message is
    // (untrusted, private) by construction of context::message.
    let m = atenia_agent::context::request_message("x", None);
    assert_eq!(m.label, atenia_proto::label::Label::UNTRUSTED_PRIVATE);
    let s =
        atenia_agent::context::system_message(&budget(), &atenia_agent::tools::Toolbox::default());
    assert_eq!(s.label, atenia_proto::label::Label::UNTRUSTED_PRIVATE);
}

#[tokio::test]
async fn the_budget_summary_names_the_currency() {
    let mut b = budget();
    b.money = Money {
        micros: 5,
        currency: Currency::parse("USD").unwrap(),
    };
    let s = atenia_agent::context::system_message(&b, &atenia_agent::tools::Toolbox::default());
    let ContentBlock::Text { text } = &s.content[0] else {
        panic!()
    };
    assert!(text.contains("5 micro-units of USD"), "{text}");
    assert!(text.contains("No tools are granted"), "{text}");
}
