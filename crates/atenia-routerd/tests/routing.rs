//! The router end to end, beyond the table (T015 acceptance "local-only
//! never calls remote; sensitive data never leaves under prefer-local";
//! threat model C30, C51, C52): the cases the table alone cannot show,
//! where the inputs come from the request, the person, capd and the local
//! runtime, and where the call changes course while it runs.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(clippy::too_many_lines, reason = "a scenario reads best in one piece")]

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use atenia_proto::capability::{NeedsDecisionReason, RemotePolicy, Verdict};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::capabilities::ChargeAmounts;

use atenia_proto::id::GrantId;
use atenia_proto::label::{Confidentiality, Label};
use atenia_proto::model::{ContentBlock, Message, ModelEvent, Role, StopReason};
use atenia_proto::routing::{
    EscalationReason, LocalStatus, PrivacyMode, ProviderId, RoutingOutcome,
};
use atenia_proto::task::TaskClass;
use atenia_routerd::capd::Capd;
use atenia_routerd::config::{RemoteConfig, RouterConfig};
use atenia_routerd::keys::{KeyStore, MemoryKeyStore};
use atenia_routerd::local::{LocalRuntime, MockLocal};
use atenia_routerd::provider::mock::{MockProvider, MockReply};
use atenia_routerd::provider::{EventStream, Provider, ProviderError};
use atenia_routerd::router::{MAX_RECORDS, Router};
use common::{
    ANTHROPIC_PROVIDER, CapdCall, FakeCapd, FakeTransport, KEY, bad_local, decision_id, deltas,
    fixture, good_local, read_events, request, router_in, routing, run, task_id, test_router,
    vendor_provider,
};
use futures_util::future::BoxFuture;

fn last(events: &[ModelEvent]) -> &ModelEvent {
    events.last().unwrap()
}

fn error_code(events: &[ModelEvent]) -> Option<Code> {
    match events.last() {
        Some(ModelEvent::Error { code, .. }) => Some(*code),
        _ => None,
    }
}

fn checks(capd: &FakeCapd) -> Vec<bool> {
    capd.calls()
        .iter()
        .filter_map(|c| match c {
            CapdCall::Check { remote, .. } => Some(*remote),
            CapdCall::Charge(_) => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Where the inputs come from.

#[tokio::test]
async fn a_task_cannot_loosen_the_persons_local_only() {
    let t = test_router(PrivacyMode::LocalOnly, RemotePolicy::Allow, true).await;
    for loose in [PrivacyMode::PreferLocal, PrivacyMode::PreferRemote] {
        // No local model: refused, never sent remote.
        t.local.set_status(LocalStatus::Absent);
        let mut r = request(TaskClass::Plan, Label::USER_PUBLIC, "hi");
        r.privacy_mode = Some(loose);
        assert_eq!(
            run(&t.router, r).await.unwrap_err().code(),
            Some(Code::PolicyDenied)
        );
        // A local model: local, under the person's mode.
        t.local.set_status(LocalStatus::Ready);
        t.local.mock().push(good_local());
        let mut r = request(TaskClass::Plan, Label::USER_PUBLIC, "hi");
        r.privacy_mode = Some(loose);
        let events = run(&t.router, r).await.unwrap();
        let ModelEvent::Routing { decision } = &events[0] else {
            panic!("{events:?}")
        };
        assert_eq!(decision.outcome, RoutingOutcome::Local);
        assert_eq!(decision.mode, PrivacyMode::LocalOnly);
    }
    assert!(t.transport.sent().is_empty());
}

#[tokio::test]
async fn a_task_cannot_loosen_prefer_local_either() {
    // The person: prefer-local. The task asks for prefer-remote, which
    // would send private content of a remote-preferred class remote.
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local.set_status(LocalStatus::Absent);
    let mut r = request(TaskClass::Plan, Label::USER_PRIVATE, "secret");
    r.privacy_mode = Some(PrivacyMode::PreferRemote);
    let events = run(&t.router, r).await.unwrap();
    assert_eq!(routing(&events), [RoutingOutcome::NeedsDecision]);
    assert!(t.transport.sent().is_empty());
}

#[tokio::test]
async fn one_private_message_makes_the_whole_request_private() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local.set_status(LocalStatus::Absent);

    // Public content alone goes remote (the control case).
    t.transport.reply(200, fixture("anthropic/text.sse"));
    let events = run(
        &t.router,
        request(TaskClass::Draft, Label::USER_PUBLIC, "public"),
    )
    .await
    .unwrap();
    assert_eq!(routing(&events), [RoutingOutcome::Remote]);
    assert_eq!(t.transport.sent().len(), 1);

    // A public instruction, then a private tool result deep in the
    // conversation; and a private system message.
    let mut with_result = request(TaskClass::Draft, Label::USER_PUBLIC, "public");
    with_result.messages.push(Message {
        role: Role::Assistant,
        content: vec![ContentBlock::ToolCall {
            id: "call_0".into(),
            name: "read_file".into(),
            arguments: serde_json::json!({}),
        }],
        label: Label::USER_PUBLIC,
    });
    with_result.messages.push(Message {
        role: Role::User,
        content: vec![ContentBlock::ToolResult {
            call_id: "call_0".into(),
            content: "private-file-content".into(),
            is_error: false,
        }],
        label: Label::UNTRUSTED_PRIVATE,
    });
    let mut with_system = request(TaskClass::Draft, Label::USER_PUBLIC, "public");
    with_system.messages.insert(
        0,
        Message {
            role: Role::System,
            content: vec![ContentBlock::Text {
                text: "private-context".into(),
            }],
            label: Label::USER_PRIVATE,
        },
    );
    for r in [with_result, with_system] {
        let events = run(&t.router, r).await.unwrap();
        assert_eq!(routing(&events), [RoutingOutcome::NeedsDecision]);
        let ModelEvent::Routing { decision } = &events[0] else {
            panic!()
        };
        assert_eq!(decision.inputs.confidentiality, Confidentiality::Private);
    }
    assert_eq!(t.transport.sent().len(), 1, "only the public call left");
}

#[tokio::test]
async fn private_content_escalates_after_the_self_check_only_with_a_decision() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    // With the person's decision, two failed local answers escalate.
    t.local.mock().push(bad_local());
    t.local.mock().push(bad_local());
    t.transport.reply(200, fixture("anthropic/text.sse"));
    let mut r = request(TaskClass::Draft, Label::USER_PRIVATE, "approved-secret");
    r.escalation_decision = Some(decision_id());
    let events = run(&t.router, r).await.unwrap();
    assert_eq!(
        routing(&events),
        [RoutingOutcome::Local, RoutingOutcome::Remote]
    );
    let ModelEvent::Routing { decision } = &events[1] else {
        panic!()
    };
    assert_eq!(decision.escalation, Some(EscalationReason::SelfCheckFailed));
    assert_eq!(decision.escalation_decision, Some(decision_id()));
    assert_eq!(decision.rule, "prefer_local.escalate");
    let sent = t.transport.sent();
    assert_eq!(sent.len(), 1);
    assert!(String::from_utf8_lossy(&sent[0].body).contains("approved-secret"));
    // The first routing event, while local, names no decision.
    let ModelEvent::Routing { decision } = &events[0] else {
        panic!()
    };
    assert_eq!(decision.escalation_decision, None);
}

#[tokio::test]
async fn a_decision_does_not_open_local_only() {
    let t = test_router(PrivacyMode::LocalOnly, RemotePolicy::Allow, true).await;
    for label in [Label::USER_PRIVATE, Label::USER_PUBLIC] {
        let mut r = request(TaskClass::Draft, label, "secret");
        r.escalation_decision = Some(decision_id());
        t.local.mock().push(bad_local());
        t.local.mock().push(bad_local());
        let events = run(&t.router, r.clone()).await.unwrap();
        assert_eq!(
            routing(&events),
            [RoutingOutcome::Local, RoutingOutcome::Refused]
        );
        t.local.set_status(LocalStatus::Absent);
        assert_eq!(
            run(&t.router, r).await.unwrap_err().code(),
            Some(Code::PolicyDenied)
        );
        t.local.set_status(LocalStatus::Ready);
    }
    assert!(t.transport.sent().is_empty());
}

#[tokio::test]
async fn a_grant_that_denies_remote_holds_even_with_a_decision() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Deny, true).await;
    t.local.set_status(LocalStatus::Absent);
    for label in [Label::USER_PRIVATE, Label::USER_PUBLIC] {
        let mut r = request(TaskClass::Draft, label, "secret");
        r.escalation_decision = Some(decision_id());
        assert_eq!(
            run(&t.router, r).await.unwrap_err().code(),
            Some(Code::Unavailable)
        );
    }
    let t2 = test_router(PrivacyMode::PreferRemote, RemotePolicy::Deny, true).await;
    t2.local.set_status(LocalStatus::Absent);
    assert_eq!(
        run(
            &t2.router,
            request(TaskClass::Plan, Label::USER_PUBLIC, "hi")
        )
        .await
        .unwrap_err()
        .code(),
        Some(Code::Unavailable)
    );
    assert!(t.transport.sent().is_empty());
    assert!(t2.transport.sent().is_empty());
}

#[tokio::test]
async fn invalid_requests_are_refused_before_anything_runs() {
    let t = test_router(PrivacyMode::PreferRemote, RemotePolicy::Allow, true).await;
    let mut empty = request(TaskClass::Plan, Label::USER_PUBLIC, "hi");
    empty.messages.clear();
    let mut no_tokens = request(TaskClass::Plan, Label::USER_PUBLIC, "hi");
    no_tokens.limits.max_output_tokens = 0;
    let mut schema = request(TaskClass::Extract, Label::USER_PUBLIC, "hi");
    schema.response_schema = Some(serde_json::json!({"type": "object", "pattern": "^a"}));
    for r in [empty, no_tokens, schema] {
        assert_eq!(
            run(&t.router, r).await.unwrap_err().code(),
            Some(Code::InvalidArgument)
        );
    }
    assert_eq!(t.capd.calls(), []);
    assert_eq!(t.local.mock().calls(), []);
    assert!(t.transport.sent().is_empty());
}

// ---------------------------------------------------------------------------
// The local attempt.

#[tokio::test]
async fn failed_local_answers_never_reach_the_stream() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {"label": {"enum": ["a", "b"]}},
        "required": ["label"]
    });
    // Under local-only: two answers that fail the schema; neither is
    // relayed.
    let t = test_router(PrivacyMode::LocalOnly, RemotePolicy::Allow, true).await;
    t.local
        .mock()
        .push(MockReply::text("unchecked-local-1", 5, 2));
    t.local
        .mock()
        .push(MockReply::text("{\"label\": \"c\"}", 5, 2));
    let mut r = request(TaskClass::Extract, Label::USER_PRIVATE, "x");
    r.response_schema = Some(schema.clone());
    let events = run(&t.router, r).await.unwrap();
    assert_eq!(deltas(&events), "");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ModelEvent::ToolCall { .. }))
    );
    assert_eq!(error_code(&events), Some(Code::ProviderError));
    // A tool the request did not offer fails too, and is not relayed.
    t.local.mock().push(MockReply {
        events: vec![
            atenia_routerd::provider::ProviderEvent::ToolCall {
                id: "c1".into(),
                name: "rm_rf".into(),
                arguments: serde_json::json!({}),
            },
            atenia_routerd::provider::ProviderEvent::Stop {
                reason: StopReason::ToolUse,
            },
        ],
        fail_status: None,
    });
    t.local.mock().push(bad_local());
    let events = run(
        &t.router,
        request(TaskClass::ToolUse, Label::USER_PUBLIC, "x"),
    )
    .await
    .unwrap();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ModelEvent::ToolCall { .. })),
        "{events:?}"
    );
    // A good answer to the schema is relayed.
    t.local
        .mock()
        .push(MockReply::text("{\"label\": \"a\"}", 5, 2));
    let mut r = request(TaskClass::Extract, Label::USER_PRIVATE, "x");
    r.response_schema = Some(schema);
    let events = run(&t.router, r).await.unwrap();
    assert_eq!(deltas(&events), "{\"label\": \"a\"}");

    // Under prefer-local with public content: only the remote answer.
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local
        .mock()
        .push(MockReply::text("unchecked-local-1", 5, 0));
    t.local.mock().push(MockReply {
        events: vec![atenia_routerd::provider::ProviderEvent::Stop {
            reason: StopReason::Refusal,
        }],
        fail_status: None,
    });
    t.transport.reply(200, fixture("anthropic/text.sse"));
    let mut r = request(TaskClass::Extract, Label::USER_PUBLIC, "x");
    r.response_schema = Some(serde_json::json!({"type": "object"}));
    let events = run(&t.router, r).await.unwrap();
    assert_eq!(
        routing(&events),
        [RoutingOutcome::Local, RoutingOutcome::Remote]
    );
    assert_eq!(deltas(&events), "Hello, world.");
}

#[tokio::test]
async fn local_runtime_errors_count_as_failed_attempts() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local.mock().push(MockReply::failing(500));
    t.local.mock().push(MockReply::failing(503));
    t.transport.reply(200, fixture("anthropic/text.sse"));
    let events = run(
        &t.router,
        request(TaskClass::Draft, Label::USER_PUBLIC, "hi"),
    )
    .await
    .unwrap();
    assert_eq!(
        routing(&events),
        [RoutingOutcome::Local, RoutingOutcome::Remote]
    );
    assert_eq!(checks(&t.capd), [false, false, true]);
    // The local attempts reported no usage, so only the remote call is
    // charged.
    assert_eq!(t.capd.charges().len(), 1);
    assert!(matches!(
        last(&events),
        ModelEvent::Done {
            stop_reason: StopReason::EndTurn
        }
    ));

    // The same with private content stops for a decision, and nothing
    // leaves.
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local.mock().push(MockReply::failing(500));
    t.local.mock().push(MockReply::failing(500));
    let events = run(
        &t.router,
        request(TaskClass::Draft, Label::USER_PRIVATE, "secret"),
    )
    .await
    .unwrap();
    assert_eq!(
        routing(&events),
        [RoutingOutcome::Local, RoutingOutcome::NeedsDecision]
    );
    assert!(t.transport.sent().is_empty());
}

// ---------------------------------------------------------------------------
// capd (C30, C51).

/// capd with a verdict per side (local, remote) and failures on demand.
#[derive(Debug, Clone)]
struct ScriptedCapd {
    remote: RemotePolicy,
    local_verdict: Verdict,
    remote_verdict: Verdict,
    fail_get: bool,
    fail_check: bool,
    calls: Arc<Mutex<Vec<CapdCall>>>,
}

impl ScriptedCapd {
    fn allowing() -> Self {
        Self {
            remote: RemotePolicy::Allow,
            local_verdict: Verdict::Allow { exact_match: false },
            remote_verdict: Verdict::Allow { exact_match: false },
            fail_get: false,
            fail_check: false,
            calls: Arc::default(),
        }
    }

    fn calls(&self) -> Vec<CapdCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl Capd for ScriptedCapd {
    fn grant_remote(&self, _grant: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>> {
        let result = if self.fail_get {
            Err(Error::Unavailable("capd is not running".into()))
        } else {
            Ok(self.remote)
        };
        Box::pin(async move { result })
    }

    fn check_model(
        &self,
        _grant: &GrantId,
        provider: &str,
        model: &str,
        remote: bool,
        _label: Label,
    ) -> BoxFuture<'static, Result<Verdict, Error>> {
        self.calls.lock().unwrap().push(CapdCall::Check {
            provider: provider.into(),
            model: model.into(),
            remote,
        });
        let result = if self.fail_check {
            Err(Error::Unavailable("capd is not running".into()))
        } else if remote {
            Ok(self.remote_verdict.clone())
        } else {
            Ok(self.local_verdict.clone())
        };
        Box::pin(async move { result })
    }

    fn charge(
        &self,
        _grant: &GrantId,
        amounts: ChargeAmounts,
    ) -> BoxFuture<'static, Result<(), Error>> {
        self.calls.lock().unwrap().push(CapdCall::Charge(amounts));
        Box::pin(async { Ok(()) })
    }
}

struct Rig {
    router: Router,
    local: MockLocal,
    transport: FakeTransport,
    _dir: tempfile::TempDir,
}

async fn rig(mode: PrivacyMode, capd: &ScriptedCapd) -> Rig {
    rig_with(
        RouterConfig {
            privacy_mode: mode,
            ..RouterConfig::default()
        },
        ANTHROPIC_PROVIDER,
        capd,
    )
    .await
}

async fn rig_with(config: RouterConfig, provider: &str, capd: &ScriptedCapd) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    vendor_provider(dir.path(), "anthropic-test", provider);
    let keys = MemoryKeyStore::default();
    keys.store(
        &ProviderId::parse("anthropic-test").unwrap(),
        KEY.to_owned().into(),
    )
    .await
    .unwrap();
    let local = MockLocal::new(MockProvider::default());
    let transport = FakeTransport::new(11);
    let router = router_in(
        dir.path(),
        config,
        Arc::new(keys),
        Arc::new(local.clone()),
        Arc::new(capd.clone()),
        Arc::new(transport.clone()),
    );
    Rig {
        router,
        local,
        transport,
        _dir: dir,
    }
}

#[tokio::test]
async fn capd_failures_fail_closed() {
    // capd cannot be asked for the grant's scope.
    let capd = ScriptedCapd {
        fail_get: true,
        ..ScriptedCapd::allowing()
    };
    let r = rig(PrivacyMode::PreferRemote, &capd).await;
    let err = run(
        &r.router,
        request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Some(Code::Unavailable));
    assert!(r.transport.sent().is_empty());
    assert_eq!(r.local.mock().calls(), []);

    // capd cannot check: nothing runs, local or remote.
    for mode in [PrivacyMode::PreferRemote, PrivacyMode::PreferLocal] {
        let capd = ScriptedCapd {
            fail_check: true,
            ..ScriptedCapd::allowing()
        };
        let r = rig(mode, &capd).await;
        r.local.mock().push(good_local());
        let err = run(
            &r.router,
            request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Some(Code::Unavailable), "{mode}");
        assert!(r.transport.sent().is_empty());
        assert_eq!(r.local.mock().calls(), []);
    }

    // capd asks for a decision about the model call: refused.
    let capd = ScriptedCapd {
        remote_verdict: Verdict::NeedsDecision {
            reasons: vec![NeedsDecisionReason::ALL[0]],
        },
        ..ScriptedCapd::allowing()
    };
    let r = rig(PrivacyMode::PreferRemote, &capd).await;
    let err = run(
        &r.router,
        request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), Some(Code::PolicyDenied));
    assert!(r.transport.sent().is_empty());
}

#[tokio::test]
async fn capd_denying_the_escalation_stops_it() {
    for (reason, code) in [
        (Code::BudgetExhausted, Code::BudgetExhausted),
        (Code::Expired, Code::Expired),
        (Code::Revoked, Code::Revoked),
        (Code::AccessDenied, Code::AccessDenied),
        (Code::PolicyDenied, Code::PolicyDenied),
    ] {
        let capd = ScriptedCapd {
            remote_verdict: Verdict::Deny { reason },
            ..ScriptedCapd::allowing()
        };
        let r = rig(PrivacyMode::PreferLocal, &capd).await;
        r.local.mock().push(bad_local());
        r.local.mock().push(bad_local());
        let events = run(
            &r.router,
            request(TaskClass::Draft, Label::USER_PUBLIC, "hi"),
        )
        .await
        .unwrap();
        assert_eq!(
            routing(&events),
            [RoutingOutcome::Local, RoutingOutcome::Refused],
            "{reason}"
        );
        let ModelEvent::Routing { decision } = &events[1] else {
            panic!()
        };
        assert_eq!(decision.rule, "capd.refused");
        assert_eq!(error_code(&events), Some(code));
        let stored = r.router.routing_decision(&decision.call_id).unwrap();
        assert_eq!(stored.outcome, RoutingOutcome::Refused);
        assert!(r.transport.sent().is_empty(), "{reason}");
    }
}

#[tokio::test]
async fn capd_denying_the_retry_stops_it() {
    // capd allows the first local attempt and then denies (the budget ran
    // out): the retry does not run.
    #[derive(Debug, Clone, Default)]
    struct OnceCapd(Arc<Mutex<usize>>);
    impl Capd for OnceCapd {
        fn grant_remote(&self, _: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>> {
            Box::pin(async { Ok(RemotePolicy::Deny) })
        }
        fn check_model(
            &self,
            _: &GrantId,
            _: &str,
            _: &str,
            _: bool,
            _: Label,
        ) -> BoxFuture<'static, Result<Verdict, Error>> {
            let mut n = self.0.lock().unwrap();
            *n += 1;
            let verdict = if *n == 1 {
                Verdict::Allow { exact_match: false }
            } else {
                Verdict::Deny {
                    reason: Code::BudgetExhausted,
                }
            };
            Box::pin(async move { Ok(verdict) })
        }
        fn charge(&self, _: &GrantId, _: ChargeAmounts) -> BoxFuture<'static, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let local = MockLocal::new(MockProvider::default());
    local.mock().push(bad_local());
    local.mock().push(good_local());
    let router = router_in(
        dir.path(),
        RouterConfig::default(),
        Arc::new(MemoryKeyStore::default()),
        Arc::new(local.clone()),
        Arc::new(OnceCapd::default()),
        Arc::new(FakeTransport::new(1)),
    );
    let events = run(&router, request(TaskClass::Draft, Label::USER_PUBLIC, "hi"))
        .await
        .unwrap();
    assert_eq!(local.mock().calls().len(), 1, "the retry was not checked");
    assert_eq!(error_code(&events), Some(Code::BudgetExhausted));
}

const TWO_MODELS: &str = r#"schema = "atenia.provider/1"
adapter = "anthropic"
base_url = "https://api.anthropic.example"
models = ["first", "second"]

[prices]
date = "2026-11-28"
currency = "USD"
models = [
  { model = "first", input_micros_per_mtok = 1000000, output_micros_per_mtok = 1000000 },
  { model = "second", input_micros_per_mtok = 3000000, output_micros_per_mtok = 15000000 },
]
"#;

#[tokio::test]
async fn capd_checks_and_charges_the_model_that_runs() {
    for (wanted, used, money) in [
        // 25 * 3 + 15 * 15 = 300 micro-USD.
        (Some("second"), "second", 300),
        // A model the provider does not offer: its first, 25 + 15 = 40.
        (Some("unlisted"), "first", 40),
        (None, "first", 40),
    ] {
        let capd = ScriptedCapd::allowing();
        let r = rig_with(
            RouterConfig {
                privacy_mode: PrivacyMode::PreferRemote,
                remote: RemoteConfig {
                    provider: None,
                    model: wanted.map(str::to_owned),
                },
                ..RouterConfig::default()
            },
            TWO_MODELS,
            &capd,
        )
        .await;
        r.transport.reply(200, fixture("anthropic/text.sse"));
        let events = run(
            &r.router,
            request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
        )
        .await
        .unwrap();
        assert_eq!(routing(&events), [RoutingOutcome::Remote]);
        assert_eq!(r.transport.sent()[0].json()["model"], used);
        assert_eq!(
            capd.calls(),
            [
                CapdCall::Check {
                    provider: "anthropic-test".into(),
                    model: used.into(),
                    remote: true,
                },
                CapdCall::Charge(ChargeAmounts {
                    input_tokens: 25,
                    output_tokens: 15,
                    money_micros: money,
                }),
            ],
            "{wanted:?}"
        );
        let ModelEvent::Routing { decision } = &events[0] else {
            panic!()
        };
        let stored = r.router.routing_decision(&decision.call_id).unwrap();
        assert_eq!(stored.model.as_deref(), Some(used));
        assert_eq!(stored.usage.unwrap().estimated_cost.unwrap().micros, money);
    }
}

#[tokio::test]
async fn local_calls_are_checked_as_local_and_charged_tokens_only() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local.mock().push(good_local());
    run(
        &t.router,
        request(TaskClass::Classify, Label::USER_PRIVATE, "hi"),
    )
    .await
    .unwrap();
    assert_eq!(
        t.capd.calls(),
        [
            CapdCall::Check {
                provider: "local".into(),
                model: "mock-local".into(),
                remote: false,
            },
            CapdCall::Charge(ChargeAmounts {
                input_tokens: 10,
                output_tokens: 3,
                money_micros: 0,
            }),
        ]
    );
}

// ---------------------------------------------------------------------------
// A call that changes course while it runs.

#[tokio::test]
async fn local_only_set_after_routing_stops_a_remote_call() {
    // complete() decided remote; the person switches to local-only before
    // the call's task runs (this is a current-thread runtime, so it runs
    // only once the test awaits). The egress gate stops it.
    let t = test_router(PrivacyMode::PreferRemote, RemotePolicy::Allow, true).await;
    t.transport.reply(200, fixture("anthropic/text.sse"));
    let (writer, reader) = tokio::io::duplex(1 << 16);
    t.router
        .complete(
            task_id(),
            request(TaskClass::Plan, Label::USER_PRIVATE, "secret"),
            Box::new(writer),
            None,
        )
        .await
        .unwrap();
    t.router.set_privacy_mode(PrivacyMode::LocalOnly).unwrap();
    let events = read_events(reader).await;
    assert_eq!(error_code(&events), Some(Code::ProviderError), "{events:?}");
    assert!(t.transport.sent().is_empty());
    assert_eq!(deltas(&events), "");
}

/// A local model that switches the person to local-only during its first
/// answer, which fails the self-check.
#[derive(Debug, Clone)]
struct SwitchingLocal {
    router: Arc<OnceLock<Router>>,
    mock: MockProvider,
}

impl Provider for SwitchingLocal {
    fn call(
        &self,
        model: &str,
        request: &atenia_proto::model::ModelRequest,
        key: Option<&atenia_common::credentials::Secret>,
    ) -> BoxFuture<'static, Result<EventStream, ProviderError>> {
        if let Some(router) = self.router.get() {
            router.set_privacy_mode(PrivacyMode::LocalOnly).unwrap();
        }
        self.mock.call(model, request, key)
    }
}

impl LocalRuntime for SwitchingLocal {
    fn status(&self) -> BoxFuture<'static, LocalStatus> {
        Box::pin(async { LocalStatus::Ready })
    }
    fn provider(&self) -> Arc<dyn Provider> {
        Arc::new(self.clone())
    }
    #[allow(clippy::unnecessary_literal_bound, reason = "the trait's signature")]
    fn model(&self) -> &str {
        "switching"
    }
}

#[tokio::test]
async fn local_only_set_during_the_local_attempt_stops_the_escalation() {
    let dir = tempfile::tempdir().unwrap();
    vendor_provider(dir.path(), "anthropic-test", ANTHROPIC_PROVIDER);
    let keys = MemoryKeyStore::default();
    keys.store(
        &ProviderId::parse("anthropic-test").unwrap(),
        KEY.to_owned().into(),
    )
    .await
    .unwrap();
    let local = SwitchingLocal {
        router: Arc::default(),
        mock: MockProvider::new([bad_local(), bad_local()]),
    };
    let transport = FakeTransport::new(5);
    transport.reply(200, fixture("anthropic/text.sse"));
    let router = router_in(
        dir.path(),
        RouterConfig::default(),
        Arc::new(keys),
        Arc::new(local.clone()),
        Arc::new(FakeCapd::new(RemotePolicy::Allow)),
        Arc::new(transport.clone()),
    );
    local.router.set(router.clone()).unwrap();
    let events = run(&router, request(TaskClass::Draft, Label::USER_PUBLIC, "hi"))
        .await
        .unwrap();
    assert_eq!(router.privacy_mode(), PrivacyMode::LocalOnly);
    assert!(transport.sent().is_empty(), "{events:?}");
    assert!(matches!(last(&events), ModelEvent::Error { .. }));
}

/// A local model that never answers.
#[derive(Debug)]
struct HangingLocal;

impl Provider for HangingLocal {
    fn call(
        &self,
        _model: &str,
        _request: &atenia_proto::model::ModelRequest,
        _key: Option<&atenia_common::credentials::Secret>,
    ) -> BoxFuture<'static, Result<EventStream, ProviderError>> {
        Box::pin(std::future::pending())
    }
}

impl LocalRuntime for HangingLocal {
    fn status(&self) -> BoxFuture<'static, LocalStatus> {
        Box::pin(async { LocalStatus::Ready })
    }
    fn provider(&self) -> Arc<dyn Provider> {
        Arc::new(Self)
    }
    #[allow(clippy::unnecessary_literal_bound, reason = "the trait's signature")]
    fn model(&self) -> &str {
        "hanging"
    }
}

#[tokio::test]
async fn a_deadline_or_cancel_during_the_local_attempt_never_escalates() {
    let dir = tempfile::tempdir().unwrap();
    vendor_provider(dir.path(), "anthropic-test", ANTHROPIC_PROVIDER);
    let keys = MemoryKeyStore::default();
    keys.store(
        &ProviderId::parse("anthropic-test").unwrap(),
        KEY.to_owned().into(),
    )
    .await
    .unwrap();
    let transport = FakeTransport::new(5);
    let router = router_in(
        dir.path(),
        RouterConfig::default(),
        Arc::new(keys),
        Arc::new(HangingLocal),
        Arc::new(FakeCapd::new(RemotePolicy::Allow)),
        Arc::new(transport.clone()),
    );
    let (writer, reader) = tokio::io::duplex(1 << 16);
    router
        .complete(
            task_id(),
            request(TaskClass::Draft, Label::USER_PUBLIC, "hi"),
            Box::new(writer),
            Some(Duration::from_millis(50)),
        )
        .await
        .unwrap();
    let events = read_events(reader).await;
    assert_eq!(error_code(&events), Some(Code::WallTimeExceeded));
    assert_eq!(routing(&events), [RoutingOutcome::Local]);

    let (writer, reader) = tokio::io::duplex(1 << 16);
    let call = router
        .complete(
            task_id(),
            request(TaskClass::Draft, Label::USER_PUBLIC, "hi"),
            Box::new(writer),
            None,
        )
        .await
        .unwrap();
    tokio::task::yield_now().await;
    router.cancel(&call).unwrap();
    let events = read_events(reader).await;
    assert_eq!(error_code(&events), Some(Code::Cancelled));
    assert!(transport.sent().is_empty());
}

#[tokio::test]
async fn a_caller_that_hangs_up_ends_its_call() {
    let t = test_router(PrivacyMode::PreferRemote, RemotePolicy::Allow, true).await;
    t.transport.reply(200, fixture("anthropic/text.sse"));
    let (writer, reader) = tokio::io::duplex(1 << 16);
    drop(reader);
    let call = t
        .router
        .complete(
            task_id(),
            request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
            Box::new(writer),
            None,
        )
        .await
        .unwrap();
    // Let the call's task run to its end.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        t.router.cancel(&call).unwrap_err().code(),
        Some(Code::NotFound),
        "the call is no longer running"
    );
    assert!(t.router.routing_decision(&call).is_ok());
}

// ---------------------------------------------------------------------------
// Records (C52).

#[tokio::test]
async fn records_are_bounded() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local.set_status(LocalStatus::Absent);
    let mut first = None;
    let mut latest = None;
    for _ in 0..=MAX_RECORDS {
        let (writer, reader) = tokio::io::duplex(1 << 12);
        let call = t
            .router
            .complete(
                task_id(),
                request(TaskClass::Draft, Label::USER_PRIVATE, "x"),
                Box::new(writer),
                None,
            )
            .await
            .unwrap();
        read_events(reader).await;
        first.get_or_insert(call.clone());
        latest = Some(call);
    }
    assert_eq!(
        t.router
            .routing_decision(&first.unwrap())
            .unwrap_err()
            .code(),
        Some(Code::NotFound)
    );
    assert!(t.router.routing_decision(&latest.unwrap()).is_ok());
    assert!(t.transport.sent().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_keep_their_own_decisions_and_charges() {
    const N: usize = 64;
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    for _ in 0..N {
        t.local.mock().push(good_local());
    }
    let calls = (0..N).map(|i| {
        let router = t.router.clone();
        async move {
            run(
                &router,
                request(TaskClass::Classify, Label::USER_PRIVATE, &format!("q{i}")),
            )
            .await
            .unwrap()
        }
    });
    let results = futures_util::future::join_all(calls).await;
    let mut ids = HashSet::new();
    for events in &results {
        assert_eq!(routing(events), [RoutingOutcome::Local]);
        assert_eq!(deltas(events), "local answer");
        let ModelEvent::Routing { decision } = &events[0] else {
            panic!()
        };
        assert!(ids.insert(decision.call_id.clone()));
        let stored = t.router.routing_decision(&decision.call_id).unwrap();
        assert_eq!(stored.usage.unwrap().input_tokens, 10);
    }
    assert_eq!(t.local.mock().calls().len(), N);
    assert_eq!(checks(&t.capd).len(), N);
    assert_eq!(t.capd.charges().len(), N);
    assert!(t.transport.sent().is_empty());
}
