//! The routing policy: the table checked over every combination of its
//! inputs, and the router checked end to end with counting fakes. The
//! acceptance properties of T015 are `local_only_never_calls_remote` and
//! `private_content_never_leaves_under_prefer_local`.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use atenia_proto::capability::{RemotePolicy, Verdict};
use atenia_proto::catalog::Code;
use atenia_proto::label::{Confidentiality, Label};
use atenia_proto::model::{ModelEvent, StopReason};
use atenia_proto::routing::{EscalationReason, LocalStatus, PrivacyMode, RoutingOutcome};
use atenia_proto::task::TaskClass;
use atenia_routerd::policy::{PolicyInputs, RULES, Route, Stage, decide};
use common::{
    CapdCall, bad_local, decision_id, fixture, good_local, request, run, task_id, test_router,
};
use futures_util::future::BoxFuture;

const MODES: [PrivacyMode; 3] = [
    PrivacyMode::LocalOnly,
    PrivacyMode::PreferLocal,
    PrivacyMode::PreferRemote,
];
const STATUSES: [LocalStatus; 4] = [
    LocalStatus::Ready,
    LocalStatus::Loading,
    LocalStatus::Unavailable,
    LocalStatus::Absent,
];

fn every_input() -> Vec<PolicyInputs> {
    let mut all = Vec::new();
    for mode in MODES {
        for confidentiality in [Confidentiality::Public, Confidentiality::Private] {
            for remote in [RemotePolicy::Deny, RemotePolicy::Allow] {
                for local_status in STATUSES {
                    for remote_available in [false, true] {
                        for remote_preferred in [false, true] {
                            for escalation_approved in [false, true] {
                                for stage in [Stage::Initial, Stage::LocalFailed] {
                                    all.push(PolicyInputs {
                                        mode,
                                        confidentiality,
                                        remote,
                                        local_status,
                                        remote_available,
                                        remote_preferred,
                                        escalation_approved,
                                        stage,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    all
}

#[test]
fn the_table_keeps_its_invariants_for_every_input() {
    let all = every_input();
    assert_eq!(all.len(), 768);
    let mut used = HashSet::new();
    for i in &all {
        let (rule, route) = decide(i);
        used.insert(rule.id);
        let remote = matches!(route, Route::Remote { .. });
        let why = format!("{i:?} -> {} {route:?}", rule.id);
        // C51: local-only never goes remote.
        assert!(!(i.mode == PrivacyMode::LocalOnly && remote), "{why}");
        // C51: private content under prefer-local goes remote only with an
        // approved escalation decision.
        assert!(
            !(i.mode == PrivacyMode::PreferLocal
                && i.confidentiality == Confidentiality::Private
                && !i.escalation_approved
                && remote),
            "{why}"
        );
        // The grant's scope.model.remote, and having a provider at all.
        assert!(!(i.remote == RemotePolicy::Deny && remote), "{why}");
        assert!(i.remote_available || !remote, "{why}");
        // Local only when it is ready and has not failed already.
        if route == Route::Local {
            assert_eq!(i.local_status, LocalStatus::Ready, "{why}");
            assert_eq!(i.stage, Stage::Initial, "{why}");
        }
        // Local first under the two local modes.
        if i.mode != PrivacyMode::PreferRemote
            && i.local_status == LocalStatus::Ready
            && i.stage == Stage::Initial
        {
            assert_eq!(route, Route::Local, "{why}");
        }
        // Escalations say why.
        if let Route::Remote {
            escalation: Some(reason),
        }
        | Route::NeedsDecision { escalation: reason } = route
        {
            let expected = match i.stage {
                Stage::LocalFailed => EscalationReason::SelfCheckFailed,
                Stage::Initial => EscalationReason::LocalUnavailable,
            };
            assert_eq!(reason, expected, "{why}");
        }
        // A decision is needed only where the person can grant one.
        if matches!(route, Route::NeedsDecision { .. }) {
            assert_eq!(i.mode, PrivacyMode::PreferLocal, "{why}");
            assert_eq!(i.confidentiality, Confidentiality::Private, "{why}");
            assert!(
                i.remote == RemotePolicy::Allow && i.remote_available,
                "{why}"
            );
        }
        assert!(!matches!(route, Route::Refused(Code::Internal)), "{why}");
    }
    // Every rule is reachable and IDs are unique.
    let ids: HashSet<_> = RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), RULES.len());
    assert_eq!(used, ids);
}

#[test]
fn prefer_remote_sends_remote_preferred_classes_remote_first() {
    let i = PolicyInputs {
        mode: PrivacyMode::PreferRemote,
        confidentiality: Confidentiality::Private,
        remote: RemotePolicy::Allow,
        local_status: LocalStatus::Ready,
        remote_available: true,
        remote_preferred: true,
        escalation_approved: false,
        stage: Stage::Initial,
    };
    assert_eq!(decide(&i).1, Route::Remote { escalation: None });
    let other = PolicyInputs {
        remote_preferred: false,
        ..i
    };
    assert_eq!(decide(&other).1, Route::Local);
}

fn routing(events: &[ModelEvent]) -> Vec<RoutingOutcome> {
    events
        .iter()
        .filter_map(|e| match e {
            ModelEvent::Routing { decision } => Some(decision.outcome),
            _ => None,
        })
        .collect()
}

fn last(events: &[ModelEvent]) -> &ModelEvent {
    events.last().unwrap()
}

#[tokio::test]
async fn local_only_never_calls_remote() {
    // Every way a call can go under local-only, with a remote provider, a
    // key and a grant that allows remote: the transport is never used.
    let t = test_router(PrivacyMode::LocalOnly, RemotePolicy::Allow, true).await;
    for class in [TaskClass::Plan, TaskClass::Draft, TaskClass::Classify] {
        for label in [Label::USER_PUBLIC, Label::USER_PRIVATE] {
            // A good local answer.
            t.local.mock().push(good_local());
            let events = run(&t.router, request(class, label, "hi")).await.unwrap();
            assert_eq!(routing(&events), [RoutingOutcome::Local]);
            assert!(matches!(
                last(&events),
                ModelEvent::Done {
                    stop_reason: StopReason::EndTurn
                }
            ));
            // Two bad local answers: no escalation, an error.
            t.local.mock().push(bad_local());
            t.local.mock().push(bad_local());
            let events = run(&t.router, request(class, label, "hi")).await.unwrap();
            assert_eq!(
                routing(&events),
                [RoutingOutcome::Local, RoutingOutcome::Refused]
            );
            assert!(matches!(
                last(&events),
                ModelEvent::Error {
                    code: Code::ProviderError,
                    ..
                }
            ));
        }
    }
    // No local model: refused before anything runs.
    for status in [
        LocalStatus::Absent,
        LocalStatus::Loading,
        LocalStatus::Unavailable,
    ] {
        t.local.set_status(status);
        let err = run(
            &t.router,
            request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Some(Code::PolicyDenied));
    }
    // TestProvider does not contact the provider either.
    let id = atenia_proto::routing::ProviderId::parse("anthropic-test").unwrap();
    assert_eq!(
        t.router.test_provider(&id).await.unwrap_err().code(),
        Some(Code::PolicyDenied)
    );
    assert!(t.transport.sent().is_empty());
    assert!(
        t.capd
            .calls()
            .iter()
            .all(|c| !matches!(c, CapdCall::Check { remote: true, .. }))
    );

    // A task that asks for local-only is held to it under prefer-remote.
    let t = test_router(PrivacyMode::PreferRemote, RemotePolicy::Allow, true).await;
    t.local.set_status(LocalStatus::Absent);
    let mut r = request(TaskClass::Plan, Label::USER_PUBLIC, "hi");
    r.privacy_mode = Some(PrivacyMode::LocalOnly);
    assert_eq!(
        run(&t.router, r).await.unwrap_err().code(),
        Some(Code::PolicyDenied)
    );
    assert!(t.transport.sent().is_empty());
}

#[tokio::test]
async fn private_content_never_leaves_under_prefer_local() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    // The local answer fails twice: the call stops at needs_decision.
    t.local.mock().push(bad_local());
    t.local.mock().push(bad_local());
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
    assert!(matches!(
        last(&events),
        ModelEvent::Done {
            stop_reason: StopReason::NeedsDecision
        }
    ));
    // No local model: needs_decision at once.
    t.local.set_status(LocalStatus::Absent);
    for class in [TaskClass::Plan, TaskClass::Draft, TaskClass::Extract] {
        let events = run(
            &t.router,
            request(class, Label::UNTRUSTED_PRIVATE, "secret"),
        )
        .await
        .unwrap();
        assert_eq!(routing(&events), [RoutingOutcome::NeedsDecision]);
    }
    assert!(t.transport.sent().is_empty(), "nothing left the machine");

    // With the person's escalation decision it goes, and the decision is
    // recorded.
    t.transport.reply(200, fixture("anthropic/text.sse"));
    let mut r = request(TaskClass::Draft, Label::USER_PRIVATE, "secret");
    r.escalation_decision = Some(decision_id());
    let events = run(&t.router, r).await.unwrap();
    let ModelEvent::Routing { decision } = &events[0] else {
        panic!("{events:?}")
    };
    assert_eq!(decision.outcome, RoutingOutcome::Remote);
    assert_eq!(
        decision.escalation,
        Some(EscalationReason::LocalUnavailable)
    );
    assert_eq!(decision.escalation_decision, Some(decision_id()));
    assert_eq!(decision.rule, "prefer_local.escalate");
    assert_eq!(t.transport.sent().len(), 1);
}

#[tokio::test]
async fn public_content_escalates_after_the_self_check_fails_twice() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    t.local.mock().push(bad_local());
    t.local.mock().push(bad_local());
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
    assert_eq!(t.local.mock().calls().len(), 2, "one retry");
    let ModelEvent::Routing { decision } = &events[1] else {
        panic!()
    };
    assert_eq!(decision.escalation, Some(EscalationReason::SelfCheckFailed));
    // capd was asked before each of the three provider calls; the local
    // attempts and the remote call were charged.
    let checks: Vec<bool> = t
        .capd
        .calls()
        .iter()
        .filter_map(|c| match c {
            CapdCall::Check { remote, .. } => Some(*remote),
            CapdCall::Charge(_) => None,
        })
        .collect();
    assert_eq!(checks, [false, false, true]);
    let charges = t.capd.charges();
    assert_eq!(charges.len(), 3);
    assert_eq!(charges[2].input_tokens, 25);
    assert_eq!(charges[2].output_tokens, 15);
    // 25 * 3 USD/Mtok + 15 * 15 USD/Mtok = 300 micro-USD.
    assert_eq!(charges[2].money_micros, 300);
    let ModelEvent::Usage { usage } = &events[events.len() - 2] else {
        panic!("{events:?}")
    };
    assert_eq!((usage.input_tokens, usage.output_tokens), (45, 15));
    assert_eq!(usage.estimated_cost.as_ref().unwrap().micros, 300);
    // The stored decision is the last routing event, with the usage.
    let stored = t.router.routing_decision(&decision.call_id).unwrap();
    assert_eq!(stored.outcome, RoutingOutcome::Remote);
    assert_eq!(stored.usage.as_ref(), Some(usage));
}

#[tokio::test]
async fn the_grant_and_capd_bound_every_route() {
    // scope.model.remote = deny keeps prefer-remote local.
    let t = test_router(PrivacyMode::PreferRemote, RemotePolicy::Deny, true).await;
    t.local.mock().push(good_local());
    let events = run(
        &t.router,
        request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
    )
    .await
    .unwrap();
    assert_eq!(routing(&events), [RoutingOutcome::Local]);
    // No grant (planning): local only, unchecked and uncharged.
    t.local.mock().push(good_local());
    let mut r = request(TaskClass::Plan, Label::USER_PUBLIC, "hi");
    r.grant_id = None;
    assert_eq!(
        routing(&run(&t.router, r).await.unwrap()),
        [RoutingOutcome::Local]
    );
    assert!(t.transport.sent().is_empty());

    // capd's deny is the call's error, and nothing runs.
    let mut t = test_router(PrivacyMode::PreferRemote, RemotePolicy::Allow, true).await;
    t.capd.verdict = Verdict::Deny {
        reason: Code::BudgetExhausted,
    };
    let capd = t.capd.clone();
    let router = rebuild(&t, capd);
    let err = run(&router, request(TaskClass::Plan, Label::USER_PUBLIC, "hi"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(Code::BudgetExhausted));
    assert!(t.transport.sent().is_empty());
    assert_eq!(t.local.mock().calls().len(), 0);
}

/// The same router with another capd.
fn rebuild(t: &common::TestRouter, capd: common::FakeCapd) -> atenia_routerd::router::Router {
    use atenia_routerd::config::RouterConfig;
    use atenia_routerd::router::{Router, RouterParts};
    Router::new(RouterParts {
        config: RouterConfig {
            privacy_mode: t.router.privacy_mode(),
            ..RouterConfig::default()
        },
        layers: atenia_common::config::ConfigLayers::with_dirs(
            t.vendor_dir(),
            t.dir.path().join("admin"),
            Some(t.user_dir()),
        ),
        user_config_dir: Some(t.user_dir()),
        mode_file: None,
        keys: Arc::new(t.keys.clone()),
        local: Arc::new(t.local.clone()),
        capd: Arc::new(capd),
        transport: Arc::new(t.transport.clone()),
    })
    .unwrap()
}

/// A transport whose requests never complete.
#[derive(Debug)]
struct Hanging;

impl atenia_routerd::http::Transport for Hanging {
    fn send(
        &self,
        _request: atenia_routerd::http::OutboundRequest,
    ) -> BoxFuture<
        'static,
        Result<atenia_routerd::http::InboundResponse, atenia_routerd::http::TransportError>,
    > {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn deadlines_and_cancel_end_the_stream() {
    use atenia_routerd::config::RouterConfig;
    use atenia_routerd::router::{Router, RouterParts};
    use tokio::io::AsyncReadExt;

    let t = test_router(PrivacyMode::PreferRemote, RemotePolicy::Allow, true).await;
    let router = Router::new(RouterParts {
        config: RouterConfig {
            privacy_mode: PrivacyMode::PreferRemote,
            ..RouterConfig::default()
        },
        layers: atenia_common::config::ConfigLayers::with_dirs(
            t.vendor_dir(),
            t.dir.path().join("admin"),
            None,
        ),
        user_config_dir: None,
        mode_file: None,
        keys: Arc::new(t.keys.clone()),
        local: Arc::new(t.local.clone()),
        capd: Arc::new(t.capd.clone()),
        transport: Arc::new(Hanging),
    })
    .unwrap();
    let read = |mut reader: tokio::io::DuplexStream| async move {
        let mut text = String::new();
        reader.read_to_string(&mut text).await.unwrap();
        text.lines()
            .map(|l| ModelEvent::from_line(l).unwrap())
            .collect::<Vec<_>>()
    };

    let (writer, reader) = tokio::io::duplex(1 << 16);
    router
        .complete(
            task_id(),
            request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
            Box::new(writer),
            Some(Duration::from_millis(50)),
        )
        .await
        .unwrap();
    let events = read(reader).await;
    assert!(matches!(
        last(&events),
        ModelEvent::Error {
            code: Code::WallTimeExceeded,
            ..
        }
    ));

    let (writer, reader) = tokio::io::duplex(1 << 16);
    let call = router
        .complete(
            task_id(),
            request(TaskClass::Plan, Label::USER_PUBLIC, "hi"),
            Box::new(writer),
            None,
        )
        .await
        .unwrap();
    router.cancel(&call).unwrap();
    let events = read(reader).await;
    assert!(matches!(
        last(&events),
        ModelEvent::Error {
            code: Code::Cancelled,
            ..
        }
    ));
    assert_eq!(
        router.cancel(&call).unwrap_err().code(),
        Some(Code::NotFound)
    );
}
