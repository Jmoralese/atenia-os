//! The audit trail (ADR-0005 "Audit", threat model C32, ADV-AUD-01): every
//! operation is one record with the structured fields of ADR-0005, and no
//! record, of any target and at any level, carries the call's arguments.
//!
//! The records are captured with a small `tracing` subscriber of this file,
//! set for the test's own thread only.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "each test reads as one scenario, top to bottom"
)]

mod common;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atenia_capd::audit::TARGET;
use atenia_proto::capability::{CheckEscalationReason, Expiry};
use atenia_proto::dbus::capabilities::{Capabilities1Service, ChargeAmounts};
use atenia_proto::id::DecisionId;
use atenia_proto::time::Timestamp;
use common::{
    Env, IN_TASK, PROJECT, ROUTERD, SHELL, T0, TASKD, UID, caller, request, unlimited_rate,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record as SpanRecord};
use tracing::{Event, Metadata, Subscriber};

/// One captured event: its target and every field, as text.
#[derive(Debug, Clone)]
struct Captured {
    target: String,
    fields: BTreeMap<String, String>,
}

impl Captured {
    fn get(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

#[derive(Default)]
struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

/// Captures every event and span field, of every target and level.
#[derive(Clone, Default)]
struct Capture {
    events: Arc<Mutex<Vec<Captured>>>,
    spans: Arc<Mutex<Vec<String>>>,
    next: Arc<AtomicU64>,
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn register_callsite(&self, _: &'static Metadata<'static>) -> tracing::subscriber::Interest {
        // Sometimes: the other test threads have no subscriber, and the
        // callsite must still be asked on this one.
        tracing::subscriber::Interest::sometimes()
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut f = Fields::default();
        span.record(&mut f);
        self.spans.lock().unwrap().push(format!("{:?}", f.0));
        Id::from_u64(self.next.fetch_add(1, Ordering::SeqCst) + 1)
    }

    fn record(&self, _: &Id, values: &SpanRecord<'_>) {
        let mut f = Fields::default();
        values.record(&mut f);
        self.spans.lock().unwrap().push(format!("{:?}", f.0));
    }

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut f = Fields::default();
        event.record(&mut f);
        self.events.lock().unwrap().push(Captured {
            target: event.metadata().target().to_owned(),
            fields: f.0,
        });
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

impl Capture {
    fn audit(&self) -> Vec<Captured> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.target == TARGET)
            .cloned()
            .collect()
    }

    /// Everything captured, as one text.
    fn everything(&self) -> String {
        let events = self.events.lock().unwrap();
        let spans = self.spans.lock().unwrap();
        format!("{:?}\n{:?}", *events, *spans)
    }
}

/// A string that appears only in the arguments of the calls below.
const MARK: &str = "zq7-private-argument-marker";

fn decision() -> DecisionId {
    DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab60").unwrap()
}

#[tokio::test]
async fn every_operation_is_one_audit_record_without_arguments() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let env = Env::with_config(unlimited_rate());

    let mut short = request();
    short.expiry = Expiry::At(Timestamp::from_micros(T0 + 600_000_000).unwrap());
    let g = env.issue_as(TASKD, short).await.unwrap();
    let file = format!("{PROJECT}/{MARK}");
    let allowed = env.check(&g, "write", &file).await;
    let denied = env.check(&g, "read", &format!("/etc/{MARK}")).await;
    let pending = env
        .check_as(TASKD, &g, "fs", "send", &format!(r#"{{"to":"{MARK}"}}"#))
        .await
        .unwrap();
    env.capd
        .record_approval(
            caller(TASKD),
            g.clone(),
            pending.check_id.clone(),
            decision(),
        )
        .await
        .unwrap();
    env.capd
        .escalate(
            caller(TASKD),
            g.clone(),
            allowed.check_id.clone(),
            CheckEscalationReason::RepositoryInSubtree,
        )
        .await
        .unwrap();
    env.capd
        .charge(
            caller(ROUTERD),
            g.clone(),
            ChargeAmounts {
                input_tokens: 3,
                ..ChargeAmounts::default()
            },
        )
        .await
        .unwrap();
    // Refused calls, whose error messages must not carry the arguments
    // into the journal either.
    let _ = env
        .check_as(
            TASKD,
            &g,
            "fs",
            "read",
            &format!(r#"{{"path":"rel/{MARK}"}}"#),
        )
        .await;
    let _ = env
        .check_as(
            TASKD,
            &g,
            "fs",
            "read",
            &format!(r#"{{"path":"/{MARK}","path":"/x"}}"#),
        )
        .await;
    let _ = env
        .check_as(SHELL, &g, "fs", "read", &format!(r#"{{"path":"{file}"}}"#))
        .await;
    let revoked = env.issue().await;
    env.capd
        .revoke(caller(IN_TASK), revoked.clone(), "task_ended".into())
        .await
        .unwrap();
    env.advance(600);
    assert_eq!(env.capd.expire_due().await.unwrap(), 1);

    let all = capture.everything();
    assert!(!all.contains(MARK), "an argument reached the log:\n{all}");

    let records = capture.audit();
    let ops: Vec<(&str, &str)> = records
        .iter()
        .map(|r| {
            (
                r.get("atenia_operation").unwrap_or("?"),
                r.get("atenia_result").unwrap_or("?"),
            )
        })
        .collect();
    for want in [
        ("issue", "ok"),
        ("check", "allow"),
        ("check", "deny"),
        ("check", "needs_decision"),
        ("record_approval", "ok"),
        ("escalate", "needs_decision"),
        ("charge", "ok"),
        ("revoke", "ok"),
        ("expire", "expired"),
    ] {
        assert!(ops.contains(&want), "{want:?} missing from {ops:?}");
    }

    // The three refused checks are records of their own, with the error's
    // code and no digest: capd refused them before evaluating anything.
    let refused: Vec<&Captured> = records
        .iter()
        .filter(|r| {
            r.get("atenia_operation") == Some("check") && r.get("atenia_result") == Some("refused")
        })
        .collect();
    let reasons: Vec<&str> = refused
        .iter()
        .map(|r| r.get("atenia_reason").unwrap_or("?"))
        .collect();
    assert_eq!(
        reasons,
        ["invalid_argument", "invalid_argument", "access_denied"]
    );
    for r in &refused {
        assert_eq!(r.get("atenia_grant"), Some(g.as_str()), "{r:?}");
        assert_eq!(r.get("atenia_task"), Some(common::task().as_str()), "{r:?}");
        assert_eq!(r.get("atenia_tool"), Some("fs"), "{r:?}");
        assert_eq!(r.get("atenia_action"), Some("read"), "{r:?}");
        assert_eq!(r.get("atenia_args_digest"), None, "{r:?}");
    }

    // The fields of ADR-0005 on each evaluated check's record.
    let checks: Vec<&Captured> = records
        .iter()
        .filter(|r| {
            r.get("atenia_operation") == Some("check") && r.get("atenia_result") != Some("refused")
        })
        .collect();
    assert_eq!(checks.len(), 3, "{checks:?}");
    for (c, response) in checks.iter().zip([&allowed, &denied, &pending]) {
        assert_eq!(c.get("atenia_grant"), Some(g.as_str()));
        assert_eq!(c.get("atenia_task"), Some(common::task().as_str()));
        assert_eq!(c.get("atenia_tool"), Some("fs"));
        assert_eq!(
            c.get("atenia_caller_uid").map(str::to_owned),
            Some(UID.to_string())
        );
        assert_eq!(
            c.get("atenia_args_digest"),
            Some(response.args_digest.as_str())
        );
        assert_eq!(c.get("atenia_check"), Some(response.check_id.as_str()));
    }
    assert_eq!(checks[1].get("atenia_reason"), Some("out_of_scope"));
    assert_eq!(checks[2].get("atenia_reason"), Some("irreversible"));
    // Every record names its operation and result, and each one that is
    // about a grant names it and its task.
    for r in &records {
        assert!(r.get("atenia_operation").is_some(), "{r:?}");
        assert!(r.get("atenia_result").is_some(), "{r:?}");
        if let Some(grant) = r.get("atenia_grant") {
            assert!(grant == g.as_str() || grant == revoked.as_str(), "{r:?}");
            assert!(r.get("atenia_task").is_some(), "{r:?}");
        }
    }
}

#[tokio::test]
async fn refused_issues_are_audited() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let env = Env::with_config(unlimited_rate());
    let mut privileged = request();
    privileged.scope.paths = vec![common::entry(
        "/srv",
        &[atenia_proto::capability::Access::Read],
        true,
    )];
    assert!(env.issue_as(TASKD, privileged).await.is_err());
    let mut never = request();
    never.scope.paths = vec![common::entry(
        "/home/u1000/.config/atenia",
        &[atenia_proto::capability::Access::Read],
        true,
    )];
    assert!(env.issue_as(TASKD, never).await.is_err());
    let refused: Vec<String> = capture
        .audit()
        .iter()
        .filter(|r| {
            r.get("atenia_operation") == Some("issue") && r.get("atenia_result") == Some("refused")
        })
        .map(|r| r.get("atenia_reason").unwrap_or("").to_owned())
        .collect();
    assert_eq!(refused, ["access_denied", "policy_denied"]);
}

/// ADV-AUD-01 and ADV-GRT-02: an attempt to use a grant from another unit,
/// a task slice or another uid is itself an operation on capd, and the
/// person can only see it if capd records it.
#[tokio::test]
async fn refused_calls_on_a_grant_are_audited() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let env = Env::with_config(unlimited_rate());
    let g = env.issue().await;
    let read = format!(r#"{{"path":"{PROJECT}/a"}}"#);
    for who in [SHELL, IN_TASK, common::OTHER_TASKD] {
        assert!(env.check_as(who, &g, "fs", "read", &read).await.is_err());
    }
    let refused = capture
        .audit()
        .iter()
        .filter(|r| {
            r.get("atenia_operation") == Some("check") && r.get("atenia_result") == Some("refused")
        })
        .count();
    assert_eq!(refused, 3, "{:?}", capture.audit());
}

/// The refusals of the other methods on a grant, and of the per-uid limit
/// on pending approvals, are audited with the code the caller receives.
#[tokio::test]
async fn refused_charges_approvals_escalations_and_revocations_are_audited() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let mut config = unlimited_rate();
    config.limits.max_pending_approvals = 1;
    let env = Env::with_config(config);
    let g = env.issue().await;
    let allowed = env.check(&g, "write", &format!("{PROJECT}/a")).await;
    let pending = env
        .check_as(TASKD, &g, "fs", "send", r#"{"to":"a"}"#)
        .await
        .unwrap();

    // Over the pending-approval limit: a second needs_decision and an
    // escalation.
    assert!(
        env.check_as(TASKD, &g, "fs", "send", r#"{"to":"b"}"#)
            .await
            .is_err()
    );
    assert!(
        env.capd
            .escalate(
                caller(TASKD),
                g.clone(),
                allowed.check_id.clone(),
                CheckEscalationReason::RepositoryInSubtree,
            )
            .await
            .is_err()
    );
    // The wrong unit for each method.
    assert!(
        env.capd
            .charge(caller(TASKD), g.clone(), ChargeAmounts::default())
            .await
            .is_err()
    );
    assert!(
        env.capd
            .record_approval(
                caller(SHELL),
                g.clone(),
                pending.check_id.clone(),
                decision()
            )
            .await
            .is_err()
    );
    assert!(
        env.capd
            .escalate(
                caller(IN_TASK),
                g.clone(),
                allowed.check_id.clone(),
                CheckEscalationReason::RepositoryInSubtree,
            )
            .await
            .is_err()
    );
    // Another uid, and a reason that is not a token.
    assert!(
        env.capd
            .revoke(caller(common::OTHER_TASKD), g.clone(), String::new())
            .await
            .is_err()
    );
    assert!(
        env.capd
            .revoke(caller(TASKD), g.clone(), "Not A Token".into())
            .await
            .is_err()
    );

    let refused: Vec<(String, String, String)> = capture
        .audit()
        .iter()
        .filter(|r| r.get("atenia_result") == Some("refused"))
        .map(|r| {
            assert_eq!(r.get("atenia_grant"), Some(g.as_str()), "{r:?}");
            assert_eq!(r.get("atenia_task"), Some(common::task().as_str()), "{r:?}");
            (
                r.get("atenia_operation").unwrap_or("?").to_owned(),
                r.get("atenia_reason").unwrap_or("?").to_owned(),
                r.get("atenia_caller_uid").unwrap_or("?").to_owned(),
            )
        })
        .collect();
    let want: Vec<(String, String, String)> = [
        ("check", "rate_limited", UID),
        ("escalate", "rate_limited", UID),
        ("charge", "access_denied", UID),
        ("record_approval", "access_denied", UID),
        ("escalate", "access_denied", UID),
        ("revoke", "access_denied", common::OTHER_UID),
        ("revoke", "invalid_argument", UID),
    ]
    .iter()
    .map(|(o, r, u)| ((*o).to_owned(), (*r).to_owned(), u.to_string()))
    .collect();
    assert_eq!(refused, want);
    // The refused second needs_decision names its tool and action.
    let check = capture
        .audit()
        .into_iter()
        .find(|r| {
            r.get("atenia_operation") == Some("check") && r.get("atenia_result") == Some("refused")
        })
        .unwrap();
    assert_eq!(check.get("atenia_tool"), Some("fs"));
    assert_eq!(check.get("atenia_action"), Some("send"));
}
