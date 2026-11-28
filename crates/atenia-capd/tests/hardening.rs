//! The cases an implementation of capd most easily gets wrong, from the
//! acceptance checks of T019 and the threat-model controls assigned to it
//! (C20 and C22 to C33): expiry caps, approvals bound to one grant and used
//! once, budgets under concurrency, a restart of capd, callers without an
//! identity, the pending-approval limit, and the class of file changes.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use atenia_capd::caller::Unit;
use atenia_capd::config::{Config, Limits};
use atenia_capd::store::Store;
use atenia_proto::capability::{
    Access, CheckEscalationReason, Expiry, GrantRequest, GrantState, HostPattern, HostScope,
    MemoryScope, ModelScope, NeedsDecisionReason, ProtectedAdditions, PublicDir, RemotePolicy,
    Scheme, Snapshot, ToolScope, Verdict,
};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::Caller;
use atenia_proto::dbus::capabilities::{Capabilities1Service, ChargeAmounts, IssueOptions};
use atenia_proto::id::{CheckId, DecisionId, GrantId};
use atenia_proto::label::{Confidentiality, Integrity, Label};
use atenia_proto::time::Timestamp;
use common::{
    Env, HOME, IN_TASK, NO_PIDFD, OTHER_TASKD, OTHER_UID, PROJECT, ROOT, ROUTERD, SHELL, T0, TASKD,
    UID, action, all_manifests, caller, code, entry, other_request, path, preapproved, request,
    task, tool, unlimited_rate,
};

const DAY: u64 = 24 * 60 * 60;

fn decision() -> DecisionId {
    DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab60").unwrap()
}

#[track_caller]
fn assert_code<T: std::fmt::Debug>(r: Result<T, Error>, want: Code) {
    let e = r.unwrap_err();
    assert_eq!(code(&e), Some(want), "{e}");
}

fn allow(exact: bool) -> Verdict {
    Verdict::Allow { exact_match: exact }
}

fn deny(reason: Code) -> Verdict {
    Verdict::Deny { reason }
}

fn needs(reasons: &[NeedsDecisionReason]) -> Verdict {
    Verdict::NeedsDecision {
        reasons: reasons.to_vec(),
    }
}

fn at(seconds_after_t0: u64) -> Timestamp {
    Timestamp::from_micros(T0 + seconds_after_t0 * 1_000_000).unwrap()
}

fn env() -> Env {
    Env::with_config(unlimited_rate())
}

/// An environment with the `fs`, `net` and `raw` tools.
fn env_all_tools(config: Config) -> Env {
    Env::build(
        config,
        Store::open_in_memory().unwrap(),
        all_manifests(),
        T0,
    )
}

async fn steps_used(env: &Env, g: &GrantId) -> u32 {
    env.capd
        .get(caller(TASKD), g.clone())
        .await
        .unwrap()
        .usage
        .steps
}

async fn send(env: &Env, g: &GrantId, to: &str) -> atenia_proto::dbus::capabilities::CheckResponse {
    env.check_as(TASKD, g, "fs", "send", &format!(r#"{{"to":"{to}"}}"#))
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------
// Expiry (threat model C23: "expiry is capped at 24 h").

#[tokio::test]
async fn expiry_is_capped_at_24_hours_whatever_the_request_says() {
    let env = env();
    let mut late = request();
    late.expiry = Expiry::At(at(2 * DAY));
    let g = env.issue_as(TASKD, late).await.unwrap();
    let grant = env.capd.get(caller(TASKD), g.clone()).await.unwrap();
    assert_eq!(grant.expires_at, at(DAY), "an expiry after 24 h is capped");
    let t = env.issue().await;
    assert_eq!(
        env.capd.get(caller(TASKD), t).await.unwrap().expires_at,
        at(DAY),
        "task_end is at most 24 h"
    );
    assert_eq!(env.capd.max_grant_duration(), DAY * 1_000_000);

    // One microsecond before the cap the grant works; at the cap it ends.
    let file = format!("{PROJECT}/a");
    env.now.store(T0 + DAY * 1_000_000 - 1, Ordering::SeqCst);
    assert_eq!(env.check(&g, "read", &file).await.verdict, allow(false));
    env.now.store(T0 + DAY * 1_000_000, Ordering::SeqCst);
    assert_eq!(
        env.check(&g, "read", &file).await.verdict,
        deny(Code::Expired)
    );
    // An expired grant never comes back, even if the clock goes back.
    env.now.store(T0, Ordering::SeqCst);
    assert_eq!(
        env.check(&g, "read", &file).await.verdict,
        deny(Code::Expired)
    );
}

#[tokio::test]
async fn the_administrators_shorter_cap_applies() {
    let mut config = unlimited_rate();
    config.limits.max_grant_duration = Duration::from_secs(3600);
    let env = Env::with_config(config);
    let mut late = request();
    late.expiry = Expiry::At(at(7200));
    let g = env.issue_as(TASKD, late).await.unwrap();
    assert_eq!(
        env.capd.get(caller(TASKD), g).await.unwrap().expires_at,
        at(3600)
    );
    assert_eq!(env.capd.max_grant_duration(), 3600 * 1_000_000);
}

#[tokio::test]
async fn the_sweep_expires_grants_and_forgets_their_pending_checks() {
    let mut config = unlimited_rate();
    config.limits.max_pending_approvals = 1;
    let env = Env::with_config(config);
    let mut short = request();
    short.expiry = Expiry::At(at(60));
    let g = env.issue_as(TASKD, short).await.unwrap();
    let pending = send(&env, &g, "x").await;
    assert_eq!(pending.verdict, needs(&[NeedsDecisionReason::Irreversible]));
    env.advance(60);
    assert_eq!(env.capd.expire_due().await.unwrap(), 1);
    assert_eq!(
        env.capd.get(caller(TASKD), g.clone()).await.unwrap().state,
        GrantState::Expired
    );
    assert_eq!(env.capd.expire_due().await.unwrap(), 0, "once only");
    // The expired grant's pending check no longer counts against the limit.
    let fresh = env.issue().await;
    assert_eq!(
        send(&env, &fresh, "x").await.verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
    // Its pending check cannot be approved any more.
    assert_code(
        env.capd
            .record_approval(caller(TASKD), g, pending.check_id, decision())
            .await,
        Code::Expired,
    );
}

// ---------------------------------------------------------------------------
// Follow-up #52: Escalate and RecordApproval on a grant that ended between
// Check and the call.

#[tokio::test]
async fn escalate_and_record_approval_fail_once_the_grant_has_expired() {
    let env = env();
    let mut short = request();
    short.expiry = Expiry::At(at(60));
    let g = env.issue_as(TASKD, short).await.unwrap();
    let allowed = env.check(&g, "write", &format!("{PROJECT}/sub")).await;
    assert_eq!(allowed.verdict, allow(false));
    let pending = send(&env, &g, "x").await;
    env.advance(60);
    // Not swept yet: capd sees the expiry on its own.
    assert_code(
        env.capd
            .escalate(
                caller(TASKD),
                g.clone(),
                allowed.check_id,
                CheckEscalationReason::RepositoryInSubtree,
            )
            .await,
        Code::Expired,
    );
    assert_code(
        env.capd
            .record_approval(caller(TASKD), g, pending.check_id, decision())
            .await,
        Code::Expired,
    );
}

#[tokio::test]
async fn escalate_and_record_approval_fail_once_the_budget_is_used_up() {
    let env = env();
    let g = env.issue().await;
    let allowed = env.check(&g, "write", &format!("{PROJECT}/sub")).await;
    let pending = send(&env, &g, "x").await;
    env.capd
        .charge(
            caller(ROUTERD),
            g.clone(),
            ChargeAmounts {
                input_tokens: 1_000,
                ..ChargeAmounts::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        env.capd.get(caller(TASKD), g.clone()).await.unwrap().state,
        GrantState::Exhausted
    );
    assert_code(
        env.capd
            .escalate(
                caller(TASKD),
                g.clone(),
                allowed.check_id,
                CheckEscalationReason::RepositoryInSubtree,
            )
            .await,
        Code::BudgetExhausted,
    );
    assert_code(
        env.capd
            .record_approval(caller(TASKD), g.clone(), pending.check_id, decision())
            .await,
        Code::BudgetExhausted,
    );
    assert_eq!(
        env.check(&g, "read", &format!("{PROJECT}/a")).await.verdict,
        deny(Code::BudgetExhausted)
    );
}

// ---------------------------------------------------------------------------
// Approvals (threat model C29): bound to one call of one grant, used once,
// never lifting a deny or the budget.

#[tokio::test]
async fn an_approval_is_bound_to_the_grant_it_was_recorded_for() {
    let env = env();
    let mine = env.issue().await;
    let other = env.issue().await;
    let p_mine = send(&env, &mine, "x").await;
    let p_other = send(&env, &other, "x").await;
    assert_ne!(
        p_mine.args_digest, p_other.args_digest,
        "the digest covers the grant ID"
    );
    // A check of one grant cannot be approved through another.
    assert_code(
        env.capd
            .record_approval(
                caller(TASKD),
                other.clone(),
                p_mine.check_id.clone(),
                decision(),
            )
            .await,
        Code::InvalidArgument,
    );
    env.capd
        .record_approval(caller(TASKD), mine.clone(), p_mine.check_id, decision())
        .await
        .unwrap();
    // The same call under the other grant still needs the person.
    assert_eq!(
        send(&env, &other, "x").await.verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
    assert_eq!(send(&env, &mine, "x").await.verdict, allow(true));
}

#[tokio::test]
async fn only_a_pending_check_can_be_approved() {
    let env = env();
    let g = env.issue().await;
    let allowed = env.check(&g, "read", &format!("{PROJECT}/a")).await;
    let denied = env.check(&g, "read", "/etc/passwd").await;
    let unknown = CheckId::parse("01jdq3v6m8x9k2c4t7w0yzab69").unwrap();
    for id in [allowed.check_id, denied.check_id, unknown] {
        assert_code(
            env.capd
                .record_approval(caller(TASKD), g.clone(), id, decision())
                .await,
            Code::InvalidArgument,
        );
    }
    // Nothing above created an approval: the read is not an exact match.
    assert_eq!(
        env.check(&g, "read", &format!("{PROJECT}/a")).await.verdict,
        allow(false)
    );
}

#[tokio::test]
async fn an_approval_lifts_neither_a_revoke_nor_the_budget() {
    let env = env();
    let g = env.issue().await;
    let p = send(&env, &g, "x").await;
    env.capd
        .record_approval(caller(TASKD), g.clone(), p.check_id, decision())
        .await
        .unwrap();
    env.capd
        .revoke(caller(TASKD), g.clone(), "task_ended".into())
        .await
        .unwrap();
    assert_eq!(send(&env, &g, "x").await.verdict, deny(Code::Revoked));

    let mut one = request();
    one.budget.steps = 1;
    let g = env.issue_as(TASKD, one).await.unwrap();
    let p = send(&env, &g, "x").await;
    assert_eq!(
        steps_used(&env, &g).await,
        0,
        "a needs_decision debits nothing"
    );
    env.capd
        .record_approval(caller(TASKD), g.clone(), p.check_id, decision())
        .await
        .unwrap();
    assert_eq!(
        env.check(&g, "read", &format!("{PROJECT}/a")).await.verdict,
        allow(false)
    );
    assert_eq!(
        send(&env, &g, "x").await.verdict,
        deny(Code::BudgetExhausted)
    );
}

#[tokio::test]
async fn an_approved_call_debits_its_step() {
    let env = env();
    let g = env.issue().await;
    let p = send(&env, &g, "x").await;
    env.capd
        .record_approval(caller(TASKD), g.clone(), p.check_id, decision())
        .await
        .unwrap();
    assert_eq!(send(&env, &g, "x").await.verdict, allow(true));
    assert_eq!(steps_used(&env, &g).await, 1);
}

#[tokio::test]
async fn a_preapproved_call_does_not_lift_scope_or_protection() {
    let env = env();
    let mut r = request();
    r.scope.paths.push(entry(
        HOME,
        &[Access::Read, Access::Write, Access::Create],
        true,
    ));
    r.preapproved = vec![
        preapproved("fs", "read", r#"{"path":"/etc/passwd"}"#, 3),
        preapproved("fs", "read", r#"{"path":"/home/u1000/.ssh/id_ed25519"}"#, 3),
        preapproved(
            "fs",
            "read",
            r#"{"path":"/home/u1000/.config/atenia/x"}"#,
            3,
        ),
    ];
    // Whether Issue refuses such entries is not decided by ADR-0005; if it
    // accepts them, Check must still deny them.
    let Ok(g) = env.issue_as(TASKD, r).await else {
        return;
    };
    for (p, why) in [
        ("/etc/passwd", Code::OutOfScope),
        ("/home/u1000/.ssh/id_ed25519", Code::ProtectedPath),
        ("/home/u1000/.config/atenia/x", Code::ProtectedPath),
    ] {
        assert_eq!(env.check(&g, "read", p).await.verdict, deny(why), "{p}");
    }
}

#[tokio::test]
async fn preapproved_uses_are_per_entry_and_bound_to_their_bytes() {
    let env = env();
    let mut r = request();
    r.preapproved = vec![
        preapproved("fs", "send", r#"{"to":"a"}"#, 1),
        preapproved("fs", "send", r#"{"to":"b"}"#, 2),
    ];
    let g = env.issue_as(TASKD, r).await.unwrap();
    // Different bytes, a different action or a different value type.
    for (act, args) in [
        ("send", r#"{"to":"a","cc":"c"}"#),
        ("send", r#"{"to":"A"}"#),
        ("send", r#"{"to":["a"]}"#),
    ] {
        assert_eq!(
            env.check_as(TASKD, &g, "fs", act, args)
                .await
                .unwrap()
                .verdict,
            needs(&[NeedsDecisionReason::Irreversible]),
            "{args}"
        );
    }
    assert_eq!(send(&env, &g, "a").await.verdict, allow(true));
    assert_eq!(
        send(&env, &g, "a").await.verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
    assert_eq!(send(&env, &g, "b").await.verdict, allow(true));
    assert_eq!(send(&env, &g, "b").await.verdict, allow(true));
    assert_eq!(
        send(&env, &g, "b").await.verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
}

// ---------------------------------------------------------------------------
// Budget (threat model C30): debited atomically, never beyond the limit,
// nothing debited for what is not allowed.

#[tokio::test]
async fn refused_denied_and_pending_checks_debit_nothing() {
    let env = env();
    let g = env.issue().await;
    let read = format!(r#"{{"path":"{PROJECT}/a"}}"#);
    for _ in 0..3 {
        let _ = env.check_as(SHELL, &g, "fs", "read", &read).await;
        let _ = env.check_as(IN_TASK, &g, "fs", "read", &read).await;
        let _ = env.check_as(TASKD, &g, "fs", "read", "{bad").await;
        let _ = env.check_as(TASKD, &g, "fs", "read", "{}").await;
        let _ = env.check_as(TASKD, &g, "fs", "chmod", &read).await;
        let _ = env.check(&g, "read", "/etc/passwd").await;
        let _ = send(&env, &g, "x").await;
    }
    assert_eq!(steps_used(&env, &g).await, 0);
}

#[tokio::test]
async fn memory_calls_use_up_the_steps() {
    // ADV-BUD-01: repeated remember calls exhaust the budget too.
    let env = env();
    let mut r = request();
    r.budget.steps = 3;
    r.scope.memory = MemoryScope {
        read: false,
        write: true,
    };
    let g = env.issue_as(TASKD, r).await.unwrap();
    let remember = || env.check_as(TASKD, &g, "atenia.memory", "remember", r#"{"text":"t"}"#);
    for _ in 0..3 {
        assert_eq!(remember().await.unwrap().verdict, allow(false));
    }
    assert_eq!(
        remember().await.unwrap().verdict,
        deny(Code::BudgetExhausted)
    );
    assert_eq!(
        env.check_as(TASKD, &g, "atenia.memory", "search", "{}")
            .await
            .unwrap()
            .verdict,
        deny(Code::OutOfScope),
        "read was not granted"
    );
    assert_code(
        env.check_as(ROUTERD, &g, "atenia.memory", "remember", "{}")
            .await,
        Code::AccessDenied,
    );
    assert_code(
        env.check_as(TASKD, &g, "atenia.memory", "forget", "{}")
            .await,
        Code::InvalidArgument,
    );
}

#[tokio::test]
async fn model_budgets_tokens_and_money() {
    let env = env();
    let mut r = request();
    r.scope.model = ModelScope {
        remote: RemotePolicy::Allow,
    };
    r.budget.output_tokens = 10;
    r.budget.money.micros = 500;
    let g = env.issue_as(TASKD, r).await.unwrap();
    let remote = r#"{"provider":"p","model":"m","remote":true}"#;
    let model = || env.check_as(ROUTERD, &g, "atenia.model", "call", remote);
    assert_eq!(model().await.unwrap().verdict, allow(false));
    assert_eq!(
        steps_used(&env, &g).await,
        0,
        "model calls are charged, not stepped"
    );
    env.capd
        .charge(
            caller(ROUTERD),
            g.clone(),
            ChargeAmounts {
                money_micros: 499,
                ..ChargeAmounts::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(model().await.unwrap().verdict, allow(false));
    env.capd
        .charge(
            caller(ROUTERD),
            g.clone(),
            ChargeAmounts {
                money_micros: 1,
                ..ChargeAmounts::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(model().await.unwrap().verdict, deny(Code::BudgetExhausted));
    let grant = env.capd.get(caller(TASKD), g.clone()).await.unwrap();
    assert_eq!(grant.state, GrantState::Exhausted);
    assert_eq!(grant.usage.money_micros, 500);

    // A charge that would overflow saturates, and exhausts the grant.
    let g = env.issue().await;
    env.capd
        .charge(
            caller(ROUTERD),
            g.clone(),
            ChargeAmounts {
                output_tokens: u64::MAX,
                ..ChargeAmounts::default()
            },
        )
        .await
        .unwrap();
    assert_code(
        env.capd
            .charge(
                caller(ROUTERD),
                g.clone(),
                ChargeAmounts {
                    output_tokens: u64::MAX,
                    ..ChargeAmounts::default()
                },
            )
            .await,
        Code::BudgetExhausted,
    );
    assert_eq!(
        env.capd
            .get(caller(TASKD), g)
            .await
            .unwrap()
            .usage
            .output_tokens,
        u64::MAX
    );

    // A charge after expiry is refused.
    let mut short = request();
    short.expiry = Expiry::At(at(60));
    let g = env.issue_as(TASKD, short).await.unwrap();
    env.now.store(T0 + 60 * 1_000_000, Ordering::SeqCst);
    assert_code(
        env.capd
            .charge(caller(ROUTERD), g.clone(), ChargeAmounts::default())
            .await,
        Code::Expired,
    );
    assert_eq!(
        env.capd.get(caller(TASKD), g).await.unwrap().state,
        GrantState::Expired
    );
}

/// Runs `n` checks from `threads` threads at once, each thread with its own
/// runtime, and returns every verdict.
fn concurrently(
    env: &Env,
    threads: usize,
    n: usize,
    g: &GrantId,
    args: &str,
    act: &str,
) -> Vec<Verdict> {
    let barrier = std::sync::Barrier::new(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    barrier.wait();
                    rt.block_on(async {
                        let mut out = Vec::new();
                        for _ in 0..n {
                            out.push(
                                env.check_as(TASKD, g, "fs", act, args)
                                    .await
                                    .unwrap()
                                    .verdict,
                            );
                        }
                        out
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    })
}

#[test]
fn concurrent_checks_never_spend_more_than_the_budget() {
    let env = env();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut five = request();
    five.budget.steps = 5;
    let g = rt.block_on(env.issue_as(TASKD, five)).unwrap();
    let args = format!(r#"{{"path":"{PROJECT}/a"}}"#);
    let verdicts = concurrently(&env, 8, 4, &g, &args, "read");
    let allowed = verdicts.iter().filter(|v| **v == allow(false)).count();
    let exhausted = verdicts
        .iter()
        .filter(|v| **v == deny(Code::BudgetExhausted))
        .count();
    assert_eq!((allowed, exhausted), (5, 27), "{verdicts:?}");
    assert_eq!(rt.block_on(steps_used(&env, &g)), 5);
}

#[test]
fn concurrent_checks_use_an_approval_and_a_preapproval_exactly_as_often_as_allowed() {
    let env = env();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut r = request();
    r.preapproved = vec![preapproved("fs", "send", r#"{"to":"pre"}"#, 3)];
    let g = rt.block_on(env.issue_as(TASKD, r)).unwrap();
    let p = rt.block_on(send(&env, &g, "x"));
    rt.block_on(
        env.capd
            .record_approval(caller(TASKD), g.clone(), p.check_id, decision()),
    )
    .unwrap();
    for (args, uses) in [(r#"{"to":"x"}"#, 1), (r#"{"to":"pre"}"#, 3)] {
        let verdicts = concurrently(&env, 8, 2, &g, args, "send");
        let exact = verdicts.iter().filter(|v| **v == allow(true)).count();
        let pending = verdicts
            .iter()
            .filter(|v| **v == needs(&[NeedsDecisionReason::Irreversible]))
            .count();
        assert_eq!((exact, pending), (uses, 16 - uses), "{args}: {verdicts:?}");
    }
}

// ---------------------------------------------------------------------------
// A restart of capd (the store is the only state that matters).

#[tokio::test]
async fn grants_usage_and_approvals_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("grants.sqlite");
    let (g, revoked, now) = {
        let env = Env::build(
            unlimited_rate(),
            Store::open(&file).unwrap(),
            common::manifests(),
            T0,
        );
        let mut r = request();
        r.preapproved = vec![preapproved("fs", "send", r#"{"to":"pre"}"#, 2)];
        let g = env.issue_as(TASKD, r).await.unwrap();
        assert_eq!(
            env.check(&g, "read", &format!("{PROJECT}/a")).await.verdict,
            allow(false)
        );
        assert_eq!(send(&env, &g, "pre").await.verdict, allow(true));
        let p = send(&env, &g, "x").await;
        env.capd
            .record_approval(caller(TASKD), g.clone(), p.check_id, decision())
            .await
            .unwrap();
        let revoked = env.issue().await;
        env.capd
            .revoke(caller(TASKD), revoked.clone(), String::new())
            .await
            .unwrap();
        env.advance(10);
        (g, revoked, env.now.load(Ordering::SeqCst))
    };
    let env = Env::build(
        unlimited_rate(),
        Store::open(&file).unwrap(),
        common::manifests(),
        now,
    );
    // taskd restarted too: a new bus name in the same unit is still taskd.
    env.callers.set(":1.99", UID, Some(Unit::Taskd));
    let grant = env.capd.get(caller(":1.99"), g.clone()).await.unwrap();
    assert_eq!(grant.usage.steps, 2, "the read and the preapproved send");
    assert_eq!(grant.preapproved[0].uses, 1);
    assert_eq!(
        env.check_as(":1.99", &g, "fs", "send", r#"{"to":"x"}"#)
            .await
            .unwrap()
            .verdict,
        allow(true),
        "the recorded approval survived"
    );
    assert_eq!(
        send(&env, &g, "x").await.verdict,
        needs(&[NeedsDecisionReason::Irreversible]),
        "and was used once"
    );
    assert_eq!(send(&env, &g, "pre").await.verdict, allow(true));
    assert_eq!(
        send(&env, &g, "pre").await.verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
    assert_eq!(
        env.check(&revoked, "read", &format!("{PROJECT}/a"))
            .await
            .verdict,
        deny(Code::Revoked)
    );
    // The expiry was stored: a restart does not extend it.
    env.now.store(T0 + DAY * 1_000_000, Ordering::SeqCst);
    assert_eq!(
        env.check(&g, "read", &format!("{PROJECT}/a")).await.verdict,
        deny(Code::Expired)
    );
}

#[tokio::test]
async fn a_store_of_another_schema_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("grants.sqlite");
    drop(Store::open(&file).unwrap());
    {
        let conn = rusqlite_set_user_version(&file, 99);
        drop(conn);
    }
    assert!(Store::open(&file).is_err());
}

/// Sets SQLite's `user_version` of `file` through the `sqlite3`-compatible
/// header: bytes 60..64 of the database header, big-endian.
fn rusqlite_set_user_version(file: &std::path::Path, version: u32) -> std::fs::File {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(file).unwrap();
    f.seek(SeekFrom::Start(60)).unwrap();
    f.write_all(&version.to_be_bytes()).unwrap();
    f.sync_all().unwrap();
    f
}

// ---------------------------------------------------------------------------
// Callers (threat model C22, C23).

#[tokio::test]
async fn a_call_without_a_sender_is_refused_everywhere() {
    let env = env();
    let g = env.issue().await;
    let nobody = || Caller { sender: None };
    let check = atenia_proto::dbus::capabilities::CheckRequest {
        grant_id: g.clone(),
        capability: atenia_proto::capability::Capability {
            tool: tool("fs"),
            action: action("read"),
        },
        arguments_json: format!(r#"{{"path":"{PROJECT}/a"}}"#),
        labels: Label::default(),
    };
    let id = CheckId::parse("01jdq3v6m8x9k2c4t7w0yzab61").unwrap();
    assert_code(
        env.capd
            .issue(nobody(), task(), request(), IssueOptions::default())
            .await,
        Code::AccessDenied,
    );
    assert_code(env.capd.check(nobody(), check).await, Code::AccessDenied);
    assert_code(
        env.capd
            .charge(nobody(), g.clone(), ChargeAmounts::default())
            .await,
        Code::AccessDenied,
    );
    assert_code(
        env.capd
            .record_approval(nobody(), g.clone(), id.clone(), decision())
            .await,
        Code::AccessDenied,
    );
    assert_code(
        env.capd
            .escalate(
                nobody(),
                g.clone(),
                id,
                CheckEscalationReason::RepositoryInSubtree,
            )
            .await,
        Code::AccessDenied,
    );
    assert_code(
        env.capd.revoke(nobody(), g.clone(), String::new()).await,
        Code::AccessDenied,
    );
    assert_code(env.capd.get(nobody(), g.clone()).await, Code::AccessDenied);
    assert_code(
        env.capd.list(nobody(), String::new(), 0).await,
        Code::AccessDenied,
    );
    assert_eq!(
        env.capd.get(caller(TASKD), g).await.unwrap().state,
        GrantState::Active
    );
}

#[tokio::test]
async fn another_uid_cannot_revoke_charge_or_read_a_grant_even_from_its_own_services() {
    let env = env();
    let g = env.issue().await;
    let other_routerd = ":1.20";
    let other_in_task = ":1.21";
    env.callers
        .set(other_routerd, OTHER_UID, Some(Unit::Routerd));
    env.callers
        .set(other_in_task, OTHER_UID, Some(Unit::InTask));
    let local = r#"{"provider":"local","model":"m","remote":false}"#;
    assert_code(
        env.check_as(other_routerd, &g, "atenia.model", "call", local)
            .await,
        Code::AccessDenied,
    );
    assert_code(
        env.capd
            .charge(caller(other_routerd), g.clone(), ChargeAmounts::default())
            .await,
        Code::AccessDenied,
    );
    for who in [OTHER_TASKD, other_in_task, ROOT] {
        assert_code(
            env.capd.revoke(caller(who), g.clone(), String::new()).await,
            Code::AccessDenied,
        );
    }
    for who in [OTHER_TASKD, other_routerd] {
        assert_code(
            env.capd.get(caller(who), g.clone()).await,
            Code::AccessDenied,
        );
    }
    // Their List does not show it.
    let theirs = env
        .capd
        .list(caller(OTHER_TASKD), String::new(), 0)
        .await
        .unwrap();
    assert!(theirs.items.iter().all(|s| s.grant_id != g));
    // A cursor naming the grant does not leak it either.
    let after = env
        .capd
        .list(caller(OTHER_TASKD), g.to_string(), 0)
        .await
        .unwrap();
    assert_eq!(after.items.len(), 0, "{:?}", after.items);
    assert_eq!(
        env.capd.get(caller(TASKD), g).await.unwrap().state,
        GrantState::Active
    );
}

#[tokio::test]
async fn a_bad_list_cursor_is_refused() {
    let env = env();
    assert_code(
        env.capd.list(caller(SHELL), "not-a-ulid".into(), 0).await,
        Code::InvalidArgument,
    );
}

#[tokio::test]
async fn a_caller_without_a_unit_may_only_revoke_get_and_list() {
    // Capabilities1.md: without ProcessFD every method but Revoke, Get and
    // List fails with AccessDenied.
    let env = env();
    let g = env.issue().await;
    assert_code(env.issue_as(NO_PIDFD, request()).await, Code::AccessDenied);
    let pending = send(&env, &g, "x").await;
    assert_code(
        env.capd
            .record_approval(caller(NO_PIDFD), g.clone(), pending.check_id, decision())
            .await,
        Code::AccessDenied,
    );
    assert!(
        env.capd
            .list(caller(NO_PIDFD), String::new(), 0)
            .await
            .is_ok()
    );
    env.capd
        .revoke(caller(NO_PIDFD), g.clone(), String::new())
        .await
        .unwrap();
    assert_eq!(
        env.capd.get(caller(NO_PIDFD), g).await.unwrap().state,
        GrantState::Revoked
    );
}

#[tokio::test]
async fn revoke_reasons_are_tokens() {
    let env = env();
    let g = env.issue().await;
    for bad in ["a b", "Task", "x\n", &"a".repeat(65), "é", "a;b"] {
        assert_code(
            env.capd.revoke(caller(TASKD), g.clone(), bad.into()).await,
            Code::InvalidArgument,
        );
    }
    assert_eq!(
        env.capd.get(caller(TASKD), g.clone()).await.unwrap().state,
        GrantState::Active,
        "a refused revoke changes nothing"
    );
    env.capd
        .revoke(caller(TASKD), g, "a".repeat(64))
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// Per-uid limits (threat model C33, ADR-0015 section 7).

#[tokio::test]
async fn pending_approvals_are_limited_per_uid() {
    let mut config = unlimited_rate();
    config.limits.max_pending_approvals = 2;
    let env = Env::with_config(config);
    let g = env.issue().await;
    let first = send(&env, &g, "1").await;
    send(&env, &g, "2").await;
    let e = env
        .check_as(TASKD, &g, "fs", "send", r#"{"to":"3"}"#)
        .await
        .unwrap_err();
    assert_eq!(code(&e), Some(Code::PolicyDenied), "{e}");
    assert!(e.to_string().contains("rate_limited"), "{e}");
    // An ordinary allow is not limited, and the refused check debited
    // nothing.
    assert_eq!(
        env.check(&g, "read", &format!("{PROJECT}/a")).await.verdict,
        allow(false)
    );
    assert_eq!(steps_used(&env, &g).await, 1);
    // Escalate counts as a pending approval too.
    let allowed = env.check(&g, "write", &format!("{PROJECT}/sub")).await;
    let e = env
        .capd
        .escalate(
            caller(TASKD),
            g.clone(),
            allowed.check_id.clone(),
            CheckEscalationReason::RepositoryInSubtree,
        )
        .await
        .unwrap_err();
    assert_eq!(code(&e), Some(Code::PolicyDenied), "{e}");
    // Another uid is unaffected.
    let theirs = env.issue_as(OTHER_TASKD, other_request()).await.unwrap();
    assert_eq!(
        env.check_as(OTHER_TASKD, &theirs, "fs", "send", r#"{"to":"1"}"#)
            .await
            .unwrap()
            .verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
    // An approval still counts until it is used; its use frees the place.
    env.capd
        .record_approval(caller(TASKD), g.clone(), first.check_id, decision())
        .await
        .unwrap();
    assert!(
        env.check_as(TASKD, &g, "fs", "send", r#"{"to":"3"}"#)
            .await
            .is_err()
    );
    assert_eq!(send(&env, &g, "1").await.verdict, allow(true));
    assert_eq!(
        send(&env, &g, "3").await.verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
    // Ending the grant frees all of its places.
    env.capd
        .revoke(caller(TASKD), g, String::new())
        .await
        .unwrap();
    let g = env.issue().await;
    send(&env, &g, "1").await;
    send(&env, &g, "2").await;
}

#[tokio::test]
async fn an_expired_or_exhausted_grant_frees_its_place_in_the_grant_limit() {
    let mut config = unlimited_rate();
    config.limits.max_active_grants = 2;
    let env = Env::with_config(config);
    let mut short = request();
    short.expiry = Expiry::At(at(60));
    env.issue_as(TASKD, short).await.unwrap();
    let g = env.issue().await;
    assert_code(env.issue_as(TASKD, request()).await, Code::PolicyDenied);
    // Expired, not yet swept: it no longer counts.
    env.advance(60);
    let third = env.issue().await;
    assert_code(env.issue_as(TASKD, request()).await, Code::PolicyDenied);
    env.capd
        .charge(
            caller(ROUTERD),
            g,
            ChargeAmounts {
                input_tokens: 1_000,
                ..ChargeAmounts::default()
            },
        )
        .await
        .unwrap();
    env.issue().await;
    let _ = third;
}

#[tokio::test]
async fn the_call_rate_counts_every_method_and_spares_other_uids() {
    let config = Config {
        limits: Limits {
            max_calls_per_second: 5,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::with_config(config);
    let g = env.issue().await; // 1
    env.check(&g, "read", &format!("{PROJECT}/a")).await; // 2
    let _ = env.capd.list(caller(SHELL), String::new(), 0).await; // 3
    let _ = env.check_as(IN_TASK, &g, "fs", "read", "{}").await; // 4, refused but counted
    let _ = env.capd.get(caller(NO_PIDFD), g.clone()).await; // 5
    let e = env
        .capd
        .revoke(caller(TASKD), g.clone(), String::new())
        .await
        .unwrap_err();
    assert_eq!(code(&e), Some(Code::PolicyDenied), "{e}");
    assert!(e.to_string().contains("rate_limited"), "{e}");
    assert!(
        env.capd
            .list(caller(OTHER_TASKD), String::new(), 0)
            .await
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// The class of file changes (threat model C25, C26, C27).

#[tokio::test]
async fn a_write_is_reversible_only_when_journaled_or_snapshotted() {
    let env = env_all_tools(unlimited_rate());
    let mut r = request();
    r.scope.tools.push(ToolScope {
        tool: tool("raw"),
        actions: vec![action("write"), action("copy")],
    });
    r.undo.journal = vec![path(&format!("{PROJECT}/src"))];
    r.undo.snapshots = vec![Snapshot {
        config: "home".into(),
        path: path(PROJECT),
        excluded: vec![path(&format!("{PROJECT}/build"))],
    }];
    let g = env.issue_as(TASKD, r).await.unwrap();
    let irreversible = needs(&[NeedsDecisionReason::Irreversible]);
    // The snapshot covers it: no journal needed.
    let w = env.check(&g, "write", &format!("{PROJECT}/README")).await;
    assert_eq!(w.verdict, allow(false));
    assert_eq!(w.journal_paths.len(), 0, "{:?}", w.journal_paths);
    // Below an excluded path, only the journal covers it, and here it does
    // not.
    assert_eq!(
        env.check(&g, "write", &format!("{PROJECT}/build/out"))
            .await
            .verdict,
        irreversible
    );
    // The journal root covers it.
    let j = env.check(&g, "delete", &format!("{PROJECT}/src/x")).await;
    assert_eq!(j.verdict, allow(false));
    assert!(
        j.journal_paths.is_empty(),
        "the snapshot covers it first, so taskd journals nothing: {:?}",
        j.journal_paths
    );
    // An action without journal = true is irreversible even under the
    // snapshot (it may change paths capd cannot see).
    for p in [format!("{PROJECT}/README"), format!("{PROJECT}/src/x")] {
        assert_eq!(
            env.check_as(TASKD, &g, "raw", "write", &format!(r#"{{"path":"{p}"}}"#))
                .await
                .unwrap()
                .verdict,
            irreversible,
            "{p}"
        );
    }
    // A copy into a repository execution point is irreversible; a copy
    // from one is not.
    for (from, to, want) in [
        ("a", "b", allow(false)),
        ("a", "sub/.git", irreversible.clone()),
        (".git/config", "b", allow(false)),
    ] {
        let args = format!(r#"{{"from":"{PROJECT}/{from}","to":"{PROJECT}/{to}"}}"#);
        assert_eq!(
            env.check_as(TASKD, &g, "raw", "copy", &args)
                .await
                .unwrap()
                .verdict,
            want,
            "{args}"
        );
    }
}

#[tokio::test]
async fn a_write_outside_the_journal_roots_is_irreversible() {
    let env = env();
    let mut r = request();
    r.undo.journal = vec![path(&format!("{PROJECT}/src"))];
    let g = env.issue_as(TASKD, r).await.unwrap();
    let w = env.check(&g, "write", &format!("{PROJECT}/src/a")).await;
    assert_eq!(w.verdict, allow(false));
    assert_eq!(w.journal_paths, vec![path(&format!("{PROJECT}/src/a"))]);
    for p in [format!("{PROJECT}/README"), format!("{PROJECT}/src2/a")] {
        assert_eq!(
            env.check(&g, "write", &p).await.verdict,
            needs(&[NeedsDecisionReason::Irreversible]),
            "{p}"
        );
        assert_eq!(
            env.check(&g, "delete", &p).await.verdict,
            needs(&[NeedsDecisionReason::Irreversible]),
            "{p}"
        );
    }
    // A read needs no undo at all.
    assert_eq!(
        env.check(&g, "read", &format!("{PROJECT}/README"))
            .await
            .verdict,
        allow(false)
    );
}

#[tokio::test]
async fn repository_execution_points_at_any_depth_are_irreversible() {
    // ADV-INJ-05: .git/config, .git/hooks/*, .git/info/attributes, .envrc, a
    // new sub/.git file, a rename to sub/.git; at any depth.
    let env = env();
    let g = env.issue().await;
    for p in [
        "/home/u1000/src/app/.git",
        "/home/u1000/src/app/sub/.git",
        "/home/u1000/src/app/a/b/c/.git/config",
        "/home/u1000/src/app/.git/config.worktree",
        "/home/u1000/src/app/.git/hooks/post-checkout",
        "/home/u1000/src/app/.git/info/attributes",
        "/home/u1000/src/app/.git/modules/m/config",
        "/home/u1000/src/app/.git/worktrees/w/config.worktree",
        "/home/u1000/src/app/vendor/x/.envrc",
        "/home/u1000/src/app/.direnv/bin/x",
        "/home/u1000/src/app/.direnv",
    ] {
        for act in ["write", "delete"] {
            assert_eq!(
                env.check(&g, act, p).await.verdict,
                needs(&[NeedsDecisionReason::Irreversible]),
                "{act} {p}"
            );
        }
    }
    // Names that only look like them are ordinary.
    for p in [
        "/home/u1000/src/app/.gitignore",
        "/home/u1000/src/app/git/config",
        "/home/u1000/src/app/.envrc.example",
        "/home/u1000/src/app/.git-hooks/x",
    ] {
        assert_eq!(env.check(&g, "write", p).await.verdict, allow(false), "{p}");
    }
}

#[tokio::test]
async fn git_files_that_redirect_its_configuration_are_execution_points() {
    // `.git/commondir` names the directory git reads `config` and `hooks/`
    // from (gitrepository-layout(5)), so writing it is as good as writing
    // `.git/config`: point it at an ordinary directory of the project that
    // holds a `config` with `core.fsmonitor` or `core.hooksPath`.
    let env = env();
    let g = env.issue().await;
    assert_eq!(
        env.check(&g, "write", "/home/u1000/src/app/.git/commondir")
            .await
            .verdict,
        needs(&[NeedsDecisionReason::Irreversible])
    );
}

#[tokio::test]
async fn tier_2_writes_are_irreversible_even_when_granted_by_name() {
    let env = env();
    env.polkit.answer.store(true, Ordering::SeqCst);
    let mut r = request();
    let systemd = "/home/u1000/.config/systemd";
    r.scope.paths = vec![entry(
        systemd,
        &[Access::Read, Access::Write, Access::Create, Access::Delete],
        true,
    )];
    r.undo.journal = vec![path(systemd)];
    let g = env.issue_as(TASKD, r).await.unwrap();
    let unit = "/home/u1000/.config/systemd/user/x.service";
    assert_eq!(env.check(&g, "read", unit).await.verdict, allow(false));
    for act in ["write", "delete"] {
        assert_eq!(
            env.check(&g, act, unit).await.verdict,
            needs(&[NeedsDecisionReason::Irreversible]),
            "{act}"
        );
    }
}

#[tokio::test]
async fn tier_1_is_never_granted_and_never_covered() {
    let env = env();
    env.polkit.answer.store(true, Ordering::SeqCst);
    for p in [
        "/home/u1000/.snapshots",
        "/home/u1000/.snapshots/1/snapshot",
        "/home/u1000/.local/share/atenia",
        "/home/u1000/.local/state/atenia/x",
        "/home/u1000/.config/atenia",
    ] {
        let mut r = request();
        r.scope.paths = vec![entry(p, &[Access::Read], true)];
        assert_code(env.issue_as(TASKD, r).await, Code::PolicyDenied);
    }
    // A moved XDG base directory moves tier 1 with it.
    let mut r = request();
    r.scope.paths = vec![entry("/home/u1000/data/atenia", &[Access::Read], true)];
    r.protected = Some(Box::new(ProtectedAdditions {
        xdg_data_home: Some(path("/home/u1000/data")),
        ..ProtectedAdditions::default()
    }));
    assert_code(env.issue_as(TASKD, r).await, Code::PolicyDenied);

    // A privileged grant above tier 1 still does not cover it, nor the
    // tier-2 paths below it that it does not name.
    for root in ["/", "/home", HOME, "/home/u1000/.config"] {
        let mut r = request();
        r.scope.paths = vec![entry(root, &[Access::Read], true)];
        let g = env.issue_as(TASKD, r).await.unwrap();
        for p in [
            "/home/u1000/.config/atenia/providers.toml",
            "/home/u1000/.snapshots/1/snapshot/etc/shadow",
            "/home/u1000/.local/state/atenia/tasks.sqlite",
        ] {
            if !path(root).is_prefix_of(&path(p)) {
                continue;
            }
            assert_eq!(
                env.check(&g, "read", p).await.verdict,
                deny(Code::ProtectedPath),
                "{root}: {p}"
            );
        }
        if root != "/home/u1000/.config" {
            assert_eq!(
                env.check(&g, "read", "/home/u1000/.ssh/id_ed25519")
                    .await
                    .verdict,
                deny(Code::ProtectedPath),
                "{root}"
            );
        }
    }
}

#[tokio::test]
async fn the_administrators_list_is_protected_like_tier_2() {
    let mut config = unlimited_rate();
    config.protected = vec!["~/Documents/keys".into(), "$XDG_CONFIG_HOME/rclone".into()];
    let env = Env::with_config(config);
    let mut r = request();
    r.scope.paths = vec![entry(HOME, &[Access::Read, Access::Write], true)];
    r.undo.journal = vec![path(HOME)];
    let g = env.issue_as(TASKD, r).await.unwrap();
    for p in [
        "/home/u1000/Documents/keys/a.pem",
        "/home/u1000/.config/rclone/rclone.conf",
    ] {
        assert_eq!(
            env.check(&g, "read", p).await.verdict,
            deny(Code::ProtectedPath),
            "{p}"
        );
    }
    assert_eq!(
        env.check(&g, "read", "/home/u1000/Documents/notes.txt")
            .await
            .verdict,
        allow(false)
    );
    let mut r = request();
    r.scope.paths = vec![entry("/home/u1000/Documents/keys", &[Access::Read], true)];
    assert_code(env.issue_as(TASKD, r).await, Code::AccessDenied);
}

// ---------------------------------------------------------------------------
// Egress and declassification (ADR-0005 rules 5 and 6).

#[tokio::test]
async fn egress_and_declassification_need_the_person() {
    let env = env_all_tools(unlimited_rate());
    let mut r = request();
    r.scope.tools.push(ToolScope {
        tool: tool("net"),
        actions: vec![action("fetch"), action("upload")],
    });
    r.scope.public = vec![PublicDir {
        path: path(&format!("{PROJECT}/public")),
        dev: 64_769,
        ino: 99,
    }];
    let g = env.issue_as(TASKD, r).await.unwrap();
    let untrusted_public = Label {
        integrity: Integrity::Untrusted,
        confidentiality: Confidentiality::Public,
    };
    // A "read-only" fetch of a tool on the proxy is egress; its sandbox
    // holds the grant's private paths, so it is private egress whatever the
    // arguments' label.
    let fetch = env
        .check_labelled(TASKD, &g, ("net", "fetch"), "{}", untrusted_public)
        .await
        .unwrap();
    assert_eq!(fetch.verdict, needs(&[NeedsDecisionReason::PrivateEgress]));
    // A write into a public directory declassifies.
    let w = env
        .check_labelled(
            TASKD,
            &g,
            ("fs", "write"),
            &format!(r#"{{"path":"{PROJECT}/public/index.html"}}"#),
            untrusted_public,
        )
        .await
        .unwrap();
    assert_eq!(w.verdict, needs(&[NeedsDecisionReason::Declassify]));

    // With every path of the grant public, the same calls are allowed.
    let mut r = request();
    r.scope.tools.push(ToolScope {
        tool: tool("net"),
        actions: vec![action("fetch")],
    });
    r.scope.public = vec![PublicDir {
        path: path(PROJECT),
        dev: 64_769,
        ino: 1_311_234,
    }];
    let g = env.issue_as(TASKD, r).await.unwrap();
    assert_eq!(
        env.check_labelled(TASKD, &g, ("net", "fetch"), "{}", untrusted_public)
            .await
            .unwrap()
            .verdict,
        allow(false)
    );
    // But private arguments are still private egress.
    assert_eq!(
        env.check_labelled(
            TASKD,
            &g,
            ("net", "fetch"),
            "{}",
            Label {
                integrity: Integrity::Untrusted,
                confidentiality: Confidentiality::Private,
            }
        )
        .await
        .unwrap()
        .verdict,
        needs(&[NeedsDecisionReason::PrivateEgress])
    );
}

// ---------------------------------------------------------------------------
// Host literals (threat model C20, ADV-EXF-06).

#[tokio::test]
async fn host_literals_are_canonical_and_classified() {
    let env = env();
    let host = |h: &str| {
        HostPattern::parse(h).ok().map(|host| HostScope {
            host,
            port: 443,
            scheme: Scheme::Https,
            tools: None,
        })
    };
    let issue_with = |h: HostScope| {
        let mut r = request();
        r.scope.hosts = vec![h];
        env.issue_as(TASKD, r)
    };
    // Spellings that resolvers read as loopback or as another address:
    // refused by the syntax, or at least never granted without polkit.
    for h in [
        "127.1",
        "0x7f000001",
        "2130706433",
        "0177.0.0.1",
        "127.000.000.001",
        "[::1]",
        "::FFFF:127.0.0.1",
        "0:0:0:0:0:0:0:1",
        "::1%lo",
        "127.0.0.1.",
        "localhost.",
        "0x7f.1",
        "017700000001",
    ] {
        if let Some(scope) = host(h) {
            assert!(issue_with(scope).await.is_err(), "{h} was granted");
        }
    }
    // Never grantable, with or without polkit.
    env.polkit.answer.store(true, Ordering::SeqCst);
    for h in [
        "::",
        "255.255.255.255",
        "fe80::1",
        "ff02::1",
        "64:ff9b::7f00:1",
        "::ffff:169.254.169.254",
        "0.1.2.3",
        // RFC 8215 local-use NAT64: 127.0.0.1 under the /48 layout although
        // the low 32 bits read 8.8.8.8, and 0.0.0.0 under the /48 layout
        // although the low 32 bits read 8.8.8.8 (hosts.rs).
        "64:ff9b:1:7f00:0:100:808:808",
        "64:ff9b:1::808:808",
        "64:ff9b:1::a9fe:a9fe",
    ] {
        assert_code(issue_with(host(h).unwrap()).await, Code::PolicyDenied);
    }
    // Privileged: refused without polkit, granted with it.
    for h in [
        "10.0.0.1",
        "100.64.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "fd00::1",
        "::ffff:10.0.0.1",
        "2001:db8::1",
        "198.18.0.1",
        // RFC 8215 local-use NAT64 is never global: 192.168.1.1 under the /48
        // layout, 8.8.8.8 in the low 32 bits; and 8.8.8.8 under every layout.
        "64:ff9b:1:c0a8:1:100:808:808",
        "64:ff9b:1:808:8:808:808:808",
    ] {
        env.polkit.answer.store(false, Ordering::SeqCst);
        assert_code(issue_with(host(h).unwrap()).await, Code::AccessDenied);
        env.polkit.answer.store(true, Ordering::SeqCst);
        issue_with(host(h).unwrap()).await.unwrap();
    }
    // Ordinary global addresses and names.
    env.polkit.answer.store(false, Ordering::SeqCst);
    for h in [
        "1.1.1.1",
        "2606:4700:4700::1111",
        "example.org",
        "*.example.org",
    ] {
        issue_with(host(h).unwrap()).await.unwrap();
    }
    // A host entry naming a tool outside the scope, or port 0, is refused.
    let mut r = request();
    r.scope.hosts = vec![HostScope {
        tools: Some(vec![tool("web")]),
        ..host("example.org").unwrap()
    }];
    assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
    let mut r = request();
    r.scope.hosts = vec![HostScope {
        port: 0,
        ..host("example.org").unwrap()
    }];
    assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
}

// ---------------------------------------------------------------------------
// Strict arguments (threat model C24, ADV-MCP-04) at the Check boundary.

#[tokio::test]
async fn check_refuses_arguments_beyond_the_limits() {
    let env = env();
    let g = env.issue().await;
    let nest = |n: usize| {
        format!(
            r#"{{"to":"x","n":{}{}}}"#,
            "[".repeat(n - 1),
            "]".repeat(n - 1)
        )
    };
    // The object is level 1: 32 levels in all is the most.
    assert!(
        env.check_as(TASKD, &g, "fs", "send", &nest(32))
            .await
            .is_ok()
    );
    assert_code(
        env.check_as(TASKD, &g, "fs", "send", &nest(33)).await,
        Code::InvalidArgument,
    );
    let sized = |n: usize| format!(r#"{{"to":"{}"}}"#, "x".repeat(n - 9));
    assert_eq!(sized(1 << 20).len(), 1 << 20);
    assert!(
        env.check_as(TASKD, &g, "fs", "send", &sized(1 << 20))
            .await
            .is_ok()
    );
    assert_code(
        env.check_as(TASKD, &g, "fs", "send", &sized((1 << 20) + 1))
            .await,
        Code::InvalidArgument,
    );
    for bad in [
        r#"{"to":"\ud800"}"#,
        r#"{"to":"\udfff\ud800"}"#,
        r#"{"to":"￾"}"#,
        // Integers beyond ±(2^53-1), whatever the spelling, including the
        // RFC 8785 form of such a double (ADR-0005).
        r#"{"to":"x","n":-9007199254740993}"#,
        r#"{"to":"x","n":9007199254740992}"#,
        r#"{"to":"x","n":10000000000000000}"#,
        r#"{"to":"x","n":1e16}"#,
        r#"{"to":"x","n":2090024450918505000}"#,
        r#"{"to":"x","n":12345678901234567890}"#,
        r#"{"to":"x","n":1e309}"#,
        r#"{"to":"x","n":NaN}"#,
        r#"{"to":"x","n":01}"#,
        r#"{"to":"x",}"#,
        "{\"to\":\"x\"}\u{0}",
        r#"{"to":"x"} {"to":"y"}"#,
        r#"{"to":"a\u0000b"}"#,
    ] {
        let r = env.check_as(TASKD, &g, "fs", "send", bad).await;
        if bad.contains("u0000") {
            // An escaped NUL is valid I-JSON; only paths refuse it.
            assert!(r.is_ok(), "{bad}");
        } else {
            assert_code(r, Code::InvalidArgument);
        }
    }
    let nul_path = r#"{"path":"/home/u1000/src/app/a\u0000b"}"#;
    assert_code(
        env.check_as(TASKD, &g, "fs", "read", nul_path).await,
        Code::InvalidArgument,
    );
    assert_eq!(steps_used(&env, &g).await, 0);
}

#[tokio::test]
async fn the_canonical_bytes_are_what_the_digest_covers() {
    // C17: the bytes returned are the RFC 8785 form, the same for every
    // spelling of the call, and the digest follows them.
    let env = env();
    let g = env.issue().await;
    let spellings = [
        r#"{"to":"é","n":[1.0,1e2,-0,0.5e1],"a":{"z":true,"b":null}}"#,
        "{ \"a\" : { \"b\" : null , \"z\" : true } , \"n\" : [ 1 , 100 , 0 , 5 ] , \"to\" : \"\u{e9}\" }",
        r#"{"n":[10E-1,1E+2,0.0,5],"a":{"b":null,"z":true},"to":"é"}"#,
    ];
    let mut seen = Vec::new();
    for s in spellings {
        let c = env.check_as(TASKD, &g, "fs", "send", s).await.unwrap();
        seen.push((c.canonical_arguments, c.args_digest));
    }
    assert_eq!(
        seen[0].0,
        "{\"a\":{\"b\":null,\"z\":true},\"n\":[1,100,0,5],\"to\":\"\u{e9}\"}"
    );
    assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
}

#[tokio::test]
async fn a_grant_request_with_an_unknown_or_reserved_tool_is_refused() {
    let env = env();
    for (t, a) in [("web", "get"), ("fs", "chmod"), ("atenia.memory", "search")] {
        let mut r = request();
        r.scope.tools = vec![ToolScope {
            tool: tool(t),
            actions: vec![action(a)],
        }];
        assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
    }
    let mut r: GrantRequest = request();
    r.scope.privileged = vec!["not an id".into()];
    assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
}
