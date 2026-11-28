//! A model-based property test of capd's service (T019 acceptance: "no
//! check passes outside the grant's scope or after expiry"; ADV-GRT-01).
//!
//! Unlike `properties.rs`, which tests the pure policy, this drives the
//! whole service through random sequences of `Check`, `RecordApproval`,
//! `Charge`, `Revoke` and the passing of time, with the store in between,
//! and checks every answer against a model kept by the test: no `allow`
//! outside the scope, at or after expiry, after a revoke, beyond the steps
//! or token budget, or for an irreversible call without an approval of its
//! exact bytes; and a grant that has ended never comes back.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "each test reads as one scenario, top to bottom"
)]

mod common;

use std::sync::atomic::Ordering;

use atenia_capd::protect::{Protected, is_execution_point};
use atenia_proto::capability::{
    Access, AccessSet, Expiry, GrantPath, GrantState, PathScope, ProtectedAdditions, ToolScope,
    Verdict,
};
use atenia_proto::catalog::Code;
use atenia_proto::dbus::capabilities::{Capabilities1Service, ChargeAmounts};
use atenia_proto::id::{CheckId, DecisionId};
use atenia_proto::time::Timestamp;
use common::{Env, T0, TASKD, action, caller, path, request, tool, unlimited_rate};
use proptest::prelude::*;

const HOME: &str = "/home/u1000";
const NAMES: &[&str] = &[
    "a", "src", ".git", "config", ".ssh", ".config", "atenia", "x",
];
const ACCESS: &[Access] = &[Access::Read, Access::Write, Access::Create, Access::Delete];
const ACTIONS: &[&str] = &["read", "write", "delete", "send"];

fn a_path() -> impl Strategy<Value = String> {
    (
        prop::sample::select(&[HOME, HOME, HOME, "/etc", "/home/u1001"][..]),
        prop::collection::vec(prop::sample::select(NAMES), 0..4),
    )
        .prop_map(|(root, parts)| {
            let mut s = root.to_owned();
            for p in parts {
                s.push('/');
                s.push_str(p);
            }
            s
        })
}

fn an_entry() -> impl Strategy<Value = (String, Vec<Access>, bool)> {
    (
        a_path().prop_filter("in the home", |p| p.starts_with(HOME)),
        prop::sample::subsequence(ACCESS, 1..=ACCESS.len()),
        any::<bool>(),
    )
}

#[derive(Debug, Clone)]
enum Op {
    Check {
        act: &'static str,
        file: String,
        to: u8,
    },
    Approve,
    Charge(u64),
    Advance(u64),
    Revoke,
}

fn an_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (prop::sample::select(ACTIONS), a_path(), 0u8..3)
            .prop_map(|(act, file, to)| Op::Check { act, file, to }),
        2 => Just(Op::Approve),
        1 => (0u64..600).prop_map(Op::Charge),
        2 => (0u64..400).prop_map(Op::Advance),
        1 => Just(Op::Revoke),
    ]
}

/// What the test knows about the grant.
#[derive(Debug)]
struct Model {
    entries: Vec<(GrantPath, AccessSet, bool)>,
    actions: Vec<&'static str>,
    steps: u32,
    used: u32,
    tokens: u64,
    expires_at: u64,
    revoked: bool,
    /// Unused approvals, by the digest they were recorded for.
    approvals: Vec<String>,
    /// The last `needs_decision`: its check and digest.
    pending: Option<(CheckId, String)>,
    ended: bool,
}

const TOKENS: u64 = 1_000;

fn covered(m: &Model, protected: &Protected, p: &GrantPath, a: Access) -> bool {
    if protected.is_never_grantable(p) {
        return false;
    }
    let roots = protected.tier2_roots(p);
    m.entries.iter().any(|(e, access, recursive)| {
        access.contains(a)
            && (e == p || (*recursive && e.is_prefix_of(p)))
            && roots.iter().all(|r| r.is_prefix_of(e))
    })
}

fn run(
    entries: &[(String, Vec<Access>, bool)],
    actions: Vec<&'static str>,
    steps: u32,
    life: u64,
    ops: Vec<Op>,
) -> Result<(), TestCaseError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let env = Env::with_config(unlimited_rate());
    // Tier-2 entries are granted by polkit; tier 1 is never granted.
    env.polkit.answer.store(true, Ordering::SeqCst);
    let mut r = request();
    r.scope.paths = entries
        .iter()
        .map(|(p, a, rec)| PathScope {
            path: path(p),
            access: AccessSet::new(a).unwrap(),
            recursive: *rec,
            dev: 1,
            ino: 2,
            mount_id: 3,
        })
        .collect();
    r.scope.tools = if actions.is_empty() {
        Vec::new()
    } else {
        vec![ToolScope {
            tool: tool("fs"),
            actions: actions.iter().map(|a| action(a)).collect(),
        }]
    };
    r.budget.steps = steps;
    r.budget.input_tokens = TOKENS;
    r.undo.journal = vec![path(HOME)];
    r.expiry = Expiry::At(Timestamp::from_micros(T0 + life * 1_000_000).unwrap());
    let Ok(g) = rt.block_on(env.issue_as(TASKD, r.clone())) else {
        // A tier-1 entry: Issue refuses it, and there is nothing to check.
        let protected = Protected::compute(&path(HOME), &ProtectedAdditions::default(), &[]);
        prop_assert!(
            r.scope
                .paths
                .iter()
                .any(|e| protected.is_never_grantable(&e.path)),
            "Issue refused an ordinary request"
        );
        return Ok(());
    };
    let protected = Protected::compute(&path(HOME), &ProtectedAdditions::default(), &[]);
    let mut m = Model {
        entries: r
            .scope
            .paths
            .iter()
            .map(|e| (e.path.clone(), e.access, e.recursive))
            .collect(),
        actions,
        steps,
        used: 0,
        tokens: 0,
        expires_at: T0 + life * 1_000_000,
        revoked: false,
        approvals: Vec::new(),
        pending: None,
        ended: false,
    };

    for op in ops {
        let now = env.now.load(Ordering::SeqCst);
        match op {
            Op::Advance(s) => env.advance(s),
            Op::Revoke => {
                rt.block_on(env.capd.revoke(caller(TASKD), g.clone(), String::new()))
                    .unwrap();
                // A revoke changes only an active grant: an expired or
                // exhausted one stays as it is.
                if !m.revoked && now < m.expires_at && m.tokens < TOKENS {
                    m.revoked = true;
                }
            }
            Op::Charge(n) => {
                let r = rt.block_on(env.capd.charge(
                    caller(ROUTERD_NAME),
                    g.clone(),
                    ChargeAmounts {
                        input_tokens: n,
                        ..ChargeAmounts::default()
                    },
                ));
                let usable = !m.revoked && now < m.expires_at && m.tokens < TOKENS;
                prop_assert_eq!(r.is_ok(), usable, "charge {} at {}: {:?}", n, now, r);
                if r.is_ok() {
                    m.tokens = m.tokens.saturating_add(n);
                }
            }
            Op::Approve => {
                let Some((check, digest)) = m.pending.take() else {
                    continue;
                };
                let r = rt.block_on(env.capd.record_approval(
                    caller(TASKD),
                    g.clone(),
                    check,
                    DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab60").unwrap(),
                ));
                if r.is_ok() {
                    prop_assert!(!m.revoked && now < m.expires_at && m.tokens < TOKENS);
                    m.approvals.push(digest);
                }
            }
            Op::Check { act, file, to } => {
                let args = if act == "send" {
                    format!(r#"{{"to":"{to}"}}"#)
                } else {
                    format!(r#"{{"path":"{file}"}}"#)
                };
                let c = rt
                    .block_on(env.check_as(TASKD, &g, "fs", act, &args))
                    .unwrap();
                let ended = m.revoked || now >= m.expires_at || m.tokens >= TOKENS;
                match &c.verdict {
                    Verdict::Allow { exact_match } => {
                        prop_assert!(!m.ended && !ended, "allow after the grant ended: {:?}", m);
                        prop_assert!(m.actions.contains(&act), "{} is not in scope", act);
                        prop_assert!(m.used < m.steps, "allow beyond the steps");
                        m.used += 1;
                        let digest = c.args_digest.as_str().to_owned();
                        let approved = m.approvals.iter().position(|d| *d == digest);
                        if *exact_match {
                            // An approval, used once (no preapproved here).
                            let i = approved.ok_or_else(|| {
                                TestCaseError::fail("exact match without an approval")
                            })?;
                            m.approvals.remove(i);
                        } else {
                            prop_assert!(approved.is_none(), "an approval was not used");
                        }
                        if act == "send" {
                            prop_assert!(*exact_match, "irreversible without approval");
                        } else {
                            let p = path(&file);
                            let a = match act {
                                "read" => Access::Read,
                                "write" => Access::Write,
                                _ => Access::Delete,
                            };
                            prop_assert!(
                                covered(&m, &protected, &p, a),
                                "{} {} outside the scope",
                                act,
                                p
                            );
                            if a != Access::Read && !*exact_match {
                                prop_assert!(
                                    !is_execution_point(&p) && protected.tier2_roots(&p).is_empty(),
                                    "{} {} is irreversible",
                                    act,
                                    p
                                );
                                prop_assert_eq!(&c.journal_paths, &vec![p.clone()]);
                            }
                        }
                    }
                    Verdict::Deny { reason } => {
                        if ended || m.ended {
                            m.ended = true;
                            prop_assert!(
                                matches!(
                                    reason,
                                    Code::Revoked | Code::Expired | Code::BudgetExhausted
                                ),
                                "an ended grant denied with {:?}",
                                reason
                            );
                        }
                    }
                    Verdict::NeedsDecision { .. } => {
                        prop_assert!(!m.ended && !ended, "needs_decision after the grant ended");
                        m.pending = Some((c.check_id.clone(), c.args_digest.as_str().to_owned()));
                    }
                }
                if ended {
                    m.ended = true;
                }
            }
        }
    }
    let grant = rt.block_on(env.capd.get(caller(TASKD), g)).unwrap();
    prop_assert_eq!(grant.usage.steps, m.used);
    if m.revoked {
        prop_assert_eq!(grant.state, GrantState::Revoked);
    }
    Ok(())
}

const ROUTERD_NAME: &str = common::ROUTERD;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 400,
        // Fixed, so a failure is the same on every machine.
        rng_algorithm: prop::test_runner::RngAlgorithm::ChaCha,
        rng_seed: prop::test_runner::RngSeed::Fixed(0x7019_ca9d),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn the_service_never_allows_outside_the_grant(
        entries in prop::collection::vec(an_entry(), 0..4),
        actions in prop::sample::subsequence(ACTIONS, 0..=ACTIONS.len()),
        steps in 0u32..6,
        life in 1u64..1_200,
        ops in prop::collection::vec(an_op(), 1..30),
    ) {
        run(&entries, actions, steps, life, ops)?;
    }
}
