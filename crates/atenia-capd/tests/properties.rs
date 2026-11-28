//! Property tests of `Check` (T019 acceptance): no check is allowed outside
//! the grant's scope, after its expiry, once it is revoked or exhausted, or
//! beyond its budget; and the canonical form is stable.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_capd::ijson;
use atenia_capd::policy::{CheckInput, Target, evaluate, extract_paths};
use atenia_capd::protect::Protected;
use atenia_proto::capability::{
    Access, AccessSet, Capability, Grant, GrantPath, GrantState, PathScope, ProtectedAdditions,
    Scope, Sha256Digest, ToolScope, UndoCoverage, Usage, Verdict,
};
use atenia_proto::id::{GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::time::Timestamp;
use common::{action, budget, manifests, path, tool};
use proptest::prelude::*;

const NAMES: &[&str] = &[
    "a", "b", "src", ".git", "config", ".ssh", ".config", "atenia", "x.txt",
];
const ACCESS: &[Access] = &[Access::Read, Access::Write, Access::Create, Access::Delete];

fn a_path() -> impl Strategy<Value = GrantPath> {
    prop::collection::vec(prop::sample::select(NAMES), 0..4).prop_map(|parts| {
        let mut s = String::from("/home/u1000");
        for p in parts {
            s.push('/');
            s.push_str(p);
        }
        path(&s)
    })
}

fn an_access_set() -> impl Strategy<Value = AccessSet> {
    prop::sample::subsequence(ACCESS, 1..=ACCESS.len()).prop_map(|l| AccessSet::new(&l).unwrap())
}

fn an_entry() -> impl Strategy<Value = PathScope> {
    (a_path(), an_access_set(), any::<bool>()).prop_map(|(path, access, recursive)| PathScope {
        path,
        access,
        recursive,
        dev: 1,
        ino: 2,
        mount_id: 3,
    })
}

fn a_state() -> impl Strategy<Value = GrantState> {
    prop::sample::select(
        &[
            GrantState::Active,
            GrantState::Active,
            GrantState::Active,
            GrantState::Revoked,
            GrantState::Expired,
            GrantState::Exhausted,
        ][..],
    )
}

const ISSUED: u64 = common::T0;
const LIFE: u64 = 600_000_000;

fn grant(paths: Vec<PathScope>, state: GrantState, steps_used: u32, steps: u32) -> Grant {
    Grant {
        id: GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab70").unwrap(),
        task_id: TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab71").unwrap(),
        owner_uid: 1000,
        issued_at: Timestamp::from_micros(ISSUED).unwrap(),
        expires_at: Timestamp::from_micros(ISSUED + LIFE).unwrap(),
        state,
        scope: Scope {
            paths,
            tools: vec![ToolScope {
                tool: tool("fs"),
                actions: vec![action("read"), action("write"), action("delete")],
            }],
            ..Scope::default()
        },
        budget: budget(steps),
        usage: Usage {
            steps: steps_used,
            ..Usage::default()
        },
        preapproved: Vec::new(),
        undo: UndoCoverage {
            snapshots: Vec::new(),
            journal: vec![path("/home/u1000")],
        },
    }
}

fn covered(g: &Grant, p: &GrantPath, a: Access) -> bool {
    g.scope
        .paths
        .iter()
        .any(|e| e.access.contains(a) && (e.path == *p || (e.recursive && e.path.is_prefix_of(p))))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn no_allow_outside_scope_or_lifetime(
        entries in prop::collection::vec(an_entry(), 0..4),
        state in a_state(),
        steps in 0u32..4,
        used in 0u32..4,
        at in 0u64..(2 * LIFE),
        target_path in a_path(),
        act in prop::sample::select(&["read", "write", "delete"][..]),
        approved in any::<bool>(),
    ) {
        let g = grant(entries, state, used, steps);
        let home = path("/home/u1000");
        let protected = Protected::compute(&home, &ProtectedAdditions::default(), &[]);
        let ms = manifests();
        let fs = ms.tool(&tool("fs")).unwrap();
        let am = &fs.actions[&action(act)];
        let args = ijson::parse(&format!(r#"{{"path":"{target_path}"}}"#)).unwrap();
        let paths = extract_paths(am, &args).unwrap();
        let capability = Capability { tool: tool("fs"), action: action(act) };
        let digest = Sha256Digest::parse(&"a".repeat(64)).unwrap();
        let now = Timestamp::from_micros(ISSUED + at).unwrap();
        let e = evaluate(&CheckInput {
            grant: &g,
            capability: &capability,
            protected: &protected,
            target: Target::Tool { tool: fs, action: am },
            paths: &paths,
            labels: Label::default(),
            digest: &digest,
            approved,
            now,
        });
        if let Verdict::Allow { .. } = e.verdict {
            prop_assert_eq!(g.state, GrantState::Active);
            prop_assert!(now < g.expires_at);
            prop_assert!(g.usage.steps < g.budget.steps);
            prop_assert!(e.debit_step);
            for (p, a) in &paths {
                prop_assert!(covered(&g, p, *a), "{} {:?} allowed outside the scope", p, a);
                prop_assert!(!protected.is_never_grantable(p), "{} is never grantable", p);
            }
        }
        let allowed = matches!(e.verdict, Verdict::Allow { .. });
        if !allowed {
            prop_assert!(e.consume.is_none() && !e.debit_step);
        }
        // Approval only ever turns a needs_decision into an allow: it never
        // lifts a deny.
        let without = evaluate(&CheckInput {
            grant: &g,
            capability: &capability,
            protected: &protected,
            target: Target::Tool { tool: fs, action: am },
            paths: &paths,
            labels: Label::default(),
            digest: &digest,
            approved: false,
            now,
        });
        if let Verdict::Deny { reason } = without.verdict {
            prop_assert_eq!(e.verdict, Verdict::Deny { reason });
        }
    }

    #[test]
    fn a_tool_outside_the_scope_is_never_allowed(
        target_path in a_path(),
    ) {
        let mut g = grant(vec![PathScope {
            path: path("/home/u1000"),
            access: AccessSet::new(ACCESS).unwrap(),
            recursive: true,
            dev: 1,
            ino: 2,
            mount_id: 3,
        }], GrantState::Active, 0, 10);
        g.scope.tools[0].actions.retain(|a| a.as_str() == "read");
        let protected = Protected::compute(&path("/home/u1000"), &ProtectedAdditions::default(), &[]);
        let ms = manifests();
        let fs = ms.tool(&tool("fs")).unwrap();
        let am = &fs.actions[&action("write")];
        let args = ijson::parse(&format!(r#"{{"path":"{target_path}"}}"#)).unwrap();
        let paths = extract_paths(am, &args).unwrap();
        let e = evaluate(&CheckInput {
            grant: &g,
            capability: &Capability { tool: tool("fs"), action: action("write") },
            protected: &protected,
            target: Target::Tool { tool: fs, action: am },
            paths: &paths,
            labels: Label::default(),
            digest: &Sha256Digest::parse(&"b".repeat(64)).unwrap(),
            approved: true,
            now: Timestamp::from_micros(ISSUED + 1).unwrap(),
        });
        let allowed = matches!(e.verdict, Verdict::Allow { .. });
        prop_assert!(!allowed, "write allowed with only read in scope");
    }

    /// The canonical form is a fixed point, and agrees with serde_json on
    /// what the value is.
    #[test]
    fn canonical_form_is_stable(v in json_value()) {
        let text = serde_json::to_string(&v).unwrap();
        let parsed = ijson::parse(&text).unwrap();
        let canonical = parsed.canonical();
        prop_assert_eq!(&ijson::parse(&canonical).unwrap().canonical(), &canonical);
        let back: serde_json::Value = serde_json::from_str(&canonical).unwrap();
        prop_assert_eq!(as_doubles(back), as_doubles(v));
    }
}

/// Every number as a double: I-JSON numbers are doubles, so `1` and `1.0`
/// are the same value.
fn as_doubles(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        J::Number(n) => n.as_f64().map_or(J::Null, |f| {
            serde_json::Number::from_f64(f + 0.0).map_or(J::Null, J::Number)
        }),
        J::Array(a) => J::Array(a.into_iter().map(as_doubles).collect()),
        J::Object(m) => J::Object(m.into_iter().map(|(k, v)| (k, as_doubles(v))).collect()),
        other => other,
    }
}

fn json_value() -> impl Strategy<Value = serde_json::Value> {
    use serde_json::Value as J;
    let leaf = prop_oneof![
        Just(J::Null),
        any::<bool>().prop_map(J::Bool),
        (-(1i64 << 53) + 1..(1i64 << 53)).prop_map(J::from),
        any::<f64>()
            .prop_filter("finite, below 2^53", |f| f.is_finite() && f.abs() < 9.0e15)
            .prop_map(J::from),
        "[a-zA-Z0-9 \\\\\"\u{e9}\u{1f600}\n\t]{0,8}".prop_map(J::String),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(J::Array),
            prop::collection::btree_map("[a-z\u{e9}]{0,4}", inner, 0..4)
                .prop_map(|m| J::Object(m.into_iter().collect())),
        ]
    })
}
