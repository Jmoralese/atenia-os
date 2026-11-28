//! Property tests of `Check` (T019 acceptance): no check is allowed outside
//! the grant's scope, after its expiry, once it is revoked or exhausted, or
//! beyond its budget; and the canonical form is stable.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_capd::digest::args_digest;
use atenia_capd::ijson::{self, JsonPointer};
use atenia_capd::manifest::{ActionManifest, Network, PathPointer, ToolManifest};
use atenia_capd::policy::{CheckInput, ExactMatch, Target, evaluate, extract_paths};
use atenia_capd::protect::{Protected, is_execution_point};
use atenia_proto::capability::{
    Access, AccessSet, Arguments, Capability, Grant, GrantPath, GrantState, PathScope, Preapproved,
    ProtectedAdditions, Scope, Sha256Digest, Snapshot, ToolScope, UndoCoverage, Usage, Verdict,
};
use atenia_proto::id::{GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::reversibility::Effect;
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
    #![proptest_config(ProptestConfig {
        cases: 2000,
        // Fixed, so a failure is the same on every machine.
        rng_algorithm: prop::test_runner::RngAlgorithm::ChaCha,
        rng_seed: prop::test_runner::RngSeed::Fixed(0x7019_0000),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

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

fn an_effect() -> impl Strategy<Value = Effect> {
    prop::sample::select(
        &[
            Effect::ReadOnly,
            Effect::Reversible,
            Effect::ReversibleIfUndo,
            Effect::Irreversible,
            Effect::Egress,
        ][..],
    )
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 2000,
        rng_algorithm: prop::test_runner::RngAlgorithm::ChaCha,
        rng_seed: prop::test_runner::RngSeed::Fixed(0x7019_0001),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// ADR-0005 rules 6 and 7, threat model C29: an approval or a
    /// preapproved entry of the exact call turns a needs_decision into an
    /// allow and nothing else. It never lifts a deny, an expiry, a revoke,
    /// the budget, the scope or a protected path.
    #[test]
    fn exact_matches_never_lift_a_deny(
        entries in prop::collection::vec(an_entry(), 0..4),
        state in a_state(),
        steps in 0u32..3,
        used in 0u32..3,
        at in 0u64..(2 * LIFE),
        target_path in a_path(),
        act in prop::sample::select(&["read", "write", "delete"][..]),
        approved in any::<bool>(),
        uses in 0u32..3,
        other_digest in any::<bool>(),
    ) {
        let mut g = grant(entries, state, used, steps);
        let protected = Protected::compute(&path("/home/u1000"), &ProtectedAdditions::default(), &[]);
        let ms = manifests();
        let fs = ms.tool(&tool("fs")).unwrap();
        let am = &fs.actions[&action(act)];
        let args = ijson::parse(&format!(r#"{{"path":"{target_path}"}}"#)).unwrap();
        let paths = extract_paths(am, &args).unwrap();
        let capability = Capability { tool: tool("fs"), action: action(act) };
        let digest = args_digest(&g.id, &capability.tool, &capability.action, &args);
        let entry_digest = if other_digest {
            Sha256Digest::parse(&"c".repeat(64)).unwrap()
        } else {
            digest.clone()
        };
        g.preapproved = vec![Preapproved {
            tool: tool("fs"),
            action: action(act),
            arguments: Arguments::from_json(&args.canonical()).unwrap(),
            uses,
            args_digest: entry_digest.clone(),
        }];
        let now = Timestamp::from_micros(ISSUED + at).unwrap();
        let input = CheckInput {
            grant: &g,
            capability: &capability,
            protected: &protected,
            target: Target::Tool { tool: fs, action: am },
            paths: &paths,
            labels: Label::default(),
            digest: &digest,
            approved,
            now,
        };
        let with = evaluate(&input);
        let mut plain: Grant = g.clone();
        plain.preapproved.clear();
        let without = evaluate(&CheckInput { grant: &plain, approved: false, ..input });
        let exact = approved || (uses > 0 && entry_digest == digest);
        match (&without.verdict, &with.verdict) {
            (Verdict::Deny { .. }, w) => prop_assert_eq!(w, &without.verdict),
            (Verdict::Allow { .. }, Verdict::Allow { exact_match }) => {
                prop_assert_eq!(*exact_match, exact);
            }
            (Verdict::NeedsDecision { .. }, Verdict::Allow { exact_match }) => {
                prop_assert!(exact && *exact_match);
            }
            (Verdict::NeedsDecision { .. }, Verdict::NeedsDecision { .. }) => {
                prop_assert!(!exact);
            }
            (w, x) => prop_assert!(false, "{:?} became {:?}", w, x),
        }
        if let Verdict::Allow { .. } = with.verdict {
            prop_assert_eq!(g.state, GrantState::Active);
            prop_assert!(now < g.expires_at);
            prop_assert!(g.usage.steps < g.budget.steps);
            for (p, a) in &paths {
                prop_assert!(covered(&g, p, *a));
                prop_assert!(!protected.is_never_grantable(p));
            }
            // The use it consumes is the one that matched.
            match with.consume {
                Some(ExactMatch::Approval) => prop_assert!(approved),
                Some(ExactMatch::Preapproved(0)) => {
                    prop_assert!(!approved && uses > 0 && entry_digest == digest);
                }
                None => prop_assert!(!exact),
                Some(other) => prop_assert!(false, "consumes {:?}", other),
            }
        }
    }

    /// Threat model C25 and ADV-INJ-03: the class of a file change comes
    /// from the action's pointers, never from its declared effect, also for
    /// a manifest the loader would have refused (capd does not rely on it).
    #[test]
    fn a_file_change_is_reversible_only_when_journaled_and_covered(
        effect in an_effect(),
        journal in any::<bool>(),
        access in prop::sample::select(&[Access::Write, Access::Create, Access::Delete][..]),
        target_path in a_path(),
        journal_root in a_path(),
        snapshot_root in prop::option::of(a_path()),
    ) {
        let mut g = grant(vec![PathScope {
            path: path("/home/u1000"),
            access: AccessSet::new(ACCESS).unwrap(),
            recursive: true,
            dev: 1,
            ino: 2,
            mount_id: 3,
        }], GrantState::Active, 0, 10);
        g.scope.tools[0].actions = vec![action("change")];
        g.undo = UndoCoverage {
            snapshots: snapshot_root
                .iter()
                .map(|p| Snapshot { config: "home".into(), path: p.clone(), excluded: Vec::new() })
                .collect(),
            journal: vec![journal_root.clone()],
        };
        let am = ActionManifest {
            effect,
            journal,
            paths: vec![PathPointer { pointer: JsonPointer::parse("/path").unwrap(), access }],
        };
        let tm = ToolManifest {
            network: Network::None,
            actions: [(action("change"), am.clone())].into_iter().collect(),
        };
        let protected = Protected::compute(&path("/home/u1000"), &ProtectedAdditions::default(), &[]);
        let args = ijson::parse(&format!(r#"{{"path":"{target_path}"}}"#)).unwrap();
        let paths = extract_paths(&am, &args).unwrap();
        let capability = Capability { tool: tool("fs"), action: action("change") };
        let e = evaluate(&CheckInput {
            grant: &g,
            capability: &capability,
            protected: &protected,
            target: Target::Tool { tool: &tm, action: &am },
            paths: &paths,
            labels: Label::default(),
            digest: &Sha256Digest::parse(&"d".repeat(64)).unwrap(),
            approved: false,
            now: Timestamp::from_micros(ISSUED + 1).unwrap(),
        });
        if let Verdict::Allow { .. } = e.verdict {
            let by_snapshot = snapshot_root.as_ref().is_some_and(|s| s.is_prefix_of(&target_path));
            let by_journal = journal_root.is_prefix_of(&target_path);
            prop_assert!(effect != Effect::Irreversible, "an irreversible action was allowed");
            prop_assert!(journal, "allowed without journal = true");
            prop_assert!(by_snapshot || by_journal, "allowed without undo");
            prop_assert!(!is_execution_point(&target_path), "{} is tier 3", target_path);
            prop_assert!(protected.tier2_roots(&target_path).is_empty(), "{} is tier 2", target_path);
            // taskd journals the path exactly when only the journal covers it.
            let want: Vec<GrantPath> = if by_snapshot { Vec::new() } else { vec![target_path.clone()] };
            prop_assert_eq!(e.journal_paths, want);
        }
    }

    /// Threat model C17: the canonical bytes capd returns are themselves
    /// arguments capd accepts, and a fixed point. taskd forwards these bytes
    /// and may check them again (an approval, a retried call), so capd
    /// must never return a form it would refuse. Unlike
    /// `canonical_form_is_stable`, every finite double is drawn, including
    /// those between 2^53 and 1e21, which RFC 8785 writes as integers. A
    /// number is accepted exactly when its magnitude is at most 2^53-1
    /// (ADR-0005: every double beyond is an integer outside the range), in
    /// the spelling serde_json writes and in the one RFC 8785 writes.
    #[test]
    fn the_canonical_form_of_any_accepted_number_is_accepted(f in any::<f64>().prop_filter("finite", |f| f.is_finite())) {
        let in_range = f.abs() <= ijson::MAX_SAFE_INTEGER;
        for text in [
            format!("{{\"n\":{}}}", serde_json::to_string(&f).unwrap()),
            format!("{{\"n\":{}}}", ijson::format_number(f)),
        ] {
            match ijson::parse(&text) {
                Ok(v) => {
                    prop_assert!(in_range, "{} is accepted beyond ±(2^53-1)", text);
                    let canonical = v.canonical();
                    let again = ijson::parse(&canonical);
                    prop_assert!(again.is_ok(), "{} canonicalizes to {}, which is refused: {:?}", text, canonical, again);
                    prop_assert_eq!(again.unwrap().canonical(), canonical);
                }
                Err(e) => {
                    prop_assert!(!in_range, "{} is refused within ±(2^53-1): {:?}", text, e);
                    prop_assert_eq!(e.kind, ijson::JsonErrorKind::IntegerOutOfRange);
                }
            }
        }
    }
}

/// A fixed example of the property above, so the failure is plain: `1e16`
/// is an integer beyond ±(2^53-1) whatever its spelling, so capd refuses it
/// and never has to accept its canonical form `10000000000000000`.
#[test]
fn integers_beyond_the_safe_range_are_refused_in_every_spelling() {
    for spelling in [
        "1e16",
        "10000000000000000",
        "1E16",
        "1.0e16",
        "10000000000000000.0",
    ] {
        let err = ijson::parse(&format!("{{\"n\":{spelling}}}")).unwrap_err();
        assert_eq!(
            err.kind,
            ijson::JsonErrorKind::IntegerOutOfRange,
            "{spelling}"
        );
    }
    let canonical = ijson::parse(r#"{"n":1e15}"#).unwrap().canonical();
    assert_eq!(canonical, r#"{"n":1000000000000000}"#);
    assert!(ijson::parse(&canonical).is_ok());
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
