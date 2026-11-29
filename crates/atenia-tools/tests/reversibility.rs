//! Every action's reversibility is declared in its manifest and tested
//! (T021 acceptance): the manifests in `data/tools/` parse under the
//! toolhost's schema and capd's rules, declare exactly the effect, journal
//! and pointers below, and capd's own policy (`atenia_capd::policy`) gives
//! each action the class ADR-0005 rule 5 and ADR-0009 say it must have, with
//! and without undo coverage.
//!
//! That the writing actions keep their manifest's `journal = true` promise
//! (they change only the paths their pointers name) is tested on the
//! programs themselves in `tests/fs.rs`.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::BTreeSet;

use atenia_capd::ijson::{self, JsonPointer};
use atenia_capd::manifest::{Manifests, parse_manifest};
use atenia_capd::policy::{CheckInput, Target, evaluate, extract_paths};
use atenia_capd::protect::Protected;
use atenia_proto::capability::{
    Access, AccessSet, ActionName, Budget, Capability, Currency, Grant, GrantPath, GrantState,
    Money, NeedsDecisionReason, PathScope, ProtectedAdditions, Scope, Sha256Digest, ToolId,
    ToolScope, UndoCoverage, Usage, Verdict,
};
use atenia_proto::id::{GrantId, TaskId};
use atenia_proto::label::{Confidentiality, Integrity, Label};
use atenia_proto::reversibility::Effect;
use atenia_proto::time::Timestamp;
use atenia_toolhost::manifest::{Network, parse};

const FS: &str = include_str!("../../../data/tools/fs.toml");
const SYS: &str = include_str!("../../../data/tools/sys.toml");
const WEB: &str = include_str!("../../../data/tools/web.toml");

const HOME: &str = "/home/u1000";
const PROJECT: &str = "/home/u1000/src/app";

/// Tool, action, effect, journal, and pointers with their access.
type Row = (
    &'static str,
    &'static str,
    Effect,
    bool,
    Vec<(&'static str, Access)>,
);

/// What each action declares: effect, journal, and its pointers with their
/// access. This table is the reviewable statement of every action's
/// reversibility; the manifests must say exactly this.
fn declared() -> Vec<Row> {
    let read = |p| vec![(p, Access::Read)];
    vec![
        ("fs", "list", Effect::ReadOnly, false, read("/path")),
        ("fs", "read", Effect::ReadOnly, false, read("/path")),
        ("fs", "search", Effect::ReadOnly, false, read("/path")),
        (
            "fs",
            "write",
            Effect::ReversibleIfUndo,
            true,
            vec![("/path", Access::Write)],
        ),
        (
            "fs",
            "create",
            Effect::ReversibleIfUndo,
            true,
            vec![("/path", Access::Create)],
        ),
        (
            "fs",
            "move",
            Effect::ReversibleIfUndo,
            true,
            vec![("/from", Access::Delete), ("/to", Access::Create)],
        ),
        (
            "fs",
            "delete",
            Effect::ReversibleIfUndo,
            true,
            vec![("/path", Access::Delete)],
        ),
        (
            "fs",
            "delete_permanently",
            Effect::Irreversible,
            false,
            vec![("/path", Access::Delete)],
        ),
        ("sys", "overview", Effect::ReadOnly, false, vec![]),
        ("sys", "disk_usage", Effect::ReadOnly, false, read("/path")),
        ("web", "fetch", Effect::Egress, false, vec![]),
    ]
}

#[test]
fn the_manifests_parse_and_declare_every_action_as_the_table_says() {
    let mut seen = BTreeSet::new();
    for (text, id, exec, network) in [
        (
            FS,
            "fs",
            "/usr/lib/atenia/tools/atenia-tool-fs",
            Network::None,
        ),
        (
            SYS,
            "sys",
            "/usr/lib/atenia/tools/atenia-tool-sys",
            Network::None,
        ),
        (
            WEB,
            "web",
            "/usr/lib/atenia/tools/atenia-tool-web",
            Network::Proxy,
        ),
    ] {
        let m = parse(text).unwrap();
        assert_eq!(m.id.as_str(), id);
        assert_eq!(m.exec.to_str().unwrap(), exec);
        assert_eq!(m.network, network, "{id}");
        assert!(
            m.speaks_modern() && m.legacy_revisions().is_empty(),
            "{id} speaks 2026-07-28 only"
        );
        // Output always untrusted, and private (ADR-0012).
        assert_eq!(m.output_integrity, Integrity::Untrusted, "{id}");
        assert_eq!(m.output_confidentiality, Confidentiality::Private, "{id}");
        // capd reads the same file the same way.
        let (capd_id, capd_tool) = parse_manifest(text).unwrap();
        assert_eq!(capd_id.as_str(), id);
        assert_eq!(capd_tool.actions.len(), m.actions.len());
        for (name, action) in &m.actions {
            let row = declared()
                .into_iter()
                .find(|(t, a, ..)| *t == id && *a == name.as_str())
                .unwrap_or_else(|| panic!("{id}.{name} is not in the table"));
            assert_eq!(action.effect, row.2, "{id}.{name} effect");
            assert_eq!(action.journal, row.3, "{id}.{name} journal");
            let pointers: Vec<(JsonPointer, Access)> = action
                .paths
                .iter()
                .map(|p| (p.pointer.clone(), p.access))
                .collect();
            let want: Vec<(JsonPointer, Access)> = row
                .4
                .iter()
                .map(|(p, a)| (JsonPointer::parse(p).unwrap(), *a))
                .collect();
            assert_eq!(pointers, want, "{id}.{name} pointers");
            assert_eq!(capd_tool.actions[name].effect, action.effect);
            assert_eq!(capd_tool.actions[name].journal, action.journal);
            seen.insert(format!("{id}.{name}"));
        }
    }
    let all: BTreeSet<String> = declared()
        .iter()
        .map(|(t, a, ..)| format!("{t}.{a}"))
        .collect();
    assert_eq!(
        seen, all,
        "every row of the table is an action of a manifest"
    );
}

fn path(s: &str) -> GrantPath {
    GrantPath::parse(s).unwrap()
}

fn grant(journal: bool) -> Grant {
    let tools = |t: &str, actions: &[&str]| ToolScope {
        tool: ToolId::parse(t).unwrap(),
        actions: actions
            .iter()
            .map(|a| ActionName::parse(a).unwrap())
            .collect(),
    };
    Grant {
        id: GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab70").unwrap(),
        task_id: TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab71").unwrap(),
        owner_uid: 1000,
        issued_at: Timestamp::from_micros(1_767_225_600_000_000).unwrap(),
        expires_at: Timestamp::from_micros(1_767_225_600_000_000 + 600_000_000).unwrap(),
        state: GrantState::Active,
        scope: Scope {
            paths: vec![PathScope {
                path: path(PROJECT),
                access: AccessSet::new(&[
                    Access::Read,
                    Access::Write,
                    Access::Create,
                    Access::Delete,
                ])
                .unwrap(),
                recursive: true,
                dev: 1,
                ino: 2,
                mount_id: 3,
            }],
            tools: vec![
                tools(
                    "fs",
                    &[
                        "list",
                        "read",
                        "search",
                        "write",
                        "create",
                        "move",
                        "delete",
                        "delete_permanently",
                    ],
                ),
                tools("sys", &["overview", "disk_usage"]),
                tools("web", &["fetch"]),
            ],
            ..Scope::default()
        },
        budget: Budget {
            steps: 100,
            input_tokens: 0,
            output_tokens: 0,
            money: Money {
                micros: 0,
                currency: Currency::parse("EUR").unwrap(),
            },
            wall_seconds: 600,
            memory_max_bytes: 1 << 30,
            cpu_quota_percent: 100,
            tasks_max: 32,
        },
        usage: Usage::default(),
        preapproved: Vec::new(),
        undo: UndoCoverage {
            snapshots: Vec::new(),
            journal: if journal {
                vec![path(PROJECT)]
            } else {
                Vec::new()
            },
        },
    }
}

/// capd's verdict for one call, and the paths it would have taskd journal.
fn check(g: &Grant, tool: &str, action: &str, args: &str, labels: Label) -> (Verdict, Vec<String>) {
    check_approved(g, tool, action, args, labels, false)
}

/// As [`check`], with `approved` set as taskd sets it for a call the person
/// approved in a decision.
fn check_approved(
    g: &Grant,
    tool: &str,
    action: &str,
    args: &str,
    labels: Label,
    approved: bool,
) -> (Verdict, Vec<String>) {
    let (manifests, errors) = Manifests::from_tools(
        [FS, SYS, WEB]
            .iter()
            .map(|t| parse_manifest(t).unwrap())
            .collect(),
    );
    assert!(errors.is_empty());
    let protected = Protected::compute(&path(HOME), &ProtectedAdditions::default(), &[]);
    let tm = manifests.tool(&ToolId::parse(tool).unwrap()).unwrap();
    let am = &tm.actions[&ActionName::parse(action).unwrap()];
    let value = ijson::parse(args).unwrap();
    let paths = extract_paths(am, &value).unwrap();
    let capability = Capability {
        tool: ToolId::parse(tool).unwrap(),
        action: ActionName::parse(action).unwrap(),
    };
    let digest = Sha256Digest::parse(&"a".repeat(64)).unwrap();
    let e = evaluate(&CheckInput {
        grant: g,
        capability: &capability,
        protected: &protected,
        target: Target::Tool {
            tool: tm,
            action: am,
        },
        paths: &paths,
        labels,
        digest: &digest,
        approved,
        now: Timestamp::from_micros(1_767_225_600_000_000 + 1).unwrap(),
    });
    (
        e.verdict,
        e.journal_paths
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
    )
}

fn allowed() -> Verdict {
    Verdict::Allow { exact_match: false }
}

fn needs(reasons: &[NeedsDecisionReason]) -> Verdict {
    Verdict::NeedsDecision {
        reasons: reasons.to_vec(),
    }
}

const NOTES: &str = r#"{"path":"/home/u1000/src/app/notes.txt"}"#;

#[test]
fn read_only_actions_are_allowed_and_journal_nothing() {
    for journal in [true, false] {
        let g = grant(journal);
        for (tool, action, args) in [
            ("fs", "list", r#"{"path":"/home/u1000/src/app"}"#),
            ("fs", "read", NOTES),
            (
                "fs",
                "search",
                r#"{"path":"/home/u1000/src/app","name":"x"}"#,
            ),
            ("sys", "overview", "{}"),
            ("sys", "disk_usage", r#"{"path":"/home/u1000/src/app"}"#),
        ] {
            assert_eq!(
                check(&g, tool, action, args, Label::default()),
                (allowed(), vec![]),
                "{tool}.{action}, journal {journal}"
            );
        }
    }
}

#[test]
fn writing_actions_are_reversible_where_the_journal_covers_them() {
    let g = grant(true);
    for (action, args, journaled) in [
        ("write", NOTES, vec!["/home/u1000/src/app/notes.txt"]),
        (
            "create",
            r#"{"path":"/home/u1000/src/app/new.txt"}"#,
            vec!["/home/u1000/src/app/new.txt"],
        ),
        (
            "move",
            r#"{"from":"/home/u1000/src/app/notes.txt","to":"/home/u1000/src/app/old.txt"}"#,
            vec![
                "/home/u1000/src/app/notes.txt",
                "/home/u1000/src/app/old.txt",
            ],
        ),
        ("delete", NOTES, vec!["/home/u1000/src/app/notes.txt"]),
    ] {
        let (verdict, paths) = check(&g, "fs", action, args, Label::default());
        assert_eq!(verdict, allowed(), "fs.{action}");
        assert_eq!(paths, journaled, "fs.{action}: taskd copies these first");
    }
}

#[test]
fn without_undo_every_writing_action_is_irreversible() {
    let g = grant(false);
    for (action, args) in [
        ("write", NOTES),
        ("create", r#"{"path":"/home/u1000/src/app/new.txt"}"#),
        (
            "move",
            r#"{"from":"/home/u1000/src/app/notes.txt","to":"/home/u1000/src/app/old.txt"}"#,
        ),
        ("delete", NOTES),
        ("delete_permanently", NOTES),
    ] {
        assert_eq!(
            check(&g, "fs", action, args, Label::default()).0,
            needs(&[NeedsDecisionReason::Irreversible]),
            "fs.{action}"
        );
    }
}

#[test]
fn delete_permanently_always_needs_a_decision_and_journals_nothing() {
    let (verdict, _) = check(
        &grant(true),
        "fs",
        "delete_permanently",
        NOTES,
        Label::default(),
    );
    assert_eq!(verdict, needs(&[NeedsDecisionReason::Irreversible]));
}

#[test]
fn a_journaled_write_to_a_repository_execution_point_is_still_irreversible() {
    let g = grant(true);
    for args in [
        r#"{"path":"/home/u1000/src/app/.git/config"}"#,
        r#"{"path":"/home/u1000/src/app/.envrc"}"#,
    ] {
        assert_eq!(
            check(&g, "fs", "write", args, Label::default()).0,
            needs(&[NeedsDecisionReason::Irreversible]),
            "{args}"
        );
    }
}

#[test]
fn a_fetch_is_egress_and_needs_a_decision_from_an_untrusted_private_context() {
    let g = grant(true);
    let args = r#"{"url":"https://example.org/"}"#;
    let untrusted_private = Label {
        integrity: Integrity::Untrusted,
        confidentiality: Confidentiality::Private,
    };
    assert_eq!(
        check(&g, "web", "fetch", args, untrusted_private).0,
        needs(&[NeedsDecisionReason::PrivateEgress])
    );
    let user_private = Label {
        integrity: Integrity::User,
        confidentiality: Confidentiality::Private,
    };
    assert_eq!(
        check(&g, "web", "fetch", args, user_private),
        (allowed(), vec![])
    );
}

const SUB: &str = "/home/u1000/src/app/sub";

/// The grant of [`grant`] with `journal` and `snapshots` as its undo.
fn grant_with(journal: &[&str], snapshots: Vec<atenia_proto::capability::Snapshot>) -> Grant {
    let mut g = grant(false);
    g.undo = UndoCoverage {
        snapshots,
        journal: journal.iter().map(|p| path(p)).collect(),
    };
    g
}

fn snapshot_of(p: &str, excluded: &[&str]) -> atenia_proto::capability::Snapshot {
    atenia_proto::capability::Snapshot {
        config: "home".to_owned(),
        path: path(p),
        excluded: excluded.iter().map(|x| path(x)).collect(),
    }
}

const WRITING: [(&str, &str); 4] = [
    ("write", NOTES),
    ("create", r#"{"path":"/home/u1000/src/app/new.txt"}"#),
    (
        "move",
        r#"{"from":"/home/u1000/src/app/notes.txt","to":"/home/u1000/src/app/old.txt"}"#,
    ),
    ("delete", NOTES),
];

#[test]
fn after_the_persons_approval_delete_permanently_still_journals_nothing() {
    // ADR-0009: taskd keeps no journal copy for delete_permanently, even
    // when the journal covers the path and the person approved the call.
    let (verdict, journaled) = check_approved(
        &grant(true),
        "fs",
        "delete_permanently",
        NOTES,
        Label::default(),
        true,
    );
    assert_eq!(verdict, Verdict::Allow { exact_match: true });
    assert_eq!(journaled, Vec::<String>::new());
}

#[test]
fn an_approved_write_without_undo_is_allowed_and_journals_nothing() {
    let g = grant(false);
    for (action, args) in WRITING {
        assert_eq!(
            check_approved(&g, "fs", action, args, Label::default(), true),
            (Verdict::Allow { exact_match: true }, vec![]),
            "fs.{action}"
        );
    }
}

#[test]
fn a_snapshot_makes_the_writing_actions_reversible_without_a_journal_copy() {
    let g = grant_with(&[], vec![snapshot_of(HOME, &[])]);
    for (action, args) in WRITING {
        assert_eq!(
            check(&g, "fs", action, args, Label::default()),
            (allowed(), vec![]),
            "fs.{action}: the pre snapshot undoes it, taskd copies nothing"
        );
    }
    assert_eq!(
        check(&g, "fs", "delete_permanently", NOTES, Label::default()).0,
        needs(&[NeedsDecisionReason::Irreversible]),
        "delete_permanently is irreversible whatever covers it"
    );
}

#[test]
fn a_path_a_snapshot_excludes_is_irreversible() {
    let g = grant_with(&[], vec![snapshot_of(HOME, &[PROJECT])]);
    for (action, args) in WRITING {
        assert_eq!(
            check(&g, "fs", action, args, Label::default()).0,
            needs(&[NeedsDecisionReason::Irreversible]),
            "fs.{action}"
        );
    }
}

#[test]
fn a_journal_that_covers_only_part_of_the_call_makes_it_irreversible() {
    // The journal covers sub/ only.
    let g = grant_with(&[SUB], Vec::new());
    assert_eq!(
        check(
            &g,
            "fs",
            "write",
            r#"{"path":"/home/u1000/src/app/sub/a.txt"}"#,
            Label::default()
        ),
        (allowed(), vec!["/home/u1000/src/app/sub/a.txt".to_owned()])
    );
    for (what, args) in [
        (
            "move out of the journal",
            r#"{"from":"/home/u1000/src/app/sub/a.txt","to":"/home/u1000/src/app/a.txt"}"#,
        ),
        (
            "move into the journal",
            r#"{"from":"/home/u1000/src/app/a.txt","to":"/home/u1000/src/app/sub/a.txt"}"#,
        ),
    ] {
        assert_eq!(
            check(&g, "fs", "move", args, Label::default()).0,
            needs(&[NeedsDecisionReason::Irreversible]),
            "{what}"
        );
    }
    assert_eq!(
        check(&g, "fs", "write", NOTES, Label::default()).0,
        needs(&[NeedsDecisionReason::Irreversible]),
        "a write beside the journal"
    );
    // The journal root itself is covered: a recursive delete of it is
    // journaled as one path, with what lies below it.
    assert_eq!(
        check(
            &g,
            "fs",
            "delete",
            r#"{"path":"/home/u1000/src/app/sub","recursive":true}"#,
            Label::default()
        ),
        (allowed(), vec![SUB.to_owned()])
    );
}

#[test]
fn the_read_only_actions_stay_allowed_from_an_untrusted_context() {
    // Reading changes nothing and sends nothing out: the label of the
    // context does not make it need a decision (the result is labelled
    // instead, ADR-0012).
    let g = grant(false);
    let untrusted = Label {
        integrity: Integrity::Untrusted,
        confidentiality: Confidentiality::Private,
    };
    for (tool, action, args) in [
        ("fs", "list", r#"{"path":"/home/u1000/src/app"}"#),
        ("fs", "read", NOTES),
        (
            "fs",
            "search",
            r#"{"path":"/home/u1000/src/app","text":"x"}"#,
        ),
        ("sys", "overview", "{}"),
        ("sys", "disk_usage", r#"{"path":"/home/u1000/src/app"}"#),
    ] {
        assert_eq!(
            check(&g, tool, action, args, untrusted).0,
            allowed(),
            "{tool}.{action}"
        );
    }
}

#[test]
fn every_tool_description_states_its_reversibility_as_the_manifest_does() {
    // The model reads the description; it must not promise an undo the
    // manifest does not declare, nor hide that an action is irreversible.
    use atenia_tools::mcp::Tool as _;
    let fs_specs = atenia_tools::fs::Fs.tools();
    let desc = |name: &str| {
        fs_specs
            .iter()
            .find(|t| t.name == name)
            .unwrap()
            .description
            .to_ascii_lowercase()
    };
    assert!(desc("delete_permanently").contains("irreversible"));
    for name in ["write", "delete"] {
        assert!(
            desc(name).contains("reversible only where"),
            "fs.{name}: {}",
            desc(name)
        );
    }
}
