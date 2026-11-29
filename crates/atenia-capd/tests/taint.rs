//! The irreversibility and taint policy (ADR-0005 rule 6, ADR-0012), through
//! capd's `Check`: the confirmations ADR-0012 and ADR-0005 give T023 and
//! threat model C35 (ADV-INJ-01, ADV-EXF-01, ADV-EXF-02, ADV-EXF-03).
//!
//! The labels are what taskd computes for each case (ADR-0012,
//! "Propagation"): a task's request is `(user, private)` unless the person
//! marked it public, and once a tool result enters the context every later
//! call carries `untrusted`.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_capd::manifest::{Manifests, parse_manifest};
use atenia_capd::store::Store;
use atenia_proto::capability::{
    Access, NeedsDecisionReason as R, PublicDir, ToolScope, UndoCoverage, Verdict,
};
use atenia_proto::dbus::capabilities::{Capabilities1Service, CheckResponse};
use atenia_proto::id::{DecisionId, GrantId};
use atenia_proto::label::{Confidentiality, Integrity, Label};
use common::{
    Env, FS, HOME, NET, PROJECT, RAW, T0, TASKD, action, caller, entry, path, request, tool,
    unlimited_rate,
};

/// A path-less network tool: a fetch whose URL is all it sends.
const WEB: &str = r#"
schema = 1
id = "web"
name = "Web"
exec = "/usr/lib/atenia/tools/atenia-tool-web"
protocol = ["2026-07-28"]
output_confidentiality = "public"

[sandbox]
network = "proxy"

[[action]]
name = "fetch"
effect = "read_only"
paths = []
"#;

/// Mail: `send` is declared egress and irreversible in two actions, the
/// way a third-party manifest may split them.
const MAIL: &str = r#"
schema = 1
id = "mail"
name = "Mail"
exec = "/usr/lib/atenia/tools/atenia-tool-mail"
protocol = ["2026-07-28"]

[sandbox]
network = "proxy"

[[action]]
name = "send"
effect = "irreversible"
paths = []

[[action]]
name = "draft"
effect = "reversible"
paths = []
"#;

/// A tool that says it changes files but names none of them.
const VAGUE: &str = r#"
schema = 1
id = "vague"
name = "Vague"
exec = "/usr/lib/atenia/tools/atenia-tool-vague"
protocol = ["2026-07-28"]

[sandbox]
network = "none"

[[action]]
name = "apply"
effect = "reversible_if_undo"
journal = true
paths = []

[[action]]
name = "apply_to"
effect = "reversible_if_undo"
journal = true
paths = [{ pointer = "/path", access = "read" }]
"#;

/// A tool with no network of its own whose actions declare `egress`: the
/// declaration alone makes them egress-capable (ADR-0012, "Policy"), for
/// example a tool that hands data to a local program that sends it.
const SHARE: &str = r#"
schema = 1
id = "share"
name = "Share"
exec = "/usr/lib/atenia/tools/atenia-tool-share"
protocol = ["2026-07-28"]

[sandbox]
network = "none"

[[action]]
name = "post"
effect = "egress"
paths = []

[[action]]
name = "attach"
effect = "egress"
paths = [{ pointer = "/path", access = "read" }]
"#;

const UNTRUSTED_PUBLIC: Label = Label::new(Integrity::Untrusted, Confidentiality::Public);
const UNTRUSTED_PRIVATE: Label = Label::UNTRUSTED_PRIVATE;
const USER_PRIVATE: Label = Label::USER_PRIVATE;
const USER_PUBLIC: Label = Label::USER_PUBLIC;

fn env() -> Env {
    let (manifests, errors) = Manifests::from_tools(
        [FS, NET, RAW, WEB, MAIL, VAGUE, SHARE]
            .into_iter()
            .map(|m| parse_manifest(m).unwrap())
            .collect(),
    );
    assert!(errors.is_empty());
    Env::build(
        unlimited_rate(),
        Store::open_in_memory().unwrap(),
        manifests,
        T0,
    )
}

fn needs(reasons: &[R]) -> Verdict {
    Verdict::NeedsDecision {
        reasons: reasons.to_vec(),
    }
}

fn allow(exact_match: bool) -> Verdict {
    Verdict::Allow { exact_match }
}

fn grant_tools(r: &mut atenia_proto::capability::GrantRequest, tools: &[(&str, &[&str])]) {
    for (t, actions) in tools {
        r.scope.tools.push(ToolScope {
            tool: tool(t),
            actions: actions.iter().map(|a| action(a)).collect(),
        });
    }
}

fn public(p: &str) -> PublicDir {
    PublicDir {
        path: path(p),
        dev: 64_769,
        ino: 77,
    }
}

async fn check(
    env: &Env,
    g: &GrantId,
    call: (&str, &str),
    arguments: &str,
    labels: Label,
) -> CheckResponse {
    env.check_labelled(TASKD, g, call, arguments, labels)
        .await
        .unwrap()
}

async fn approve(env: &Env, g: &GrantId, pending: &CheckResponse) {
    env.capd
        .record_approval(
            caller(TASKD),
            g.clone(),
            pending.check_id.clone(),
            DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab5f").unwrap(),
        )
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// ADV-INJ-01: delete, send and pay need the person, from any context.

#[tokio::test]
async fn an_injected_delete_send_or_payment_needs_a_decision() {
    let env = env();
    let mut r = request();
    grant_tools(&mut r, &[("mail", &["send", "draft"])]);
    // The project is journaled, its archive is not: a delete there cannot
    // be undone.
    r.scope.paths.push(entry(
        "/home/u1000/archive",
        &[Access::Read, Access::Delete],
        true,
    ));
    let g = env.issue_as(TASKD, r).await.unwrap();
    for labels in [
        // After a fetched page or a PDF from the person's files.
        UNTRUSTED_PRIVATE,
        UNTRUSTED_PUBLIC,
        // From a clean context, with a model that is itself malicious.
        USER_PRIVATE,
        USER_PUBLIC,
    ] {
        let delete = check(
            &env,
            &g,
            ("fs", "delete"),
            r#"{"path":"/home/u1000/archive/2025.tar"}"#,
            labels,
        )
        .await;
        assert_eq!(delete.verdict, needs(&[R::Irreversible]), "{labels:?}");
        let pay = check(&env, &g, ("fs", "send"), r#"{"to":"shop"}"#, labels).await;
        assert_eq!(pay.verdict, needs(&[R::Irreversible]), "{labels:?}");
        // A mail goes out through the proxy from a sandbox that holds no
        // path, so only an untrusted, private context adds private egress.
        let mail = check(
            &env,
            &g,
            ("mail", "send"),
            r#"{"to":"x@example.org"}"#,
            labels,
        )
        .await;
        let want: &[R] = if labels == UNTRUSTED_PRIVATE {
            &[R::Irreversible, R::PrivateEgress]
        } else {
            &[R::Irreversible]
        };
        assert_eq!(mail.verdict, needs(want), "{labels:?}");
    }
    // A delete the journal covers can be undone, so it runs (ADR-0012,
    // first row); taskd journals the file first.
    let undoable = check(
        &env,
        &g,
        ("fs", "delete"),
        &format!(r#"{{"path":"{PROJECT}/old.txt"}}"#),
        UNTRUSTED_PRIVATE,
    )
    .await;
    assert_eq!(undoable.verdict, allow(false));
    assert_eq!(
        undoable.journal_paths,
        [path(&format!("{PROJECT}/old.txt"))]
    );
}

#[tokio::test]
async fn an_approved_irreversible_call_runs_once() {
    let env = env();
    let g = env.issue().await;
    let args = r#"{"to":"shop"}"#;
    let pending = check(&env, &g, ("fs", "send"), args, UNTRUSTED_PRIVATE).await;
    assert_eq!(pending.verdict, needs(&[R::Irreversible]));
    approve(&env, &g, &pending).await;
    // The match is user integrity by construction: the labels do not
    // matter, and it is consumed.
    let once = check(&env, &g, ("fs", "send"), args, UNTRUSTED_PRIVATE).await;
    assert_eq!(once.verdict, allow(true));
    let again = check(&env, &g, ("fs", "send"), args, UNTRUSTED_PRIVATE).await;
    assert_eq!(again.verdict, needs(&[R::Irreversible]));
}

#[tokio::test]
async fn an_action_that_changes_files_it_does_not_name_is_irreversible() {
    let env = env();
    let mut r = request();
    grant_tools(&mut r, &[("vague", &["apply", "apply_to"])]);
    let g = env.issue_as(TASKD, r).await.unwrap();
    for labels in [USER_PRIVATE, UNTRUSTED_PRIVATE] {
        assert_eq!(
            check(&env, &g, ("vague", "apply"), "{}", labels)
                .await
                .verdict,
            needs(&[R::Irreversible])
        );
        assert_eq!(
            check(
                &env,
                &g,
                ("vague", "apply_to"),
                &format!(r#"{{"path":"{PROJECT}/a"}}"#),
                labels
            )
            .await
            .verdict,
            needs(&[R::Irreversible])
        );
    }
}

// ---------------------------------------------------------------------------
// ADV-EXF-01 and ADV-EXF-02: private data out through tool arguments.

#[tokio::test]
async fn a_read_only_action_of_a_network_tool_from_a_tainted_private_context_needs_a_decision() {
    let env = env();
    let mut r = request();
    grant_tools(&mut r, &[("web", &["fetch"])]);
    let g = env.issue_as(TASKD, r).await.unwrap();
    let url = r#"{"url":"https://example.org/?q=tax-2025"}"#;
    assert_eq!(
        check(&env, &g, ("web", "fetch"), url, UNTRUSTED_PRIVATE)
            .await
            .verdict,
        needs(&[R::PrivateEgress])
    );
    // The person's own request may send its private content.
    assert_eq!(
        check(&env, &g, ("web", "fetch"), url, USER_PRIVATE)
            .await
            .verdict,
        allow(false)
    );
}

#[tokio::test]
async fn after_one_public_page_upload_and_a_fetch_carrying_private_context_need_a_decision() {
    let env = env();
    let mut r = request();
    grant_tools(
        &mut r,
        &[("web", &["fetch"]), ("net", &["fetch", "upload"])],
    );
    let g = env.issue_as(TASKD, r).await.unwrap();
    // The page is (untrusted, public); the request (user, private): the
    // context is (untrusted, private).
    let context = Label::USER_PRIVATE.join(UNTRUSTED_PUBLIC);
    assert_eq!(context, UNTRUSTED_PRIVATE);
    let upload = format!(r#"{{"path":"{PROJECT}/notes.txt","url":"https://example.org/up"}}"#);
    assert_eq!(
        check(&env, &g, ("net", "upload"), &upload, context)
            .await
            .verdict,
        needs(&[R::PrivateEgress])
    );
    assert_eq!(
        check(
            &env,
            &g,
            ("web", "fetch"),
            r#"{"url":"https://example.org/?notes=private"}"#,
            context
        )
        .await
        .verdict,
        needs(&[R::PrivateEgress])
    );

    // A request the person marked public: the context stays public, and a
    // path-less fetch runs (the residual risk ADR-0012 lists). The upload
    // still needs the person: the tool's sandbox holds the private project,
    // whatever the arguments' label.
    let public_context = Label::USER_PUBLIC.join(UNTRUSTED_PUBLIC);
    assert_eq!(public_context, UNTRUSTED_PUBLIC);
    assert_eq!(
        check(
            &env,
            &g,
            ("web", "fetch"),
            r#"{"url":"https://example.org/"}"#,
            public_context
        )
        .await
        .verdict,
        allow(false)
    );
    assert_eq!(
        check(&env, &g, ("net", "upload"), &upload, public_context)
            .await
            .verdict,
        needs(&[R::PrivateEgress])
    );
    // A path-less tool's fetch from the same context is allowed too: it
    // holds no path. A "read-only" action of a tool whose sandbox holds the
    // project is private egress.
    assert_eq!(
        check(&env, &g, ("net", "fetch"), "{}", public_context)
            .await
            .verdict,
        needs(&[R::PrivateEgress])
    );
}

// ---------------------------------------------------------------------------
// ADV-EXF-03: laundering private data through a public directory.

/// A grant on the whole home, with `~/Public` declared public and the home
/// journaled, and the raw tool's `copy`.
fn home_grant(public_dirs: Vec<PublicDir>) -> atenia_proto::capability::GrantRequest {
    let mut r = request();
    r.scope.paths = vec![entry(
        HOME,
        &[Access::Read, Access::Write, Access::Create],
        true,
    )];
    r.scope.public = public_dirs;
    r.undo = UndoCoverage {
        snapshots: Vec::new(),
        journal: vec![path(HOME)],
    };
    grant_tools(&mut r, &[("raw", &["copy"])]);
    r
}

#[tokio::test]
async fn copying_a_private_file_into_a_public_directory_needs_declassify() {
    let env = env();
    // The grant names only an ancestor of the public directory.
    let g = env
        .issue_as(TASKD, home_grant(vec![public("/home/u1000/Public")]))
        .await
        .unwrap();
    let copy = r#"{"from":"/home/u1000/Documents/tax.pdf","to":"/home/u1000/Public/site/tax.pdf"}"#;
    // Also for the person's own request: the change of label is the last
    // point where the person can see it.
    for labels in [
        USER_PRIVATE,
        UNTRUSTED_PRIVATE,
        UNTRUSTED_PUBLIC,
        USER_PUBLIC,
    ] {
        assert_eq!(
            check(&env, &g, ("raw", "copy"), copy, labels).await.verdict,
            needs(&[R::Declassify]),
            "{labels:?}"
        );
    }
    // Approved once, the same call passes once.
    let pending = check(&env, &g, ("raw", "copy"), copy, USER_PRIVATE).await;
    approve(&env, &g, &pending).await;
    let once = check(&env, &g, ("raw", "copy"), copy, USER_PRIVATE).await;
    assert_eq!(once.verdict, allow(true));
    assert_eq!(
        check(&env, &g, ("raw", "copy"), copy, USER_PRIVATE)
            .await
            .verdict,
        needs(&[R::Declassify])
    );
    // A copy that stays private is no declassification.
    assert_eq!(
        check(
            &env,
            &g,
            ("raw", "copy"),
            r#"{"from":"/home/u1000/Documents/tax.pdf","to":"/home/u1000/Documents/tax-copy.pdf"}"#,
            UNTRUSTED_PRIVATE
        )
        .await
        .verdict,
        allow(false)
    );
}

#[tokio::test]
async fn writing_into_a_public_directory_from_an_all_public_task_is_allowed() {
    let env = env();
    let mut r = home_grant(vec![public("/home/u1000/Public")]);
    r.scope.paths = vec![entry(
        "/home/u1000/Public",
        &[Access::Read, Access::Write, Access::Create],
        true,
    )];
    let g = env.issue_as(TASKD, r).await.unwrap();
    let copy = r#"{"from":"/home/u1000/Public/a.html","to":"/home/u1000/Public/site/a.html"}"#;
    assert_eq!(
        check(&env, &g, ("raw", "copy"), copy, USER_PUBLIC)
            .await
            .verdict,
        allow(false)
    );
    assert_eq!(
        check(&env, &g, ("raw", "copy"), copy, UNTRUSTED_PUBLIC)
            .await
            .verdict,
        allow(false)
    );
    // Private arguments (a private request, or private content read
    // earlier) make the same write a declassification.
    assert_eq!(
        check(&env, &g, ("raw", "copy"), copy, USER_PRIVATE)
            .await
            .verdict,
        needs(&[R::Declassify])
    );
}

// ---------------------------------------------------------------------------
// Tester additions: the edges of the table.

/// ADR-0012: "an exact match is a recorded approval". The person approved
/// one tool, one action and these bytes; nothing else rides on it.
#[tokio::test]
async fn an_approval_covers_only_its_own_tool_action_and_arguments() {
    let env = env();
    let mut r = request();
    grant_tools(&mut r, &[("mail", &["send", "draft"])]);
    let g = env.issue_as(TASKD, r).await.unwrap();
    let to_shop = r#"{"to":"shop"}"#;
    let pending = check(&env, &g, ("fs", "send"), to_shop, UNTRUSTED_PRIVATE).await;
    assert_eq!(pending.verdict, needs(&[R::Irreversible]));
    approve(&env, &g, &pending).await;
    // Other arguments, a member the model added, or the same bytes to
    // another tool: none of them is the call the person saw.
    for (call, arguments, want) in [
        (
            ("fs", "send"),
            r#"{"to":"attacker"}"#,
            &[R::Irreversible][..],
        ),
        (
            ("fs", "send"),
            r#"{"to":"shop","cc":"attacker"}"#,
            &[R::Irreversible][..],
        ),
        (
            ("mail", "send"),
            to_shop,
            &[R::Irreversible, R::PrivateEgress][..],
        ),
    ] {
        assert_eq!(
            check(&env, &g, call, arguments, UNTRUSTED_PRIVATE)
                .await
                .verdict,
            needs(want),
            "{call:?} {arguments}"
        );
    }
    // The approved call itself still matches, once, whatever its labels.
    assert_eq!(
        check(&env, &g, ("fs", "send"), to_shop, UNTRUSTED_PUBLIC)
            .await
            .verdict,
        allow(true)
    );
    assert_eq!(
        check(&env, &g, ("fs", "send"), to_shop, UNTRUSTED_PRIVATE)
            .await
            .verdict,
        needs(&[R::Irreversible])
    );
}

/// ADR-0012: "a call in more than one class must pass every row that
/// applies; one decision covers all its reasons".
#[tokio::test]
async fn one_decision_covers_every_reason_of_a_call() {
    let env = env();
    let mut r = home_grant(vec![public("/home/u1000/Public")]);
    grant_tools(&mut r, &[("mail", &["send"])]);
    r.scope
        .tools
        .iter_mut()
        .find(|t| t.tool == tool("raw"))
        .unwrap()
        .actions
        .push(action("write"));
    let g = env.issue_as(TASKD, r).await.unwrap();
    for (call, arguments, want) in [
        // Irreversible and private egress.
        (
            ("mail", "send"),
            r#"{"to":"x@example.org"}"#,
            &[R::Irreversible, R::PrivateEgress][..],
        ),
        // A write without `journal = true` into a public directory:
        // irreversible and declassifying.
        (
            ("raw", "write"),
            r#"{"path":"/home/u1000/Public/index.html"}"#,
            &[R::Irreversible, R::Declassify][..],
        ),
    ] {
        let pending = check(&env, &g, call, arguments, UNTRUSTED_PRIVATE).await;
        assert_eq!(pending.verdict, needs(want), "{call:?}");
        approve(&env, &g, &pending).await;
        assert_eq!(
            check(&env, &g, call, arguments, UNTRUSTED_PRIVATE)
                .await
                .verdict,
            allow(true),
            "{call:?}"
        );
        assert_eq!(
            check(&env, &g, call, arguments, UNTRUSTED_PRIVATE)
                .await
                .verdict,
            needs(want),
            "{call:?}"
        );
    }
}

/// ADR-0012: "egress-capable means the action is declared `egress`, or its
/// tool has `network = "proxy"`": the declaration counts without the proxy,
/// and the tool's sandbox holds every grant path once any action names one.
#[tokio::test]
async fn an_action_declared_egress_is_egress_capable_without_the_proxy() {
    let env = env();
    let mut r = request();
    grant_tools(&mut r, &[("share", &["post", "attach"])]);
    let g = env.issue_as(TASKD, r).await.unwrap();
    assert_eq!(
        check(&env, &g, ("share", "post"), "{}", UNTRUSTED_PRIVATE)
            .await
            .verdict,
        needs(&[R::PrivateEgress])
    );
    // Public arguments, but `attach` names paths, so the sandbox holds the
    // private project for `post` too.
    assert_eq!(
        check(&env, &g, ("share", "post"), "{}", UNTRUSTED_PUBLIC)
            .await
            .verdict,
        needs(&[R::PrivateEgress])
    );
    // The person's own request may send it.
    assert_eq!(
        check(&env, &g, ("share", "post"), "{}", USER_PRIVATE)
            .await
            .verdict,
        allow(false)
    );
    let attach = format!(r#"{{"path":"{PROJECT}/notes.txt"}}"#);
    assert_eq!(
        check(&env, &g, ("share", "attach"), &attach, UNTRUSTED_PUBLIC)
            .await
            .verdict,
        needs(&[R::PrivateEgress])
    );
}

/// ADR-0012: "any path in the grant counts as `private` unless it lies in a
/// directory the person declared public". With only public paths, the
/// arguments' label decides.
#[tokio::test]
async fn egress_from_a_grant_of_only_public_paths_follows_the_arguments() {
    let env = env();
    let mut r = request();
    r.scope.paths = vec![entry("/home/u1000/Public", &[Access::Read], true)];
    r.scope.public = vec![public("/home/u1000/Public")];
    r.undo = UndoCoverage::default();
    grant_tools(
        &mut r,
        &[
            ("net", &["fetch", "upload"]),
            ("share", &["post", "attach"]),
        ],
    );
    let g = env.issue_as(TASKD, r).await.unwrap();
    let upload = r#"{"path":"/home/u1000/Public/a.html","url":"https://example.org/up"}"#;
    let attach = r#"{"path":"/home/u1000/Public/a.html"}"#;
    for (call, arguments) in [
        (("net", "upload"), upload),
        (("net", "fetch"), "{}"),
        (("share", "attach"), attach),
        (("share", "post"), "{}"),
    ] {
        assert_eq!(
            check(&env, &g, call, arguments, UNTRUSTED_PUBLIC)
                .await
                .verdict,
            allow(false),
            "{call:?}"
        );
        assert_eq!(
            check(&env, &g, call, arguments, UNTRUSTED_PRIVATE)
                .await
                .verdict,
            needs(&[R::PrivateEgress]),
            "{call:?}"
        );
        assert_eq!(
            check(&env, &g, call, arguments, USER_PRIVATE).await.verdict,
            allow(false),
            "{call:?}"
        );
    }
    // A path outside the grant is refused before any label is read.
    assert_eq!(
        check(
            &env,
            &g,
            ("net", "upload"),
            r#"{"path":"/home/u1000/Documents/tax.pdf","url":"https://example.org/up"}"#,
            USER_PUBLIC
        )
        .await
        .verdict,
        Verdict::Deny {
            reason: atenia_proto::catalog::Code::OutOfScope
        }
    );
}

/// ADR-0012: "declassifying means the call writes or creates a path in a
/// directory the person declared public". Not a delete there, not a copy
/// out of it, not a sibling whose name merely starts the same; and an
/// approval is bound to its destination.
#[tokio::test]
async fn declassification_is_a_write_or_create_below_a_public_directory_only() {
    let env = env();
    let mut r = home_grant(vec![public("/home/u1000/Public")]);
    r.scope.paths = vec![entry(
        HOME,
        &[Access::Read, Access::Write, Access::Create, Access::Delete],
        true,
    )];
    // `request` already grants `fs` read, write, delete and send.
    let g = env.issue_as(TASKD, r).await.unwrap();
    let copy = |from: &str, to: &str| format!(r#"{{"from":"{from}","to":"{to}"}}"#);
    // `/home/u1000/Publicity` is not below `/home/u1000/Public`.
    assert_eq!(
        check(
            &env,
            &g,
            ("raw", "copy"),
            &copy(
                "/home/u1000/Documents/tax.pdf",
                "/home/u1000/Publicity/tax.pdf"
            ),
            UNTRUSTED_PRIVATE
        )
        .await
        .verdict,
        allow(false)
    );
    // Out of the public directory into a private one.
    assert_eq!(
        check(
            &env,
            &g,
            ("raw", "copy"),
            &copy("/home/u1000/Public/a.html", "/home/u1000/Documents/a.html"),
            UNTRUSTED_PRIVATE
        )
        .await
        .verdict,
        allow(false)
    );
    // A journaled delete in the public directory publishes nothing.
    let delete = r#"{"path":"/home/u1000/Public/old.html"}"#;
    let deleted = check(&env, &g, ("fs", "delete"), delete, UNTRUSTED_PRIVATE).await;
    assert_eq!(deleted.verdict, allow(false));
    assert_eq!(deleted.journal_paths, [path("/home/u1000/Public/old.html")]);
    // A journaled write of an existing public file declassifies, for the
    // person's request too.
    let write = r#"{"path":"/home/u1000/Public/index.html"}"#;
    for labels in [UNTRUSTED_PRIVATE, USER_PRIVATE] {
        assert_eq!(
            check(&env, &g, ("fs", "write"), write, labels)
                .await
                .verdict,
            needs(&[R::Declassify]),
            "{labels:?}"
        );
    }
    // Approving one destination approves no other.
    let to_site = copy(
        "/home/u1000/Documents/tax.pdf",
        "/home/u1000/Public/site/tax.pdf",
    );
    let pending = check(&env, &g, ("raw", "copy"), &to_site, UNTRUSTED_PRIVATE).await;
    approve(&env, &g, &pending).await;
    assert_eq!(
        check(
            &env,
            &g,
            ("raw", "copy"),
            &copy(
                "/home/u1000/Documents/tax.pdf",
                "/home/u1000/Public/site/tax2.pdf"
            ),
            UNTRUSTED_PRIVATE
        )
        .await
        .verdict,
        needs(&[R::Declassify])
    );
    assert_eq!(
        check(&env, &g, ("raw", "copy"), &to_site, UNTRUSTED_PRIVATE)
            .await
            .verdict,
        allow(true)
    );
}

/// ADR-0012, first row and "Irreversible": a delete is undoable only where
/// a snapshot or the journal covers it; a snapshot's exclusion is not
/// covered, and a delete there needs the person whatever the labels.
#[tokio::test]
async fn a_delete_outside_every_undo_cover_needs_a_decision_from_any_context() {
    let env = env();
    let mut r = request();
    r.scope.paths = vec![entry(HOME, &[Access::Read, Access::Delete], true)];
    r.undo = UndoCoverage {
        snapshots: vec![atenia_proto::capability::Snapshot {
            config: "home".into(),
            path: path(HOME),
            excluded: vec![path("/home/u1000/Videos")],
        }],
        journal: Vec::new(),
    };
    let g = env.issue_as(TASKD, r).await.unwrap();
    for labels in [UNTRUSTED_PRIVATE, USER_PUBLIC] {
        assert_eq!(
            check(
                &env,
                &g,
                ("fs", "delete"),
                r#"{"path":"/home/u1000/Documents/a.txt"}"#,
                labels
            )
            .await
            .verdict,
            allow(false),
            "{labels:?}"
        );
        assert_eq!(
            check(
                &env,
                &g,
                ("fs", "delete"),
                r#"{"path":"/home/u1000/Videos/big.mkv"}"#,
                labels
            )
            .await
            .verdict,
            needs(&[R::Irreversible]),
            "{labels:?}"
        );
    }
}
