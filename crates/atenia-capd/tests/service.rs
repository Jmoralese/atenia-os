//! capd's methods end to end, with a fake bus identity and polkit
//! (ADR-0005, ADR-0015 sections 1, 3 and 7).
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use atenia_capd::caller::Unit;
use atenia_capd::config::{Config, Limits};
use atenia_proto::capability::GrantRequest;
use atenia_proto::capability::{
    Access, CheckEscalationReason, Expiry, GrantState, HostPattern, HostScope, NeedsDecisionReason,
    ProtectedAdditions, Scheme, Verdict,
};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::capabilities::{Capabilities1Service, ChargeAmounts};
use atenia_proto::document::Document as _;
use atenia_proto::id::{CheckId, DecisionId};
use common::{
    Env, HOME, IN_TASK, NO_PIDFD, OTHER_TASKD, PROJECT, ROOT, ROUTERD, SHELL, TASKD, UID, caller,
    code, entry, other_request, path, preapproved, request,
};

fn decision() -> DecisionId {
    DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab60").unwrap()
}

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

#[tokio::test]
async fn a_grant_allows_its_scope_and_denies_the_rest() {
    let env = Env::new();
    let g = env.issue().await;
    let r = env.check(&g, "read", &format!("{PROJECT}/README.md")).await;
    assert_eq!(r.verdict, allow(false));
    assert_eq!(
        r.paths,
        vec![(path(&format!("{PROJECT}/README.md")), Access::Read)]
    );
    assert_eq!(
        r.canonical_arguments,
        format!(r#"{{"path":"{PROJECT}/README.md"}}"#)
    );
    // A journaled write in the journal root: allow, journal first.
    let w = env
        .check(&g, "write", &format!("{PROJECT}/src/main.rs"))
        .await;
    assert_eq!(w.verdict, allow(false));
    assert_eq!(
        w.journal_paths,
        vec![path(&format!("{PROJECT}/src/main.rs"))]
    );
    // Outside the scope, and the prefix trick.
    for outside in [
        "/home/u1000/src/other/x",
        "/home/u1000/src/app2/x",
        "/etc/passwd",
    ] {
        assert_eq!(
            env.check(&g, "read", outside).await.verdict,
            deny(Code::OutOfScope),
            "{outside}"
        );
    }
    // A tool or action the scope does not name is out of scope; one no
    // manifest names is not a tool at all.
    let mut narrow = request();
    narrow.scope.tools[0]
        .actions
        .retain(|a| a.as_str() == "read");
    let n = env.issue_as(TASKD, narrow).await.unwrap();
    assert_eq!(
        env.check(&n, "write", &format!("{PROJECT}/a"))
            .await
            .verdict,
        deny(Code::OutOfScope)
    );
    assert_code(
        env.check_as(TASKD, &g, "web", "get", "{}").await,
        Code::InvalidArgument,
    );
    assert_code(
        env.check_as(TASKD, &g, "fs", "chmod", "{}").await,
        Code::InvalidArgument,
    );
    // capd refuses a call whose path it cannot see.
    for bad in [
        "{}",
        r#"{"path":3}"#,
        r#"{"path":"rel/x"}"#,
        r#"{"path":"/a/../b"}"#,
    ] {
        assert_code(
            env.check_as(TASKD, &g, "fs", "read", bad).await,
            Code::InvalidArgument,
        );
    }
    // Arguments that are not strict I-JSON.
    for bad in [
        r#"{"path":"/x","path":"/y"}"#,
        r#"{"path":"/x","n":9007199254740993}"#,
        "[1]",
        r#"{"path":"\ud800"}"#,
    ] {
        assert_code(
            env.check_as(TASKD, &g, "fs", "read", bad).await,
            Code::InvalidArgument,
        );
    }
}

#[tokio::test]
async fn only_the_owners_taskd_uses_a_grant() {
    let env = Env::new();
    let g = env.issue().await;
    let read = format!(r#"{{"path":"{PROJECT}/a"}}"#);
    for who in [SHELL, IN_TASK, ROUTERD, OTHER_TASKD, NO_PIDFD, ROOT] {
        let want = Code::AccessDenied;
        assert_code(env.check_as(who, &g, "fs", "read", &read).await, want);
        assert_code(
            env.capd
                .escalate(
                    caller(who),
                    g.clone(),
                    CheckId::parse("01jdq3v6m8x9k2c4t7w0yzab61").unwrap(),
                    CheckEscalationReason::RepositoryInSubtree,
                )
                .await,
            want,
        );
        assert_code(
            env.capd
                .record_approval(
                    caller(who),
                    g.clone(),
                    CheckId::parse("01jdq3v6m8x9k2c4t7w0yzab61").unwrap(),
                    decision(),
                )
                .await,
            want,
        );
        if who != ROUTERD {
            assert_code(
                env.capd
                    .charge(caller(who), g.clone(), ChargeAmounts::default())
                    .await,
                want,
            );
        }
    }
    // Only the owner's routerd charges.
    assert_code(
        env.capd
            .charge(caller(TASKD), g.clone(), ChargeAmounts::default())
            .await,
        Code::AccessDenied,
    );
    env.capd
        .charge(caller(ROUTERD), g.clone(), ChargeAmounts::default())
        .await
        .unwrap();
    // Only taskd issues, and nobody can issue for another uid: the owner is
    // the caller.
    for who in [SHELL, IN_TASK, ROUTERD, NO_PIDFD, ROOT] {
        assert_code(env.issue_as(who, request()).await, Code::AccessDenied);
    }
    let theirs = env.issue_as(OTHER_TASKD, other_request()).await.unwrap();
    assert_eq!(
        env.capd
            .get(caller(OTHER_TASKD), theirs.clone())
            .await
            .unwrap()
            .owner_uid,
        1001
    );
    assert_code(
        env.check_as(TASKD, &theirs, "fs", "read", &read).await,
        Code::AccessDenied,
    );
    // An unknown grant is NotFound, whoever asks.
    let unknown = atenia_proto::id::GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab62").unwrap();
    assert_code(
        env.check_as(TASKD, &unknown, "fs", "read", &read).await,
        Code::NotFound,
    );
}

#[tokio::test]
async fn the_unit_is_read_at_every_call() {
    let env = Env::new();
    let g = env.issue().await;
    let read = format!(r#"{{"path":"{PROJECT}/a"}}"#);
    assert!(env.check_as(TASKD, &g, "fs", "read", &read).await.is_ok());
    // The same connection, now in another cgroup.
    env.callers.set(TASKD, UID, Some(Unit::InTask));
    assert_code(
        env.check_as(TASKD, &g, "fs", "read", &read).await,
        Code::AccessDenied,
    );
    env.callers.set(TASKD, UID, Some(Unit::Other));
    assert_code(
        env.check_as(TASKD, &g, "fs", "read", &read).await,
        Code::AccessDenied,
    );
    env.callers.set(TASKD, UID, Some(Unit::Taskd));
    assert!(env.check_as(TASKD, &g, "fs", "read", &read).await.is_ok());
}

#[tokio::test]
async fn a_grant_ends_at_expiry_revoke_or_budget() {
    let env = Env::new();
    let mut short = request();
    let now = atenia_proto::time::Timestamp::from_micros(common::T0).unwrap();
    short.expiry = Expiry::At(now.checked_add(std::time::Duration::from_secs(60)).unwrap());
    let g = env.issue_as(TASKD, short).await.unwrap();
    let file = format!("{PROJECT}/a");
    assert_eq!(env.check(&g, "read", &file).await.verdict, allow(false));
    env.advance(60);
    assert_eq!(
        env.check(&g, "read", &file).await.verdict,
        deny(Code::Expired)
    );
    assert_eq!(
        env.capd.get(caller(TASKD), g.clone()).await.unwrap().state,
        GrantState::Expired
    );
    assert_eq!(
        env.capd.expire_due().await.unwrap(),
        0,
        "already marked by the check"
    );

    // Revoked from inside the task: reducing authority is always allowed.
    let g = env.issue().await;
    let allowed = env.check(&g, "read", &file).await;
    assert_code(
        env.capd
            .revoke(caller(TASKD), g.clone(), "Bad Reason".into())
            .await,
        Code::InvalidArgument,
    );
    assert_code(
        env.capd
            .revoke(caller(OTHER_TASKD), g.clone(), String::new())
            .await,
        Code::AccessDenied,
    );
    env.capd
        .revoke(caller(IN_TASK), g.clone(), "task_ended".into())
        .await
        .unwrap();
    assert_eq!(
        env.check(&g, "read", &file).await.verdict,
        deny(Code::Revoked)
    );
    // Escalate and RecordApproval on an ended grant (follow-up #52).
    assert_code(
        env.capd
            .escalate(
                caller(TASKD),
                g.clone(),
                allowed.check_id.clone(),
                CheckEscalationReason::RepositoryInSubtree,
            )
            .await,
        Code::Revoked,
    );
    assert_code(
        env.capd
            .record_approval(caller(TASKD), g.clone(), allowed.check_id, decision())
            .await,
        Code::Revoked,
    );
    // Revoking twice changes nothing.
    env.capd
        .revoke(caller(TASKD), g.clone(), String::new())
        .await
        .unwrap();
    assert_eq!(
        env.capd.get(caller(TASKD), g).await.unwrap().state,
        GrantState::Revoked
    );

    // Steps: the third check of a two-step grant is denied.
    let mut two = request();
    two.budget.steps = 2;
    let g = env.issue_as(TASKD, two).await.unwrap();
    assert_eq!(env.check(&g, "read", &file).await.verdict, allow(false));
    assert_eq!(env.check(&g, "read", &file).await.verdict, allow(false));
    assert_eq!(
        env.check(&g, "read", &file).await.verdict,
        deny(Code::BudgetExhausted)
    );
    // A deny debits nothing.
    assert_eq!(env.capd.get(caller(TASKD), g).await.unwrap().usage.steps, 2);
}

#[tokio::test]
async fn escalate_raises_an_allow_once_and_only_an_allow() {
    let env = Env::new();
    let g = env.issue().await;
    let file = format!("{PROJECT}/sub");
    let first = env.check(&g, "write", &file).await;
    assert_eq!(first.verdict, allow(false));
    let steps = env
        .capd
        .get(caller(TASKD), g.clone())
        .await
        .unwrap()
        .usage
        .steps;
    let esc = |id: CheckId| {
        env.capd.escalate(
            caller(TASKD),
            g.clone(),
            id,
            CheckEscalationReason::RepositoryInSubtree,
        )
    };
    esc(first.check_id.clone()).await.unwrap();
    assert_code(esc(first.check_id.clone()).await, Code::InvalidArgument);
    // The step stays debited.
    assert_eq!(
        env.capd
            .get(caller(TASKD), g.clone())
            .await
            .unwrap()
            .usage
            .steps,
        steps
    );
    // A deny and a needs_decision cannot be escalated.
    let denied = env.check(&g, "read", "/etc/passwd").await;
    assert_code(esc(denied.check_id).await, Code::InvalidArgument);
    let pending = env.check_as(TASKD, &g, "fs", "send", "{}").await.unwrap();
    assert_eq!(pending.verdict, needs(&[NeedsDecisionReason::Irreversible]));
    assert_code(esc(pending.check_id).await, Code::InvalidArgument);
    // A check of another grant cannot be escalated through this one.
    let other = env.issue().await;
    let theirs = env.check(&other, "write", &file).await;
    assert_code(esc(theirs.check_id).await, Code::InvalidArgument);

    // The escalated check is approved like a needs_decision, and the next
    // check of the same call is an exact match, once.
    env.capd
        .record_approval(caller(TASKD), g.clone(), first.check_id.clone(), decision())
        .await
        .unwrap();
    assert_code(
        env.capd
            .record_approval(caller(TASKD), g.clone(), first.check_id, decision())
            .await,
        Code::InvalidArgument,
    );
    let again = env.check(&g, "write", &file).await;
    assert_eq!(again.verdict, allow(true));
    assert_eq!(again.args_digest, first.args_digest);
    // An allow with an exact match cannot be escalated: the person approved
    // these bytes.
    assert_code(esc(again.check_id).await, Code::InvalidArgument);
    assert_eq!(env.check(&g, "write", &file).await.verdict, allow(false));
}

#[tokio::test]
async fn an_approval_is_consumed_by_one_exact_match() {
    let env = Env::new();
    let g = env.issue().await;
    let pending = env
        .check_as(TASKD, &g, "fs", "send", r#"{"to":"x"}"#)
        .await
        .unwrap();
    assert_eq!(pending.verdict, needs(&[NeedsDecisionReason::Irreversible]));
    assert_eq!(
        pending.journal_paths,
        Vec::<atenia_proto::capability::GrantPath>::new()
    );
    // Only taskd records approvals, only for a pending check of this grant.
    assert_code(
        env.capd
            .record_approval(
                caller(SHELL),
                g.clone(),
                pending.check_id.clone(),
                decision(),
            )
            .await,
        Code::AccessDenied,
    );
    env.capd
        .record_approval(
            caller(TASKD),
            g.clone(),
            pending.check_id.clone(),
            decision(),
        )
        .await
        .unwrap();
    // The same call written differently is the same call.
    let approved = env
        .check_as(TASKD, &g, "fs", "send", r#"{ "to" : "x" }"#)
        .await
        .unwrap();
    assert_eq!(approved.verdict, allow(true));
    // Any other bytes, or the same bytes again, need a decision.
    let other = env
        .check_as(TASKD, &g, "fs", "send", r#"{"to":"y"}"#)
        .await
        .unwrap();
    assert_eq!(other.verdict, needs(&[NeedsDecisionReason::Irreversible]));
    let again = env
        .check_as(TASKD, &g, "fs", "send", r#"{"to":"x"}"#)
        .await
        .unwrap();
    assert_eq!(again.verdict, needs(&[NeedsDecisionReason::Irreversible]));
}

#[tokio::test]
async fn preapproved_calls_are_strict_and_counted() {
    let env = Env::new();
    let mut r = request();
    r.preapproved = vec![preapproved("fs", "send", r#"{"to":"x","n":1.0}"#, 2)];
    let g = env.issue_as(TASKD, r).await.unwrap();
    let grant = env.capd.get(caller(TASKD), g.clone()).await.unwrap();
    // Stored canonical, with the digest capd computed.
    assert_eq!(
        grant.preapproved[0].arguments.as_str(),
        r#"{"n":1,"to":"x"}"#
    );
    for _ in 0..2 {
        let c = env
            .check_as(TASKD, &g, "fs", "send", r#"{"n":1,"to":"x"}"#)
            .await
            .unwrap();
        assert_eq!(c.verdict, allow(true));
        assert_eq!(c.args_digest, grant.preapproved[0].args_digest);
    }
    let c = env
        .check_as(TASKD, &g, "fs", "send", r#"{"n":1,"to":"x"}"#)
        .await
        .unwrap();
    assert_eq!(c.verdict, needs(&[NeedsDecisionReason::Irreversible]));
    assert_eq!(
        env.capd.get(caller(TASKD), g).await.unwrap().preapproved[0].uses,
        0
    );

    // Follow-up #46: capd refuses what serde_json would have merged or
    // rounded.
    for (args, why) in [
        (r#"{"to":"x","to":"y"}"#, "duplicate names"),
        (
            r#"{"to":"x","n":9007199254740993}"#,
            "an integer beyond 2^53",
        ),
        (r#"{"to":"x","n":1e400}"#, "a number beyond a double"),
        (r#"{"to":"\udc00"}"#, "a lone surrogate"),
    ] {
        let mut r = request();
        r.preapproved = vec![preapproved("fs", "send", args, 1)];
        assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
        let _ = why;
    }
    // The same through the JSON text the D-Bus server reads: the arguments
    // reach capd as they were written (RawJson), and capd refuses them.
    for args in [
        r#"{"to":"x","to":"y"}"#,
        r#"{"to":"x","n":9007199254740993}"#,
    ] {
        let mut r = request();
        r.preapproved = vec![preapproved("fs", "send", r#"{"to":"placeholder"}"#, 1)];
        let text = r
            .to_json()
            .unwrap()
            .replace(r#"{"to":"placeholder"}"#, args);
        assert!(text.contains(args), "{text}");
        let parsed = GrantRequest::from_json(&text).unwrap();
        assert_eq!(parsed.preapproved[0].arguments.as_str(), args);
        assert_code(env.issue_as(TASKD, parsed).await, Code::InvalidArgument);
    }
    // Out of scope, no uses, or a path the action declares missing.
    for p in [
        preapproved("fs", "chmod", "{}", 1),
        preapproved("fs", "send", "{}", 0),
        preapproved("fs", "write", "{}", 1),
    ] {
        let mut r = request();
        r.preapproved = vec![p];
        assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
    }
}

#[tokio::test]
async fn protected_paths_and_execution_points() {
    let env = Env::new();
    // A grant on the whole home does not cover dotfiles or the XDG
    // directories (tier 2), nor capd's never-grantable paths (tier 1).
    let mut r = request();
    r.scope.paths = vec![entry(
        HOME,
        &[Access::Read, Access::Write, Access::Create],
        true,
    )];
    r.undo.journal = vec![path(HOME)];
    let g = env.issue_as(TASKD, r).await.unwrap();
    for p in [
        "/home/u1000/.bashrc",
        "/home/u1000/.config/systemd/user/x.service",
        "/home/u1000/.local/share/x",
        "/home/u1000/.ssh/id_ed25519",
        "/home/u1000/.config/atenia/providers.toml",
    ] {
        assert_eq!(
            env.check(&g, "read", p).await.verdict,
            deny(Code::ProtectedPath),
            "{p}"
        );
    }
    assert_eq!(
        env.check(&g, "read", "/home/u1000/notes.txt").await.verdict,
        allow(false)
    );
    // Tier 3: repository execution points are irreversible changes.
    for p in [
        "/home/u1000/src/app/.git/config",
        "/home/u1000/src/app/.git/hooks/pre-commit",
        "/home/u1000/src/app/.envrc",
        "/home/u1000/src/app/.direnv/x",
    ] {
        assert_eq!(
            env.check(&g, "write", p).await.verdict,
            needs(&[NeedsDecisionReason::Irreversible]),
            "{p}"
        );
    }
    assert_eq!(
        env.check(&g, "read", "/home/u1000/src/app/.git/config")
            .await
            .verdict,
        allow(false)
    );

    // A protected path is granted only through polkit, and tier 1 never.
    let mut r = request();
    r.scope.paths = vec![entry("/home/u1000/.config/systemd", &[Access::Read], true)];
    assert_code(env.issue_as(TASKD, r.clone()).await, Code::AccessDenied);
    env.polkit
        .answer
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let p = env.issue_as(TASKD, r).await.unwrap();
    assert_eq!(
        env.check(&p, "read", "/home/u1000/.config/systemd/user/x.service")
            .await
            .verdict,
        allow(false)
    );
    let mut r = request();
    r.scope.paths = vec![entry("/home/u1000/.config/atenia", &[Access::Read], true)];
    assert_code(env.issue_as(TASKD, r).await, Code::PolicyDenied);

    // taskd's additions: an XDG directory moved elsewhere, and a link target.
    let mut r = request();
    r.scope.paths = vec![entry(HOME, &[Access::Read], true)];
    r.protected = Some(Box::new(ProtectedAdditions {
        xdg_config_home: Some(path("/home/u1000/conf")),
        paths: vec![path("/home/u1000/dotfiles/bashrc")],
        ..ProtectedAdditions::default()
    }));
    let g = env.issue_as(TASKD, r).await.unwrap();
    for p in ["/home/u1000/conf/git/config", "/home/u1000/dotfiles/bashrc"] {
        assert_eq!(
            env.check(&g, "read", p).await.verdict,
            deny(Code::ProtectedPath),
            "{p}"
        );
    }
}

#[tokio::test]
async fn privileged_scopes_need_polkit() {
    let env = Env::new();
    let host = |h: &str| HostScope {
        host: HostPattern::parse(h).unwrap(),
        port: 443,
        scheme: Scheme::Https,
        tools: None,
    };
    let mut outside = request();
    outside.scope.paths = vec![entry("/srv/data", &[Access::Read], true)];
    let mut lan = request();
    lan.scope.hosts = vec![host("192.168.1.20")];
    let mut named = request();
    named.scope.privileged = vec!["org.example.backup".into()];
    for r in [outside.clone(), lan.clone(), named.clone()] {
        assert_code(env.issue_as(TASKD, r).await, Code::AccessDenied);
    }
    let asked = env.polkit.asked.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(asked, 3);
    env.polkit
        .answer
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for r in [outside, lan, named] {
        env.issue_as(TASKD, r).await.unwrap();
    }
    // Never grantable, whatever polkit says.
    for h in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::ffff:127.0.0.1",
    ] {
        let mut r = request();
        r.scope.hosts = vec![host(h)];
        assert_code(env.issue_as(TASKD, r).await, Code::PolicyDenied);
    }
    // A public name is not privileged.
    env.polkit
        .answer
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut r = request();
    r.scope.hosts = vec![host("example.org"), host("93.184.215.14")];
    env.issue_as(TASKD, r).await.unwrap();
}

#[tokio::test]
async fn model_calls_are_routerds_and_charged() {
    let env = Env::new();
    let mut r = request();
    r.budget.input_tokens = 100;
    let g = env.issue_as(TASKD, r).await.unwrap();
    let local = r#"{"provider":"local","model":"m","remote":false}"#;
    let remote = r#"{"provider":"p","model":"m","remote":true}"#;
    assert_code(
        env.check_as(TASKD, &g, "atenia.model", "call", local).await,
        Code::AccessDenied,
    );
    let c = env
        .check_as(ROUTERD, &g, "atenia.model", "call", local)
        .await
        .unwrap();
    assert_eq!(c.verdict, allow(false));
    let c = env
        .check_as(ROUTERD, &g, "atenia.model", "call", remote)
        .await
        .unwrap();
    assert_eq!(c.verdict, deny(Code::OutOfScope));
    assert_code(
        env.check_as(
            ROUTERD,
            &g,
            "atenia.model",
            "call",
            r#"{"provider":"p","model":"m"}"#,
        )
        .await,
        Code::InvalidArgument,
    );
    // Memory is out of scope unless granted.
    assert_eq!(
        env.check_as(TASKD, &g, "atenia.memory", "search", "{}")
            .await
            .unwrap()
            .verdict,
        deny(Code::OutOfScope)
    );
    env.capd
        .charge(
            caller(ROUTERD),
            g.clone(),
            ChargeAmounts {
                input_tokens: 100,
                ..ChargeAmounts::default()
            },
        )
        .await
        .unwrap();
    let grant = env.capd.get(caller(TASKD), g.clone()).await.unwrap();
    assert_eq!(grant.state, GrantState::Exhausted);
    assert_eq!(
        env.check_as(ROUTERD, &g, "atenia.model", "call", local)
            .await
            .unwrap()
            .verdict,
        deny(Code::BudgetExhausted)
    );
    assert_code(
        env.capd
            .charge(caller(ROUTERD), g, ChargeAmounts::default())
            .await,
        Code::BudgetExhausted,
    );
}

#[tokio::test]
async fn per_uid_limits() {
    // ADR-0015 section 7: the 65th active grant is refused, another uid is
    // unaffected, and an ended grant frees its place.
    let env = Env::with_config(Config {
        limits: Limits {
            max_calls_per_second: 10_000,
            ..Limits::default()
        },
        ..Config::default()
    });
    let mut grants = Vec::new();
    for _ in 0..64 {
        grants.push(env.issue().await);
    }
    let e = env.issue_as(TASKD, request()).await.unwrap_err();
    assert_eq!(code(&e), Some(Code::PolicyDenied));
    assert!(e.to_string().contains("too_many_grants"), "{e}");
    env.issue_as(OTHER_TASKD, other_request()).await.unwrap();
    env.capd
        .revoke(caller(TASKD), grants[0].clone(), String::new())
        .await
        .unwrap();
    env.issue().await;

    // The 51st call in a second is refused; another uid is unaffected.
    let env = Env::new();
    let g = env.issue().await;
    for _ in 0..49 {
        env.capd.get(caller(TASKD), g.clone()).await.unwrap();
    }
    let e = env.capd.get(caller(SHELL), g.clone()).await.unwrap_err();
    assert_eq!(code(&e), Some(Code::PolicyDenied));
    assert!(e.to_string().contains("rate_limited"), "{e}");
    env.issue_as(OTHER_TASKD, other_request()).await.unwrap();
}

#[tokio::test]
async fn get_and_list_show_the_owners_grants() {
    let env = Env::new();
    let mine: Vec<_> = futures_collect(&env, 3).await;
    let theirs = env.issue_as(OTHER_TASKD, other_request()).await.unwrap();
    assert_code(
        env.capd.get(caller(TASKD), theirs.clone()).await,
        Code::AccessDenied,
    );
    assert_code(
        env.capd.get(caller(IN_TASK), mine[0].clone()).await,
        Code::AccessDenied,
    );
    // Any process of the owner may read its grants; root reads all.
    assert!(env.capd.get(caller(SHELL), mine[0].clone()).await.is_ok());
    assert!(
        env.capd
            .get(caller(NO_PIDFD), mine[0].clone())
            .await
            .is_ok()
    );
    assert!(env.capd.get(caller(ROOT), theirs).await.is_ok());
    let page = env
        .capd
        .list(caller(SHELL), String::new(), 2)
        .await
        .unwrap();
    assert_eq!(page.items.len(), 2);
    let next = page.next_cursor.unwrap();
    let rest = env.capd.list(caller(SHELL), next, 2).await.unwrap();
    assert_eq!(rest.items.len(), 1);
    assert!(rest.next_cursor.is_none());
    let all = env.capd.list(caller(ROOT), String::new(), 0).await.unwrap();
    assert_eq!(all.items.len(), 4);
}

async fn futures_collect(env: &Env, n: usize) -> Vec<atenia_proto::id::GrantId> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(env.issue().await);
    }
    v
}

#[tokio::test]
async fn a_request_with_a_bad_identity_or_expiry_is_refused() {
    let env = Env::new();
    let mut r = request();
    r.scope.paths[0].ino = 0;
    assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
    let mut r = request();
    r.expiry = Expiry::At(atenia_proto::time::Timestamp::from_micros(common::T0).unwrap());
    assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
    let mut r = request();
    r.scope.tools[0].tool = common::tool("atenia.model");
    assert_code(env.issue_as(TASKD, r).await, Code::InvalidArgument);
}
