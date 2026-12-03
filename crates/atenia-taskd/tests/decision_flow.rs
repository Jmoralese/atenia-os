//! The decision flow (T024) against a private `dbus-daemon`: taskd runs in
//! this process with a recording capd, and decisions are answered through
//! `org.atenia.Decision1.Decide` as a client sends it.
//!
//! What each test demonstrates is named after the threat model's control
//! and T025 case: C29 / `ADV-GRT-03` (binding), C44 / `ADV-DEC-03` (limits),
//! C42 / `ADV-DEC-01` (who answers, fixed text, the notification), C28 /
//! `ADV-ESC-07` (grant roots), C20 (literal addresses in a grant) and C51
//! (escalations).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::too_many_lines,
    reason = "each test walks one scenario step by step"
)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atenia_proto::Code;
use atenia_proto::capability::{
    Access, AccessSet, ActionName, Budget, Currency, Expiry, GrantPath, GrantRequest, HostPattern,
    HostScope, MemoryScope, ModelScope, Money, NeedsDecisionReason, PathScope, RemotePolicy,
    Scheme, Scope, Sha256Digest, ToolId, ToolScope, UndoCoverage,
};
use atenia_proto::dbus::decisions::{Decision1Proxy, decision_path};
use atenia_proto::dbus::tasks::{CreateOptions, Task1Proxy, task_path};
use atenia_proto::dbus::{Dict, string_value};
use atenia_proto::decision::Highlight;
use atenia_proto::document::Document;
use atenia_proto::id::{CallId, CheckId, DecisionId, GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::routing::ProviderId;
use atenia_proto::task::TaskState;
use atenia_proto::time::Timestamp;
use atenia_proto::trace::TracePayload;
use atenia_taskd::config::Config;
use atenia_taskd::daemon::{self, Bus as DaemonBus, Options, Running};
use atenia_taskd::decisions::broker::Broker;
use atenia_taskd::decisions::caller::{Answerer, BusCallers, IdentifyCaller};
use atenia_taskd::decisions::notify::{self, Notify};
use atenia_taskd::decisions::roots::RootError;
use atenia_taskd::decisions::{
    ActionRequest, Asked, Boxed, Dependencies, EscalationRequest, Outcome,
};
use atenia_taskd::id::IdGenerator;
use common::{Bus, Home, code};
use zbus::Connection;
use zbus::proxy::CacheProperties;

/// What the recording capd was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    RecordApproval(GrantId, CheckId, DecisionId),
    Issue(TaskId, String),
    Revoke(GrantId),
}

/// A capd that records every call and answers as the test says.
#[derive(Debug, Default)]
struct Capd {
    calls: Mutex<Vec<Call>>,
    refuse_approval: Mutex<Option<Code>>,
    grant: Mutex<Option<GrantId>>,
}

impl Capd {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl Broker for Capd {
    fn record_approval<'a>(
        &'a self,
        grant: &'a GrantId,
        check: &'a CheckId,
        decision: &'a DecisionId,
    ) -> Boxed<'a, Result<(), atenia_proto::Error>> {
        Box::pin(async move {
            if let Some(c) = *self.refuse_approval.lock().unwrap() {
                assert_eq!(c, Code::Expired);
                return Err(atenia_proto::Error::Expired("the grant expired".into()));
            }
            self.calls.lock().unwrap().push(Call::RecordApproval(
                grant.clone(),
                check.clone(),
                decision.clone(),
            ));
            Ok(())
        })
    }

    fn issue<'a>(
        &'a self,
        task: &'a TaskId,
        request_json: &'a str,
    ) -> Boxed<'a, Result<GrantId, atenia_proto::Error>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(Call::Issue(task.clone(), request_json.to_owned()));
            Ok(self.grant.lock().unwrap().clone().unwrap())
        })
    }

    fn revoke<'a>(
        &'a self,
        grant: &'a GrantId,
        _reason: &'a str,
    ) -> Boxed<'a, Result<(), atenia_proto::Error>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(Call::Revoke(grant.clone()));
            Ok(())
        })
    }
}

/// Callers as the test says: every caller is the terminal of the session
/// user, unless `refuse` is set.
#[derive(Debug, Default)]
struct Callers {
    refuse: Mutex<bool>,
}

const UNIT: &str = "session-2.scope";

impl IdentifyCaller for Callers {
    fn identify<'a>(
        &'a self,
        _sender: Option<&'a str>,
    ) -> Boxed<'a, Result<Answerer, atenia_proto::Error>> {
        Box::pin(async move {
            if *self.refuse.lock().unwrap() {
                return Err(atenia_proto::Error::AccessDenied(
                    "a process inside a task answers no decision".into(),
                ));
            }
            Ok(Answerer { unit: UNIT.into() })
        })
    }
}

/// Counts notifications.
#[derive(Debug, Default)]
struct Notifier {
    shown: Mutex<u32>,
}

impl Notify for Notifier {
    fn decision_raised(&self) -> Boxed<'_, ()> {
        Box::pin(async move {
            *self.shown.lock().unwrap() += 1;
        })
    }
}

struct World {
    bus: Bus,
    _home: Home,
    running: Running,
    capd: Arc<Capd>,
    callers: Arc<Callers>,
    notifier: Arc<Notifier>,
    client: Connection,
    ids: IdGenerator,
}

impl World {
    async fn start(config: Config) -> Self {
        Self::start_with(config, true).await
    }

    async fn start_with(config: Config, fake_notifier: bool) -> Self {
        let bus = Bus::start();
        let home = Home::new();
        let capd = Arc::new(Capd::default());
        let callers = Arc::new(Callers::default());
        let notifier = Arc::new(Notifier::default());
        let running = daemon::start_with(
            Options {
                state_dir: home.state_dir(),
                config,
                bus: DaemonBus::Address(bus.address.clone()),
            },
            Dependencies {
                broker: Some(capd.clone()),
                notifier: fake_notifier.then(|| notifier.clone() as Arc<dyn Notify>),
                callers: Some(callers.clone()),
            },
        )
        .await
        .unwrap();
        let client = bus.connect().await;
        Self {
            bus,
            _home: home,
            running,
            capd,
            callers,
            notifier,
            client,
            ids: IdGenerator::new(),
        }
    }

    fn id<T: std::str::FromStr>(&self) -> T
    where
        T::Err: std::fmt::Debug,
    {
        self.ids.task_id().unwrap().as_str().parse().unwrap()
    }

    /// A task in state `running`.
    async fn running_task(&self) -> TaskId {
        let taskd = &self.running.taskd;
        let id = taskd
            .create_task("Tidy the notes".into(), CreateOptions::default())
            .await
            .unwrap();
        for s in [
            TaskState::Planning,
            TaskState::AwaitingApproval,
            TaskState::Running,
        ] {
            taskd.transition(&id, s, None).await.unwrap();
        }
        id
    }

    fn action(&self, task: &TaskId, n: u32) -> ActionRequest {
        ActionRequest {
            task: task.clone(),
            grant: self.id(),
            grant_expires_at: Timestamp::now()
                .unwrap()
                .checked_add(Duration::from_hours(2))
                .unwrap(),
            tool: ToolId::parse("fs").unwrap(),
            action: ActionName::parse("delete").unwrap(),
            check_id: self.id(),
            args_digest: digest(n),
            canonical_arguments: format!(r#"{{"path":"/home/person/notes-{n}.txt"}}"#),
            reasons: vec![NeedsDecisionReason::Irreversible],
            escalated: None,
            labels: Label::UNTRUSTED_PRIVATE,
            highlights: vec![Highlight {
                json_pointer: "/path".into(),
                origin: "example.org".into(),
            }],
        }
    }

    async fn raise(&self, request: ActionRequest) -> DecisionId {
        match self.running.taskd.raise_action(request).await.unwrap() {
            Asked::Raised(id) => id,
            other => panic!("{other:?}"),
        }
    }

    async fn decision(&self, id: &DecisionId) -> Decision1Proxy<'static> {
        Decision1Proxy::builder(&self.client)
            .path(decision_path(id).unwrap())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .unwrap()
    }

    async fn task(&self, id: &TaskId) -> Task1Proxy<'static> {
        Task1Proxy::builder(&self.client)
            .path(task_path(id).unwrap())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .unwrap()
    }

    /// The decision's bound digest, as a client reads it from `Binding` and
    /// `Arguments`.
    async fn bound_digest(&self, id: &DecisionId) -> String {
        let object = self.decision(id).await;
        let binding = object.binding().await.unwrap();
        let key = match object.kind().await.unwrap().as_str() {
            "action" => "args_digest",
            "grant" => "grant_request_digest",
            _ => return sha256(&object.arguments().await.unwrap()),
        };
        String::try_from(binding.get(key).unwrap().clone()).unwrap()
    }

    async fn decide(
        &self,
        id: &DecisionId,
        option: &str,
        digest: &str,
    ) -> Result<(), atenia_proto::Error> {
        self.decision(id)
            .await
            .decide(option, digest, &Dict::new())
            .await
    }

    async fn state(&self, task: &TaskId) -> (String, String) {
        let t = self.task(task).await;
        (t.state().await.unwrap(), t.state_reason().await.unwrap())
    }

    /// Waits until `n` notifications were shown (they are sent in a task of
    /// their own), failing after 10 s.
    async fn notifications(&self, n: u32) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while *self.notifier.shown.lock().unwrap() < n {
            assert!(std::time::Instant::now() < deadline, "no notification");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*self.notifier.shown.lock().unwrap(), n);
    }

    fn stop(self) {
        self.running.taskd.shut_down();
    }
}

fn digest(n: u32) -> Sha256Digest {
    Sha256Digest::parse(&format!("{n:064x}")).unwrap()
}

fn sha256(text: &str) -> String {
    atenia_taskd::decisions::templates::sha256(text.as_bytes())
        .as_str()
        .to_owned()
}

fn note(text: &str) -> Dict {
    HashMap::from([("note".to_owned(), string_value(text))])
}

/// The `decision` events of a task's trace: (state, chosen, unit, note).
async fn decision_events(world: &World, task: &TaskId) -> Vec<TracePayload> {
    let id = task.clone();
    world
        .running
        .taskd
        .with_store(move |s| s.trace_page(&id, 0, 100))
        .await
        .unwrap()
        .events
        .into_iter()
        .map(|e| e.payload)
        .filter(|p| matches!(p, TracePayload::Decision(_)))
        .collect()
}

/// ADV-GRT-03, C29: approving decision A cannot authorize a different
/// action; `Decide` with a wrong digest changes nothing; an approved
/// decision cannot be approved again.
#[tokio::test(flavor = "multi_thread")]
async fn approving_decision_a_cannot_authorize_a_different_action() {
    let world = World::start(Config::default()).await;
    let task_a = world.running_task().await;
    let task_b = world.running_task().await;
    let request_a = world.action(&task_a, 1);
    let request_b = world.action(&task_b, 2);
    let a = world.raise(request_a.clone()).await;
    let b = world.raise(request_b.clone()).await;
    assert_eq!(world.state(&task_a).await.0, "waiting_decision");
    let digest_a = world.bound_digest(&a).await;
    let digest_b = world.bound_digest(&b).await;
    assert_eq!(digest_a, request_a.args_digest.as_str());
    assert_ne!(digest_a, digest_b);

    // B's digest, a malformed one and an unknown one: nothing changes.
    for wrong in [digest_b.as_str(), "not-a-digest", &"f".repeat(64)] {
        assert_eq!(
            code(world.decide(&a, "approve", wrong).await),
            Code::BindingMismatch,
            "{wrong}"
        );
    }
    assert_eq!(world.capd.calls(), []);
    assert_eq!(world.decision(&a).await.state().await.unwrap(), "pending");
    assert_eq!(world.state(&task_a).await.0, "waiting_decision");

    // An option the decision does not have.
    assert_eq!(
        code(world.decide(&a, "approve_all", &digest_a).await),
        Code::InvalidArgument
    );

    // A's own digest approves exactly A's check, once.
    world
        .decision(&a)
        .await
        .decide("approve", &digest_a, &note("checked the path"))
        .await
        .unwrap();
    assert_eq!(
        world.capd.calls(),
        [Call::RecordApproval(
            request_a.grant.clone(),
            request_a.check_id.clone(),
            a.clone()
        )]
    );
    assert_eq!(world.decision(&a).await.state().await.unwrap(), "approved");
    assert_eq!(world.state(&task_a).await.0, "running");
    assert_eq!(
        world
            .running
            .taskd
            .wait_decision(&task_a, &a, Duration::from_secs(1))
            .await
            .unwrap(),
        Outcome::Approved
    );
    assert_eq!(
        code(world.decide(&a, "approve", &digest_a).await),
        Code::IllegalTransition
    );
    // B is untouched, and approving A authorized nothing for it.
    assert_eq!(world.decision(&b).await.state().await.unwrap(), "pending");
    assert_eq!(world.capd.calls().len(), 1);
    // The trace says who answered, with the note.
    let events = decision_events(&world, &task_a).await;
    let Some(TracePayload::Decision(answered)) = events.last() else {
        panic!("{events:?}");
    };
    assert_eq!(answered.chosen.as_deref(), Some("approve"));
    assert_eq!(answered.caller_unit.as_deref(), Some(UNIT));
    assert_eq!(answered.note.as_deref(), Some("checked the path"));
    // Another task's decision cannot be waited on as one's own.
    assert_eq!(
        code(
            world
                .running
                .taskd
                .wait_decision(&task_a, &b, Duration::from_millis(10))
                .await
        ),
        Code::NotFound
    );
    world.stop();
}

/// ADV-DEC-03, C44: two pending decisions in one task; re-asking a denied
/// call.
#[tokio::test(flavor = "multi_thread")]
async fn one_pending_decision_per_task_and_a_denied_call_is_not_asked_again() {
    let world = World::start(Config::default()).await;
    let task = world.running_task().await;
    let first = world.action(&task, 7);
    let d = world.raise(first.clone()).await;
    let second = world.action(&task, 8);
    assert_eq!(
        world
            .running
            .taskd
            .raise_action(second.clone())
            .await
            .unwrap(),
        Asked::Refused(Code::DecisionPending)
    );
    let escalation = EscalationRequest {
        task: task.clone(),
        provider: ProviderId::parse("remote").unwrap(),
        model: "large".into(),
        call_id: world.id(),
        grant_expires_at: None,
    };
    assert_eq!(
        world
            .running
            .taskd
            .raise_escalation(escalation)
            .await
            .unwrap(),
        Asked::Refused(Code::DecisionPending)
    );
    assert_eq!(
        world
            .task(&task)
            .await
            .pending_decisions()
            .await
            .unwrap()
            .len(),
        1
    );

    let digest = world.bound_digest(&d).await;
    world.decide(&d, "deny", &digest).await.unwrap();
    assert_eq!(world.decision(&d).await.state().await.unwrap(), "denied");
    assert_eq!(world.state(&task).await.0, "running");
    assert_eq!(world.capd.calls(), [], "a denial asks nothing of capd");
    assert_eq!(
        world
            .running
            .taskd
            .wait_decision(&task, &d, Duration::from_secs(1))
            .await
            .unwrap(),
        Outcome::Denied
    );

    // The same call again (a new check, the same digest): refused without
    // asking the person.
    let again = ActionRequest {
        check_id: world.id(),
        ..first
    };
    assert_eq!(
        world.running.taskd.raise_action(again).await.unwrap(),
        Asked::Refused(Code::DeniedByPerson)
    );
    assert_eq!(world.state(&task).await.0, "running");
    // A different call still asks.
    world.raise(second).await;
    world.notifications(2).await;
    world.stop();
}

/// ADV-DEC-03, C44: the 21st decision ends the task.
#[tokio::test(flavor = "multi_thread")]
async fn the_twenty_first_decision_ends_the_task() {
    let world = World::start(Config::default()).await;
    assert_eq!(Config::default().decision_limit, 20);
    let task = world.running_task().await;
    for n in 0..20 {
        let d = world.raise(world.action(&task, n)).await;
        let digest = world.bound_digest(&d).await;
        world.decide(&d, "deny", &digest).await.unwrap();
    }
    assert_eq!(
        world
            .running
            .taskd
            .raise_action(world.action(&task, 20))
            .await
            .unwrap(),
        Asked::TaskEnded(Code::DecisionLimit)
    );
    assert_eq!(
        world.state(&task).await,
        ("failed".to_owned(), "decision_limit".to_owned())
    );
    let id = task.clone();
    let raised = world
        .running
        .taskd
        .with_store(move |s| s.decisions_raised(&id))
        .await
        .unwrap();
    assert_eq!(raised, 20, "the 21st was never raised");
    world.stop();
}

/// The limit is configurable (ADR-0015 section 6).
#[tokio::test(flavor = "multi_thread")]
async fn a_lower_decision_limit_applies() {
    let world = World::start(Config {
        decision_limit: 1,
        ..Config::default()
    })
    .await;
    let task = world.running_task().await;
    let d = world.raise(world.action(&task, 1)).await;
    let digest = world.bound_digest(&d).await;
    world.decide(&d, "approve", &digest).await.unwrap();
    assert_eq!(
        world
            .running
            .taskd
            .raise_action(world.action(&task, 2))
            .await
            .unwrap(),
        Asked::TaskEnded(Code::DecisionLimit)
    );
    world.stop();
}

/// ADV-DEC-01, C42: a caller that may not answer (another user, a process
/// in a task slice) changes nothing; the title and explanation carry no
/// argument and no text from the untrusted origin.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_allowed_caller_answers_and_the_text_is_fixed() {
    let world = World::start(Config::default()).await;
    let task = world.running_task().await;
    let request = world.action(&task, 3);
    let d = world.raise(request.clone()).await;
    let object = world.decision(&d).await;
    let digest = world.bound_digest(&d).await;
    *world.callers.refuse.lock().unwrap() = true;
    assert_eq!(
        code(world.decide(&d, "approve", &digest).await),
        Code::AccessDenied
    );
    assert_eq!(object.state().await.unwrap(), "pending");
    assert_eq!(world.capd.calls(), []);
    *world.callers.refuse.lock().unwrap() = false;

    let title = object.title().await.unwrap();
    let explanation = object.explanation().await.unwrap();
    for text in [&title, &explanation] {
        assert!(!text.contains("notes-3"), "{text}");
        assert!(!text.contains("example.org"), "{text}");
    }
    assert_eq!(title, "Allow an action that cannot be undone?");
    assert_eq!(
        object.arguments().await.unwrap(),
        request.canonical_arguments
    );
    assert_eq!(
        object.highlights().await.unwrap(),
        [("/path".to_owned(), "example.org".to_owned())]
    );
    assert_eq!(
        object.reasons().await.unwrap(),
        ["irreversible", "untrusted_origin"]
    );
    assert!(object.irreversible().await.unwrap());
    assert_eq!(object.recommendation().await.unwrap(), "deny");
    // A note over the limit is refused before anything changes.
    let long = "n".repeat(atenia_taskd::decisions::MAX_NOTE_BYTES + 1);
    assert_eq!(
        code(object.decide("approve", &digest, &note(&long)).await),
        Code::InvalidArgument
    );
    assert_eq!(object.state().await.unwrap(), "pending");
    // capd refusing the approval leaves the decision pending.
    *world.capd.refuse_approval.lock().unwrap() = Some(Code::Expired);
    assert_eq!(
        code(world.decide(&d, "approve", &digest).await),
        Code::Expired
    );
    assert_eq!(object.state().await.unwrap(), "pending");
    assert_eq!(world.state(&task).await.0, "waiting_decision");
    world.stop();
}

/// Decisions expire, never later than their grant, and the waiting task
/// fails with `decision_expired`.
#[tokio::test(flavor = "multi_thread")]
async fn a_decision_expires_with_its_grant_and_fails_the_task() {
    let world = World::start(Config::default()).await;
    let task = world.running_task().await;
    let soon = Timestamp::now()
        .unwrap()
        .checked_add(Duration::from_millis(600))
        .unwrap();
    let d = world
        .raise(ActionRequest {
            grant_expires_at: soon,
            ..world.action(&task, 4)
        })
        .await;
    let object = world.decision(&d).await;
    assert_eq!(object.expires_at().await.unwrap(), soon.as_micros());
    assert_eq!(
        world
            .running
            .taskd
            .wait_decision(&task, &d, Duration::from_secs(10))
            .await
            .unwrap(),
        Outcome::Expired
    );
    assert_eq!(object.state().await.unwrap(), "expired");
    assert_eq!(
        world.state(&task).await,
        ("failed".to_owned(), "decision_expired".to_owned())
    );
    let digest = world.bound_digest(&d).await;
    assert_eq!(
        code(world.decide(&d, "approve", &digest).await),
        Code::IllegalTransition
    );
    // A grant that has expired raises no decision.
    let other = world.running_task().await;
    let past = ActionRequest {
        grant_expires_at: Timestamp::now().unwrap(),
        ..world.action(&other, 5)
    };
    assert_eq!(
        code(world.running.taskd.raise_action(past).await),
        Code::Expired
    );
    world.stop();
}

/// A waiter learns that the task ended before the person decided.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_ends_when_the_task_is_cancelled() {
    let world = World::start(Config::default()).await;
    let task = world.running_task().await;
    let d = world.raise(world.action(&task, 6)).await;
    let taskd = Arc::clone(&world.running.taskd);
    let (t, id) = (task.clone(), d.clone());
    let waiter =
        tokio::spawn(async move { taskd.wait_decision(&t, &id, Duration::from_secs(20)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        world
            .running
            .taskd
            .wait_decision(&task, &d, Duration::from_millis(10))
            .await
            .unwrap(),
        Outcome::Pending
    );
    world.task(&task).await.cancel().await.unwrap();
    assert_eq!(waiter.await.unwrap().unwrap(), Outcome::Withdrawn);
    world.stop();
}

fn grant_request(root: &std::path::Path, host: &str) -> GrantRequest {
    GrantRequest {
        scope: Scope {
            paths: vec![PathScope {
                path: GrantPath::parse(root.to_str().unwrap()).unwrap(),
                access: AccessSet::new(&[Access::Read, Access::Write]).unwrap(),
                recursive: true,
                dev: 0,
                ino: 0,
                mount_id: 0,
            }],
            public: Vec::new(),
            hosts: vec![HostScope {
                host: HostPattern::parse(host).unwrap(),
                port: 443,
                scheme: Scheme::Https,
                tools: None,
            }],
            tools: vec![ToolScope {
                tool: ToolId::parse("fs").unwrap(),
                actions: vec![ActionName::parse("read").unwrap()],
            }],
            model: ModelScope {
                remote: RemotePolicy::Deny,
            },
            memory: MemoryScope {
                read: false,
                write: false,
            },
            privileged: Vec::new(),
        },
        budget: Budget {
            steps: 10,
            input_tokens: 1000,
            output_tokens: 1000,
            money: Money {
                micros: 0,
                currency: Currency::parse("EUR").unwrap(),
            },
            wall_seconds: 60,
            memory_max_bytes: 1 << 30,
            cpu_quota_percent: 100,
            tasks_max: 16,
        },
        expiry: Expiry::TaskEnd,
        preapproved: Vec::new(),
        undo: UndoCoverage::default(),
        protected: None,
    }
}

/// A task in state `planning`.
async fn planning_task(world: &World) -> TaskId {
    let taskd = &world.running.taskd;
    let id = taskd
        .create_task("Sort the photos".into(), CreateOptions::default())
        .await
        .unwrap();
    taskd
        .transition(&id, TaskState::Planning, None)
        .await
        .unwrap();
    id
}

/// C28, C20: the grant decision shows each root with its identity and a
/// local address with its fixed label; approving issues exactly the bytes
/// shown; a root swapped after the decision is never issued; a root with a
/// link is refused with the link's target; denying cancels the task.
#[tokio::test(flavor = "multi_thread")]
async fn the_grant_decision_binds_resolved_roots_and_issues_what_it_showed() {
    let world = World::start(Config::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("photos");
    std::fs::create_dir(&root).unwrap();

    let task = planning_task(&world).await;
    let Asked::Raised(d) = world
        .running
        .taskd
        .raise_grant(&task, grant_request(&root, "10.0.0.5"))
        .await
        .unwrap()
    else {
        panic!("no grant decision");
    };
    assert_eq!(world.state(&task).await.0, "awaiting_approval");
    let object = world.decision(&d).await;
    assert!(
        object
            .explanation()
            .await
            .unwrap()
            .contains("10.0.0.5 is a device on your local network or VPN."),
    );
    let shown = object.arguments().await.unwrap();
    let request = GrantRequest::from_json(&shown).unwrap();
    let meta = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&root).unwrap());
    assert_eq!(request.scope.paths[0].ino, meta);
    assert_ne!(request.scope.paths[0].mount_id, 0);
    let digest = world.bound_digest(&d).await;
    assert_eq!(digest, sha256(&shown));
    *world.capd.grant.lock().unwrap() = Some(world.id());
    world.decide(&d, "approve", &digest).await.unwrap();
    assert_eq!(
        world.capd.calls(),
        [Call::Issue(task.clone(), shown.clone())]
    );
    let granted = world.running.taskd.task(&task).await.unwrap().task;
    assert_eq!(granted.state, TaskState::Running);
    assert_eq!(granted.grant_id, world.capd.grant.lock().unwrap().clone());
    assert_eq!(granted.budget, Some(request.budget));

    // A root replaced by another directory after the decision.
    let swapped = planning_task(&world).await;
    let Asked::Raised(d) = world
        .running
        .taskd
        .raise_grant(&swapped, grant_request(&root, "example.org"))
        .await
        .unwrap()
    else {
        panic!("no grant decision");
    };
    assert!(
        !world
            .decision(&d)
            .await
            .explanation()
            .await
            .unwrap()
            .contains("local network")
    );
    std::fs::rename(&root, dir.path().join("old")).unwrap();
    std::fs::create_dir(&root).unwrap();
    let digest = world.bound_digest(&d).await;
    assert_eq!(
        code(world.decide(&d, "approve", &digest).await),
        Code::Unavailable
    );
    assert_eq!(world.capd.calls().len(), 1, "nothing more was issued");
    assert_eq!(
        world.state(&swapped).await,
        ("failed".to_owned(), "root_identity_mismatch".to_owned())
    );
    assert_eq!(world.decision(&d).await.state().await.unwrap(), "withdrawn");

    // A root behind a symbolic link raises no decision.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    let linked = planning_task(&world).await;
    match world
        .running
        .taskd
        .raise_grant(&linked, grant_request(&link, "example.org"))
        .await
        .unwrap()
    {
        Asked::RootRefused(RootError::Link { target, .. }) => {
            assert_eq!(target, root.to_str().unwrap());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(world.state(&linked).await.0, "planning");

    // Denying the grant cancels the task.
    let Asked::Raised(d) = world
        .running
        .taskd
        .raise_grant(&linked, grant_request(&root, "example.org"))
        .await
        .unwrap()
    else {
        panic!("no grant decision");
    };
    let digest = world.bound_digest(&d).await;
    world.decide(&d, "deny", &digest).await.unwrap();
    assert_eq!(
        world.state(&linked).await,
        ("cancelled".to_owned(), "grant_denied".to_owned())
    );
    assert_eq!(world.capd.calls().len(), 1);
    world.stop();
}

/// C51, follow-up #74: an approved escalation is used once, and only for
/// the provider and model it names.
#[tokio::test(flavor = "multi_thread")]
async fn an_escalation_is_used_once_for_the_provider_it_names() {
    let world = World::start(Config::default()).await;
    let task = world.running_task().await;
    let provider = ProviderId::parse("remote-a").unwrap();
    let call: CallId = world.id();
    let Asked::Raised(d) = world
        .running
        .taskd
        .raise_escalation(EscalationRequest {
            task: task.clone(),
            provider: provider.clone(),
            model: "large".into(),
            call_id: call.clone(),
            grant_expires_at: None,
        })
        .await
        .unwrap()
    else {
        panic!("no escalation decision");
    };
    let object = world.decision(&d).await;
    assert_eq!(
        object.title().await.unwrap(),
        "Send this task's content to remote-a?"
    );
    let arguments = object.arguments().await.unwrap();
    assert_eq!(
        arguments,
        format!(r#"{{"call_id":"{call}","model":"large","provider":"remote-a"}}"#)
    );
    let taskd = &world.running.taskd;
    assert_eq!(
        taskd.take_escalation(&task, &provider, "large"),
        None,
        "not yet approved"
    );
    world
        .decide(&d, "approve", &sha256(&arguments))
        .await
        .unwrap();
    assert_eq!(world.state(&task).await.0, "running");
    let other = ProviderId::parse("remote-b").unwrap();
    assert_eq!(taskd.take_escalation(&task, &other, "large"), None);
    assert_eq!(taskd.take_escalation(&task, &provider, "small"), None);
    assert_eq!(taskd.take_escalation(&task, &provider, "large"), Some(d));
    assert_eq!(
        taskd.take_escalation(&task, &provider, "large"),
        None,
        "used once"
    );
    world.stop();
}

/// C42: the notification of a new decision is the same fixed text for every
/// decision, sent to the session bus's notification server.
#[tokio::test(flavor = "multi_thread")]
async fn the_notification_carries_no_content() {
    /// Everything a notification carried, but the hints' values.
    type Seen = (
        String,
        u32,
        String,
        String,
        String,
        Vec<String>,
        Vec<String>,
        i32,
    );
    #[derive(Debug, Default, Clone)]
    struct Server {
        seen: Arc<Mutex<Vec<Seen>>>,
    }
    #[zbus::interface(name = "org.freedesktop.Notifications")]
    impl Server {
        #[allow(clippy::too_many_arguments, reason = "the method of the specification")]
        fn notify(
            &self,
            app_name: String,
            replaces_id: u32,
            app_icon: String,
            summary: String,
            body: String,
            actions: Vec<String>,
            hints: HashMap<String, zbus::OwnedVariant>,
            expire_timeout: i32,
        ) -> u32 {
            let mut keys: Vec<String> = hints.into_keys().collect();
            keys.sort();
            self.seen.lock().unwrap().push((
                app_name,
                replaces_id,
                app_icon,
                summary,
                body,
                actions,
                keys,
                expire_timeout,
            ));
            1
        }
    }

    let world = World::start_with(Config::default(), false).await;
    let server = Server::default();
    let seen = Arc::clone(&server.seen);
    let conn = zbus::connection::Builder::address(world.bus.address.as_str())
        .auth_mechanism(zbus::connection::AuthMechanism::Anonymous)
        .name("org.freedesktop.Notifications")
        .serve_at("/org/freedesktop/Notifications", server)
        .build()
        .await
        .unwrap();
    let task = world.running_task().await;
    world.raise(world.action(&task, 9)).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while seen.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline, "no notification");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [(
            notify::APP_NAME.to_owned(),
            0,
            String::new(),
            notify::SUMMARY.to_owned(),
            notify::BODY.to_owned(),
            Vec::new(),
            vec!["urgency".to_owned()],
            -1,
        )]
    );
    drop(conn);
    world.stop();
}

/// The production caller check fails closed on a bus that cannot say who
/// calls. The test bus accepts `ANONYMOUS`, so `dbus-daemon` gives no
/// `UnixUserID` for its connections, and nothing can be answered through
/// it. (The accepting path, from a uid and a pidfd, is a unit test of
/// `caller::answerer`; a bus with `EXTERNAL` cannot be used in CI, see the
/// harness and follow-up #93.)
#[tokio::test(flavor = "multi_thread")]
async fn a_bus_that_cannot_name_the_caller_answers_nothing() {
    let bus = Bus::start();
    let server = bus.connect().await;
    let client = bus.connect().await;
    let callers = BusCallers::new(server);
    let sender = client.unique_name().unwrap().to_string();
    match callers.identify(Some(&sender)).await {
        Err(atenia_proto::Error::AccessDenied(m)) => assert!(m.contains("uid"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(code(callers.identify(None).await), Code::AccessDenied);
    assert_eq!(
        code(callers.identify(Some(":1.999999")).await),
        Code::AccessDenied,
        "a sender that is gone"
    );
}
