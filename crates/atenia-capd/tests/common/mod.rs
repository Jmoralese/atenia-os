//! Fixtures shared by capd's integration tests: a tool manifest, grant
//! requests, and a service with a fake caller database, a fake polkit and a
//! clock the test moves.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test fixtures; each test uses some of them and fails by panicking"
)]

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atenia_capd::caller::{Identify, Identity, Unit};
use atenia_capd::config::Config;
use atenia_capd::manifest::{Manifests, parse_manifest};
use atenia_capd::polkit::Authorize;
use atenia_capd::service::{Capd, Parts};
use atenia_capd::store::Store;
use atenia_proto::capability::{
    Access, AccessSet, ActionName, Arguments, Budget, Capability, Currency, Expiry, GrantPath,
    GrantRequest, MemoryScope, ModelScope, Money, PathScope, PreapprovedRequest, Scope, ToolId,
    ToolScope, UndoCoverage,
};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::Caller;
use atenia_proto::dbus::capabilities::{
    Capabilities1Service, CheckRequest, CheckResponse, IssueOptions,
};
use atenia_proto::id::{GrantId, TaskId};
use atenia_proto::label::{Confidentiality, Integrity, Label};
use atenia_proto::time::Timestamp;

/// The tool every test uses: read, write (journaled), delete (journaled),
/// and an irreversible `send`.
pub const FS: &str = r#"
schema = 1
id = "fs"
name = "Files"
exec = "/usr/lib/atenia/tools/atenia-tool-fs"
protocol = ["2026-07-28"]

[sandbox]
network = "none"

[[action]]
name = "read"
effect = "read_only"
paths = [{ pointer = "/path", access = "read" }]

[[action]]
name = "write"
effect = "reversible_if_undo"
journal = true
paths = [{ pointer = "/path", access = "write" }]

[[action]]
name = "delete"
effect = "reversible_if_undo"
journal = true
paths = [{ pointer = "/path", access = "delete" }]

[[action]]
name = "send"
effect = "irreversible"
paths = []
"#;

pub const UID: u32 = 1000;
pub const OTHER_UID: u32 = 1001;
pub const HOME: &str = "/home/u1000";
pub const PROJECT: &str = "/home/u1000/src/app";
/// 2026-01-01T00:00:00Z.
pub const T0: u64 = 1_767_225_600_000_000;

pub fn path(s: &str) -> GrantPath {
    GrantPath::parse(s).unwrap()
}

pub fn tool(s: &str) -> ToolId {
    ToolId::parse(s).unwrap()
}

pub fn action(s: &str) -> ActionName {
    ActionName::parse(s).unwrap()
}

pub fn task() -> TaskId {
    TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab5e").unwrap()
}

/// A tool whose sandbox reaches the egress proxy: every action is
/// egress-capable, whatever it declares (ADR-0005 rule 5).
pub const NET: &str = r#"
schema = 1
id = "net"
name = "Network"
exec = "/usr/lib/atenia/tools/atenia-tool-net"
protocol = ["2026-07-28"]

[sandbox]
network = "proxy"

[[action]]
name = "fetch"
effect = "read_only"
paths = []

[[action]]
name = "upload"
effect = "read_only"
paths = [{ pointer = "/path", access = "read" }]
"#;

/// A tool that writes without declaring `journal = true`, so capd cannot
/// know every path it changes (ADR-0005 rule 5, threat model C25).
pub const RAW: &str = r#"
schema = 1
id = "raw"
name = "Raw writer"
exec = "/usr/lib/atenia/tools/atenia-tool-raw"
protocol = ["2026-07-28"]

[sandbox]
network = "none"

[[action]]
name = "write"
effect = "reversible_if_undo"
paths = [{ pointer = "/path", access = "write" }]

[[action]]
name = "copy"
effect = "reversible_if_undo"
journal = true
paths = [{ pointer = "/from", access = "read" }, { pointer = "/to", access = "create" }]
"#;

pub fn manifests() -> Manifests {
    let (m, errors) = Manifests::from_tools(vec![parse_manifest(FS).unwrap()]);
    assert!(errors.is_empty());
    m
}

/// `fs`, `net` and `raw`.
pub fn all_manifests() -> Manifests {
    let (m, errors) = Manifests::from_tools(vec![
        parse_manifest(FS).unwrap(),
        parse_manifest(NET).unwrap(),
        parse_manifest(RAW).unwrap(),
    ]);
    assert!(errors.is_empty());
    m
}

/// A configuration whose call rate never limits a test: the rate limiter
/// counts wall-clock time, so a test that makes many calls must not depend
/// on how fast the machine is.
pub fn unlimited_rate() -> Config {
    Config {
        limits: atenia_capd::config::Limits {
            max_calls_per_second: u32::MAX,
            ..atenia_capd::config::Limits::default()
        },
        ..Config::default()
    }
}

pub fn entry(p: &str, access: &[Access], recursive: bool) -> PathScope {
    PathScope {
        path: path(p),
        access: AccessSet::new(access).unwrap(),
        recursive,
        dev: 64_769,
        ino: 1_311_234,
        mount_id: 31,
    }
}

pub fn budget(steps: u32) -> Budget {
    Budget {
        steps,
        input_tokens: 1_000,
        output_tokens: 1_000,
        money: Money {
            micros: 0,
            currency: Currency::parse("EUR").unwrap(),
        },
        wall_seconds: 900,
        memory_max_bytes: 1 << 30,
        cpu_quota_percent: 100,
        tasks_max: 32,
    }
}

/// Read, write, create and delete in the project, with `fs` read, write,
/// delete and send, and the project journaled.
pub fn request() -> GrantRequest {
    GrantRequest {
        scope: Scope {
            paths: vec![entry(
                PROJECT,
                &[Access::Read, Access::Write, Access::Create, Access::Delete],
                true,
            )],
            tools: vec![ToolScope {
                tool: tool("fs"),
                actions: vec![
                    action("read"),
                    action("write"),
                    action("delete"),
                    action("send"),
                ],
            }],
            model: ModelScope::default(),
            memory: MemoryScope::default(),
            ..Scope::default()
        },
        budget: budget(40),
        expiry: Expiry::TaskEnd,
        preapproved: Vec::new(),
        undo: UndoCoverage {
            snapshots: Vec::new(),
            journal: vec![path(PROJECT)],
        },
        protected: None,
    }
}

/// [`request`] for the other uid, in its own home.
pub fn other_request() -> GrantRequest {
    let mut r = request();
    r.scope.paths[0].path = path("/home/u1001/src/app");
    r.undo.journal = vec![path("/home/u1001/src/app")];
    r
}

pub fn preapproved(tool_: &str, action_: &str, arguments: &str, uses: u32) -> PreapprovedRequest {
    PreapprovedRequest {
        tool: tool(tool_),
        action: action(action_),
        arguments: Arguments::from_json(arguments).unwrap(),
        uses,
    }
}

/// Who each bus name is, as the test says.
#[derive(Debug, Clone, Default)]
pub struct Callers(Arc<Mutex<HashMap<String, Identity>>>);

impl Callers {
    pub fn set(&self, sender: &str, uid: u32, unit: Option<Unit>) {
        self.0.lock().unwrap().insert(
            sender.to_owned(),
            Identity {
                sender: sender.to_owned(),
                uid,
                unit,
            },
        );
    }
}

impl Identify for Callers {
    fn identify(
        &self,
        sender: Option<&str>,
    ) -> impl Future<Output = Result<Identity, Error>> + Send {
        let found = sender
            .ok_or_else(|| Error::AccessDenied("no sender".into()))
            .and_then(|s| {
                self.0
                    .lock()
                    .unwrap()
                    .get(s)
                    .cloned()
                    .ok_or_else(|| Error::AccessDenied("unknown caller".into()))
            });
        std::future::ready(found)
    }
}

/// A polkit that answers what the test says, and counts the questions.
#[derive(Debug, Clone, Default)]
pub struct FakePolkit {
    pub answer: Arc<AtomicBool>,
    pub asked: Arc<AtomicU64>,
}

impl Authorize for FakePolkit {
    fn authorize(&self, _sender: &str, _interactive: bool) -> impl Future<Output = bool> + Send {
        self.asked.fetch_add(1, Ordering::SeqCst);
        std::future::ready(self.answer.load(Ordering::SeqCst))
    }
}

/// The bus names of the test's callers.
pub const TASKD: &str = ":1.10";
pub const ROUTERD: &str = ":1.11";
pub const SHELL: &str = ":1.12";
pub const IN_TASK: &str = ":1.13";
pub const OTHER_TASKD: &str = ":1.14";
pub const NO_PIDFD: &str = ":1.15";
pub const ROOT: &str = ":1.16";

pub struct Env {
    pub capd: Capd<Callers, FakePolkit>,
    pub callers: Callers,
    pub polkit: FakePolkit,
    pub now: Arc<AtomicU64>,
}

impl Env {
    pub fn new() -> Self {
        Self::with_config(Config::default())
    }

    pub fn with_config(config: Config) -> Self {
        Self::build(config, Store::open_in_memory().unwrap(), manifests(), T0)
    }

    /// A service with every part chosen by the test, its clock at `now`
    /// (microseconds since the epoch).
    pub fn build(config: Config, store: Store, manifests: Manifests, now: u64) -> Self {
        let callers = Callers::default();
        callers.set(TASKD, UID, Some(Unit::Taskd));
        callers.set(ROUTERD, UID, Some(Unit::Routerd));
        callers.set(SHELL, UID, Some(Unit::Other));
        callers.set(IN_TASK, UID, Some(Unit::InTask));
        callers.set(OTHER_TASKD, OTHER_UID, Some(Unit::Taskd));
        callers.set(NO_PIDFD, UID, None);
        callers.set(ROOT, 0, Some(Unit::Other));
        let polkit = FakePolkit::default();
        let now = Arc::new(AtomicU64::new(now));
        let clock_now = now.clone();
        let capd = Capd::new(
            config,
            Parts {
                store,
                manifests,
                identify: callers.clone(),
                authorize: polkit.clone(),
                home_of: Arc::new(|uid| GrantPath::parse(&format!("/home/u{uid}")).ok()),
                clock: Arc::new(move || {
                    Timestamp::from_micros(clock_now.load(Ordering::SeqCst)).ok()
                }),
            },
        );
        Self {
            capd,
            callers,
            polkit,
            now,
        }
    }

    pub fn advance(&self, seconds: u64) {
        self.now.fetch_add(seconds * 1_000_000, Ordering::SeqCst);
    }

    pub async fn issue_as(&self, sender: &str, request: GrantRequest) -> Result<GrantId, Error> {
        self.capd
            .issue(caller(sender), task(), request, IssueOptions::default())
            .await
    }

    pub async fn issue(&self) -> GrantId {
        self.issue_as(TASKD, request()).await.unwrap()
    }

    pub async fn check_as(
        &self,
        sender: &str,
        grant: &GrantId,
        tool_: &str,
        action_: &str,
        arguments: &str,
    ) -> Result<CheckResponse, Error> {
        self.check_labelled(
            sender,
            grant,
            (tool_, action_),
            arguments,
            Label {
                integrity: Integrity::Untrusted,
                confidentiality: Confidentiality::Private,
            },
        )
        .await
    }

    /// A check with the labels the test gives.
    pub async fn check_labelled(
        &self,
        sender: &str,
        grant: &GrantId,
        (tool_, action_): (&str, &str),
        arguments: &str,
        labels: Label,
    ) -> Result<CheckResponse, Error> {
        self.capd
            .check(
                caller(sender),
                CheckRequest {
                    grant_id: grant.clone(),
                    capability: Capability {
                        tool: tool(tool_),
                        action: action(action_),
                    },
                    arguments_json: arguments.to_owned(),
                    labels,
                },
            )
            .await
    }

    pub async fn check(&self, grant: &GrantId, action_: &str, file: &str) -> CheckResponse {
        self.check_as(
            TASKD,
            grant,
            "fs",
            action_,
            &format!(r#"{{"path":"{file}"}}"#),
        )
        .await
        .unwrap()
    }
}

pub fn caller(sender: &str) -> Caller {
    Caller {
        sender: Some(sender.to_owned()),
    }
}

/// The catalog code of a D-Bus error.
pub fn code(e: &Error) -> Option<Code> {
    e.code()
}
