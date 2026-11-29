//! Shared harness of the atenia-ctl tests: a private `dbus-daemon`, fake
//! taskd and routerd services built from the `atenia-proto` servers, a
//! [`Ctx`] whose streams and terminal the test controls, and snapshot
//! files.
//!
//! The fakes stand in for behaviour the real services do not have yet
//! (task execution is T013 and T014, answering decisions T024): a script
//! moves a created task through its states, raises a `grant` decision and
//! finishes with a result and a trace, the way `docs/architecture/dbus/`
//! describes it.

#![allow(dead_code, reason = "each test binary uses part of the harness")]
#![allow(
    clippy::unused_async_trait_impl,
    reason = "the fakes implement the async service traits with in-memory data"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "a test fails by panicking"
)]

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atenia_ctl::system::{System, UnitState};
use atenia_ctl::term::Input;
use atenia_ctl::{Ctx, Dirs, Hardware, SessionBus};
use atenia_proto::capability::{Budget, Currency, Money, Sha256Digest, Usage};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::decisions::{
    DecideOptions, Decision1Server, Decision1Service, DecisionSummary, Decisions1Server,
    Decisions1Service, decision_path,
};
use atenia_proto::dbus::router::{CompleteOptions, ProviderInfo, Router1Server, Router1Service};
use atenia_proto::dbus::tasks::{
    CreateOptions, Task1Server, Task1Service, TaskSummary, TaskUnits, Tasks1Server, Tasks1Service,
    TracePage, UndoOptions, task_path,
};
use atenia_proto::dbus::{Caller, Page};
use atenia_proto::decision::{Decision, DecisionState};
use atenia_proto::id::{CallId, DecisionId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::routing::{HardwareTier, LocalStatus, PrivacyMode, ProviderId, RoutingDecision};
use atenia_proto::task::{Plan, Task, TaskClass, TaskState, UndoState};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{NoteEvent, StateEvent, TraceEvent, TracePayload, TraceSource};
use sha2::{Digest as _, Sha256};
use zbus::Connection;
use zbus::connection::AuthMechanism;
use zbus::object_server::SignalEmitter;
use zeroize::Zeroizing;

// ------------------------------------------------------------------- bus

/// A private session bus, stopped when dropped. It accepts `ANONYMOUS`
/// only, as taskd's tests do: the dev container's uid has no password
/// database entry, so `EXTERNAL` would fail there.
pub struct Bus {
    child: Child,
    /// Its address.
    pub address: String,
    _dir: tempfile::TempDir,
}

impl Bus {
    /// Starts `dbus-daemon` with a minimal session configuration.
    pub fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("session.conf");
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={dir}</listen>
  <auth>ANONYMOUS</auth>
  <allow_anonymous/>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                dir = dir.path().display()
            ),
        )
        .unwrap();
        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon must be installed (it is in the dev container)");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Self {
            child,
            address: line.trim().to_owned(),
            _dir: dir,
        }
    }

    /// A connection to the bus, made as atenia-ctl makes its own (with
    /// [`atenia_ctl::METHOD_TIMEOUT`]).
    pub async fn connect(&self) -> Connection {
        let conn = atenia_ctl::connect(self.builder()).await.unwrap();
        assert_eq!(conn.method_timeout(), Some(atenia_ctl::METHOD_TIMEOUT));
        conn
    }

    /// A connection whose method calls give up after `timeout`.
    pub async fn connect_with_timeout(&self, timeout: Duration) -> Connection {
        self.builder()
            .method_timeout(timeout)
            .build()
            .await
            .unwrap()
    }

    fn builder(&self) -> zbus::connection::Builder<'_> {
        zbus::connection::Builder::address(self.address.as_str())
            .auth_mechanism(AuthMechanism::Anonymous)
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------- ids, time

/// The `n`th task ID of a test.
pub fn task_id(n: u32) -> TaskId {
    format!("01jdq3v6m8x9k2c4t7w0yz{n:04}").parse().unwrap()
}

/// The `n`th decision ID of a test.
pub fn decision_id(n: u32) -> DecisionId {
    format!("01jdq3v6m8x9k2c4t7w0de{n:04}").parse().unwrap()
}

/// 2026-11-29 12:34:56 UTC plus `s` seconds.
pub fn ts(s: u64) -> Timestamp {
    Timestamp::from_micros(1_795_955_696_000_000 + s * 1_000_000).unwrap()
}

/// SHA-256 as lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

// ---------------------------------------------------------------- the world

/// What a created task does in the fake taskd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Script {
    /// It stays `created`, as with taskd before T013.
    Stay,
    /// It is planned, runs and finishes `done` with a result, as under a
    /// standing approval.
    Finish,
    /// It is planned, waits for the person to approve a `grant` decision,
    /// then runs and finishes `done`; denied, it fails.
    NeedsApproval,
    /// It is planned, runs and fails with `provider_error`.
    Fail,
}

/// One task of the fake taskd.
#[derive(Debug, Clone)]
pub struct FakeTask {
    pub task: Task,
    pub trace: Vec<TraceEvent>,
    pub result: Option<String>,
    pub pending: Vec<DecisionId>,
}

/// One provider of the fake routerd.
#[derive(Debug, Clone)]
pub struct FakeProvider {
    pub info: ProviderInfo,
    pub config: String,
    pub key: Vec<u8>,
}

/// Everything the fakes hold, shared with the test.
#[derive(Debug)]
pub struct World {
    pub script: Script,
    pub tasks: Vec<FakeTask>,
    pub decisions: Vec<Decision>,
    pub providers: Vec<FakeProvider>,
    /// Every `Decide` call: (decision, option, digest).
    pub decide_calls: Vec<(String, String, String)>,
    /// The result a finished task gets.
    pub result: String,
    /// `Tasks1.List` never answers: a service that hangs.
    pub list_never_answers: bool,
    next_task: u32,
    next_decision: u32,
    clock: u64,
}

impl World {
    fn new() -> Self {
        Self {
            script: Script::Stay,
            tasks: Vec::new(),
            decisions: Vec::new(),
            providers: Vec::new(),
            decide_calls: Vec::new(),
            result: r#"{"schema":"atenia.surface/1","blocks":[{"type":"text","text":"Five lines of summary."}]}"#.to_owned(),
            list_never_answers: false,
            next_task: 1,
            next_decision: 1,
            clock: 0,
        }
    }

    fn tick(&mut self) -> Timestamp {
        self.clock += 1;
        ts(self.clock)
    }

    pub fn task(&self, id: &TaskId) -> Option<&FakeTask> {
        self.tasks.iter().find(|t| &t.task.id == id)
    }

    fn task_mut(&mut self, id: &TaskId) -> Option<&mut FakeTask> {
        self.tasks.iter_mut().find(|t| &t.task.id == id)
    }

    pub fn decision(&self, id: &DecisionId) -> Option<&Decision> {
        self.decisions.iter().find(|d| &d.id == id)
    }
}

pub type Shared = Arc<Mutex<World>>;

/// A task record as `Create` makes it.
pub fn new_task(id: TaskId, request: &str, now: Timestamp) -> Task {
    let title = request
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_default()
        .trim()
        .chars()
        .take(80)
        .collect();
    Task {
        id,
        parent: None,
        title,
        request: request.to_owned(),
        class: TaskClass::Plan,
        state: TaskState::Created,
        state_reason: None,
        created_at: now,
        updated_at: now,
        finished_at: None,
        grant_id: None,
        budget: None,
        usage: Usage::default(),
        labels: Label::USER_PRIVATE,
        undo: UndoState::Unavailable,
    }
}

/// The budget the fake planning proposes.
pub fn budget() -> Budget {
    Budget {
        steps: 20,
        input_tokens: 100_000,
        output_tokens: 20_000,
        money: Money {
            micros: 1_500_000,
            currency: Currency::try_from("USD".to_owned()).unwrap(),
        },
        wall_seconds: 600,
        memory_max_bytes: 512 * 1024 * 1024,
        cpu_quota_percent: 50,
        tasks_max: 32,
    }
}

// --------------------------------------------------------------- fake taskd

#[derive(Clone)]
struct Taskd {
    world: Shared,
    conn: Connection,
}

impl Taskd {
    async fn emit(&self, id: &TaskId, from: TaskState, to: TaskState) {
        let emitter = SignalEmitter::new(&self.conn, atenia_proto::dbus::tasks::ROOT_PATH).unwrap();
        Tasks1Server::<Self>::task_state_changed(&emitter, id.as_str(), from.as_str(), to.as_str())
            .await
            .unwrap();
    }

    /// Moves `id` to `to` with a `state` trace event and the signal.
    async fn transition(&self, id: &TaskId, to: TaskState, reason: Option<Code>) {
        let from = {
            let mut w = self.world.lock().unwrap();
            let now = w.tick();
            let t = w.task_mut(id).unwrap();
            let from = t.task.state;
            t.task.transition(to, reason, now).unwrap();
            let seq = t.trace.len() as u64 + 1;
            t.trace.push(TraceEvent {
                seq,
                at: now,
                source: TraceSource::Taskd,
                payload: TracePayload::State(StateEvent { from, to, reason }),
            });
            from
        };
        self.emit(id, from, to).await;
    }

    fn note(&self, id: &TaskId, text: &str) {
        let mut w = self.world.lock().unwrap();
        let now = w.tick();
        let t = w.task_mut(id).unwrap();
        let seq = t.trace.len() as u64 + 1;
        t.trace.push(TraceEvent {
            seq,
            at: now,
            source: TraceSource::Agent,
            payload: TracePayload::Note(NoteEvent {
                text: text.to_owned(),
            }),
        });
    }

    async fn raise_grant(&self, id: &TaskId) -> DecisionId {
        let decision = {
            let mut w = self.world.lock().unwrap();
            let n = w.next_decision;
            w.next_decision += 1;
            let now = w.tick();
            let d = grant_decision(decision_id(n), id, now);
            w.decisions.push(d.clone());
            w.task_mut(id).unwrap().pending.push(d.id.clone());
            d
        };
        let path = decision_path(&decision.id).unwrap();
        self.conn
            .object_server()
            .at(
                path,
                Decision1Server::new(FakeDecision {
                    world: self.world.clone(),
                    id: decision.id.clone(),
                }),
            )
            .await
            .unwrap();
        decision.id
    }

    async fn play(self, id: TaskId, script: Script) {
        let pause = || tokio::time::sleep(Duration::from_millis(30));
        pause().await;
        self.transition(&id, TaskState::Planning, None).await;
        self.note(&id, "Plan: read the file, then summarise it.");
        pause().await;
        if script == Script::NeedsApproval {
            let decision = self.raise_grant(&id).await;
            self.transition(&id, TaskState::AwaitingApproval, None)
                .await;
            let chosen = loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let w = self.world.lock().unwrap();
                let d = w.decision(&decision).unwrap();
                if d.state != DecisionState::Pending {
                    break d.state;
                }
            };
            self.world
                .lock()
                .unwrap()
                .task_mut(&id)
                .unwrap()
                .pending
                .clear();
            if chosen != DecisionState::Approved {
                self.transition(&id, TaskState::Failed, Some(Code::PolicyDenied))
                    .await;
                return;
            }
        } else {
            self.transition(&id, TaskState::AwaitingApproval, None)
                .await;
        }
        {
            let mut w = self.world.lock().unwrap();
            let t = w.task_mut(&id).unwrap();
            t.task.budget = Some(budget());
            t.task.usage = Usage {
                steps: 2,
                input_tokens: 1200,
                output_tokens: 80,
                money_micros: 0,
                wall_seconds: 3,
            };
        }
        self.transition(&id, TaskState::Running, None).await;
        self.note(
            &id,
            "Read 1 file from a\u{202E}txt.exe link at https://bücher.example/notes",
        );
        pause().await;
        if script == Script::Fail {
            self.transition(&id, TaskState::Failed, Some(Code::ProviderError))
                .await;
            return;
        }
        let result = self.world.lock().unwrap().result.clone();
        self.world.lock().unwrap().task_mut(&id).unwrap().result = Some(result);
        self.transition(&id, TaskState::Done, None).await;
    }
}

impl Tasks1Service for Taskd {
    async fn create(
        &self,
        _caller: Caller,
        request: String,
        options: CreateOptions,
    ) -> Result<TaskId, Error> {
        if request.trim().is_empty() {
            return Err(Error::InvalidArgument("the request is empty".into()));
        }
        let (id, script) = {
            let mut w = self.world.lock().unwrap();
            let n = w.next_task;
            w.next_task += 1;
            let now = w.tick();
            let id = task_id(n);
            let mut task = new_task(id.clone(), &request, now);
            if let Some(c) = options.class {
                task.class = c;
            }
            if options.public_request {
                task.labels = Label::USER_PUBLIC;
            }
            w.tasks.push(FakeTask {
                task,
                trace: Vec::new(),
                result: None,
                pending: Vec::new(),
            });
            (id, w.script)
        };
        self.conn
            .object_server()
            .at(
                task_path(&id).unwrap(),
                Task1Server::new(FakeTaskObject {
                    taskd: self.clone(),
                    id: id.clone(),
                }),
            )
            .await
            .unwrap();
        if script != Script::Stay {
            tokio::spawn(self.clone().play(id.clone(), script));
        }
        Ok(id)
    }

    async fn list(
        &self,
        _caller: Caller,
        states: Vec<TaskState>,
        cursor: String,
        limit: u32,
    ) -> Result<Page<TaskSummary>, Error> {
        let never = self.world.lock().unwrap().list_never_answers;
        if never {
            std::future::pending::<()>().await;
        }
        let w = self.world.lock().unwrap();
        let mut all: Vec<&FakeTask> = w
            .tasks
            .iter()
            .filter(|t| states.is_empty() || states.contains(&t.task.state))
            .collect();
        all.reverse();
        let start = if cursor.is_empty() {
            0
        } else {
            all.iter()
                .position(|t| t.task.id.as_str() == cursor)
                .map_or(all.len(), |i| i + 1)
        };
        let limit = atenia_proto::dbus::page_limit(limit) as usize;
        let items: Vec<TaskSummary> = all[start..]
            .iter()
            .take(limit)
            .map(|t| TaskSummary {
                id: t.task.id.clone(),
                state: t.task.state,
                title: t.task.title.clone(),
                created_at: t.task.created_at,
                updated_at: t.task.updated_at,
            })
            .collect();
        let next_cursor = (start + items.len() < all.len())
            .then(|| items.last().map(|t| t.id.to_string()))
            .flatten();
        Ok(Page { items, next_cursor })
    }

    async fn get(&self, _caller: Caller, id: TaskId) -> Result<(), Error> {
        if self.world.lock().unwrap().task(&id).is_some() {
            Ok(())
        } else {
            Err(Error::NotFound(format!("no task {id}")))
        }
    }

    fn version(&self) -> u32 {
        1
    }

    async fn running_count(&self) -> Result<u32, Error> {
        Ok(0)
    }

    async fn waiting_count(&self) -> Result<u32, Error> {
        Ok(0)
    }
}

struct FakeTaskObject {
    taskd: Taskd,
    id: TaskId,
}

impl FakeTaskObject {
    fn with<T>(&self, f: impl FnOnce(&FakeTask) -> T) -> Result<T, Error> {
        let w = self.taskd.world.lock().unwrap();
        w.task(&self.id)
            .map(f)
            .ok_or_else(|| Error::NotFound(format!("no task {}", self.id)))
    }
}

impl Task1Service for FakeTaskObject {
    async fn task(&self) -> Result<Task, Error> {
        self.with(|t| t.task.clone())
    }

    async fn plan(&self) -> Result<Option<Plan>, Error> {
        Ok(None)
    }

    async fn pending_decisions(&self) -> Result<Vec<DecisionId>, Error> {
        self.with(|t| t.pending.clone())
    }

    async fn units(&self) -> Result<TaskUnits, Error> {
        Ok(TaskUnits::default())
    }

    async fn cancel(&self, _caller: Caller) -> Result<(), Error> {
        let state = self.with(|t| t.task.state)?;
        if state.is_final() {
            return Err(Error::IllegalTransition(format!(
                "the task is {}",
                state.as_str()
            )));
        }
        self.taskd
            .transition(&self.id, TaskState::Cancelled, None)
            .await;
        Ok(())
    }

    async fn resume(&self, _caller: Caller) -> Result<(), Error> {
        Err(Error::Unavailable("not in the fake".into()))
    }

    async fn undo(&self, _caller: Caller, _options: UndoOptions) -> Result<(), Error> {
        Err(Error::Unavailable("undo comes with T022".into()))
    }

    async fn get_trace(
        &self,
        _caller: Caller,
        after_seq: u64,
        limit: u32,
    ) -> Result<TracePage, Error> {
        // Pages of three, so clients must follow `next_seq`.
        let limit = if limit == 0 { 3 } else { limit.min(3) } as usize;
        self.with(|t| {
            let events: Vec<TraceEvent> = t
                .trace
                .iter()
                .filter(|e| e.seq > after_seq)
                .take(limit)
                .cloned()
                .collect();
            let more = t
                .trace
                .last()
                .is_some_and(|l| events.last().is_some_and(|e| e.seq < l.seq));
            let next_seq = more.then(|| events.last().map(|e| e.seq)).flatten();
            TracePage { events, next_seq }
        })
    }

    async fn export_trace(&self, _caller: Caller, _fd: OwnedFd) -> Result<(), Error> {
        Err(Error::Unavailable("not in the fake".into()))
    }

    async fn get_result(&self, _caller: Caller) -> Result<String, Error> {
        self.with(|t| {
            if t.task.state.is_final() {
                Ok(t.result.clone().unwrap_or_default())
            } else {
                Err(Error::IllegalTransition("the task has not ended".into()))
            }
        })?
    }

    async fn delete(&self, _caller: Caller) -> Result<(), Error> {
        Err(Error::Unavailable("not in the fake".into()))
    }
}

struct FakeDecisions {
    world: Shared,
}

impl Decisions1Service for FakeDecisions {
    async fn list(
        &self,
        _caller: Caller,
        states: Vec<DecisionState>,
        _cursor: String,
        _limit: u32,
    ) -> Result<Page<DecisionSummary>, Error> {
        let w = self.world.lock().unwrap();
        let items = w
            .decisions
            .iter()
            .rev()
            .filter(|d| states.is_empty() || states.contains(&d.state))
            .map(|d| DecisionSummary {
                id: d.id.clone(),
                task_id: d.task_id.clone(),
                kind: d.kind(),
                state: d.state,
                irreversible: d.irreversible,
            })
            .collect();
        Ok(Page {
            items,
            next_cursor: None,
        })
    }

    fn version(&self) -> u32 {
        1
    }

    async fn pending_count(&self) -> Result<u32, Error> {
        Ok(0)
    }
}

struct FakeDecision {
    world: Shared,
    id: DecisionId,
}

impl Decision1Service for FakeDecision {
    async fn decision(&self) -> Result<Decision, Error> {
        self.world
            .lock()
            .unwrap()
            .decision(&self.id)
            .cloned()
            .ok_or_else(|| Error::NotFound("gone".into()))
    }

    async fn decide(
        &self,
        _caller: Caller,
        option_id: String,
        binding_digest: Sha256Digest,
        _options: DecideOptions,
    ) -> Result<(), Error> {
        let mut w = self.world.lock().unwrap();
        w.decide_calls.push((
            self.id.to_string(),
            option_id.clone(),
            binding_digest.as_str().to_owned(),
        ));
        let now = w.tick();
        let d = w
            .decisions
            .iter_mut()
            .find(|d| d.id == self.id)
            .ok_or_else(|| Error::NotFound("gone".into()))?;
        if d.state != DecisionState::Pending {
            return Err(Error::IllegalTransition("not pending".into()));
        }
        let of_args = Sha256Digest::parse(&sha256_hex(d.arguments.as_bytes())).unwrap();
        if d.binding.digest(&of_args) != &binding_digest {
            return Err(Error::BindingMismatch("wrong digest".into()));
        }
        if !d.options.iter().any(|o| o.id == option_id) {
            return Err(Error::InvalidArgument("no such option".into()));
        }
        d.state = if option_id == "deny" {
            DecisionState::Denied
        } else {
            DecisionState::Approved
        };
        d.decided_at = Some(now);
        d.chosen = Some(option_id);
        Ok(())
    }
}

/// A pending `grant` decision of `task` whose arguments are the proposed
/// grant.
pub fn grant_decision(id: DecisionId, task: &TaskId, now: Timestamp) -> Decision {
    use atenia_proto::decision::{Binding, DecisionOption, DecisionReason};
    let arguments = r#"{"budget":{"steps":20},"scope":{"paths":[{"access":"read","path":"/home/person/notes/meeting.txt"}],"tools":["fs"]}}"#.to_owned();
    Decision {
        id,
        task_id: task.clone(),
        state: DecisionState::Pending,
        created_at: now,
        expires_at: now.checked_add(Duration::from_hours(24)).unwrap(),
        decided_at: None,
        irreversible: false,
        title: "Approve the plan of this task?".into(),
        explanation:
            "The task has a plan and asks for these permissions.\nNothing runs until you approve."
                .into(),
        reasons: vec![DecisionReason::GrantApproval],
        options: vec![
            DecisionOption {
                id: "approve".into(),
                label: "Approve".into(),
                description: "Issue the grant and start the task.".into(),
                recommended: true,
            },
            DecisionOption {
                id: "deny".into(),
                label: "Deny".into(),
                description: "Do not run the task.".into(),
                recommended: false,
            },
        ],
        recommendation: "approve".into(),
        binding: Binding::Grant {
            grant_request_digest: Sha256Digest::parse(&sha256_hex(arguments.as_bytes())).unwrap(),
        },
        arguments,
        highlights: Vec::new(),
        chosen: None,
    }
}

// -------------------------------------------------------------- fake routerd

struct FakeRouter {
    world: Shared,
}

impl Router1Service for FakeRouter {
    async fn complete(
        &self,
        _caller: Caller,
        _task_id: TaskId,
        _request_json: String,
        _stream: OwnedFd,
        _options: CompleteOptions,
    ) -> Result<CallId, Error> {
        Err(Error::Unavailable("not in the fake".into()))
    }

    async fn cancel(&self, _caller: Caller, _call_id: CallId) -> Result<(), Error> {
        Err(Error::Unavailable("not in the fake".into()))
    }

    async fn get_routing_decision(
        &self,
        _caller: Caller,
        _call_id: CallId,
    ) -> Result<RoutingDecision, Error> {
        Err(Error::NotFound("not in the fake".into()))
    }

    async fn list_providers(&self, _caller: Caller) -> Result<Vec<ProviderInfo>, Error> {
        Ok(self
            .world
            .lock()
            .unwrap()
            .providers
            .iter()
            .map(|p| p.info.clone())
            .collect())
    }

    async fn add_provider(
        &self,
        _caller: Caller,
        id: ProviderId,
        config_toml: String,
        key_fd: OwnedFd,
    ) -> Result<(), Error> {
        let mut key = Vec::new();
        std::fs::File::from(key_fd)
            .read_to_end(&mut key)
            .map_err(|e| Error::InvalidArgument(e.to_string()))?;
        if key.ends_with(b"\n") {
            key.pop();
        }
        let config: atenia_proto::model::ProviderConfig =
            toml::from_str(&config_toml).map_err(Error::invalid)?;
        let mut w = self.world.lock().unwrap();
        w.providers.retain(|p| p.info.id != id);
        w.providers.push(FakeProvider {
            info: ProviderInfo {
                id,
                adapter: config.adapter.as_str().to_owned(),
                base_url: config.base_url,
                has_credential: true,
            },
            config: config_toml,
            key,
        });
        Ok(())
    }

    async fn remove_provider(&self, _caller: Caller, id: ProviderId) -> Result<(), Error> {
        let mut w = self.world.lock().unwrap();
        let before = w.providers.len();
        w.providers.retain(|p| p.info.id != id);
        if w.providers.len() == before {
            return Err(Error::NotFound(format!("no provider {id}")));
        }
        Ok(())
    }

    async fn test_provider(
        &self,
        _caller: Caller,
        id: ProviderId,
    ) -> Result<(bool, String), Error> {
        let w = self.world.lock().unwrap();
        match w.providers.iter().find(|p| p.info.id == id) {
            Some(p) if p.key == b"sk-test-good" => Ok((true, "HTTP 200 in 12 ms".into())),
            Some(_) => Ok((false, "HTTP 401: the key was refused".into())),
            None => Err(Error::NotFound(format!("no provider {id}"))),
        }
    }

    async fn set_privacy_mode(&self, _caller: Caller, _mode: PrivacyMode) -> Result<(), Error> {
        Ok(())
    }

    fn version(&self) -> u32 {
        1
    }

    async fn privacy_mode(&self) -> Result<PrivacyMode, Error> {
        Ok(PrivacyMode::PreferLocal)
    }

    async fn local_status(&self) -> Result<LocalStatus, Error> {
        Ok(LocalStatus::Absent)
    }

    async fn local_model(&self) -> Result<Option<String>, Error> {
        Ok(None)
    }

    async fn hardware_tier(&self) -> Result<HardwareTier, Error> {
        Err(Error::Unavailable("not measured".into()))
    }
}

/// The fake services on `bus`; the returned connection owns their names.
pub async fn serve(bus: &Bus, world: &Shared, taskd: bool, routerd: bool) -> Connection {
    let conn = bus.connect().await;
    if taskd {
        let server = Taskd {
            world: world.clone(),
            conn: conn.clone(),
        };
        conn.object_server()
            .at(
                atenia_proto::dbus::tasks::ROOT_PATH,
                Tasks1Server::new(server),
            )
            .await
            .unwrap();
        conn.object_server()
            .at(
                atenia_proto::dbus::decisions::ROOT_PATH,
                Decisions1Server::new(FakeDecisions {
                    world: world.clone(),
                }),
            )
            .await
            .unwrap();
        // Decisions already in the world get their objects.
        let ids: Vec<DecisionId> = world
            .lock()
            .unwrap()
            .decisions
            .iter()
            .map(|d| d.id.clone())
            .collect();
        for id in ids {
            conn.object_server()
                .at(
                    decision_path(&id).unwrap(),
                    Decision1Server::new(FakeDecision {
                        world: world.clone(),
                        id,
                    }),
                )
                .await
                .unwrap();
        }
        conn.request_name(atenia_proto::dbus::tasks::BUS_NAME)
            .await
            .unwrap();
        conn.request_name(atenia_proto::dbus::decisions::BUS_NAME)
            .await
            .unwrap();
    }
    if routerd {
        conn.object_server()
            .at(
                atenia_proto::dbus::router::PATH,
                Router1Server::new(FakeRouter {
                    world: world.clone(),
                }),
            )
            .await
            .unwrap();
        conn.request_name(atenia_proto::dbus::router::BUS_NAME)
            .await
            .unwrap();
    }
    conn
}

/// A fresh world.
pub fn world() -> Shared {
    Arc::new(Mutex::new(World::new()))
}

/// Adds a task that exists before the test runs atenia-ctl, with its
/// trace, and registers nothing: call before [`serve`]... or use
/// [`create`] through the fake service.
pub fn add_task(world: &Shared, request: &str, state: TaskState) -> TaskId {
    let mut w = world.lock().unwrap();
    let n = w.next_task;
    w.next_task += 1;
    let now = w.tick();
    let id = task_id(n);
    let mut task = new_task(id.clone(), request, now);
    task.state = state;
    w.tasks.push(FakeTask {
        task,
        trace: Vec::new(),
        result: None,
        pending: Vec::new(),
    });
    id
}

// ----------------------------------------------------------------- the ctx

/// A stream the test can read afterwards.
#[derive(Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Standard input as the test scripts it.
#[derive(Debug, Default)]
pub struct Scripted {
    pub terminal: bool,
    pub lines: VecDeque<String>,
    pub secret: Option<Vec<u8>>,
    pub all: Vec<u8>,
}

impl Input for Scripted {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.lines.pop_front())
    }

    fn read_secret(&mut self, _max: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.secret.take().map(Zeroizing::new))
    }

    fn read_all(&mut self, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut v = std::mem::take(&mut self.all);
        v.truncate(max + 1);
        Ok(Zeroizing::new(v))
    }
}

/// systemd as the test scripts it: unit states, and which units were
/// started.
#[derive(Debug, Clone, Default)]
pub struct FakeSystem {
    pub started: Arc<Mutex<Vec<String>>>,
    pub fail_start: bool,
}

impl System for FakeSystem {
    fn unit_state(&self, _unit: &str) -> Result<UnitState, String> {
        Ok(UnitState {
            load: "loaded".into(),
            active: "inactive".into(),
        })
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.started.lock().unwrap().push(unit.to_owned());
        if self.fail_start {
            Err(format!("systemctl start {unit} failed (exit status: 1)"))
        } else {
            Ok(())
        }
    }
}

/// A context with captured streams.
pub struct Run {
    pub out: Captured,
    pub err: Captured,
    pub ctx: Ctx,
}

impl Run {
    pub fn new(conn: Option<Connection>, input: Scripted) -> Self {
        let out = Captured::default();
        let err = Captured::default();
        let ctx = Ctx {
            json: false,
            out: Box::new(out.clone()),
            err: Box::new(err.clone()),
            input: Box::new(input),
            session: conn.map_or(SessionBus::Default, SessionBus::Connection),
            system: Box::new(FakeSystem::default()),
            dirs: Dirs {
                vendor: PathBuf::from("/nonexistent/vendor"),
                admin: PathBuf::from("/nonexistent/admin"),
                user: None,
                llm_state: PathBuf::from("/nonexistent/llm"),
            },
            hardware: Hardware::Root(PathBuf::from("/nonexistent/root")),
            poll_interval: Duration::from_millis(20),
        };
        Self { out, err, ctx }
    }

    /// Runs `args` (without the program name); returns the exit status.
    pub async fn run(&mut self, args: &[&str]) -> u8 {
        let mut all = vec!["atenia-ctl"];
        all.extend_from_slice(args);
        atenia_ctl::run_args(all, &mut self.ctx).await
    }
}

// --------------------------------------------------------------- snapshots

/// Compares `actual` with `tests/snapshots/<name>`. With
/// `ATENIA_UPDATE_SNAPSHOTS=1` the file is written instead; review the
/// diff before committing it.
pub fn snapshot(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(name);
    if std::env::var_os("ATENIA_UPDATE_SNAPSHOTS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "no snapshot {}; run the test with ATENIA_UPDATE_SNAPSHOTS=1 and review it\n--- actual ---\n{actual}",
            path.display()
        )
    });
    assert!(
        expected == actual,
        "output differs from {}\n--- expected ---\n{expected}\n--- actual ---\n{actual}",
        path.display()
    );
}
