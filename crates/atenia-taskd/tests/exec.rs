//! Task execution (ADR-0004) as taskd drives it: taskd in this process on a
//! private bus, with a stand-in for the person's user manager on the same
//! bus (`org.freedesktop.systemd1`). The stand-in records every
//! `StartTransientUnit` and `StopUnit`, hands the test the agent's end of the
//! channel, and ends units the way systemd reports it. Real units, real
//! limits and the real `RuntimeMaxSec=` run in the VM scenario
//! (`tests/vm/scenarios/task-units.toml`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::too_many_lines,
    reason = "each test walks one scenario step by step"
)]
#![allow(
    clippy::unused_self,
    clippy::used_underscore_binding,
    reason = "the stand-in has the manager's D-Bus signatures and ignores what it does not need"
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atenia_proto::Code;
use atenia_proto::dbus::Dict;
use atenia_proto::dbus::tasks::{Task1Proxy, Tasks1Proxy, task_path};
use atenia_proto::id::TaskId;
use atenia_proto::task::TaskState;
use atenia_proto::trace::TraceSource;
use atenia_taskd::config::{Config, PlanningLimits};
use atenia_taskd::daemon::{self, Bus as DaemonBus, Options, Running};
use atenia_taskd::exec::systemd::{UnitRow, unit_path};
use atenia_taskd::exec::units::UnitNames;
use atenia_taskd::id::IdGenerator;
use atenia_taskd::store::{NewTask, Store};
use common::{Bus, Home, code};
use futures_util::StreamExt;
use zbus::object_server::SignalEmitter;
use zbus::proxy::CacheProperties;
use zbus::{Connection, ObjectServer, OwnedObjectPath, OwnedVariant};

// ---------------------------------------------------------------------
// The stand-in for the user manager

/// One unit the stand-in has loaded.
#[derive(Debug, Default)]
struct UnitState {
    properties: HashMap<String, OwnedVariant>,
    slice: Option<String>,
    active: String,
    result: String,
    exec_main_code: i32,
    exec_main_status: i32,
}

#[derive(Debug, Default)]
struct ManagerState {
    units: BTreeMap<String, UnitState>,
    started: Vec<String>,
    stopped: Vec<String>,
    unref: Vec<String>,
    /// Units `ListUnitsByPatterns` reports besides the loaded ones.
    leftovers: Vec<String>,
    /// How long the stop job of a leftover unit takes, as for an agent that
    /// ignores SIGTERM; the unit is listed until its job is removed.
    leftover_stop: Duration,
    /// Every `StartTransientUnit` fails.
    refuse_starts: bool,
    /// `StartTransientUnit` fails for a unit whose name starts with one of
    /// these.
    refuse_prefixes: Vec<String>,
    /// How long every stop job takes, besides the leftovers' delay.
    stop_delay: Option<Duration>,
    /// How long `StartTransientUnit` takes for a unit whose name starts with
    /// one of these, before it creates the unit.
    start_delays: Vec<(String, Duration)>,
    /// Every `StartTransientUnit` as it arrives, before any delay.
    starting: Vec<String>,
    /// `MainPID` of every service.
    main_pid: u32,
    /// What `GetUnitByPIDFD` answers.
    pidfd: PidfdAnswer,
    /// Every property's name and D-Bus signature, in the order sent, per
    /// unit (`properties` keeps only the last of a repeated name).
    signatures: HashMap<String, Vec<(String, String)>>,
    channels: HashMap<String, OwnedFd>,
    /// The `StandardOutputFileDescriptor` of each unit.
    out_channels: HashMap<String, OwnedFd>,
    jobs: u32,
}

/// What the stand-in answers to `GetUnitByPIDFD`.
#[derive(Debug, Default, Clone)]
enum PidfdAnswer {
    /// An error, as for a process that has already exited.
    #[default]
    Error,
    /// The service started last.
    LastService,
    /// This unit.
    Unit(String),
}

type Shared = Arc<Mutex<ManagerState>>;

/// The errors of the stand-in, named as systemd names them.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.systemd1")]
enum ManagerError {
    #[zbus(error)]
    ZBus(zbus::Error),
    /// `StopUnit` of a unit that is not loaded.
    NoSuchUnit(String),
}

struct MockManager(Shared);

impl MockManager {
    fn job(&self) -> (u32, OwnedObjectPath) {
        let mut s = self.0.lock().unwrap();
        s.jobs += 1;
        let path = format!("/org/freedesktop/systemd1/job/{}", s.jobs);
        (s.jobs, OwnedObjectPath::try_from(path).unwrap())
    }
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl MockManager {
    fn subscribe(&self) {}

    async fn start_transient_unit(
        &self,
        name: String,
        _mode: String,
        properties: Vec<(String, OwnedVariant)>,
        _aux: Vec<(String, Vec<(String, OwnedVariant)>)>,
        #[zbus(object_server)] server: &ObjectServer,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let delay = {
            let mut s = self.0.lock().unwrap();
            s.starting.push(name.clone());
            s.start_delays
                .iter()
                .find(|(p, _)| name.starts_with(p.as_str()))
                .map(|(_, d)| *d)
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        {
            let mut s = self.0.lock().unwrap();
            if s.refuse_starts || s.refuse_prefixes.iter().any(|p| name.starts_with(p)) {
                return Err(zbus::fdo::Error::Failed("refused by the test".into()));
            }
            if s.units.contains_key(&name) {
                return Err(zbus::fdo::Error::Failed(format!("{name} already exists")));
            }
            let mut unit = UnitState {
                active: "active".into(),
                result: "success".into(),
                ..UnitState::default()
            };
            let signatures: Vec<(String, String)> = properties
                .iter()
                .map(|(k, v)| (k.clone(), v.value_signature().to_string()))
                .collect();
            s.signatures.insert(name.clone(), signatures);
            for (k, v) in properties {
                if k == "StandardInputFileDescriptor" {
                    let fd: zbus::Fd<'static> = zbus::Fd::try_from(v).unwrap();
                    s.channels
                        .insert(name.clone(), OwnedFd::try_from(fd).unwrap());
                } else if k == "StandardOutputFileDescriptor" {
                    let fd: zbus::Fd<'static> = zbus::Fd::try_from(v).unwrap();
                    s.out_channels
                        .insert(name.clone(), OwnedFd::try_from(fd).unwrap());
                } else {
                    if k == "Slice" {
                        unit.slice = Some(String::try_from(v.try_clone().unwrap()).unwrap());
                    }
                    unit.properties.insert(k, v);
                }
            }
            s.units.insert(name.clone(), unit);
            s.started.push(name.clone());
        }
        let path = unit_path(&name);
        server
            .at(path.as_str(), MockUnit(Arc::clone(&self.0), name.clone()))
            .await?;
        server
            .at(
                path.as_str(),
                MockService(Arc::clone(&self.0), name.clone()),
            )
            .await?;
        let (id, job) = self.job();
        // Sent before the reply: the client subscribed before it called.
        Self::job_removed(&emitter, id, job.clone(), &name, "done").await?;
        Ok(job)
    }

    async fn stop_unit(
        &self,
        name: String,
        _mode: String,
        #[zbus(object_server)] server: &ObjectServer,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<OwnedObjectPath, ManagerError> {
        let ended: Vec<String> = {
            let mut s = self.0.lock().unwrap();
            s.stopped.push(name.clone());
            if !s.units.contains_key(&name) && !s.leftovers.contains(&name) {
                return Err(ManagerError::NoSuchUnit(format!("Unit {name} not loaded.")));
            }
            let names: Vec<String> = s
                .units
                .iter()
                .filter(|(n, u)| **n == name || u.slice.as_deref() == Some(name.as_str()))
                .map(|(n, _)| n.clone())
                .collect();
            for n in &names {
                let u = s.units.get_mut(n).unwrap();
                if u.active == "active" {
                    // SIGTERM ends a Type=exec service cleanly.
                    u.active = "inactive".into();
                    u.result = "success".into();
                    u.exec_main_code = 2;
                    u.exec_main_status = 15;
                }
            }
            names
        };
        for n in ended {
            announce(server, &n).await;
        }
        let (id, job) = self.job();
        let delay = {
            let s = self.0.lock().unwrap();
            s.leftovers
                .contains(&name)
                .then_some(s.leftover_stop)
                .or(s.stop_delay)
        };
        if let Some(delay) = delay {
            let (state, emitter, job) = (Arc::clone(&self.0), emitter.to_owned(), job.clone());
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                state.lock().unwrap().leftovers.retain(|n| *n != name);
                let _ = Self::job_removed(&emitter, id, job, &name, "done").await;
            });
        } else {
            Self::job_removed(&emitter, id, job.clone(), &name, "done").await?;
        }
        Ok(job)
    }

    fn list_units_by_patterns(&self, _states: Vec<String>, _patterns: Vec<String>) -> Vec<UnitRow> {
        let s = self.0.lock().unwrap();
        s.leftovers
            .iter()
            .chain(s.units.keys())
            .map(|n| {
                let path = OwnedObjectPath::try_from(unit_path(n)).unwrap();
                (
                    n.clone(),
                    String::new(),
                    "loaded".into(),
                    "active".into(),
                    "running".into(),
                    String::new(),
                    path,
                    0,
                    String::new(),
                    OwnedObjectPath::try_from("/").unwrap(),
                )
            })
            .collect()
    }

    #[zbus(name = "GetUnitByPIDFD")]
    fn get_unit_by_pidfd(
        &self,
        _pidfd: zbus::OwnedFd,
    ) -> zbus::fdo::Result<(OwnedObjectPath, String, Vec<u8>)> {
        let s = self.0.lock().unwrap();
        let unit = match &s.pidfd {
            PidfdAnswer::Error => {
                return Err(zbus::fdo::Error::Failed(
                    "the stand-in has no processes".into(),
                ));
            }
            PidfdAnswer::LastService => s
                .started
                .iter()
                .rev()
                .find(|n| n.ends_with(".service"))
                .cloned()
                .unwrap_or_default(),
            PidfdAnswer::Unit(u) => u.clone(),
        };
        let path = OwnedObjectPath::try_from(unit_path(&unit)).unwrap();
        Ok((path, unit, Vec::new()))
    }

    #[zbus(signal)]
    async fn job_removed(
        emitter: &SignalEmitter<'_>,
        id: u32,
        job: OwnedObjectPath,
        unit: &str,
        result: &str,
    ) -> zbus::Result<()>;
}

/// `PropertiesChanged` for a unit's `ActiveState`.
async fn announce(server: &ObjectServer, name: &str) {
    if let Ok(iface) = server
        .interface::<_, MockUnit>(unit_path(name).as_str())
        .await
    {
        let _ = iface
            .get()
            .await
            .active_state_changed(iface.signal_emitter())
            .await;
    }
}

struct MockUnit(Shared, String);

#[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
impl MockUnit {
    fn unref(&self) {
        self.0.lock().unwrap().unref.push(self.1.clone());
    }

    #[zbus(property)]
    fn active_state(&self) -> String {
        self.0.lock().unwrap().units[&self.1].active.clone()
    }
}

struct MockService(Shared, String);

#[zbus::interface(name = "org.freedesktop.systemd1.Service")]
impl MockService {
    #[zbus(property)]
    fn result(&self) -> String {
        self.0.lock().unwrap().units[&self.1].result.clone()
    }

    #[zbus(property)]
    fn exec_main_code(&self) -> i32 {
        self.0.lock().unwrap().units[&self.1].exec_main_code
    }

    #[zbus(property)]
    fn exec_main_status(&self) -> i32 {
        self.0.lock().unwrap().units[&self.1].exec_main_status
    }

    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> u32 {
        self.0.lock().unwrap().main_pid
    }
}

/// The stand-in, owning `org.freedesktop.systemd1` on `bus`.
struct Systemd {
    state: Shared,
    conn: Connection,
}

impl Systemd {
    async fn start(bus: &Bus) -> Self {
        let state = Shared::default();
        let conn = bus.connect().await;
        conn.object_server()
            .at("/org/freedesktop/systemd1", MockManager(Arc::clone(&state)))
            .await
            .unwrap();
        conn.request_name("org.freedesktop.systemd1").await.unwrap();
        Self { state, conn }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ManagerState> {
        self.state.lock().unwrap()
    }

    /// Ends `unit` as systemd reports it.
    async fn end(&self, unit: &str, result: &str, code: i32, status: i32) {
        {
            let mut s = self.lock();
            let u = s.units.get_mut(unit).unwrap();
            u.active = if result == "success" {
                "inactive"
            } else {
                "failed"
            }
            .into();
            u.result = result.into();
            u.exec_main_code = code;
            u.exec_main_status = status;
        }
        announce(self.conn.object_server(), unit).await;
    }

    /// Ends `unit` with exit status `status`.
    async fn exit(&self, unit: &str, status: i32) {
        let result = if status == 0 { "success" } else { "exit-code" };
        self.end(unit, result, 1, status).await;
    }

    /// Takes `unit`'s object off the bus, so reading its state fails.
    async fn vanish(&self, unit: &str) {
        let path = unit_path(unit);
        let server = self.conn.object_server();
        server.remove::<MockUnit, _>(path.as_str()).await.unwrap();
        server
            .remove::<MockService, _>(path.as_str())
            .await
            .unwrap();
    }

    /// Waits up to 10 s until `unit` was asked to stop.
    async fn stopped(&self, unit: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.lock().stopped.iter().any(|u| u == unit) {
            assert!(Instant::now() < deadline, "{unit} was not stopped");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A property `StartTransientUnit` was given for `unit`.
    fn property<T: TryFrom<OwnedVariant>>(&self, unit: &str, name: &str) -> T
    where
        T::Error: std::fmt::Debug,
    {
        let s = self.lock();
        let v = s.units[unit].properties[name].try_clone().unwrap();
        T::try_from(v).unwrap()
    }

    /// The agent's end of the channel of `unit`, as a client of
    /// `TaskRuntime1`.
    async fn agent(&self, unit: &str) -> zbus::Proxy<'static> {
        let fd = self.lock().channels.remove(unit).expect("a channel");
        let conn = zbus::connection::Builder::unix_stream(UnixStream::from(fd))
            .p2p()
            .build()
            .await
            .unwrap();
        zbus::Proxy::new_owned(
            conn,
            "org.atenia.TaskRuntime1",
            "/org/atenia/TaskRuntime1",
            "org.atenia.TaskRuntime1",
        )
        .await
        .unwrap()
    }
}

// ---------------------------------------------------------------------
// Helpers

fn planning(wall_seconds: u32) -> Config {
    Config {
        planning: PlanningLimits {
            memory_max_bytes: 128 * 1024 * 1024,
            cpu_quota_percent: 50,
            tasks_max: 16,
            wall_seconds,
        },
        ..Config::default()
    }
}

async fn taskd(home: &Home, bus: &Bus, config: Config) -> Running {
    daemon::start(Options {
        state_dir: home.state_dir(),
        config,
        bus: DaemonBus::Address(bus.address.clone()),
    })
    .await
    .unwrap()
}

async fn tasks(conn: &Connection) -> Tasks1Proxy<'static> {
    Tasks1Proxy::builder(conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap()
}

async fn task(conn: &Connection, id: &TaskId) -> Task1Proxy<'static> {
    Task1Proxy::builder(conn)
        .path(task_path(id).unwrap())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap()
}

async fn create(conn: &Connection, request: &str) -> (TaskId, Task1Proxy<'static>) {
    let (_, id) = tasks(conn)
        .await
        .create(request, &Dict::new())
        .await
        .unwrap();
    let id: TaskId = id.parse().unwrap();
    let proxy = task(conn, &id).await;
    (id, proxy)
}

/// Waits up to 10 s for the task to reach `state`; returns its reason.
async fn reaches(task: &Task1Proxy<'_>, state: TaskState) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let now = task.state().await.unwrap();
        if now == state.as_str() {
            return task.state_reason().await.unwrap();
        }
        assert!(Instant::now() < deadline, "the task is {now}, not {state}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The `usage` of a `Hello` answer for a task without a budget, which has
/// only the counted keys (no `currency`), each with its `Task1.Budget` type:
/// `steps` is `u`, the others `t`.
fn usage_of(hello: &Dict) -> BTreeMap<String, u64> {
    Dict::try_from(hello["usage"].try_clone().unwrap())
        .unwrap()
        .into_iter()
        .map(|(k, v)| {
            let n = if k == "steps" {
                u64::from(u32::try_from(v).unwrap())
            } else {
                u64::try_from(v).unwrap()
            };
            (k, n)
        })
        .collect()
}

// ---------------------------------------------------------------------
// Tests

#[tokio::test(flavor = "multi_thread")]
async fn a_task_plans_in_its_own_units_and_ends_timed_out_at_runtime_max() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(7)).await;
    let conn = bus.connect().await;
    let (id, task) = create(&conn, "Summarise my notes").await;
    let names = UnitNames::of(&id);

    // Create returns with the task planning in its own slice and service.
    assert_eq!(task.state().await.unwrap(), "planning");
    assert_eq!(
        systemd.lock().started,
        [names.slice.clone(), names.agent.clone()]
    );
    let units = task.units().await.unwrap();
    assert_eq!(units.get("slice"), Some(&names.slice));
    assert_eq!(units.get("agent"), Some(&names.agent));
    assert_eq!(units.get("tools"), None);

    // The budget's limits (here the planning limits) are on the slice...
    assert_eq!(
        systemd.property::<u64>(&names.slice, "MemoryMax"),
        128 * 1024 * 1024
    );
    assert_eq!(
        systemd.property::<u64>(&names.slice, "MemoryHigh"),
        128 * 1024 * 1024 / 10 * 9
    );
    assert_eq!(
        systemd.property::<u64>(&names.slice, "CPUQuotaPerSecUSec"),
        500_000
    );
    assert_eq!(systemd.property::<u64>(&names.slice, "TasksMax"), 16);
    // ... and the wall time and the confinement on the agent service.
    assert_eq!(
        systemd.property::<String>(&names.agent, "Slice"),
        names.slice
    );
    assert_eq!(
        systemd.property::<u64>(&names.agent, "RuntimeMaxUSec"),
        7_000_000
    );
    assert_eq!(
        systemd.property::<String>(&names.agent, "PrivatePIDs"),
        "yes"
    );
    assert!(systemd.property::<bool>(&names.agent, "AddRef"));
    assert!(systemd.property::<bool>(&names.agent, "PrivateNetwork"));
    assert_eq!(systemd.property::<String>(&names.agent, "Type"), "exec");

    // The channel is the agent's, and only Hello opens it.
    let agent = systemd.agent(&names.agent).await;
    let note = r#"{"schema":"atenia.trace/note/1","text":"thinking"}"#;
    let refused: Result<(), _> = agent.call("Note", &("note", note)).await;
    assert!(
        refused
            .unwrap_err()
            .to_string()
            .contains("Hello comes first")
    );
    let wrong: Result<Dict, _> = agent.call("Hello", &(2_u32,)).await;
    assert!(wrong.unwrap_err().to_string().contains("protocol_mismatch"));
    let hello: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
    assert_eq!(
        String::try_from(hello["task_id"].try_clone().unwrap()).unwrap(),
        id.as_str()
    );
    assert_eq!(
        String::try_from(hello["request"].try_clone().unwrap()).unwrap(),
        "Summarise my notes"
    );
    assert_eq!(
        u64::try_from(hello["resume_seq"].try_clone().unwrap()).unwrap(),
        0
    );
    // A new task has used nothing yet: every counted key, each zero.
    let counted = [
        "input_tokens",
        "money_micros",
        "output_tokens",
        "steps",
        "wall_us",
    ];
    assert_eq!(
        usage_of(&hello),
        counted.iter().map(|k| ((*k).to_owned(), 0)).collect()
    );
    let again: Result<Dict, _> = agent.call("Hello", &(1_u32,)).await;
    assert!(again.unwrap_err().to_string().contains("already"));

    // A note is stored as the agent's; a kind only taskd records is refused.
    let () = agent.call("Note", &("note", note)).await.unwrap();
    let page = task.get_trace(0, 0).await.unwrap();
    let last = page.0.last().unwrap();
    assert_eq!(last.1, "note");
    assert_eq!(last.3, TraceSource::Agent.as_str());
    let state = r#"{"schema":"atenia.trace/state/1","from":"planning","to":"done"}"#;
    let forged: Result<(), _> = agent.call("Note", &("state", state)).await;
    assert!(forged.is_err());
    let unknown: Result<(), _> = agent.call("ToolCall", &("fs", "read", "{}")).await;
    assert!(unknown.unwrap_err().to_string().contains("UnknownMethod"));

    // RuntimeMaxSec= reached: systemd reports Result=timeout.
    systemd.end(&names.agent, "timeout", 2, 15).await;
    assert_eq!(
        reaches(&task, TaskState::TimedOut).await,
        "wall_time_exceeded"
    );
    assert!(task.units().await.unwrap().is_empty());
    let deadline = Instant::now() + Duration::from_secs(10);
    while !systemd.lock().stopped.contains(&names.slice) {
        assert!(Instant::now() < deadline, "the slice was not stopped");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The reference AddRef took was dropped after the outcome was read.
    assert_eq!(systemd.lock().unref, std::slice::from_ref(&names.agent));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_stops_the_slice_and_the_end_of_the_units_does_not_override_it() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (id, task) = create(&conn, "Cancel me").await;
    let names = UnitNames::of(&id);
    assert_eq!(task.state().await.unwrap(), "planning");

    task.cancel().await.unwrap();
    assert_eq!(task.state().await.unwrap(), "cancelled");
    assert_eq!(task.state_reason().await.unwrap(), "cancelled");
    assert!(systemd.lock().stopped.contains(&names.slice));
    // The units ended with SIGTERM; the task stays cancelled.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(task.state().await.unwrap(), "cancelled");
    assert_eq!(task.state_reason().await.unwrap(), "cancelled");
    assert!(task.units().await.unwrap().is_empty());
    assert_eq!(code(task.cancel().await), Code::IllegalTransition);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_cannot_choose_a_reason_that_is_not_its_own() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    // (exit status or systemd result, the task's reason). Issue #49: the
    // agent's exit status cannot claim cancelled (34), grant_denied (40),
    // budget_exhausted (15) or root_identity_mismatch (43).
    let cases: [(i32, Option<&str>, &str); 9] = [
        (34, None, "agent_failed"),
        (40, None, "agent_failed"),
        (15, None, "agent_failed"),
        (43, None, "agent_failed"),
        (46, None, "plan_invalid"),
        (33, None, "provider_error"),
        (203, None, "unavailable"),
        (0, None, "agent_failed"),
        (9, Some("oom-kill"), "oom"),
    ];
    for (status, result, reason) in cases {
        let (id, task) = create(&conn, &format!("exit {status}")).await;
        let agent = UnitNames::of(&id).agent;
        match result {
            Some(r) => systemd.end(&agent, r, 2, status).await,
            None => systemd.exit(&agent, status).await,
        }
        assert_eq!(
            reaches(&task, TaskState::Failed).await,
            reason,
            "status {status}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn finish_is_validated_and_a_planning_task_never_ends_done() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (id, task) = create(&conn, "finish").await;
    let names = UnitNames::of(&id);
    let agent = systemd.agent(&names.agent).await;
    let _: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
    // `done` or a catalog code's name; `failed` is neither.
    for bad in ["maybe", "failed", ""] {
        let refused: zbus::Result<()> = agent.call("Finish", &(bad, "")).await;
        assert_eq!(
            error_name(refused).as_deref(),
            Some("org.atenia.Error.InvalidArgument"),
            "{bad:?}"
        );
    }
    let not_object: Result<(), _> = agent.call("Finish", &("done", "[1]")).await;
    assert!(not_object.is_err());
    let () = agent
        .call("Finish", &("done", r#"{"schema":"atenia.surface/1"}"#))
        .await
        .unwrap();
    let twice: Result<(), _> = agent.call("Finish", &("done", "")).await;
    assert!(twice.unwrap_err().to_string().contains("already"));
    systemd.exit(&names.agent, 0).await;
    // Planning goes on only with a plan, which an exit status cannot give.
    assert_eq!(reaches(&task, TaskState::Failed).await, "agent_failed");
    assert_eq!(task.get_result().await.unwrap(), "");
}

/// The D-Bus error name of a failed call, `None` if it did not fail with a
/// method error.
fn error_name(r: zbus::Result<()>) -> Option<String> {
    match r {
        Err(zbus::Error::MethodError(name, _, _)) => Some(name.as_str().to_owned()),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn finish_names_a_catalog_code_but_gives_only_the_agents_reasons() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    // (Finish outcome, exit status, the task's reason). Issue #125: Finish
    // takes any catalog code, as TaskRuntime1 defines it, but cancelled
    // (34), grant_denied (40) and the budget code steps_exhausted (36) are
    // not the agent's to give, even with the matching exit status. A
    // reportable code stands when the exit status names it too; when the
    // two disagree, the task fails with agent_failed.
    let cases = [
        ("cancelled", 34, "agent_failed"),
        ("grant_denied", 40, "agent_failed"),
        ("decision_expired", 41, "agent_failed"),
        ("root_identity_mismatch", 43, "agent_failed"),
        ("steps_exhausted", 36, "agent_failed"),
        ("cancelled", 46, "agent_failed"),
        ("plan_invalid", 46, "plan_invalid"),
        ("internal", 47, "internal"),
        ("provider_error", 33, "provider_error"),
        ("provider_error", 46, "agent_failed"),
        ("done", 46, "agent_failed"),
    ];
    for (outcome, status, reason) in cases {
        let (id, task) = create(&conn, &format!("finish {outcome} {status}")).await;
        let names = UnitNames::of(&id);
        let agent = systemd.agent(&names.agent).await;
        let _: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
        let () = agent
            .call("Finish", &(outcome, r#"{"schema":"atenia.surface/1"}"#))
            .await
            .unwrap_or_else(|e| panic!("Finish({outcome}) was refused: {e}"));
        systemd.exit(&names.agent, status).await;
        assert_eq!(
            reaches(&task, TaskState::Failed).await,
            reason,
            "Finish({outcome}), exit {status}"
        );
        assert_eq!(task.state().await.unwrap(), "failed");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn units_left_from_before_are_stopped_at_start_and_their_tasks_interrupted() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    // A task that was planning when the last taskd stopped.
    let ids = IdGenerator::new();
    let id = ids.task_id().unwrap();
    {
        std::fs::create_dir_all(home.state_dir()).unwrap();
        let mut store = Store::open(&home.store(), Config::default().trace_limit_bytes).unwrap();
        store
            .insert_task(
                &NewTask {
                    id: id.clone(),
                    request: "left".into(),
                    title: "left".into(),
                    class: atenia_proto::task::TaskClass::Plan,
                    parent: None,
                    labels: atenia_proto::label::Label::USER_PRIVATE,
                    privacy_mode: None,
                    plan_only: false,
                },
                common::ts(0),
            )
            .unwrap();
        store
            .transition(&id, TaskState::Planning, None, common::ts(1))
            .unwrap();
    }
    let names = UnitNames::of(&id);
    {
        let mut s = systemd.lock();
        s.leftovers = vec![names.agent.clone(), names.slice.clone()];
        s.leftover_stop = Duration::from_millis(700);
    }

    let _taskd = taskd(&home, &bus, planning(600)).await;
    let stopped = systemd.lock().stopped.clone();
    assert!(stopped.contains(&names.agent), "{stopped:?}");
    assert!(stopped.contains(&names.slice), "{stopped:?}");
    // taskd served only once the stops had finished, so a Resume cannot
    // meet the old units' names still taken.
    assert_eq!(systemd.lock().leftovers, Vec::<String>::new());
    let conn = bus.connect().await;
    let task = task(&conn, &id).await;
    assert_eq!(task.state().await.unwrap(), "interrupted");
    assert_eq!(task.state_reason().await.unwrap(), "taskd_stopped");

    // Resume plans it again, in new units, and tells the agent where the
    // trace stopped.
    systemd.lock().leftovers.clear();
    task.resume().await.unwrap();
    assert_eq!(task.state().await.unwrap(), "planning");
    let agent = systemd.agent(&names.agent).await;
    let hello: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
    assert!(u64::try_from(hello["resume_seq"].try_clone().unwrap()).unwrap() > 0);
    assert_eq!(code(task.resume().await), Code::IllegalTransition);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resumed_agent_is_told_what_the_earlier_active_periods_used() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    // A task whose first active period used 5 s of wall time before it was
    // interrupted, recorded as the executor records the end of a period.
    let id = IdGenerator::new().task_id().unwrap();
    {
        std::fs::create_dir_all(home.state_dir()).unwrap();
        let mut store = Store::open(&home.store(), Config::default().trace_limit_bytes).unwrap();
        store
            .insert_task(
                &NewTask {
                    id: id.clone(),
                    request: "again".into(),
                    title: "again".into(),
                    class: atenia_proto::task::TaskClass::Plan,
                    parent: None,
                    labels: atenia_proto::label::Label::USER_PRIVATE,
                    privacy_mode: None,
                    plan_only: false,
                },
                common::ts(0),
            )
            .unwrap();
        store
            .transition(&id, TaskState::Planning, None, common::ts(1))
            .unwrap();
        store
            .end_run(
                &id,
                TaskState::Interrupted,
                Some(Code::TaskdStopped),
                None,
                5,
                common::ts(6),
            )
            .unwrap();
    }

    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let task = task(&conn, &id).await;
    task.resume().await.unwrap();
    let agent = systemd.agent(&UnitNames::of(&id).agent).await;
    let hello: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
    // The agent's count starts from what was used, not from zero.
    let usage = usage_of(&hello);
    assert_eq!(usage.get("wall_us"), Some(&5_000_000), "{usage:?}");
    assert_eq!(usage.get("steps"), Some(&0), "{usage:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_the_manager_refuses_fails_the_task_as_unavailable() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    systemd.lock().refuse_starts = true;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (_, task) = create(&conn, "no units").await;
    assert_eq!(task.state().await.unwrap(), "failed");
    assert_eq!(task.state_reason().await.unwrap(), "unavailable");
}

// ---------------------------------------------------------------------
// Tests added by the tester (T013): edges of the acceptance checks

/// A note as the agent sends it.
const NOTE: &str = r#"{"schema":"atenia.trace/note/1","text":"thinking"}"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_finish_done_before_runtime_max_does_not_hide_the_timeout() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(5)).await;
    let conn = bus.connect().await;
    let (id, task) = create(&conn, "claim done, then run out of time").await;
    let names = UnitNames::of(&id);
    let agent = systemd.agent(&names.agent).await;
    let _: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
    let () = agent
        .call("Finish", &("done", r#"{"schema":"atenia.surface/1"}"#))
        .await
        .unwrap();
    // systemd's Result=timeout is a fact; the agent's Finish is a claim.
    systemd.end(&names.agent, "timeout", 2, 9).await;
    assert_eq!(
        reaches(&task, TaskState::TimedOut).await,
        "wall_time_exceeded"
    );
    assert_eq!(task.get_result().await.unwrap(), "");
    assert_eq!(code(task.resume().await), Code::IllegalTransition);
    assert_eq!(code(task.cancel().await), Code::IllegalTransition);
}

#[tokio::test(flavor = "multi_thread")]
async fn dumps_signals_and_an_unreadable_unit_fail_the_task() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    // (Result=, ExecMainCode=, ExecMainStatus=, the task's reason):
    // CLD_KILLED is 2, CLD_DUMPED is 3; a main process that never ran
    // has ExecMainCode=0.
    for (result, exec_code, status, reason) in [
        ("core-dump", 3, 6, "agent_failed"),
        ("signal", 2, 9, "agent_failed"),
        ("signal", 2, 31, "agent_failed"),
        ("exit-code", 0, 0, "unavailable"),
        ("resources", 0, 0, "unavailable"),
        ("exit-code", 1, 226, "unavailable"),
    ] {
        let (id, task) = create(&conn, &format!("{result} {exec_code} {status}")).await;
        systemd
            .end(&UnitNames::of(&id).agent, result, exec_code, status)
            .await;
        assert_eq!(
            reaches(&task, TaskState::Failed).await,
            reason,
            "{result} {exec_code} {status}"
        );
    }
    // The manager no longer answers for the unit: the task must not stay
    // planning for ever.
    let (id, task) = create(&conn, "vanish").await;
    let names = UnitNames::of(&id);
    systemd.vanish(&names.agent).await;
    assert_eq!(reaches(&task, TaskState::Failed).await, "unavailable");
    systemd.stopped(&names.slice).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_task_has_its_own_units_and_its_own_channel() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (a, task_a) = create(&conn, "first").await;
    let (b, task_b) = create(&conn, "second").await;
    let (na, nb) = (UnitNames::of(&a), UnitNames::of(&b));
    assert_ne!(na.slice, nb.slice);
    assert_eq!(
        systemd.lock().started,
        [
            na.slice.clone(),
            na.agent.clone(),
            nb.slice.clone(),
            nb.agent.clone()
        ]
    );
    assert_eq!(systemd.property::<String>(&na.agent, "Slice"), na.slice);
    assert_eq!(systemd.property::<String>(&nb.agent, "Slice"), nb.slice);

    // Each channel speaks for its own task only: the peer's identity comes
    // from construction (ADR-0004, C41).
    let agent_a = systemd.agent(&na.agent).await;
    let agent_b = systemd.agent(&nb.agent).await;
    let hello_a: Dict = agent_a.call("Hello", &(1_u32,)).await.unwrap();
    let hello_b: Dict = agent_b.call("Hello", &(1_u32,)).await.unwrap();
    let id_of = |h: &Dict| String::try_from(h["task_id"].try_clone().unwrap()).unwrap();
    assert_eq!(id_of(&hello_a), a.as_str());
    assert_eq!(id_of(&hello_b), b.as_str());
    let () = agent_a.call("Note", &("note", NOTE)).await.unwrap();
    let page_a = task_a.get_trace(0, 0).await.unwrap();
    let page_b = task_b.get_trace(0, 0).await.unwrap();
    assert_eq!(page_a.0.iter().filter(|e| e.1 == "note").count(), 1);
    assert_eq!(page_b.0.iter().filter(|e| e.1 == "note").count(), 0);

    // The end of one task's units leaves the other's alone.
    systemd.exit(&na.agent, 46).await;
    assert_eq!(reaches(&task_a, TaskState::Failed).await, "plan_invalid");
    systemd.stopped(&na.slice).await;
    assert_eq!(task_b.state().await.unwrap(), "planning");
    assert!(!systemd.lock().stopped.contains(&nb.slice));
    let () = agent_b.call("Note", &("note", NOTE)).await.unwrap();
    task_b.cancel().await.unwrap();
    assert!(systemd.lock().stopped.contains(&nb.slice));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_process_must_be_in_its_own_unit() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    // A main process the manager says is in the agent's own unit.
    {
        let mut s = systemd.lock();
        s.main_pid = std::process::id();
        s.pidfd = PidfdAnswer::LastService;
    }
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (good, task_good) = create(&conn, "confirmed").await;
    let good = UnitNames::of(&good);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(task_good.state().await.unwrap(), "planning");
    assert!(!systemd.lock().stopped.contains(&good.slice));

    // A main process that is in another unit (a reused PID, ADR-0004):
    // taskd stops the task's slice and the task does not go on.
    systemd.lock().pidfd = PidfdAnswer::Unit("labwc.service".into());
    let (bad, task_bad) = create(&conn, "elsewhere").await;
    let bad = UnitNames::of(&bad);
    systemd.stopped(&bad.slice).await;
    let reason = reaches(&task_bad, TaskState::Failed).await;
    assert_ne!(reason, "cancelled");
    assert_eq!(task_good.state().await.unwrap(), "planning");
    assert!(!systemd.lock().stopped.contains(&good.slice));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_agent_service_leaves_no_slice_behind() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    systemd.lock().refuse_prefixes = vec!["atenia-agent-".into()];
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (id, task) = create(&conn, "slice only").await;
    let names = UnitNames::of(&id);
    assert_eq!(task.state().await.unwrap(), "failed");
    assert_eq!(task.state_reason().await.unwrap(), "unavailable");
    assert_eq!(systemd.lock().started, std::slice::from_ref(&names.slice));
    assert!(systemd.lock().stopped.contains(&names.slice));
    assert!(task.units().await.unwrap().is_empty());
    assert_eq!(code(task.cancel().await), Code::IllegalTransition);
}

/// `org.freedesktop.DBus.Peer.Ping` on the agent's channel.
async fn ping(agent: &zbus::Proxy<'_>) -> zbus::Result<zbus::Message> {
    agent
        .connection()
        .call_method(
            None::<&str>,
            "/org/atenia/TaskRuntime1",
            Some("org.freedesktop.DBus.Peer"),
            "Ping",
            &(),
        )
        .await
}

/// Waits up to 10 s for the agent's channel to close: `Peer.Ping`, which
/// the test agent's `hold` uses too, answers as long as taskd serves it.
async fn channel_closes(agent: &zbus::Proxy<'_>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match ping(agent).await {
            Err(zbus::Error::MethodError(name, ..)) => {
                panic!("Ping refused with {name}, not a closed channel")
            }
            Err(_) => return,
            Ok(_) => {}
        }
        assert!(
            Instant::now() < deadline,
            "the channel is still served after the units ended"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_channel_closes_when_the_units_end_or_the_task_is_cancelled() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;

    // atenia-agent and the test agent hold until the channel closes; a
    // channel served after the end would also let a lingering process
    // write into a final task's trace.
    let (id, task) = create(&conn, "ends").await;
    let names = UnitNames::of(&id);
    let agent = systemd.agent(&names.agent).await;
    let _: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
    ping(&agent).await.unwrap();
    systemd.end(&names.agent, "timeout", 2, 15).await;
    assert_eq!(
        reaches(&task, TaskState::TimedOut).await,
        "wall_time_exceeded"
    );
    channel_closes(&agent).await;
    let page = task.get_trace(0, 0).await.unwrap();
    assert_eq!(page.0.iter().filter(|e| e.1 == "note").count(), 0);

    let (id, task) = create(&conn, "cancelled").await;
    let agent = systemd.agent(&UnitNames::of(&id).agent).await;
    let _: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();
    ping(&agent).await.unwrap();
    task.cancel().await.unwrap();
    channel_closes(&agent).await;
    assert_eq!(task.state().await.unwrap(), "cancelled");
}

#[tokio::test(flavor = "multi_thread")]
async fn standard_input_and_output_are_one_socket() {
    use rustix::fs::{FileType, fstat};

    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (id, _task) = create(&conn, "streams").await;
    let names = UnitNames::of(&id);
    let s = systemd.lock();
    let input = fstat(&s.channels[&names.agent]).unwrap();
    let output = fstat(&s.out_channels[&names.agent]).unwrap();
    assert_eq!(FileType::from_raw_mode(input.st_mode), FileType::Socket);
    assert_eq!((input.st_dev, input.st_ino), (output.st_dev, output.st_ino));
    // The slice is not a service and gets no channel.
    assert!(!s.channels.contains_key(&names.slice));
    assert!(!s.out_channels.contains_key(&names.slice));
}

#[tokio::test(flavor = "multi_thread")]
async fn every_property_has_the_name_and_type_systemd_documents() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (id, _task) = create(&conn, "types").await;
    let names = UnitNames::of(&id);
    let sorted = |unit: &str| {
        let mut v = systemd.lock().signatures[unit].clone();
        v.sort();
        v
    };
    let table = |rows: &[(&str, &str)]| {
        let mut v: Vec<(String, String)> = rows
            .iter()
            .map(|(n, s)| ((*n).to_owned(), (*s).to_owned()))
            .collect();
        v.sort();
        v
    };
    // The D-Bus types of org.freedesktop.systemd1(5) for transient units.
    // The list is complete: a hardening setting dropped by a later change
    // fails here, before the VM.
    assert_eq!(
        sorted(&names.slice),
        table(&[
            ("Description", "s"),
            ("MemoryMax", "t"),
            ("MemoryHigh", "t"),
            ("CPUQuotaPerSecUSec", "t"),
            ("TasksMax", "t"),
        ])
    );
    assert_eq!(
        sorted(&names.agent),
        table(&[
            ("Description", "s"),
            ("Slice", "s"),
            ("Type", "s"),
            ("CollectMode", "s"),
            ("AddRef", "b"),
            ("ExecStart", "a(sasb)"),
            ("StandardInputFileDescriptor", "h"),
            ("StandardOutputFileDescriptor", "h"),
            ("StandardOutput", "s"),
            ("StandardError", "s"),
            ("RuntimeMaxUSec", "t"),
            ("TimeoutStopUSec", "t"),
            ("NoNewPrivileges", "b"),
            ("RestrictSUIDSGID", "b"),
            ("LockPersonality", "b"),
            ("RestrictRealtime", "b"),
            ("SystemCallArchitectures", "as"),
            ("UMask", "u"),
            ("LimitCORE", "t"),
            ("LimitCORESoft", "t"),
            ("ProtectSystem", "s"),
            ("ProtectHome", "s"),
            ("PrivateTmp", "b"),
            ("TemporaryFileSystem", "a(ss)"),
            ("InaccessiblePaths", "as"),
            ("ProtectControlGroupsEx", "s"),
            ("PrivateDevices", "b"),
            ("PrivatePIDs", "s"),
            ("ProtectKernelTunables", "b"),
            ("ProtectKernelModules", "b"),
            ("ProtectKernelLogs", "b"),
            ("ProtectHostname", "b"),
            ("ProtectClock", "b"),
            ("PrivateIPC", "b"),
            ("PrivateNetwork", "b"),
            ("RestrictAddressFamilies", "(bas)"),
            ("RestrictNamespaces", "t"),
            ("MemoryDenyWriteExecute", "b"),
            ("SystemCallFilter", "(bas)"),
            ("SystemCallFilter", "(bas)"),
            ("SystemCallErrorNumber", "i"),
        ])
    );
    // Nothing of taskd's own environment is handed on.
    for name in ["Environment", "PassEnvironment", "EnvironmentFiles"] {
        assert!(
            !systemd.lock().signatures[&names.agent]
                .iter()
                .any(|(n, _)| n == name),
            "{name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_returns_only_once_the_slice_has_stopped() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;
    let (id, task) = create(&conn, "slow stop").await;
    let names = UnitNames::of(&id);
    // An agent that ignores SIGTERM keeps the stop job for TimeoutStopSec=.
    systemd.lock().stop_delay = Some(Duration::from_millis(800));
    let started = Instant::now();
    task.cancel().await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(700),
        "Cancel returned after {:?}, before the stop job ended",
        started.elapsed()
    );
    assert_eq!(systemd.lock().stopped.first(), Some(&names.slice));
    assert_eq!(task.state().await.unwrap(), "cancelled");
    assert_eq!(task.state_reason().await.unwrap(), "cancelled");
}

#[tokio::test(flavor = "multi_thread")]
async fn leftover_tools_and_egress_units_are_stopped_and_final_tasks_stay_final() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let ids = IdGenerator::new();
    let ended = ids.task_id().unwrap();
    let unknown = ids.task_id().unwrap();
    {
        std::fs::create_dir_all(home.state_dir()).unwrap();
        let mut store = Store::open(&home.store(), Config::default().trace_limit_bytes).unwrap();
        store
            .insert_task(
                &NewTask {
                    id: ended.clone(),
                    request: "ended".into(),
                    title: "ended".into(),
                    class: atenia_proto::task::TaskClass::Plan,
                    parent: None,
                    labels: atenia_proto::label::Label::USER_PRIVATE,
                    privacy_mode: None,
                    plan_only: false,
                },
                common::ts(0),
            )
            .unwrap();
        store
            .transition(
                &ended,
                TaskState::Cancelled,
                Some(Code::Cancelled),
                common::ts(1),
            )
            .unwrap();
    }
    let tools = format!("atenia-tools-{ended}.service");
    let egress = format!("atenia-egress-{unknown}.service");
    systemd.lock().leftovers = vec![tools.clone(), egress.clone()];

    let _taskd = taskd(&home, &bus, planning(600)).await;
    let stopped = systemd.lock().stopped.clone();
    assert!(stopped.contains(&tools), "{stopped:?}");
    assert!(stopped.contains(&egress), "{stopped:?}");
    let conn = bus.connect().await;
    let t = task(&conn, &ended).await;
    assert_eq!(t.state().await.unwrap(), "cancelled");
    assert_eq!(t.state_reason().await.unwrap(), "cancelled");
    // taskd serves and runs new tasks.
    let (_, fresh) = create(&conn, "after").await;
    assert_eq!(fresh.state().await.unwrap(), "planning");
}

// ---------------------------------------------------------------------
// A final task has no running units (fix round 1 of T013)

/// Whether the stand-in has `unit` loaded and active.
fn active(systemd: &Systemd, unit: &str) -> bool {
    systemd
        .lock()
        .units
        .get(unit)
        .is_some_and(|u| u.active == "active")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_floods_the_trace_to_its_limit_loses_its_units() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    let home = Home::new();
    let config = Config {
        trace_limit_bytes: atenia_taskd::config::MIN_TRACE_LIMIT_BYTES,
        ..planning(600)
    };
    let _taskd = taskd(&home, &bus, config).await;
    let conn = bus.connect().await;
    let (id, task) = create(&conn, "flood").await;
    let names = UnitNames::of(&id);
    let agent = systemd.agent(&names.agent).await;
    let _: Dict = agent.call("Hello", &(1_u32,)).await.unwrap();

    // A compromised agent sends notes until the trace limit fails the task
    // (C40, ADR-0015 §7).
    let note = format!(
        r#"{{"schema":"atenia.trace/note/1","text":"{}"}}"#,
        "x".repeat(4096)
    );
    for _ in 0..64 {
        let sent: Result<(), _> = agent.call("Note", &("note", note.as_str())).await;
        if sent.is_err() || task.state().await.unwrap() == "failed" {
            break;
        }
    }
    assert_eq!(reaches(&task, TaskState::Failed).await, "trace_limit");

    // The task ended on paper and in fact: its slice is stopped, no unit of
    // it is left, and the person's view shows none.
    systemd.stopped(&names.slice).await;
    assert!(!active(&systemd, &names.agent));
    assert!(!active(&systemd, &names.slice));
    assert!(task.units().await.unwrap().is_empty());
    channel_closes(&agent).await;
    // The end of the units does not replace the reason.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(task.state().await.unwrap(), "failed");
    assert_eq!(task.state_reason().await.unwrap(), "trace_limit");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_as_soon_as_the_task_plans_leaves_no_unit_and_no_agent() {
    let bus = Bus::start();
    let systemd = Systemd::start(&bus).await;
    // The slice takes a while to be created, as on a busy user manager.
    systemd.lock().start_delays = vec![("app-atenia-task-".into(), Duration::from_millis(500))];
    let home = Home::new();
    let _taskd = taskd(&home, &bus, planning(600)).await;
    let conn = bus.connect().await;

    // A client that follows TaskStateChanged (the shell) cancels the task
    // the moment it is planning: between the transition and the units.
    let mut changes = tasks(&conn)
        .await
        .receive_task_state_changed()
        .await
        .unwrap();
    let creator = {
        let conn = conn.clone();
        tokio::spawn(async move {
            tasks(&conn)
                .await
                .create("cancel me at once", &Dict::new())
                .await
        })
    };
    let id: TaskId = loop {
        let signal = tokio::time::timeout(Duration::from_secs(10), changes.next())
            .await
            .expect("a TaskStateChanged")
            .unwrap();
        let args = signal.args().unwrap();
        if args.new_state == "planning" {
            break args.task_id.parse().unwrap();
        }
    };
    let proxy = task(&conn, &id).await;
    proxy.cancel().await.unwrap();
    assert_eq!(proxy.state().await.unwrap(), "cancelled");
    assert_eq!(proxy.state_reason().await.unwrap(), "cancelled");
    // Create still answers with the task.
    let (_, created) = creator.await.unwrap().unwrap();
    assert_eq!(created, id.as_str());

    // No agent service was created, and no unit of the task is left: it
    // got either nothing or a slice that was stopped at once.
    let names = UnitNames::of(&id);
    tokio::time::sleep(Duration::from_millis(800)).await;
    let started = systemd.lock().started.clone();
    assert!(!started.contains(&names.agent), "{started:?}");
    assert!(!systemd.lock().channels.contains_key(&names.agent));
    if started.contains(&names.slice) {
        assert!(systemd.lock().stopped.contains(&names.slice));
    }
    assert!(!active(&systemd, &names.slice));
    assert_eq!(proxy.state().await.unwrap(), "cancelled");
    assert_eq!(proxy.state_reason().await.unwrap(), "cancelled");
    assert!(proxy.units().await.unwrap().is_empty());
}

/// Creates a task whose `StartTransientUnit` of the unit named with
/// `prefix` takes 500 ms, and cancels it while that call is under way.
/// Returns the task, its proxy, the stand-in and how long Cancel took.
async fn cancel_while_starting(
    bus: &Bus,
    home: &Home,
    prefix: &str,
) -> (TaskId, Task1Proxy<'static>, Systemd, Duration, Running) {
    let systemd = Systemd::start(bus).await;
    systemd.lock().start_delays = vec![(prefix.into(), Duration::from_millis(500))];
    let running = taskd(home, bus, planning(600)).await;
    let conn = bus.connect().await;
    let creator = {
        let conn = conn.clone();
        tokio::spawn(async move { create(&conn, "cancel me while my units start").await })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let unit = loop {
        if let Some(unit) = systemd
            .lock()
            .starting
            .iter()
            .find(|n| n.starts_with(prefix))
            .cloned()
        {
            break unit;
        }
        assert!(Instant::now() < deadline, "no {prefix}* unit was asked for");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let id = atenia_taskd::exec::units::task_of_unit(&unit).unwrap();
    let proxy = task(&conn, &id).await;
    let started = Instant::now();
    proxy.cancel().await.unwrap();
    let took = started.elapsed();
    assert_eq!(proxy.state().await.unwrap(), "cancelled");
    assert_eq!(proxy.state_reason().await.unwrap(), "cancelled");
    let (created, _) = creator.await.unwrap();
    assert_eq!(created, id);
    (id, proxy, systemd, took, running)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_while_the_slice_is_created_stops_it_and_creates_no_agent() {
    let bus = Bus::start();
    let home = Home::new();
    let (id, proxy, systemd, took, _taskd) =
        cancel_while_starting(&bus, &home, "app-atenia-task-").await;
    let names = UnitNames::of(&id);
    // Cancel waited for the slice's StartTransientUnit and stopped the
    // slice it created; the agent service was never asked for.
    assert!(took >= Duration::from_millis(300), "Cancel took {took:?}");
    assert_eq!(systemd.lock().started, std::slice::from_ref(&names.slice));
    assert!(systemd.lock().stopped.contains(&names.slice));
    assert!(!active(&systemd, &names.slice));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!systemd.lock().starting.contains(&names.agent));
    assert_eq!(proxy.state_reason().await.unwrap(), "cancelled");
    assert!(proxy.units().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_while_the_agent_service_is_created_returns_once_it_is_stopped() {
    let bus = Bus::start();
    let home = Home::new();
    let (id, proxy, systemd, took, _taskd) =
        cancel_while_starting(&bus, &home, "atenia-agent-").await;
    let names = UnitNames::of(&id);
    // Cancel returned only after the agent service existed and was stopped
    // with its slice.
    assert!(took >= Duration::from_millis(300), "Cancel took {took:?}");
    assert_eq!(
        systemd.lock().started,
        [names.slice.clone(), names.agent.clone()]
    );
    assert!(systemd.lock().stopped.contains(&names.slice));
    assert!(!active(&systemd, &names.agent));
    assert!(!active(&systemd, &names.slice));
    // The agent's channel is closed, or closes, without a Hello answered.
    let fd = systemd.lock().channels.remove(&names.agent).unwrap();
    if let Ok(conn) = zbus::connection::Builder::unix_stream(UnixStream::from(fd))
        .p2p()
        .build()
        .await
    {
        let agent = zbus::Proxy::new_owned(
            conn,
            "org.atenia.TaskRuntime1",
            "/org/atenia/TaskRuntime1",
            "org.atenia.TaskRuntime1",
        )
        .await
        .unwrap();
        channel_closes(&agent).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(proxy.state_reason().await.unwrap(), "cancelled");
    assert!(proxy.units().await.unwrap().is_empty());
}
