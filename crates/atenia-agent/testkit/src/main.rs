//! `atenia-agent-drive`: a stand-in for taskd's agent side (T013) in the VM
//! scenario of the agent loop (T014). It does what ADR-0004 and
//! `docs/architecture/dbus/internal.md` say taskd does around an agent, as
//! far as the agent can tell, and keeps the task and its trace in taskd's
//! own store:
//!
//! ```text
//! atenia-agent-drive run <spec.json>
//! ```
//!
//! 1. starts taskd's service from the taskd library on the person's session
//!    bus, with the person's store, so it owns `org.atenia.Tasks1` while it
//!    runs (the packaged taskd must not be running);
//! 2. creates the task (class `tool_use`) and moves it through `planning`
//!    and `awaiting_approval` to `running`: planning and approval are not the
//!    agent's (T013, T024);
//! 3. starts `atenia-agent-<id>.service` with `systemd-run --user --pipe` and
//!    the agent's properties of ADR-0004, with one end of a socket pair as
//!    its standard input and output;
//! 4. serves `org.atenia.TaskRuntime1` on the other end: `Hello` gives the
//!    spec's request, budget and tools; `ModelCall` goes through routerd's
//!    router with its mock local model, which answers the spec's `model`
//!    replies in order; `ToolCall` is answered from the spec's
//!    `tool_replies` in order, in place of capd's `Check` and the toolhost's
//!    `Call` (T019, T020), and a call for a tool the spec does not offer is
//!    denied `out_of_scope`; `Note` is stored as the agent's event;
//!    `Finish` ends the task;
//! 5. stores a trace event for every model call (`model_call`, `routing`)
//!    and tool call (`tool_call`, `tool_result`), as taskd;
//! 6. waits for the unit to end, records the units' end, and exits, which
//!    releases the bus names: the packaged taskd, activated by the next
//!    call, serves the same store, trace included.
//!
//! While the agent's first `Hello` is open it reads what the running unit
//! has (properties, `/proc` status, namespaces, its view of `/home`, `/run`
//! and `/run/user`) and prints it. It prints one JSON line per step. It is a test
//! program and is installed only on test images.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::process::{ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atenia_agent::protocol::{
    FinishOutcome, PATH, TaskInfo, TaskRuntime1Server, TaskRuntime1Service, ToolReply,
};
use atenia_agent::tools::OfferedTool;
use atenia_common::config::ConfigLayers;
use atenia_common::paths::UserDirs;
use atenia_proto::capability::{
    ActionName, Arguments, Budget, RemotePolicy, ToolId, Usage, Verdict,
};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::capabilities::ChargeAmounts;
use atenia_proto::dbus::tasks::{CreateOptions, TaskUnits};
use atenia_proto::decision::DecisionState;
use atenia_proto::id::{DecisionId, GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::model::{ModelRequest, Role};
use atenia_proto::task::{TaskClass, TaskState};
use atenia_proto::tool::{ToolCall, ToolResult};
use atenia_proto::trace::{
    ModelCallEvent, RoutingEvent, ToolCallEvent, ToolResultEvent, TracePayload, TraceSource,
};
use atenia_routerd::capd::Capd;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::http::{InboundResponse, OutboundRequest, Transport, TransportError};
use atenia_routerd::keys::MemoryKeyStore;
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::{MockProvider, MockReply};
use atenia_routerd::router::{Router, RouterParts};
use atenia_taskd::config::{self as taskd_config, Config};
use atenia_taskd::daemon::{self, Bus, Options};
use atenia_taskd::service::Taskd;
use futures_util::future::BoxFuture;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::unix::pipe;
use tokio::process::{Child, Command};
use zbus::Guid;
use zbus::connection::Builder;

/// The agent program, as the `atenia-agent` package installs it.
const AGENT: &str = "/usr/lib/atenia/atenia-agent";

/// The baseline of every task service (ADR-0004, "Confinement"), all of it:
/// the agent needs none of the exceptions the tools unit has (ADR-0018,
/// proposed in PR #96).
const BASELINE: &[&str] = &[
    "NoNewPrivileges=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "SystemCallArchitectures=native",
    "UMask=0077",
    "LimitCORE=0",
    "ProtectSystem=strict",
    "ProtectHome=tmpfs",
    "PrivateTmp=yes",
    "TemporaryFileSystem=/var:ro /srv:ro /opt:ro /mnt:ro /media:ro",
    "InaccessiblePaths=-/var/lib/systemd/coredump -/var/log/journal",
    "PrivateDevices=yes",
    "TemporaryFileSystem=/dev/shm",
    "InaccessiblePaths=/dev/pts -/dev/mqueue -/dev/hugepages",
    "TemporaryFileSystem=/run",
    "PrivatePIDs=yes",
    "InaccessiblePaths=/sys/fs/cgroup",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "PrivateIPC=yes",
];

/// The agent's column of ADR-0004 ("Per service"): no network, no socket
/// at all, no namespaces, `@system-service`, no writable executable memory.
/// The Landlock layer (`atenia-sandbox-exec`, T020) is not applied here.
///
/// `RestrictAddressFamilies=none` is unit-file syntax: the user manager
/// refuses it as a transient property ("Invalid argument", systemd 262.2 on
/// the live ISO). Allowing `AF_UNIX` and then removing it leaves the same
/// thing, an empty allow list, which is what taskd sends over D-Bus
/// (`(true, [])`, T013) and what `systemctl show` reports as an empty
/// value: every `socket(2)` fails with `EAFNOSUPPORT`.
const AGENT_UNIT: &[&str] = &[
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX",
    "RestrictAddressFamilies=~AF_UNIX",
    "RestrictNamespaces=yes",
    "SystemCallFilter=@system-service",
    "MemoryDenyWriteExecute=yes",
];

/// The unit properties the probe reports.
const SHOWN: &[&str] = &[
    "NoNewPrivileges",
    "PrivateNetwork",
    "RestrictAddressFamilies",
    "RestrictNamespaces",
    "MemoryDenyWriteExecute",
    "ProtectHome",
    "ProtectSystem",
    "PrivatePIDs",
    "MemoryMax",
    "TasksMax",
    "RuntimeMaxUSec",
];

/// What a run does.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    /// The person's request.
    request: String,
    /// The grant's budget.
    budget: Budget,
    /// The tools as `ToolHost1.ListTools` lists them.
    tools: Vec<OfferedTool>,
    /// The mock model's replies, in order.
    model: Vec<MockReply>,
    /// The answers to tool calls, in order; `ok` with an MCP result when
    /// the list runs out.
    #[serde(default)]
    tool_replies: Vec<SpecReply>,
}

/// One scripted tool answer, as `TaskRuntime1.ToolCall` returns it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecReply {
    outcome: String,
    #[serde(default)]
    result: Value,
}

fn out(v: &Value) {
    println!("{v}");
}

type Res<T> = Result<T, String>;

/// No remote provider is configured; nothing is ever sent.
#[derive(Debug)]
struct NoTransport;

impl Transport for NoTransport {
    fn send(
        &self,
        _request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        Box::pin(async {
            Err(TransportError::Connect(
                "the stand-in has no network".into(),
            ))
        })
    }
}

/// capd for the router: the stand-in's requests carry no grant, which
/// routes them to the local (mock) model, so this is never asked to allow
/// anything remote.
#[derive(Debug)]
struct NoCapd;

impl Capd for NoCapd {
    fn grant_remote(&self, _grant: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>> {
        Box::pin(async { Ok(RemotePolicy::Deny) })
    }

    fn check_model(
        &self,
        _grant: &GrantId,
        _provider: &str,
        _model: &str,
        _remote: bool,
        _label: Label,
    ) -> BoxFuture<'static, Result<Verdict, Error>> {
        Box::pin(async { Ok(Verdict::Allow { exact_match: false }) })
    }

    fn charge(
        &self,
        _grant: &GrantId,
        _amounts: ChargeAmounts,
    ) -> BoxFuture<'static, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }
}

/// The stand-in's side of `TaskRuntime1` for one task.
#[derive(Debug, Clone)]
struct Drive {
    taskd: Arc<Taskd>,
    task: TaskId,
    info: TaskInfo,
    unit: String,
    router: Router,
    tool_replies: Arc<Mutex<VecDeque<ToolReply>>>,
    finished: Arc<Mutex<Option<(FinishOutcome, String)>>>,
    probed: Arc<AtomicBool>,
}

fn failed(what: &str) -> impl Fn(String) -> Error + '_ {
    move |e| Error::Unavailable(format!("{what}: {e}"))
}

/// taskd's labels (ADR-0012): the instructions are AtenIA's, the request is
/// the person's, everything after it untrusted. The agent's own are ignored.
fn relabel(mut request: ModelRequest) -> ModelRequest {
    for (i, m) in request.messages.iter_mut().enumerate() {
        m.label = match (i, m.role) {
            (0, Role::System) => Label::SYSTEM,
            (1, Role::User) => Label::USER_PRIVATE,
            _ => Label::UNTRUSTED_PRIVATE,
        };
    }
    request
}

impl Drive {
    async fn trace(&self, payload: TracePayload) -> Result<(), Error> {
        self.taskd
            .append_trace(&self.task, TraceSource::Taskd, payload)
            .await
            .map(drop)
    }
}

impl TaskRuntime1Service for Drive {
    async fn hello(&self, _protocol: u32) -> Result<TaskInfo, Error> {
        if !self.probed.swap(true, Ordering::SeqCst) {
            out(&json!({"step": "unit", "unit": self.unit, "probe": probe(&self.unit).await}));
        }
        Ok(self.info.clone())
    }

    fn get_context(&self, _fd: OwnedFd) -> impl Future<Output = Result<(), Error>> + Send {
        // A fresh task has no stored context; closing the pipe is the end.
        std::future::ready(Ok(()))
    }

    async fn model_call(
        &self,
        request: ModelRequest,
        stream: OwnedFd,
    ) -> Result<atenia_proto::id::CallId, Error> {
        let request = relabel(request);
        let event = ModelCallEvent {
            call_id: atenia_proto::id::CallId::parse("00000000000000000000000000")
                .map_err(|e| failed("call ID")(e.to_string()))?,
            class: request.class,
            label: request.label(),
            messages: u32::try_from(request.messages.len()).unwrap_or(u32::MAX),
        };
        let writer =
            pipe::Sender::from_owned_fd(stream).map_err(|e| failed("stream")(e.to_string()))?;
        let id = self
            .router
            .complete(self.task.clone(), request, Box::new(writer), None)
            .await?;
        self.trace(TracePayload::ModelCall(ModelCallEvent {
            call_id: id.clone(),
            ..event
        }))
        .await?;
        if let Ok(decision) = self.router.routing_decision(&id) {
            self.trace(TracePayload::Routing(RoutingEvent { decision }))
                .await?;
        }
        Ok(id)
    }

    async fn tool_call(
        &self,
        call_id: String,
        tool: ToolId,
        action: ActionName,
        arguments: Arguments,
    ) -> Result<ToolReply, Error> {
        let label = Label::UNTRUSTED_PRIVATE;
        let offered = self
            .info
            .tools
            .iter()
            .any(|t| t.tool == tool && t.name == action);
        out(&json!({
            "step": "tool_call",
            "call_id": call_id,
            "tool": tool.to_string(),
            "action": action.to_string(),
            "arguments": arguments.as_str(),
        }));
        self.trace(TracePayload::ToolCall(ToolCallEvent {
            call: ToolCall {
                tool,
                action,
                arguments,
                label,
            },
        }))
        .await?;
        let reply = if offered {
            self.tool_replies
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
                .unwrap_or_else(|| {
                    ToolReply::Ok(json!({"content": [{"type": "text", "text": "ok"}]}))
                })
        } else {
            ToolReply::Denied(Code::OutOfScope)
        };
        let result = match &reply {
            ToolReply::Ok(v) => ToolResult::Ok {
                result: v.clone(),
                label,
            },
            ToolReply::ToolError(v) => ToolResult::ToolError {
                result: v.clone(),
                reason: None,
                label,
            },
            ToolReply::Denied(reason) => ToolResult::Denied { reason: *reason },
            ToolReply::NeedsDecision(id) => ToolResult::NeedsDecision {
                decision_id: id.clone(),
            },
        };
        self.trace(TracePayload::ToolResult(ToolResultEvent {
            check_id: None,
            result,
        }))
        .await?;
        Ok(reply)
    }

    fn wait_decision(
        &self,
        _decision: DecisionId,
        _timeout: Duration,
    ) -> impl Future<Output = Result<DecisionState, Error>> + Send {
        // The stand-in raises no decisions.
        std::future::ready(Ok(DecisionState::Expired))
    }

    async fn note(&self, payload: TracePayload) -> Result<(), Error> {
        self.taskd
            .append_trace(&self.task, TraceSource::Agent, payload)
            .await
            .map(drop)
    }

    async fn finish(&self, outcome: FinishOutcome, surface: String) -> Result<(), Error> {
        {
            let mut f = self.finished.lock().unwrap_or_else(PoisonError::into_inner);
            if f.is_some() {
                return Err(Error::IllegalTransition("Finish was already called".into()));
            }
            *f = Some((outcome, surface.clone()));
        }
        let (state, reason) = final_state(outcome);
        self.taskd.transition(&self.task, state, reason).await?;
        out(&json!({"step": "finish", "outcome": outcome.as_str(), "surface": surface}));
        Ok(())
    }
}

/// The task state an outcome ends in: the budget's codes in
/// `budget_exhausted`, wall time in `timed_out`, other codes in `failed`.
const fn final_state(outcome: FinishOutcome) -> (TaskState, Option<Code>) {
    match outcome {
        FinishOutcome::Done => (TaskState::Done, None),
        FinishOutcome::Failed(
            c @ (Code::StepsExhausted
            | Code::TokensExhausted
            | Code::MoneyExhausted
            | Code::BudgetExhausted),
        ) => (TaskState::BudgetExhausted, Some(c)),
        FinishOutcome::Failed(c @ Code::WallTimeExceeded) => (TaskState::TimedOut, Some(c)),
        FinishOutcome::Failed(c) => (TaskState::Failed, Some(c)),
    }
}

async fn command(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output().await {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim_end().to_owned(),
        Err(e) => format!("error: {e}"),
    }
}

/// Entry names of a directory as the process `pid` sees it, sorted.
fn entries(pid: &str, dir: &str) -> Value {
    match std::fs::read_dir(format!("/proc/{pid}/root{dir}")) {
        Ok(rd) => {
            let mut names: Vec<String> = rd
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            json!(names)
        }
        Err(e) => json!(format!("error: {e}")),
    }
}

/// What the running agent unit has, read from outside.
async fn probe(unit: &str) -> Value {
    let pid = command(
        "systemctl",
        &["--user", "show", "-p", "MainPID", "--value", unit],
    )
    .await;
    let mut args = vec!["--user", "show", unit];
    for p in SHOWN {
        args.push("-p");
        args.push(p);
    }
    let shown = command("systemctl", &args).await;
    let properties: serde_json::Map<String, Value> = shown
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), json!(v)))
        .collect();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name).map(|v| v.trim().replace('\t', " ")))
            .unwrap_or_default()
    };
    let mut own_ns = serde_json::Map::new();
    for ns in ["net", "pid", "mnt", "ipc", "uts", "user"] {
        let theirs = std::fs::read_link(format!("/proc/{pid}/ns/{ns}"));
        let mine = std::fs::read_link(format!("/proc/self/ns/{ns}"));
        own_ns.insert(
            ns.to_owned(),
            match (theirs, mine) {
                (Ok(t), Ok(m)) => json!(t != m),
                (Err(e), _) | (_, Err(e)) => json!(format!("error: {e}")),
            },
        );
    }
    json!({
        "main_pid_found": !pid.is_empty() && pid != "0",
        "properties": properties,
        "no_new_privs": field("NoNewPrivs:"),
        "seccomp": field("Seccomp:"),
        "ns_pid": field("NSpid:"),
        "own_namespace": own_ns,
        "home": entries(&pid, "/home"),
        "run": entries(&pid, "/run"),
        // ProtectHome=tmpfs mounts an empty tmpfs on /run/user inside the
        // empty /run, so /run shows that one directory; the person's
        // runtime directory and its bus socket must not be below it.
        "run_user": entries(&pid, "/run/user"),
    })
}

/// Starts the agent unit with `props`, its standard input and output one
/// end of a new socket pair; returns the other end and `systemd-run`.
fn start_unit(unit: &str, props: &[String]) -> Res<(std::os::unix::net::UnixStream, Child)> {
    let (mine, theirs) = std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
    let theirs_out: OwnedFd = theirs.try_clone().map_err(|e| e.to_string())?.into();
    let mut cmd = Command::new("systemd-run");
    cmd.args([
        "--user",
        "--pipe",
        "--wait",
        "--quiet",
        "--collect",
        "--unit",
        unit,
    ]);
    for p in props {
        cmd.arg("-p").arg(p);
    }
    cmd.arg("--").arg(AGENT);
    cmd.stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::from(theirs_out))
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    let child = cmd.spawn().map_err(|e| format!("systemd-run: {e}"))?;
    Ok((mine, child))
}

/// The unit's properties: the baseline, the agent's column, and the
/// budget's kernel limits (C07; the slice is T013's).
fn properties(budget: &Budget) -> Vec<String> {
    let mut props: Vec<String> = BASELINE
        .iter()
        .chain(AGENT_UNIT)
        .map(|p| (*p).to_owned())
        .collect();
    props.push(format!("MemoryMax={}", budget.memory_max_bytes));
    props.push(format!("TasksMax={}", budget.tasks_max));
    props.push(format!("CPUQuota={}%", budget.cpu_quota_percent));
    props.push(format!("RuntimeMaxSec={}", budget.wall_seconds));
    props
}

fn router(mock: &MockProvider, dir: &std::path::Path) -> Res<Router> {
    Router::new(RouterParts {
        config: RouterConfig::default(),
        layers: ConfigLayers::with_dirs(dir.join("vendor"), dir.join("admin"), None),
        user_config_dir: None,
        mode_file: None,
        keys: Arc::new(MemoryKeyStore::default()),
        local: Arc::new(MockLocal::new(mock.clone())),
        capd: Arc::new(NoCapd),
        transport: Arc::new(NoTransport),
    })
    .map_err(|e| format!("router: {e}"))
}

async fn run(spec_path: &str) -> Res<()> {
    let text = std::fs::read_to_string(spec_path).map_err(|e| format!("{spec_path}: {e}"))?;
    let spec: Spec = serde_json::from_str(&text).map_err(|e| format!("{spec_path}: {e}"))?;
    let tool_replies = spec
        .tool_replies
        .iter()
        .map(|r| ToolReply::from_wire(&r.outcome, &r.result.to_string(), ""))
        .collect::<Result<VecDeque<_>, _>>()
        .map_err(|e| format!("{spec_path}: tool_replies: {e}"))?;

    let dirs = UserDirs::from_env().map_err(|e| e.to_string())?;
    let config: Config = ConfigLayers::for_user(&dirs)
        .load(taskd_config::NAME)
        .map_err(|e| e.to_string())?;
    config.validate().map_err(|e| e.to_string())?;
    let running = daemon::start(Options {
        state_dir: dirs.state_dir(),
        config,
        bus: Bus::Session,
    })
    .await
    .map_err(|e| format!("taskd: {e}"))?;
    let taskd = Arc::clone(&running.taskd);
    let task = start_task(&taskd, &spec.request).await?;
    let unit = format!("atenia-agent-{task}.service");

    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let mock = MockProvider::default();
    for reply in spec.model {
        mock.push(reply);
    }
    let drive = Drive {
        taskd: Arc::clone(&taskd),
        task: task.clone(),
        info: TaskInfo {
            task_id: task.clone(),
            class: TaskClass::ToolUse,
            request: spec.request,
            plan: None,
            budget: Some(spec.budget.clone()),
            usage: Usage::default(),
            resume_seq: 0,
            tools: spec.tools,
        },
        unit: unit.clone(),
        router: router(&mock, dir.path())?,
        tool_replies: Arc::new(Mutex::new(tool_replies)),
        finished: Arc::default(),
        probed: Arc::default(),
    };

    let (stream, mut child) = start_unit(&unit, &properties(&spec.budget))?;
    stream.set_nonblocking(true).map_err(|e| e.to_string())?;
    let server = Builder::unix_stream(stream)
        .server(Guid::generate())
        .p2p()
        .serve_at(PATH, TaskRuntime1Server::new(drive.clone()))
        .build()
        .await
        .map_err(|e| format!("p2p: {e}"))?;
    let limit = Duration::from_secs(u64::from(spec.budget.wall_seconds) + 60);
    let status = tokio::time::timeout(limit, child.wait())
        .await
        .map_err(|_| "the agent unit did not end in time".to_owned())?
        .map_err(|e| format!("systemd-run: {e}"))?;
    drop(server);
    out(&json!({"step": "exit", "status": status.code()}));

    let finished = drive
        .finished
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some();
    end_task(&taskd, &task, finished, status.code()).await?;
    out(&json!({"step": "mock_calls", "count": mock.calls().len()}));
    taskd.shut_down();
    drop(running);
    Ok(())
}

/// Creates the task and moves it to `running` with its agent unit's name
/// recorded: planning and approval are not the agent's (T013, T024).
async fn start_task(taskd: &Arc<Taskd>, request: &str) -> Res<TaskId> {
    let task = taskd
        .create_task(
            request.to_owned(),
            CreateOptions {
                class: Some(TaskClass::ToolUse),
                ..CreateOptions::default()
            },
        )
        .await
        .map_err(|e| format!("create: {e}"))?;
    out(&json!({"step": "task", "task_id": task.to_string()}));
    for to in [
        TaskState::Planning,
        TaskState::AwaitingApproval,
        TaskState::Running,
    ] {
        taskd
            .transition(&task, to, None)
            .await
            .map_err(|e| format!("{to}: {e}"))?;
    }
    taskd
        .set_units(
            &task,
            TaskUnits {
                slice: None,
                agent: Some(format!("atenia-agent-{task}.service")),
                tools: None,
            },
        )
        .await
        .map_err(|e| format!("units: {e}"))?;
    Ok(task)
}

/// Ends the task after its unit ended: without `Finish`, the exit status is
/// the reason, and one outside the catalog (a signal, a crash) is
/// `agent_failed`. Then the units' end is recorded.
async fn end_task(
    taskd: &Arc<Taskd>,
    task: &TaskId,
    finished: bool,
    status: Option<i32>,
) -> Res<()> {
    if !finished {
        let reason = status
            .and_then(Code::from_exit_status)
            .unwrap_or(Code::AgentFailed);
        let (state, reason) = final_state(FinishOutcome::Failed(reason));
        taskd
            .transition(task, state, reason)
            .await
            .map_err(|e| format!("{state}: {e}"))?;
    }
    taskd
        .set_units(
            task,
            TaskUnits {
                slice: None,
                agent: None,
                tools: None,
            },
        )
        .await
        .map_err(|e| format!("units: {e}"))?;
    let record = taskd.task(task).await.map_err(|e| e.to_string())?;
    out(&json!({"step": "task_end", "state": record.task.state.as_str()}));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [verb, spec] = args.as_slice() else {
        eprintln!("usage: atenia-agent-drive run <spec.json>");
        return ExitCode::from(2);
    };
    if verb != "run" {
        eprintln!("usage: atenia-agent-drive run <spec.json>");
        return ExitCode::from(2);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("atenia-agent-drive: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(spec)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            out(&json!({"step": "error", "error": e}));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use atenia_agent::tools::Toolbox;
    use atenia_proto::catalog::Code;
    use atenia_proto::task::TaskState;

    use super::{FinishOutcome, Spec, final_state, properties};

    /// The specs the VM scenario runs parse, and the model's tool names are
    /// the agent's names for the offered tools.
    #[test]
    fn the_shipped_specs_are_valid() {
        for text in [
            include_str!("../scenarios/agent-a.json"),
            include_str!("../scenarios/agent-b.json"),
        ] {
            let spec: Spec = serde_json::from_str(text).unwrap();
            let toolbox = Toolbox::new(&spec.tools);
            for reply in &spec.model {
                let v = serde_json::to_value(reply).unwrap();
                for e in v["events"].as_array().unwrap() {
                    if e["type"] == "tool_call" {
                        let name = e["name"].as_str().unwrap();
                        assert!(toolbox.resolve(name).is_some(), "{name}");
                    }
                }
            }
            let props = properties(&spec.budget);
            // An empty allow list: AF_UNIX allowed, then removed, in order.
            let families: Vec<&str> = props
                .iter()
                .filter_map(|p| p.strip_prefix("RestrictAddressFamilies="))
                .collect();
            assert_eq!(families, ["AF_UNIX", "~AF_UNIX"]);
            assert!(props.contains(&"PrivateNetwork=yes".to_owned()));
        }
    }

    #[test]
    fn outcomes_end_in_their_states() {
        assert_eq!(final_state(FinishOutcome::Done), (TaskState::Done, None));
        assert_eq!(
            final_state(FinishOutcome::Failed(Code::StepsExhausted)),
            (TaskState::BudgetExhausted, Some(Code::StepsExhausted))
        );
        assert_eq!(
            final_state(FinishOutcome::Failed(Code::WallTimeExceeded)),
            (TaskState::TimedOut, Some(Code::WallTimeExceeded))
        );
        assert_eq!(
            final_state(FinishOutcome::Failed(Code::ProviderError)),
            (TaskState::Failed, Some(Code::ProviderError))
        );
    }
}
