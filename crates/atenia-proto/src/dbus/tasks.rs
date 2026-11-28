//! `org.atenia.Tasks1` and `org.atenia.Task1` (`data/dbus/org.atenia.Tasks1.xml`,
//! `data/dbus/org.atenia.Task1.xml`), served by atenia-taskd on the session
//! bus.
//!
//! taskd also serves `zbus::fdo::ObjectManager` at [`ROOT_PATH`] (the drafts'
//! "Objects" convention); it is a standard interface, so it has no XML here.

use std::collections::HashMap;
use std::future::Future;
use std::os::fd::OwnedFd;

use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, interface, proxy};

use super::{
    Caller, Dict, Page, dict_value, item_path, owned_value, parse_arg, parse_list, string_value,
    unknown_key,
};
use crate::capability::{Budget, Usage};
use crate::catalog::Error;
use crate::document::{Document, DocumentError};
use crate::id::{DecisionId, TaskId};
use crate::routing::PrivacyMode;
use crate::task::{Plan, Task, TaskClass, TaskState};
use crate::time::Timestamp;
use crate::trace::{TraceEvent, WireTraceEvent};

/// Bus name of the task service.
pub const BUS_NAME: &str = "org.atenia.Tasks1";
/// Root object of the task service.
pub const ROOT_PATH: &str = "/org/atenia/Tasks1";
/// Interface of the root object.
pub const TASKS_INTERFACE: &str = "org.atenia.Tasks1";
/// Interface of each task object.
pub const TASK_INTERFACE: &str = "org.atenia.Task1";

/// The object path of a task: `/org/atenia/Tasks1/task/<id>`.
///
/// # Errors
///
/// Never for a valid [`TaskId`]; the error exists because zbus validates
/// every path.
pub fn task_path(id: &TaskId) -> Result<OwnedObjectPath, Error> {
    item_path(ROOT_PATH, "task", id.as_str())
}

/// The options of `Create`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CreateOptions {
    /// `class`: hint for the task class.
    pub class: Option<TaskClass>,
    /// `parent`: the task this one follows from.
    pub parent: Option<TaskId>,
    /// `privacy_mode`: an override, only towards stricter.
    pub privacy_mode: Option<PrivacyMode>,
    /// `plan_only`: stop at `awaiting_approval` even under a standing policy.
    pub plan_only: bool,
    /// `public_request`: the person states the request holds nothing private.
    pub public_request: bool,
}

impl CreateOptions {
    /// Reads the options, refusing unknown keys and wrong types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut o = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "class" => o.class = Some(parse_arg(&key, &dict_value::<String>(&key, value)?)?),
                "parent" => o.parent = Some(parse_arg(&key, &dict_value::<String>(&key, value)?)?),
                "privacy_mode" => {
                    o.privacy_mode = Some(parse_arg(&key, &dict_value::<String>(&key, value)?)?);
                }
                "plan_only" => o.plan_only = dict_value(&key, value)?,
                "public_request" => o.public_request = dict_value(&key, value)?,
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(o)
    }

    /// The options as `Create` takes them; defaults are left out.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(&self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        if let Some(c) = self.class {
            d.insert("class".into(), string_value(c.as_str()));
        }
        if let Some(p) = &self.parent {
            d.insert("parent".into(), string_value(p.as_str()));
        }
        if let Some(m) = self.privacy_mode {
            d.insert("privacy_mode".into(), string_value(m.as_str()));
        }
        if self.plan_only {
            d.insert("plan_only".into(), owned_value(true)?);
        }
        if self.public_request {
            d.insert("public_request".into(), owned_value(true)?);
        }
        Ok(d)
    }
}

/// One item of `Tasks1.List`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSummary {
    /// Task ID.
    pub id: TaskId,
    /// Current state.
    pub state: TaskState,
    /// Short title, plain text.
    pub title: String,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
}

/// One item of `Tasks1.List` on the wire: `(id, path, state, title,
/// created_at, updated_at)`.
pub type WireTaskSummary = (String, OwnedObjectPath, String, String, u64, u64);

impl TaskSummary {
    /// The item as `List` returns it.
    ///
    /// # Errors
    ///
    /// As [`task_path`].
    pub fn to_wire(&self) -> Result<WireTaskSummary, Error> {
        Ok((
            self.id.to_string(),
            task_path(&self.id)?,
            self.state.as_str().to_owned(),
            self.title.clone(),
            self.created_at.as_micros(),
            self.updated_at.as_micros(),
        ))
    }
}

/// The service behind `org.atenia.Tasks1`, implemented by atenia-taskd.
pub trait Tasks1Service: Send + Sync + 'static {
    /// `Create`: stores a task and starts planning; returns its ID.
    fn create(
        &self,
        caller: Caller,
        request: String,
        options: CreateOptions,
    ) -> impl Future<Output = Result<TaskId, Error>> + Send;

    /// `List`: tasks in `states` (all when empty), newest first.
    fn list(
        &self,
        caller: Caller,
        states: Vec<TaskState>,
        cursor: String,
        limit: u32,
    ) -> impl Future<Output = Result<Page<TaskSummary>, Error>> + Send;

    /// `Get`: succeeds if the task exists.
    fn get(&self, caller: Caller, id: TaskId) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Version` property.
    fn version(&self) -> u32;

    /// `RunningCount` property.
    fn running_count(&self) -> impl Future<Output = Result<u32, Error>> + Send;

    /// `WaitingCount` property.
    fn waiting_count(&self) -> impl Future<Output = Result<u32, Error>> + Send;
}

/// The zbus server of `org.atenia.Tasks1` for a [`Tasks1Service`].
#[derive(Debug)]
pub struct Tasks1Server<S> {
    service: S,
}

impl<S> Tasks1Server<S> {
    /// A server for `service`, to register at [`ROOT_PATH`].
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.Tasks1", introspection_docs = false)]
impl<S: Tasks1Service> Tasks1Server<S> {
    #[zbus(out_args("task", "task_id"))]
    async fn create(
        &self,
        request: String,
        options: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedObjectPath, String), Error> {
        let options = CreateOptions::from_dict(options)?;
        let id = self
            .service
            .create(Caller::from_header(&header), request, options)
            .await?;
        Ok((task_path(&id)?, id.into()))
    }

    #[zbus(out_args("tasks", "next_cursor"))]
    async fn list(
        &self,
        states: Vec<String>,
        cursor: String,
        limit: u32,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<WireTaskSummary>, String), Error> {
        let states = parse_list("states", &states)?;
        let page = self
            .service
            .list(Caller::from_header(&header), states, cursor, limit)
            .await?;
        let items = page
            .items
            .iter()
            .map(TaskSummary::to_wire)
            .collect::<Result<_, _>>()?;
        Ok((items, page.wire_cursor()))
    }

    #[zbus(out_args("task"))]
    async fn get(
        &self,
        task_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<OwnedObjectPath, Error> {
        let id: TaskId = parse_arg("task_id", &task_id)?;
        self.service
            .get(Caller::from_header(&header), id.clone())
            .await?;
        task_path(&id)
    }

    /// Emitted on every transition.
    #[zbus(signal)]
    pub async fn task_state_changed(
        emitter: &SignalEmitter<'_>,
        task_id: &str,
        old_state: &str,
        new_state: &str,
    ) -> zbus::Result<()>;

    #[zbus(property(emits_changed_signal = "const"))]
    fn version(&self) -> u32 {
        self.service.version()
    }

    #[zbus(property)]
    async fn running_count(&self) -> Result<u32, Error> {
        self.service.running_count().await
    }

    #[zbus(property)]
    async fn waiting_count(&self) -> Result<u32, Error> {
        self.service.waiting_count().await
    }
}

/// Client of `org.atenia.Tasks1`.
#[proxy(
    interface = "org.atenia.Tasks1",
    default_service = "org.atenia.Tasks1",
    default_path = "/org/atenia/Tasks1"
)]
pub trait Tasks1 {
    /// `Create(in s request, in a{sv} options, out o task, out s task_id)`.
    fn create(&self, request: &str, options: &Dict) -> Result<(OwnedObjectPath, String), Error>;

    /// `List(in as states, in s cursor, in u limit, out a(sosstt) tasks, out s next_cursor)`.
    fn list(
        &self,
        states: &[&str],
        cursor: &str,
        limit: u32,
    ) -> Result<(Vec<WireTaskSummary>, String), Error>;

    /// `Get(in s task_id, out o task)`.
    fn get(&self, task_id: &str) -> Result<OwnedObjectPath, Error>;

    /// `TaskStateChanged(s task_id, s old_state, s new_state)`.
    #[zbus(signal)]
    fn task_state_changed(
        &self,
        task_id: &str,
        old_state: &str,
        new_state: &str,
    ) -> zbus::Result<()>;

    /// `Version` property.
    #[zbus(property)]
    fn version(&self) -> zbus::Result<u32>;

    /// `RunningCount` property.
    #[zbus(property)]
    fn running_count(&self) -> zbus::Result<u32>;

    /// `WaitingCount` property.
    #[zbus(property)]
    fn waiting_count(&self) -> zbus::Result<u32>;
}

/// The error for a stored value the server cannot write back to the wire.
///
/// The service produced the value, so the failure is the server's and is
/// answered `org.freedesktop.DBus.Error.Failed`, never `InvalidArgument`,
/// which would blame the caller (issue #43).
fn server_failure(e: &DocumentError) -> Error {
    zbus::fdo::Error::Failed(format!("the service holds a value it cannot send: {e}")).into()
}

/// The options of `Task1.Undo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UndoOptions {
    /// `dry_run`: fill the trace with what would be restored, change nothing.
    pub dry_run: bool,
}

impl UndoOptions {
    /// Reads the options, refusing unknown keys and wrong types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut o = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "dry_run" => o.dry_run = dict_value(&key, value)?,
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(o)
    }

    /// The options as `Undo` takes them.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        if self.dry_run {
            d.insert("dry_run".into(), owned_value(true)?);
        }
        Ok(d)
    }
}

/// The systemd units of a running task (`Task1.Units`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TaskUnits {
    /// The task's slice.
    pub slice: Option<String>,
    /// The agent's service.
    pub agent: Option<String>,
    /// The tools service.
    pub tools: Option<String>,
}

impl TaskUnits {
    /// The units as the `a{ss}` property; absent units are left out.
    #[must_use]
    pub fn to_wire(&self) -> HashMap<String, String> {
        [
            ("slice", &self.slice),
            ("agent", &self.agent),
            ("tools", &self.tools),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.clone().map(|v| (k.to_owned(), v)))
        .collect()
    }
}

/// One page of `Task1.GetTrace`.
#[derive(Debug, Clone, PartialEq)]
pub struct TracePage {
    /// The events, in order.
    pub events: Vec<TraceEvent>,
    /// The sequence number to read after; `None` at the end (`0` on the wire).
    pub next_seq: Option<u64>,
}

/// `Task1.Budget` as `a{sv}`: `steps` `u`, `input_tokens` `t`,
/// `output_tokens` `t`, `money_micros` `t`, `currency` `s`, `wall_us` `t`,
/// `memory_max_bytes` `t`, `cpu_quota_percent` `u`, `tasks_max` `u`. Empty
/// before the grant is proposed.
///
/// # Errors
///
/// As [`owned_value`].
pub fn budget_to_wire(budget: Option<&Budget>) -> Result<Dict, Error> {
    let mut d = Dict::new();
    if let Some(b) = budget {
        d.insert("steps".into(), owned_value(b.steps)?);
        d.insert("input_tokens".into(), owned_value(b.input_tokens)?);
        d.insert("output_tokens".into(), owned_value(b.output_tokens)?);
        d.insert("money_micros".into(), owned_value(b.money.micros)?);
        d.insert("currency".into(), string_value(b.money.currency.as_str()));
        d.insert(
            "wall_us".into(),
            owned_value(u64::from(b.wall_seconds) * 1_000_000)?,
        );
        d.insert("memory_max_bytes".into(), owned_value(b.memory_max_bytes)?);
        d.insert(
            "cpu_quota_percent".into(),
            owned_value(b.cpu_quota_percent)?,
        );
        d.insert("tasks_max".into(), owned_value(b.tasks_max)?);
    }
    Ok(d)
}

/// `Task1.Usage` as `a{sv}`: the counted keys of [`budget_to_wire`]
/// (`steps`, `input_tokens`, `output_tokens`, `money_micros`, `wall_us`),
/// plus `currency` when the task has a budget.
///
/// # Errors
///
/// As [`owned_value`].
pub fn usage_to_wire(usage: &Usage, budget: Option<&Budget>) -> Result<Dict, Error> {
    let mut d = Dict::new();
    d.insert("steps".into(), owned_value(usage.steps)?);
    d.insert("input_tokens".into(), owned_value(usage.input_tokens)?);
    d.insert("output_tokens".into(), owned_value(usage.output_tokens)?);
    d.insert("money_micros".into(), owned_value(usage.money_micros)?);
    d.insert(
        "wall_us".into(),
        owned_value(u64::from(usage.wall_seconds) * 1_000_000)?,
    );
    if let Some(b) = budget {
        d.insert("currency".into(), string_value(b.money.currency.as_str()));
    }
    Ok(d)
}

/// The service behind one `org.atenia.Task1` object, implemented by
/// atenia-taskd for each task.
pub trait Task1Service: Send + Sync + 'static {
    /// The stored record, from which most properties come.
    fn task(&self) -> impl Future<Output = Result<Task, Error>> + Send;

    /// The plan, once planning produced one (`Plan` property).
    fn plan(&self) -> impl Future<Output = Result<Option<Plan>, Error>> + Send;

    /// Pending decisions of this task (`PendingDecisions` property).
    fn pending_decisions(&self) -> impl Future<Output = Result<Vec<DecisionId>, Error>> + Send;

    /// The task's units while it runs (`Units` property).
    fn units(&self) -> impl Future<Output = Result<TaskUnits, Error>> + Send;

    /// `Cancel`.
    fn cancel(&self, caller: Caller) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Resume`.
    fn resume(&self, caller: Caller) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Undo`: starts undo and returns at once.
    fn undo(
        &self,
        caller: Caller,
        options: UndoOptions,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `GetTrace`: up to `limit` events after `after_seq`.
    fn get_trace(
        &self,
        caller: Caller,
        after_seq: u64,
        limit: u32,
    ) -> impl Future<Output = Result<TracePage, Error>> + Send;

    /// `ExportTrace`: writes the whole trace as JSON Lines to `fd`, then
    /// closes it.
    fn export_trace(
        &self,
        caller: Caller,
        fd: OwnedFd,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `GetResult`: the result as `atenia.surface/1` JSON.
    fn get_result(&self, caller: Caller) -> impl Future<Output = Result<String, Error>> + Send;

    /// `Delete`.
    fn delete(&self, caller: Caller) -> impl Future<Output = Result<(), Error>> + Send;
}

/// The zbus server of `org.atenia.Task1` for a [`Task1Service`], to register
/// at [`task_path`].
#[derive(Debug)]
pub struct Task1Server<S> {
    service: S,
}

impl<S> Task1Server<S> {
    /// A server for `service`.
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.Task1", introspection_docs = false)]
impl<S: Task1Service> Task1Server<S> {
    async fn cancel(&self, #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        self.service.cancel(Caller::from_header(&header)).await
    }

    async fn resume(&self, #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        self.service.resume(Caller::from_header(&header)).await
    }

    async fn undo(&self, options: Dict, #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        let options = UndoOptions::from_dict(options)?;
        self.service
            .undo(Caller::from_header(&header), options)
            .await
    }

    #[zbus(out_args("events", "next_seq"))]
    async fn get_trace(
        &self,
        after_seq: u64,
        limit: u32,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<WireTraceEvent>, u64), Error> {
        let page = self
            .service
            .get_trace(Caller::from_header(&header), after_seq, limit)
            .await?;
        let events = page
            .events
            .iter()
            .map(|e| e.to_wire().map_err(|err| server_failure(&err)))
            .collect::<Result<_, _>>()?;
        Ok((events, page.next_seq.unwrap_or(0)))
    }

    async fn export_trace(
        &self,
        fd: zbus::OwnedFd,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        self.service
            .export_trace(Caller::from_header(&header), fd.into())
            .await
    }

    #[zbus(out_args("surface_json"))]
    async fn get_result(&self, #[zbus(header)] header: Header<'_>) -> Result<String, Error> {
        self.service.get_result(Caller::from_header(&header)).await
    }

    async fn delete(&self, #[zbus(header)] header: Header<'_>) -> Result<(), Error> {
        self.service.delete(Caller::from_header(&header)).await
    }

    /// A new trace event exists.
    #[zbus(signal)]
    pub async fn trace_appended(
        emitter: &SignalEmitter<'_>,
        seq: u64,
        kind: &str,
    ) -> zbus::Result<()>;

    #[zbus(property(emits_changed_signal = "const"))]
    async fn id(&self) -> Result<String, Error> {
        Ok(self.service.task().await?.id.into())
    }

    #[zbus(property)]
    async fn title(&self) -> Result<String, Error> {
        Ok(self.service.task().await?.title)
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn request(&self) -> Result<String, Error> {
        Ok(self.service.task().await?.request)
    }

    #[zbus(property)]
    async fn class(&self) -> Result<String, Error> {
        Ok(self.service.task().await?.class.as_str().to_owned())
    }

    #[zbus(property)]
    async fn state(&self) -> Result<String, Error> {
        Ok(self.service.task().await?.state.as_str().to_owned())
    }

    #[zbus(property)]
    async fn state_reason(&self) -> Result<String, Error> {
        Ok(self
            .service
            .task()
            .await?
            .state_reason
            .map_or_else(String::new, |c| c.name().to_owned()))
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn created_at(&self) -> Result<u64, Error> {
        Ok(self.service.task().await?.created_at.as_micros())
    }

    #[zbus(property)]
    async fn updated_at(&self) -> Result<u64, Error> {
        Ok(self.service.task().await?.updated_at.as_micros())
    }

    #[zbus(property)]
    async fn finished_at(&self) -> Result<u64, Error> {
        Ok(Timestamp::to_wire(self.service.task().await?.finished_at))
    }

    #[zbus(property)]
    async fn plan(&self) -> Result<String, Error> {
        match self.service.plan().await? {
            Some(plan) => plan.to_json().map_err(|e| server_failure(&e)),
            None => Ok(String::new()),
        }
    }

    #[zbus(property)]
    async fn grant_id(&self) -> Result<String, Error> {
        Ok(self
            .service
            .task()
            .await?
            .grant_id
            .map_or_else(String::new, String::from))
    }

    #[zbus(property)]
    async fn budget(&self) -> Result<Dict, Error> {
        budget_to_wire(self.service.task().await?.budget.as_ref())
    }

    #[zbus(property)]
    async fn usage(&self) -> Result<Dict, Error> {
        let task = self.service.task().await?;
        usage_to_wire(&task.usage, task.budget.as_ref())
    }

    #[zbus(property)]
    async fn labels(&self) -> Result<(String, String), Error> {
        Ok(self.service.task().await?.labels.to_wire())
    }

    #[zbus(property)]
    async fn pending_decisions(&self) -> Result<Vec<OwnedObjectPath>, Error> {
        self.service
            .pending_decisions()
            .await?
            .iter()
            .map(super::decisions::decision_path)
            .collect()
    }

    // The D-Bus property `Undo` shares its name with the `Undo` method, as
    // Tasks1.md defines it; `name` sets the member name, so the Rust getter
    // can have a name of its own.
    #[zbus(property, name = "Undo")]
    async fn undo_state(&self) -> Result<String, Error> {
        Ok(self.service.task().await?.undo.as_str().to_owned())
    }

    #[zbus(property)]
    async fn units(&self) -> Result<HashMap<String, String>, Error> {
        Ok(self.service.units().await?.to_wire())
    }
}

/// Client of one `org.atenia.Task1` object; build it with the task's path.
#[proxy(interface = "org.atenia.Task1", default_service = "org.atenia.Tasks1")]
pub trait Task1 {
    /// `Cancel()`.
    fn cancel(&self) -> Result<(), Error>;

    /// `Resume()`.
    fn resume(&self) -> Result<(), Error>;

    /// `Undo(in a{sv} options)`.
    fn undo(&self, options: &Dict) -> Result<(), Error>;

    /// `GetTrace(in t after_seq, in u limit, out a(tstss) events, out t next_seq)`.
    fn get_trace(&self, after_seq: u64, limit: u32) -> Result<(Vec<WireTraceEvent>, u64), Error>;

    /// `ExportTrace(in h fd)`.
    fn export_trace(&self, fd: zbus::Fd<'_>) -> Result<(), Error>;

    /// `GetResult(out s surface_json)`.
    fn get_result(&self) -> Result<String, Error>;

    /// `Delete()`.
    fn delete(&self) -> Result<(), Error>;

    /// `TraceAppended(t seq, s kind)`.
    #[zbus(signal)]
    fn trace_appended(&self, seq: u64, kind: &str) -> zbus::Result<()>;

    /// `Id` property.
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;
    /// `Title` property.
    #[zbus(property)]
    fn title(&self) -> zbus::Result<String>;
    /// `Request` property.
    #[zbus(property)]
    fn request(&self) -> zbus::Result<String>;
    /// `Class` property.
    #[zbus(property)]
    fn class(&self) -> zbus::Result<String>;
    /// `State` property.
    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;
    /// `StateReason` property.
    #[zbus(property)]
    fn state_reason(&self) -> zbus::Result<String>;
    /// `CreatedAt` property.
    #[zbus(property)]
    fn created_at(&self) -> zbus::Result<u64>;
    /// `UpdatedAt` property.
    #[zbus(property)]
    fn updated_at(&self) -> zbus::Result<u64>;
    /// `FinishedAt` property.
    #[zbus(property)]
    fn finished_at(&self) -> zbus::Result<u64>;
    /// `Plan` property.
    #[zbus(property)]
    fn plan(&self) -> zbus::Result<String>;
    /// `GrantId` property.
    #[zbus(property)]
    fn grant_id(&self) -> zbus::Result<String>;
    /// `Budget` property.
    #[zbus(property)]
    fn budget(&self) -> zbus::Result<Dict>;
    /// `Usage` property.
    #[zbus(property)]
    fn usage(&self) -> zbus::Result<Dict>;
    /// `Labels` property.
    #[zbus(property)]
    fn labels(&self) -> zbus::Result<(String, String)>;
    /// `PendingDecisions` property.
    #[zbus(property)]
    fn pending_decisions(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
    /// `Undo` property (the `Undo` method is [`Task1Proxy::undo`]).
    #[zbus(property, name = "Undo")]
    fn undo_state(&self) -> zbus::Result<String>;
    /// `Units` property.
    #[zbus(property)]
    fn units(&self) -> zbus::Result<HashMap<String, String>>;
}
