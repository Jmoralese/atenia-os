//! [`Taskd`]: the store behind the D-Bus objects, and the signals that tell
//! clients what changed.
//!
//! Every change goes through one method here: it runs the store on a
//! blocking thread, then exports or removes the D-Bus objects and emits the
//! signals the change calls for (`TaskStateChanged`, `PropertiesChanged`,
//! `TraceAppended`, the object manager's `InterfacesAdded` and
//! `InterfacesRemoved`). The objects of a new task exist before `Create`
//! returns. Signals carry identifiers and states only, never content
//! (ADR-0003).
//!
//! Logs name tasks and decisions by ID and give states and sizes, never the
//! request, a title, a trace payload or decision arguments, at any level
//! (issue #41).

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use atenia_proto::Code;
use atenia_proto::catalog::Error;
use atenia_proto::dbus::decisions::{Decision1Server, decision_path};
use atenia_proto::dbus::tasks::{CreateOptions, Task1Server, TaskUnits, Tasks1Server, task_path};
use atenia_proto::dbus::{decisions, tasks};
use atenia_proto::decision::{Decision, DecisionState};
use atenia_proto::document::MAX_DOCUMENT_BYTES;
use atenia_proto::id::{DecisionId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::task::{TaskClass, TaskState};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{TraceKind, TracePayload, TraceSource};
use tokio::sync::Semaphore;
use zbus::Connection;
use zbus::object_server::SignalEmitter;

use crate::config::Config;
use crate::decisions::{Dependencies, Flow};
use crate::exec::Executor;
use crate::export::DescriptorWriter;
use crate::id::IdGenerator;
use crate::objects::{DecisionObject, DecisionsRoot, TaskObject, TasksRoot};
use crate::store::{Appended, NewTask, Store, StoreError, TaskRecord, Transition};

/// The implementation revision of the four interfaces (`Version`).
pub const VERSION: u32 = 1;

/// Most bytes of a request (`Tasks1.Create`): the D-Bus conventions' limit
/// for one argument.
pub const MAX_REQUEST_BYTES: usize = MAX_DOCUMENT_BYTES;

/// Most characters of a title derived from the request.
pub const MAX_TITLE_CHARS: usize = 80;

/// `TraceAppended` signals per task and second (Tasks1.md).
pub const TRACE_SIGNALS_PER_SECOND: u32 = 10;

/// Exports that write at the same time; later ones wait.
const CONCURRENT_EXPORTS: usize = 16;

/// Bytes of trace read for one export write.
const EXPORT_CHUNK_BYTES: usize = 1024 * 1024;

/// The task service.
#[derive(Debug)]
pub struct Taskd {
    me: Weak<Self>,
    store: Arc<Mutex<Store>>,
    ids: IdGenerator,
    config: Config,
    /// Cleared by [`Taskd::shut_down`]; the exported objects hold the
    /// service, so this would otherwise keep the connection alive forever.
    connection: Mutex<Option<Connection>>,
    trace_signals: Mutex<HashMap<TaskId, Window>>,
    exports: Arc<Semaphore>,
    /// The decision flow (`crate::decisions`).
    flow: Flow,
    /// Task execution, when the user manager is reachable ([`Taskd::set_executor`]).
    exec: OnceLock<Arc<Executor>>,
}

/// The `TraceAppended` rate limit of one task: a one-second window.
#[derive(Debug)]
struct Window {
    start: Instant,
    sent: u32,
    /// The newest event not signalled yet; sent when the window ends.
    pending: Option<(u64, TraceKind)>,
    flush_scheduled: bool,
}

/// The current time, or a failure if the clock is unusable.
fn now() -> Result<Timestamp, Error> {
    Timestamp::now().ok_or_else(|| {
        zbus::fdo::Error::Failed("the system clock is before 1970".to_owned()).into()
    })
}

/// The title of a request: its first non-empty line, trimmed, at most
/// [`MAX_TITLE_CHARS`] characters (the last one `…` when cut).
#[must_use]
pub fn title_of(request: &str) -> String {
    let line = request
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    if line.chars().count() <= MAX_TITLE_CHARS {
        line.to_owned()
    } else {
        let mut title: String = line.chars().take(MAX_TITLE_CHARS - 1).collect();
        title.push('…');
        title
    }
}

impl Taskd {
    /// The service over `store`, publishing on `connection`, with the
    /// production dependencies of the decision flow.
    #[must_use]
    pub fn new(store: Store, config: Config, connection: &Connection) -> Arc<Self> {
        Self::with_dependencies(store, config, connection, Dependencies::default())
    }

    /// The service over `store`, publishing on `connection`, with `deps`
    /// for the decision flow.
    #[must_use]
    pub fn with_dependencies(
        store: Store,
        config: Config,
        connection: &Connection,
        deps: Dependencies,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            store: Arc::new(Mutex::new(store)),
            ids: IdGenerator::new(),
            config,
            connection: Mutex::new(Some(connection.clone())),
            trace_signals: Mutex::new(HashMap::new()),
            exports: Arc::new(Semaphore::new(CONCURRENT_EXPORTS)),
            flow: Flow::new(deps, connection),
            exec: OnceLock::new(),
        })
    }

    /// The decision flow's state.
    pub(crate) const fn flow(&self) -> &Flow {
        &self.flow
    }

    /// The bus connection, until [`Taskd::shut_down`].
    fn conn(&self) -> Option<Connection> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Stops publishing and lets the connection go: afterwards changes are
    /// still stored, and nothing is signalled.
    pub fn shut_down(&self) {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Gives taskd task execution; without it tasks stay `created` (a bus
    /// without a service manager). Only the first call has an effect.
    pub fn set_executor(&self, exec: Arc<Executor>) {
        let _ = self.exec.set(exec);
    }

    /// Task execution, if taskd has it.
    #[must_use]
    pub fn executor(&self) -> Option<&Arc<Executor>> {
        self.exec.get()
    }

    /// The identifier generator, for decisions raised by other parts of
    /// taskd.
    #[must_use]
    pub const fn ids(&self) -> &IdGenerator {
        &self.ids
    }

    /// Runs `f` on the store on a blocking thread, after repeating a pending
    /// scrub. Failures that are not the caller's are logged.
    ///
    /// # Errors
    ///
    /// Returns `f`'s error as its D-Bus error, or
    /// `org.freedesktop.DBus.Error.Failed` if the blocking task fails.
    pub async fn with_store<T, F>(&self, f: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: FnOnce(&mut Store) -> Result<T, StoreError> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        let result = tokio::task::spawn_blocking(move || {
            let mut store = store.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(e) = store.retry_scrub() {
                tracing::warn!(error = %e, "scrub of a deleted task still pending");
            }
            f(&mut store)
        })
        .await
        .map_err(|e| Error::from(zbus::fdo::Error::Failed(format!("store task failed: {e}"))))?;
        result.map_err(|e| {
            if !matches!(
                e,
                StoreError::TaskNotFound(_)
                    | StoreError::DecisionNotFound(_)
                    | StoreError::IllegalTransition(_)
                    | StoreError::NotFinal(_)
                    | StoreError::DecisionNotPending(_)
                    | StoreError::Invalid(_)
                    | StoreError::TraceLimit { .. }
            ) {
                tracing::error!(error = %e, "task store failure");
            }
            Error::from(e)
        })
    }

    /// Exports the objects of every stored task and decision, for start-up.
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be read or an object cannot be
    /// exported.
    pub async fn export_all(self: &Arc<Self>) -> Result<(), Error> {
        let (tasks, decisions) = self
            .with_store(|s| Ok((s.task_ids()?, s.decision_ids()?)))
            .await?;
        for id in tasks {
            self.export_task(&id).await?;
        }
        for id in decisions {
            self.export_decision(&id).await?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // Changes

    /// `Tasks1.Create`: stores a task in state `created`, exports its object
    /// and, with task execution, starts planning it: the task becomes
    /// `planning` and its units are started before this returns (ADR-0004).
    /// A task whose units cannot be started fails; `Create` still succeeds.
    ///
    /// Without task execution the task stays `created`; the person can
    /// cancel and delete it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for an empty request, one over
    /// [`MAX_REQUEST_BYTES`], or a parent that does not exist.
    pub async fn create_task(
        self: &Arc<Self>,
        request: String,
        options: CreateOptions,
    ) -> Result<TaskId, Error> {
        if request.trim().is_empty() {
            return Err(Error::InvalidArgument("the request is empty".to_owned()));
        }
        if request.len() > MAX_REQUEST_BYTES {
            return Err(Error::InvalidArgument(format!(
                "the request is {} bytes, more than the limit of {MAX_REQUEST_BYTES}",
                request.len()
            )));
        }
        let id = self
            .ids
            .task_id()
            .map_err(|e| Error::from(zbus::fdo::Error::Failed(format!("no task ID: {e}"))))?;
        let new = NewTask {
            id: id.clone(),
            title: title_of(&request),
            request,
            class: options.class.unwrap_or(TaskClass::Plan),
            parent: options.parent,
            labels: if options.public_request {
                Label::USER_PUBLIC
            } else {
                Label::USER_PRIVATE
            },
            privacy_mode: options.privacy_mode,
            plan_only: options.plan_only,
        };
        let at = now()?;
        let task = self.with_store(move |s| s.insert_task(&new, at)).await?;
        tracing::info!(
            atenia_task = %task.id,
            class = %task.class,
            request_bytes = task.request.len(),
            "task created"
        );
        self.export_task(&task.id).await?;
        match self.start_planning(&id, 0).await {
            // A client that saw the new object cancelled the task before it
            // could plan: it exists, cancelled.
            Err(Error::IllegalTransition(_)) => {}
            started => started?,
        }
        Ok(id)
    }

    /// Moves a `created` or `interrupted` task to `planning` and starts its
    /// units, when taskd has task execution. `resume_seq` is the last trace
    /// event of a resumed task, else 0. Units that cannot be started fail the
    /// task with the reason of the failure.
    ///
    /// The units are claimed before the transition, so a Cancel that comes
    /// at any point after it stops them, or keeps them from being created
    /// ([`Executor::claim`]).
    async fn start_planning(&self, id: &TaskId, resume_seq: u64) -> Result<(), Error> {
        let Some(exec) = self.executor() else {
            return Ok(());
        };
        let Some(claim) = exec.claim(id) else {
            return Err(Error::IllegalTransition(
                "the task's units are already being started".to_owned(),
            ));
        };
        self.transition(id, TaskState::Planning, None).await?;
        let record = self.task(id).await?;
        if let Err(e) = exec.start(claim, &record, resume_seq).await {
            let Some(reason) = e.reason() else {
                tracing::info!(atenia_task = %id, "task ended while its units were being started");
                return Ok(());
            };
            tracing::warn!(atenia_task = %id, error = %e, "task units not started");
            if let Err(e) = self.transition(id, TaskState::Failed, Some(reason)).await {
                tracing::warn!(atenia_task = %id, error = %e, "task not failed");
            }
        }
        Ok(())
    }

    /// `Task1.Resume`: an `interrupted` task without a grant plans again
    /// (Tasks1.md, "Task states").
    ///
    /// # Errors
    ///
    /// Returns [`Error::IllegalTransition`] for a task that is not
    /// interrupted, and [`Error::Unavailable`] without task execution or for
    /// a task that already has a grant: it would run with its tools unit,
    /// which this version of taskd does not start.
    pub async fn resume(&self, id: &TaskId) -> Result<(), Error> {
        let record = self.task(id).await?;
        let state = record.task.state;
        if state != TaskState::Interrupted {
            return Err(Error::IllegalTransition(format!(
                "only an interrupted task resumes; this one is {state}"
            )));
        }
        if self.executor().is_none() {
            return Err(Error::Unavailable(
                "Resume needs task execution, which this atenia-taskd does not have: no service \
                 manager on its bus"
                    .to_owned(),
            ));
        }
        if record.task.grant_id.is_some() {
            return Err(Error::Unavailable(
                "a task with a grant resumes into its tools unit, which this version of \
                 atenia-taskd does not start"
                    .to_owned(),
            ));
        }
        self.start_planning(id, record.last_seq).await
    }

    /// Records the end of an active period of a task's units (ADR-0004):
    /// the wall time it used, the result when it is `done`, and its new
    /// state; then publishes the change.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] or [`Error::IllegalTransition`].
    pub async fn end_run(
        &self,
        id: &TaskId,
        to: TaskState,
        reason: Option<Code>,
        result: Option<String>,
        wall_seconds: u32,
    ) -> Result<(), Error> {
        let at = now()?;
        let task = id.clone();
        let t = self
            .with_store(move |s| s.end_run(&task, to, reason, result.as_deref(), wall_seconds, at))
            .await?;
        self.published(&t, reason).await;
        Ok(())
    }

    /// Moves a task to `to` with `reason` (the lifecycle's one entry point
    /// for other parts of taskd) and publishes the change.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] or [`Error::IllegalTransition`].
    pub async fn transition(
        &self,
        id: &TaskId,
        to: TaskState,
        reason: Option<Code>,
    ) -> Result<(), Error> {
        let at = now()?;
        let task = id.clone();
        let t = self
            .with_store(move |s| s.transition(&task, to, reason, at))
            .await?;
        self.published(&t, reason).await;
        Ok(())
    }

    /// `Task1.Cancel`: stops the task's slice, and with it every process of
    /// the task, then the task becomes `cancelled` (reason `cancelled`) and
    /// its pending decisions are withdrawn.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IllegalTransition`] for a final task.
    pub async fn cancel(&self, id: &TaskId) -> Result<(), Error> {
        if let Some(exec) = self.executor() {
            exec.cancel(id).await;
        }
        self.transition(id, TaskState::Cancelled, Some(Code::Cancelled))
            .await
    }

    /// Appends a trace event (see `Store::append` for what is refused and
    /// the trace limit) and signals it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`], [`Error::InvalidArgument`] for a refused
    /// kind, or [`Error::IllegalTransition`] for a final task at its limit.
    pub async fn append_trace(
        &self,
        id: &TaskId,
        source: TraceSource,
        payload: TracePayload,
    ) -> Result<Appended, Error> {
        let at = now()?;
        let task = id.clone();
        let appended = self
            .with_store(move |s| s.append(&task, source, &payload, at))
            .await?;
        match &appended {
            Appended::Stored { seq, kind } => self.trace_appended(id, *seq, *kind).await,
            Appended::Replaced {
                seq,
                omitted,
                bytes,
            } => {
                tracing::warn!(
                    atenia_task = %id,
                    kind = %omitted,
                    bytes,
                    "trace event over the document limit replaced by a note"
                );
                self.trace_appended(id, *seq, TraceKind::Note).await;
            }
            Appended::LimitReached(t) => {
                tracing::warn!(
                    atenia_task = %id,
                    limit = self.config.trace_limit_bytes,
                    "task reached its trace limit"
                );
                self.published(t, Some(Code::TraceLimit)).await;
            }
        }
        Ok(appended)
    }

    /// Joins `label` into the task's context label (sticky, ADR-0012).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`].
    pub async fn join_label(&self, id: &TaskId, label: Label) -> Result<Label, Error> {
        let at = now()?;
        let task = id.clone();
        let joined = self
            .with_store(move |s| s.join_label(&task, label, at))
            .await?;
        if let Some(iface) = self.task_iface(id).await {
            let emitter = iface.signal_emitter();
            let object = iface.get().await;
            let _ = object.labels_changed(emitter).await;
            let _ = object.updated_at_changed(emitter).await;
        }
        Ok(joined)
    }

    /// Records the task's units (ADR-0004), or their end.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`], or [`Error::InvalidArgument`] for units
    /// of a final task.
    pub async fn set_units(&self, id: &TaskId, units: TaskUnits) -> Result<(), Error> {
        let at = now()?;
        let task = id.clone();
        self.with_store(move |s| s.set_units(&task, &units, at))
            .await?;
        if let Some(iface) = self.task_iface(id).await {
            let emitter = iface.signal_emitter();
            let object = iface.get().await;
            let _ = object.units_changed(emitter).await;
            let _ = object.updated_at_changed(emitter).await;
        }
        Ok(())
    }

    /// Stores a pending decision as it is and exports its object, without
    /// the limits, the task's move to a waiting state, the expiry timer or
    /// the notification of the decision flow: for restoring a store and
    /// for tests. The flow raises decisions with `Taskd::raise_action`,
    /// `Taskd::raise_grant` and `Taskd::raise_escalation`
    /// (`crate::decisions`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] or [`Error::InvalidArgument`].
    pub async fn insert_decision(self: &Arc<Self>, decision: Decision) -> Result<(), Error> {
        let at = now()?;
        let id = decision.id.clone();
        let task = decision.task_id.clone();
        let (seq, kind) = self
            .with_store(move |s| s.insert_decision(&decision, at))
            .await?;
        tracing::info!(atenia_task = %task, atenia_decision = %id, "decision raised");
        self.export_decision(&id).await?;
        self.trace_appended(&task, seq, kind).await;
        if let Some(iface) = self.task_iface(&task).await {
            let _ = iface
                .get()
                .await
                .pending_decisions_changed(iface.signal_emitter())
                .await;
        }
        self.pending_count_changed().await;
        Ok(())
    }

    /// `Task1.Delete`: removes a final task, its trace and its decisions,
    /// scrubs the store (ADR-0016) and removes their objects.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IllegalTransition`] for a task that is not final, and
    /// [`Error::ScrubPending`] when the rows were deleted but the store could
    /// not be scrubbed yet; taskd repeats the scrub before its next
    /// operation and at its next start.
    pub async fn delete(&self, id: &TaskId) -> Result<(), Error> {
        let task = id.clone();
        let deleted = self.with_store(move |s| s.delete(&task)).await?;
        if let Some(conn) = self.conn() {
            let objects = conn.object_server();
            for d in &deleted.decisions {
                if let Ok(path) = decision_path(d) {
                    let _ = objects
                        .remove::<Decision1Server<DecisionObject>, _>(path)
                        .await;
                }
            }
            if let Ok(path) = task_path(id) {
                let _ = objects.remove::<Task1Server<TaskObject>, _>(path).await;
            }
        }
        self.trace_signals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        tracing::info!(atenia_task = %id, "task deleted");
        match deleted.scrubbed {
            Ok(()) => Ok(()),
            Err(e) => {
                tracing::error!(atenia_task = %id, error = %e, "deleted task not yet scrubbed");
                Err(Error::ScrubPending(format!(
                    "task {id} is deleted; its store is not yet scrubbed ({e})"
                )))
            }
        }
    }

    /// `Task1.ExportTrace`: writes the whole trace to `fd` as JSON Lines in
    /// a task of its own and returns at once. The descriptor is closed when
    /// the trace is written, when its reader makes no room for the stall
    /// timeout, or when a write fails (ADR-0015 section 7).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`], or [`Error::InvalidArgument`] for a
    /// descriptor that cannot be written to without blocking.
    pub async fn export_trace(&self, id: &TaskId, fd: OwnedFd) -> Result<(), Error> {
        let task = id.clone();
        self.with_store(move |s| s.task(&task).map(|_| ())).await?;
        let mut writer =
            DescriptorWriter::open(fd).map_err(|e| Error::InvalidArgument(format!("fd: {e}")))?;
        let store = Arc::clone(&self.store);
        let exports = Arc::clone(&self.exports);
        let stall = self.config.export_stall_timeout();
        let task = id.clone();
        tokio::spawn(async move {
            let Ok(_permit) = exports.acquire_owned().await else {
                return;
            };
            let mut after = 0;
            let mut written = 0_usize;
            loop {
                let store = Arc::clone(&store);
                let t = task.clone();
                let chunk = tokio::task::spawn_blocking(move || {
                    store
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .export_chunk(&t, after, EXPORT_CHUNK_BYTES)
                })
                .await;
                let (bytes, next) = match chunk {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        tracing::warn!(atenia_task = %task, error = %e, "trace export stopped");
                        return;
                    }
                    Err(e) => {
                        tracing::error!(atenia_task = %task, error = %e, "trace export failed");
                        return;
                    }
                };
                written += bytes.len();
                if let Err(e) = writer.write(bytes, stall).await {
                    tracing::warn!(atenia_task = %task, error = %e, written, "trace export closed early");
                    return;
                }
                match next {
                    Some(seq) => after = seq,
                    None => break,
                }
            }
            tracing::debug!(atenia_task = %task, written, "trace exported");
        });
        Ok(())
    }

    // -----------------------------------------------------------------
    // Reads

    /// The stored task.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`].
    pub async fn task(&self, id: &TaskId) -> Result<TaskRecord, Error> {
        let task = id.clone();
        self.with_store(move |s| s.task(&task)).await
    }

    // -----------------------------------------------------------------
    // Publication

    /// Exports the object of a stored task.
    async fn export_task(self: &Arc<Self>, id: &TaskId) -> Result<(), Error> {
        let Some(conn) = self.conn() else {
            return Ok(());
        };
        let object = TaskObject::new(id.clone(), Arc::clone(self));
        conn.object_server()
            .at(task_path(id)?, Task1Server::new(object))
            .await?;
        Ok(())
    }

    /// Exports the object of a stored decision.
    pub(crate) async fn export_decision(self: &Arc<Self>, id: &DecisionId) -> Result<(), Error> {
        let Some(conn) = self.conn() else {
            return Ok(());
        };
        let object = DecisionObject::new(id.clone(), Arc::clone(self));
        conn.object_server()
            .at(decision_path(id)?, Decision1Server::new(object))
            .await?;
        Ok(())
    }

    /// The exported object of a task, if it and the connection exist.
    pub(crate) async fn task_iface(
        &self,
        id: &TaskId,
    ) -> Option<zbus::object_server::InterfaceRef<Task1Server<TaskObject>>> {
        let conn = self.conn()?;
        let path = task_path(id).ok()?;
        conn.object_server().interface(path).await.ok()
    }

    /// Publishes a transition: `TaskStateChanged`, the task's changed
    /// properties, the counts, the trace events and the withdrawn decisions.
    /// Failures to signal are logged; the change is stored either way.
    ///
    /// Every transition passes here, so this is where a task that became
    /// final has its units stopped (ADR-0004, ADR-0015 §7): a final task has
    /// no running units, however it ended.
    pub(crate) async fn published(&self, t: &Transition, reason: Option<Code>) {
        tracing::info!(
            atenia_task = %t.task,
            from = %t.from,
            to = %t.to,
            reason = reason.map_or("", Code::name),
            withdrawn = t.withdrawn.len(),
            "task state changed"
        );
        // The decision flow learns of the change even when nothing is
        // signalled: waiters of a withdrawn decision return, and an unused
        // escalation of a stopped task is gone.
        if t.to.is_final() || t.to == TaskState::Interrupted {
            self.flow.task_stopped(&t.task);
        }
        for d in &t.withdrawn {
            self.flow.wake(d, DecisionState::Withdrawn);
        }
        if t.to.is_final()
            && let Some(exec) = self.executor()
        {
            exec.end(&t.task).await;
        }
        let Some(conn) = self.conn() else {
            return;
        };
        if let Ok(emitter) = SignalEmitter::new(&conn, tasks::ROOT_PATH)
            && let Err(e) = Tasks1Server::<TasksRoot>::task_state_changed(
                &emitter,
                t.task.as_str(),
                t.from.as_str(),
                t.to.as_str(),
            )
            .await
        {
            tracing::warn!(atenia_task = %t.task, error = %e, "TaskStateChanged not sent");
        }
        if let Some(iface) = self.task_iface(&t.task).await {
            let emitter = iface.signal_emitter();
            let object = iface.get().await;
            let _ = object.state_changed(emitter).await;
            let _ = object.state_reason_changed(emitter).await;
            let _ = object.updated_at_changed(emitter).await;
            let _ = object.finished_at_changed(emitter).await;
            let _ = object.units_changed(emitter).await;
            if !t.withdrawn.is_empty() {
                let _ = object.pending_decisions_changed(emitter).await;
            }
        }
        let counted = |s: TaskState| {
            matches!(
                s,
                TaskState::Running | TaskState::AwaitingApproval | TaskState::WaitingDecision
            )
        };
        if (counted(t.from) || counted(t.to))
            && let Ok(iface) = conn
                .object_server()
                .interface::<_, Tasks1Server<TasksRoot>>(tasks::ROOT_PATH)
                .await
        {
            let emitter = iface.signal_emitter();
            let root = iface.get().await;
            let _ = root.running_count_changed(emitter).await;
            let _ = root.waiting_count_changed(emitter).await;
        }
        for (seq, kind) in &t.events {
            self.trace_appended(&t.task, *seq, *kind).await;
        }
        for d in &t.withdrawn {
            if let Ok(path) = decision_path(d)
                && let Ok(iface) = conn
                    .object_server()
                    .interface::<_, Decision1Server<DecisionObject>>(path)
                    .await
            {
                let emitter = iface.signal_emitter();
                let object = iface.get().await;
                let _ = object.state_changed(emitter).await;
                let _ = object.decided_at_changed(emitter).await;
            }
        }
        if !t.withdrawn.is_empty() {
            self.pending_count_changed().await;
        }
    }

    /// `PropertiesChanged` for the `State` and `DecidedAt` of a decision
    /// that became final.
    pub(crate) async fn decision_changed(&self, id: &DecisionId) {
        let Some(conn) = self.conn() else {
            return;
        };
        if let Ok(path) = decision_path(id)
            && let Ok(iface) = conn
                .object_server()
                .interface::<_, Decision1Server<DecisionObject>>(path)
                .await
        {
            let emitter = iface.signal_emitter();
            let object = iface.get().await;
            let _ = object.state_changed(emitter).await;
            let _ = object.decided_at_changed(emitter).await;
        }
    }

    /// `PropertiesChanged` for `Task1.PendingDecisions`.
    pub(crate) async fn pending_decisions_changed(&self, task: &TaskId) {
        if let Some(iface) = self.task_iface(task).await {
            let _ = iface
                .get()
                .await
                .pending_decisions_changed(iface.signal_emitter())
                .await;
        }
    }

    /// `PropertiesChanged` for `Decisions1.PendingCount`.
    pub(crate) async fn pending_count_changed(&self) {
        let Some(conn) = self.conn() else {
            return;
        };
        if let Ok(iface) = conn
            .object_server()
            .interface::<_, decisions::Decisions1Server<DecisionsRoot>>(decisions::ROOT_PATH)
            .await
        {
            let _ = iface
                .get()
                .await
                .pending_count_changed(iface.signal_emitter())
                .await;
        }
    }

    /// Signals a new trace event, at most [`TRACE_SIGNALS_PER_SECOND`] per
    /// task. An event over the rate is not lost: the newest one is signalled
    /// when the window ends, and clients read from their last `seq`.
    pub(crate) async fn trace_appended(&self, id: &TaskId, seq: u64, kind: TraceKind) {
        let now = Instant::now();
        let send = {
            let mut windows = self
                .trace_signals
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let w = windows.entry(id.clone()).or_insert(Window {
                start: now,
                sent: 0,
                pending: None,
                flush_scheduled: false,
            });
            if now.duration_since(w.start) >= Duration::from_secs(1) {
                w.start = now;
                w.sent = 0;
            }
            if w.sent < TRACE_SIGNALS_PER_SECOND && w.pending.is_none() {
                w.sent += 1;
                true
            } else {
                w.pending = Some((seq, kind));
                if !w.flush_scheduled {
                    w.flush_scheduled = true;
                    self.schedule_flush(id.clone(), w.start + Duration::from_secs(1));
                }
                false
            }
        };
        if send {
            self.send_trace_appended(id, seq, kind).await;
        }
    }

    /// Sends a window's pending `TraceAppended` when the window ends.
    fn schedule_flush(&self, id: TaskId, at: Instant) {
        let me = Weak::clone(&self.me);
        tokio::spawn(async move {
            tokio::time::sleep_until(at.into()).await;
            let Some(taskd) = me.upgrade() else {
                return;
            };
            let pending = {
                let mut windows = taskd
                    .trace_signals
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                windows.get_mut(&id).and_then(|w| {
                    w.flush_scheduled = false;
                    w.start = Instant::now();
                    w.sent = 1;
                    w.pending.take()
                })
            };
            if let Some((seq, kind)) = pending {
                taskd.send_trace_appended(&id, seq, kind).await;
            }
        });
    }

    /// Emits `Task1.TraceAppended` on the task's object.
    async fn send_trace_appended(&self, id: &TaskId, seq: u64, kind: TraceKind) {
        if let Some(iface) = self.task_iface(id).await
            && let Err(e) = Task1Server::<TaskObject>::trace_appended(
                iface.signal_emitter(),
                seq,
                kind.as_str(),
            )
            .await
        {
            tracing::warn!(atenia_task = %id, error = %e, "TraceAppended not sent");
        }
    }
}
