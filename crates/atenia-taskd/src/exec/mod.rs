//! Task execution in transient units of the person's user manager
//! (ADR-0004).
//!
//! For a task that plans or runs, the [`Executor`] asks the user manager
//! (`StartTransientUnit`, on the session bus) for the task's slice, with the
//! limits of its budget, and for its agent service in that slice, confined as
//! ADR-0004 says ([`units`]). The agent's standard input and output are one
//! end of a socket pair whose other end only taskd holds; over it taskd
//! serves `org.atenia.TaskRuntime1` peer to peer ([`runtime`]). taskd
//! confirms with `GetUnitByPIDFD` that the service's main process is in the
//! expected unit, watches the service until it ends, and maps how it ended
//! to the task's state ([`outcome`]): `RuntimeMaxSec=` reached is
//! `timed_out`. When taskd starts, it stops every task unit left from
//! before, because none has a channel to it ([`Executor::reconcile`]).
//!
//! **A final task has no running units.** Whatever moves a task to a final
//! state (Cancel, the trace limit, the end of its units, and any later
//! route) goes through `Taskd`'s one publication point, which stops the
//! task's slice ([`Executor::end`]); Cancel stops it first and waits
//! ([`Executor::cancel`]). A task's units are claimed ([`Executor::claim`])
//! before the task moves to `planning`, so a stop that comes while they are
//! being created always finds them: creating them and stopping them take the
//! same per-task lock, and no unit is created for a task that has ended.
//!
//! What this version does not start: the tools and egress services of
//! ADR-0004. They need an issued grant (the decision flow) and the toolhost,
//! so a task runs its agent only, and `Resume` of a task that already has a
//! grant answers `Unavailable`.

pub mod outcome;
pub mod runtime;
pub mod systemd;
pub mod units;

use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use atenia_proto::Code;
use atenia_proto::dbus::tasks::TaskUnits;
use atenia_proto::id::TaskId;
use atenia_proto::task::TaskState;
use futures_util::StreamExt;
use tokio::sync::oneshot;
use zbus::fdo::{DBusProxy, PropertiesProxy};
use zbus::names::BusName;
use zbus::proxy::CacheProperties;
use zbus::{Connection, OwnedObjectPath};

use self::outcome::{End, Finished};
use self::runtime::{Runtime, Session};
use self::systemd::{ManagerProxy, ServiceProxy, UnitProxy};
use self::units::{Limits, UnitNames};
use crate::config::PlanningLimits;
use crate::service::Taskd;
use crate::store::TaskRecord;

/// How long taskd waits for the user manager to finish a start or stop job.
const JOB_TIMEOUT: Duration = Duration::from_secs(60);

/// How often taskd reads a running service's state even without a signal,
/// so that a missed `PropertiesChanged` delays the outcome but never loses
/// it.
const POLL: Duration = Duration::from_secs(5);

/// Ended jobs [`Jobs`] keeps for a waiter that has not asked yet.
const EARLY_JOBS: usize = 256;

/// Why a task's units could not be started. The task then fails with the
/// reason [`StartError::reason`] gives.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The user manager refused or failed a call.
    #[error("user manager: {0}")]
    Manager(#[from] zbus::Error),
    /// The socket pair could not be created.
    #[error("channel: {0}")]
    Channel(#[from] std::io::Error),
    /// The task has no wall time left.
    #[error("no wall time left in the budget")]
    NoWallTime,
    /// The task ended (it was cancelled, or reached a final state another
    /// way) while its units were being created; what was created is
    /// stopped.
    #[error("the task ended while its units were being started")]
    Ended,
}

impl StartError {
    /// The reason the task fails with; `None` for [`StartError::Ended`],
    /// whose task already has its final state.
    #[must_use]
    pub const fn reason(&self) -> Option<Code> {
        match self {
            Self::Manager(_) => Some(Code::Unavailable),
            Self::Channel(_) => Some(Code::Internal),
            Self::NoWallTime => Some(Code::WallTimeExceeded),
            Self::Ended => None,
        }
    }
}

/// The units of one task, from its claim ([`Executor::claim`]) until they
/// end.
#[derive(Debug)]
struct Run {
    names: UnitNames,
    /// Set once taskd has ended the task (Cancel, or any other move to a
    /// final state): the end of the units is not the agent's outcome, and
    /// no unit of the task is created any more.
    ending: AtomicBool,
    /// Held while the task's units are created, and taken by every stop, so
    /// that a stop comes either before the check of `ending` that precedes
    /// each `StartTransientUnit` or after the units exist.
    creating: tokio::sync::Mutex<()>,
    session: Arc<Session>,
}

/// The right to start one task's units, taken before the task moves to
/// `planning` ([`Executor::claim`]) and given to [`Executor::start`].
/// Dropping it unused gives it up.
#[derive(Debug)]
pub struct Claim {
    exec: Weak<Executor>,
    id: TaskId,
    run: Option<Arc<Run>>,
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let (Some(run), Some(exec)) = (self.run.take(), self.exec.upgrade()) {
            exec.release(&self.id, &run);
        }
    }
}

/// The ends of the user manager's jobs (`JobRemoved`), read from one
/// subscription that lives as long as the executor and is read without
/// pause, so that no stop or start ever depends on subscribing at the time
/// and no unread stream holds the connection's queue.
///
/// A job can end before its caller has the reply that names it; such an end
/// is kept (the last [`EARLY_JOBS`]) until the caller asks.
#[derive(Debug, Default)]
struct Jobs(Mutex<JobsState>);

#[derive(Debug, Default)]
struct JobsState {
    /// The subscription ended (the connection is gone).
    closed: bool,
    waiting: HashMap<OwnedObjectPath, oneshot::Sender<String>>,
    early: VecDeque<(OwnedObjectPath, String)>,
}

impl Jobs {
    fn state(&self) -> std::sync::MutexGuard<'_, JobsState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Job `job` ended with `result`.
    fn removed(&self, job: OwnedObjectPath, result: String) {
        let mut s = self.state();
        if let Some(waiter) = s.waiting.remove(&job) {
            let _ = waiter.send(result);
            return;
        }
        if s.early.len() == EARLY_JOBS {
            s.early.pop_front();
        }
        s.early.push_back((job, result));
    }

    /// The subscription ended: nobody waits any more.
    fn close(&self) {
        let mut s = self.state();
        s.closed = true;
        s.waiting.clear();
        s.early.clear();
    }

    /// Waits up to `timeout` for `job` to end and returns its result
    /// (`done`, `canceled`, `failed`, ...); `None` if it did not end in
    /// time or the subscription is gone.
    async fn wait(&self, job: &OwnedObjectPath, timeout: Duration) -> Option<String> {
        let ended = {
            let mut s = self.state();
            if let Some(i) = s.early.iter().position(|(j, _)| j == job) {
                return s.early.remove(i).map(|(_, result)| result);
            }
            if s.closed {
                return None;
            }
            let (tx, rx) = oneshot::channel();
            s.waiting.insert(job.clone(), tx);
            rx
        };
        let result = tokio::time::timeout(timeout, ended).await;
        self.state().waiting.remove(job);
        result.ok()?.ok()
    }
}

/// Whether `e` is the manager's answer for a unit it has not loaded.
fn no_such_unit(e: &zbus::Error) -> bool {
    matches!(e, zbus::Error::MethodError(name, ..) if name.as_str() == "org.freedesktop.systemd1.NoSuchUnit")
}

/// Starts, watches and stops the units of tasks. See the [module
/// documentation](self).
#[derive(Debug)]
pub struct Executor {
    me: Weak<Self>,
    taskd: Weak<Taskd>,
    conn: Connection,
    manager: ManagerProxy<'static>,
    jobs: Arc<Jobs>,
    planning: PlanningLimits,
    runs: Mutex<HashMap<TaskId, Arc<Run>>>,
}

impl Executor {
    /// The executor on `conn`, the bus where the person's user manager owns
    /// `org.freedesktop.systemd1`; `None` when nobody owns that name there
    /// (a test bus without a service manager), and then tasks are not
    /// executed. `planning` limits a task's units before it has a grant.
    ///
    /// # Errors
    ///
    /// Returns an error if the bus cannot be asked, the manager's job
    /// signals cannot be subscribed to, or the manager refuses to send this
    /// client its signals.
    pub async fn connect(
        conn: &Connection,
        taskd: Weak<Taskd>,
        planning: PlanningLimits,
    ) -> zbus::Result<Option<Arc<Self>>> {
        let name = BusName::try_from(systemd::BUS_NAME)?;
        if !DBusProxy::new(conn).await?.name_has_owner(name).await? {
            return Ok(None);
        }
        let manager = ManagerProxy::builder(conn)
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let mut removed = manager.receive_job_removed().await?;
        manager.subscribe().await?;
        let jobs = Arc::new(Jobs::default());
        let feed = Arc::clone(&jobs);
        tokio::spawn(async move {
            while let Some(signal) = removed.next().await {
                if let Ok(args) = signal.args() {
                    feed.removed(args.job, args.result);
                }
            }
            tracing::warn!("the user manager's job signals ended");
            feed.close();
        });
        Ok(Some(Arc::new_cyclic(|me| Self {
            me: me.clone(),
            taskd,
            conn: conn.clone(),
            manager,
            jobs,
            planning,
            runs: Mutex::new(HashMap::new()),
        })))
    }

    fn runs(&self) -> std::sync::MutexGuard<'_, HashMap<TaskId, Arc<Run>>> {
        self.runs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets `run` as task `id`'s units, if it still is.
    fn release(&self, id: &TaskId, run: &Arc<Run>) {
        let mut runs = self.runs();
        if runs.get(id).is_some_and(|r| Arc::ptr_eq(r, run)) {
            runs.remove(id);
        }
    }

    /// Whether task `id` has units that this taskd claimed or started and
    /// that have not ended yet.
    #[must_use]
    pub fn is_running(&self, id: &TaskId) -> bool {
        self.runs().contains_key(id)
    }

    /// Stops every task unit the user manager has loaded (ADR-0004,
    /// "Lifecycle"): at start-up none has a channel to this taskd. It waits
    /// up to a minute for the stop jobs to finish, so the names are free
    /// again when taskd serves. Returns the tasks the units belonged to.
    ///
    /// # Errors
    ///
    /// Returns an error if the units cannot be listed; a unit that cannot be
    /// stopped is logged.
    pub async fn reconcile(&self) -> zbus::Result<Vec<TaskId>> {
        let rows = self
            .manager
            .list_units_by_patterns(&[], &units::UNIT_PATTERNS)
            .await?;
        let mut jobs = Vec::new();
        let mut tasks = Vec::new();
        for row in rows {
            let unit = row.0;
            let Some(task) = units::task_of_unit(&unit) else {
                continue;
            };
            tracing::warn!(
                atenia_task = %task,
                unit = %unit,
                active = %row.3,
                "stopping a task unit left from before this taskd"
            );
            match self.manager.stop_unit(&unit, "replace").await {
                Ok(job) => jobs.push(job),
                Err(e) => {
                    tracing::warn!(atenia_task = %task, unit = %unit, error = %e, "unit not stopped");
                }
            }
            if !tasks.contains(&task) {
                tasks.push(task);
            }
        }
        // Wait for the stops before taskd serves: a task resumed at once
        // would otherwise ask for units whose names are still taken by the
        // stopping ones, and an agent that ignores SIGTERM keeps its unit
        // for TimeoutStopSec=.
        let deadline = Instant::now() + JOB_TIMEOUT;
        let mut left = 0_usize;
        for job in &jobs {
            let time = deadline.saturating_duration_since(Instant::now());
            if self.jobs.wait(job, time).await.is_none() {
                left += 1;
            }
        }
        if left > 0 {
            tracing::warn!(left, "task units left from before did not stop in time");
        }
        Ok(tasks)
    }

    /// Claims the units of task `id`, before the task moves to `planning`
    /// or `running`: from now on a stop of the task ([`Executor::cancel`],
    /// [`Executor::end`]) applies to them even before they exist. `None`
    /// when the task's units are already claimed or running.
    #[must_use]
    pub fn claim(&self, id: &TaskId) -> Option<Claim> {
        let mut runs = self.runs();
        if runs.contains_key(id) {
            return None;
        }
        let run = Arc::new(Run {
            names: UnitNames::of(id),
            ending: AtomicBool::new(false),
            creating: tokio::sync::Mutex::new(()),
            session: Arc::new(Session::default()),
        });
        runs.insert(id.clone(), Arc::clone(&run));
        Some(Claim {
            exec: Weak::clone(&self.me),
            id: id.clone(),
            run: Some(run),
        })
    }

    /// Starts the units of the task in `record`, which is `planning` or
    /// `running` and was claimed with `claim`, and watches them until they
    /// end. `resume_seq` is the last trace event of a resumed task, else 0.
    /// On success the task's `Units` name the slice and the agent service.
    ///
    /// # Errors
    ///
    /// Returns a [`StartError`]; then no unit of the task is left running.
    pub async fn start(
        &self,
        mut claim: Claim,
        record: &TaskRecord,
        resume_seq: u64,
    ) -> Result<(), StartError> {
        let id = &record.task.id;
        let Some(run) = claim.run.take() else {
            return Err(StartError::Ended);
        };
        let limits = match (&record.task.budget, record.task.state) {
            (Some(budget), TaskState::Running) => {
                Limits::from_budget(budget, record.task.usage.wall_seconds)
            }
            _ => Some(self.planning.limits()),
        };
        let started = match limits {
            Some(limits) => self.launch(record, resume_seq, &limits, &run).await,
            None => Err(StartError::NoWallTime),
        };
        if started.is_err() {
            self.release(id, &run);
            self.stop_slice(&run.names.slice).await;
        }
        started
    }

    async fn launch(
        &self,
        record: &TaskRecord,
        resume_seq: u64,
        limits: &Limits,
        run: &Arc<Run>,
    ) -> Result<(), StartError> {
        let id = record.task.id.clone();
        let names = &run.names;
        let (mine, theirs) = UnixStream::pair()?;
        let theirs = OwnedFd::from(theirs);

        // Subscribe before starting, so that no signal is missed.
        let props = PropertiesProxy::builder(&self.conn)
            .destination(systemd::BUS_NAME)
            .path(systemd::unit_path(&names.agent))
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let changes = props.receive_properties_changed().await?;

        let job = self.create_units(&id, run, limits, theirs).await?;
        tracing::info!(
            atenia_task = %id,
            slice = %names.slice,
            agent = %names.agent,
            memory_max = limits.memory_max_bytes,
            cpu_quota_percent = limits.cpu_quota_percent,
            tasks_max = limits.tasks_max,
            runtime_s = limits.runtime.as_secs(),
            "task units started"
        );

        let (end_tx, end_rx) = oneshot::channel::<()>();
        let channel = zbus::connection::Builder::unix_stream(mine)
            .server(zbus::Guid::generate())
            .p2p()
            .serve_at(
                runtime::PATH,
                Runtime::new(
                    id.clone(),
                    Weak::clone(&self.taskd),
                    Arc::clone(&run.session),
                    resume_seq,
                ),
            )
            .build();
        let task = id.clone();
        tokio::spawn(async move {
            let mut end_rx = end_rx;
            // An agent that never completes the handshake is given up on
            // when its units end.
            let built = tokio::select! {
                built = channel => built,
                _ = &mut end_rx => return,
            };
            match built {
                // Served until the units end.
                Ok(conn) => {
                    let _ = end_rx.await;
                    drop(conn);
                }
                Err(e) => tracing::warn!(atenia_task = %task, error = %e, "agent channel failed"),
            }
        });

        let counts_wall = record.task.state == TaskState::Running;
        let Some(me) = self.me.upgrade() else {
            return Ok(());
        };
        let watched = Arc::clone(run);
        tokio::spawn(async move {
            let started = Instant::now();
            let end = me.watch(&watched, &job, changes).await;
            drop(end_tx);
            me.ended(&id, &watched, end, counts_wall.then(|| started.elapsed()))
                .await;
        });

        // A task that ended since the units were created keeps no units in
        // its record; its stop stops them.
        if !run.ending.load(Ordering::SeqCst)
            && let Some(taskd) = self.taskd.upgrade()
        {
            let units = TaskUnits {
                slice: Some(names.slice.clone()),
                agent: Some(names.agent.clone()),
                tools: None,
            };
            if let Err(e) = taskd.set_units(&record.task.id, units).await {
                tracing::warn!(atenia_task = %record.task.id, error = %e, "units not recorded");
            }
        }
        Ok(())
    }

    /// Creates task `id`'s slice and then its agent service, with `channel`
    /// as the agent's standard input and output, and returns the agent's
    /// start job. Under the run's lock, and never for a task that has ended:
    /// a stop either comes before a check here or finds the units created.
    async fn create_units(
        &self,
        id: &TaskId,
        run: &Run,
        limits: &Limits,
        channel: OwnedFd,
    ) -> Result<OwnedObjectPath, StartError> {
        let names = &run.names;
        let slice = units::slice_properties(id, limits);
        let hidden = units::hidden_system_dirs(|d| std::path::Path::new(d).is_dir());
        let agent = units::agent_properties(id, names, limits, &hidden);
        let _creating = run.creating.lock().await;
        if run.ending.load(Ordering::SeqCst) {
            return Err(StartError::Ended);
        }
        self.manager
            .start_transient_unit(
                &names.slice,
                "fail",
                &systemd::wire_properties(&slice, channel.as_fd()),
                &[],
            )
            .await?;
        if run.ending.load(Ordering::SeqCst) {
            return Err(StartError::Ended);
        }
        let job = self
            .manager
            .start_transient_unit(
                &names.agent,
                "fail",
                &systemd::wire_properties(&agent, channel.as_fd()),
                &[],
            )
            .await?;
        // The manager holds its own copies now; taskd keeps only its end,
        // and `channel` is closed here.
        Ok(job)
    }

    /// Waits for the agent service's start job, confirms its main process,
    /// then for the service to become inactive or failed, and returns how it
    /// ended; `None` if the manager could not be asked.
    async fn watch(
        &self,
        run: &Run,
        job: &OwnedObjectPath,
        mut changes: zbus::fdo::PropertiesChangedStream,
    ) -> Option<End> {
        let agent = &run.names.agent;
        match self.jobs.wait(job, JOB_TIMEOUT).await {
            Some(result) if result == "done" => self.confirm(agent).await,
            Some(result) => {
                tracing::warn!(unit = %agent, %result, "agent service did not start");
            }
            None => {
                tracing::warn!(unit = %agent, "no end of the agent's start job; stopping it");
                self.stop_slice(&run.names.slice).await;
            }
        }
        let path = systemd::unit_path(agent);
        let unit = UnitProxy::builder(&self.conn)
            .path(path.clone())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .ok()?;
        let service = ServiceProxy::builder(&self.conn)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .ok()?;
        loop {
            match unit.active_state().await {
                Ok(s) if s == "inactive" || s == "failed" => break,
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(unit = %agent, error = %e, "agent service state unreadable");
                    return None;
                }
            }
            let _ = tokio::time::timeout(POLL, changes.next()).await;
        }
        let end = End {
            result: service.result().await.ok()?,
            exec_main_code: service.exec_main_code().await.ok()?,
            exec_main_status: service.exec_main_status().await.ok()?,
        };
        // AddRef kept the unit loaded for this read; let it be collected.
        let _ = unit.unref().await;
        Some(end)
    }

    /// Confirms with `GetUnitByPIDFD` that the agent service's main process
    /// belongs to that unit (ADR-0004), which a PID read from the manager
    /// and reused by another process would not. A process that already
    /// exited needs no confirmation; a mismatch stops the task's slice.
    async fn confirm(&self, agent: &str) {
        let Ok(service) = ServiceProxy::builder(&self.conn)
            .path(systemd::unit_path(agent))
            .cache_properties(CacheProperties::No)
            .build()
            .await
        else {
            return;
        };
        let Some(pid) = service
            .main_pid()
            .await
            .ok()
            .and_then(|p| i32::try_from(p).ok())
            .and_then(rustix::process::Pid::from_raw)
        else {
            return;
        };
        let Ok(pidfd) = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
        else {
            return;
        };
        match self
            .manager
            .get_unit_by_pidfd(zbus::Fd::from(pidfd.as_fd()))
            .await
        {
            Ok((_, unit, _)) if unit == agent => {}
            Ok((_, unit, _)) => {
                tracing::error!(expected = %agent, found = %unit, "agent process is in another unit");
                if let Some(slice) = units::task_of_unit(agent).map(|t| UnitNames::of(&t).slice) {
                    self.stop_slice(&slice).await;
                }
            }
            Err(e) => tracing::debug!(unit = %agent, error = %e, "main process not confirmed"),
        }
    }

    /// The units of task `id` ended with `end`: stops the slice and moves the
    /// task to its outcome, unless taskd had already ended the task.
    async fn ended(&self, id: &TaskId, run: &Arc<Run>, end: Option<End>, active: Option<Duration>) {
        self.release(id, run);
        self.stop_slice(&run.names.slice).await;
        if run.ending.load(Ordering::SeqCst) {
            return;
        }
        let Some(taskd) = self.taskd.upgrade() else {
            return;
        };
        let (finished, result) = run.session.finished().unzip();
        let wall = active.map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
        let outcome = match taskd.task(id).await {
            Ok(r) if !r.task.state.is_final() && r.task.state != TaskState::Interrupted => end
                .as_ref()
                .map(|e| outcome::task_end(r.task.state, e, finished)),
            _ => return,
        };
        let (to, reason) = outcome.unwrap_or((TaskState::Failed, Some(Code::Unavailable)));
        // What the agent claimed in Finish, next to what taskd made of it.
        tracing::info!(
            atenia_task = %id,
            finish = finished.map_or("none", Finished::as_str),
            reason = reason.map_or("none", Code::name),
            result = end.as_ref().map_or("unknown", |e| e.result.as_str()),
            exec_main_code = end.as_ref().map_or(0, |e| e.exec_main_code),
            exec_main_status = end.as_ref().map_or(0, |e| e.exec_main_status),
            "task units ended"
        );
        if let Err(e) = taskd
            .end_run(id, to, reason, result.filter(|r| !r.is_empty()), wall)
            .await
        {
            tracing::warn!(atenia_task = %id, error = %e, "outcome of the task's units not stored");
        }
    }

    /// Asks the manager to stop `slice`, and with it every unit and process
    /// in it, without waiting; returns the stop job if the slice is loaded.
    async fn stop_slice(&self, slice: &str) -> Option<OwnedObjectPath> {
        match self.manager.stop_unit(slice, "replace").await {
            Ok(job) => Some(job),
            Err(e) if no_such_unit(&e) => None,
            Err(e) => {
                tracing::warn!(slice = %slice, error = %e, "slice not stopped");
                None
            }
        }
    }

    /// Stops the units of task `id` because the person cancelled it, and
    /// waits until the user manager has stopped them; units still being
    /// created are stopped once their `StartTransientUnit` returns, and no
    /// other one is created. Returns whether the task had units, created or
    /// claimed.
    pub async fn cancel(&self, id: &TaskId) -> bool {
        self.halt(id, true).await
    }

    /// Stops the units of task `id`, which taskd has moved to a final state,
    /// without waiting: for a task that did not end by its units ending (the
    /// trace limit, for example), they would otherwise run until
    /// `RuntimeMaxSec=`. The task keeps the state and reason it ended with.
    pub async fn end(&self, id: &TaskId) {
        self.halt(id, false).await;
    }

    async fn halt(&self, id: &TaskId, wait: bool) -> bool {
        let Some(run) = self.runs().get(id).cloned() else {
            return false;
        };
        let first = !run.ending.swap(true, Ordering::SeqCst);
        if !first && !wait {
            // Already stopped by whoever ended the task first.
            return true;
        }
        // After this, either the units exist or none will be created.
        drop(run.creating.lock().await);
        let Some(job) = self.stop_slice(&run.names.slice).await else {
            tracing::info!(atenia_task = %id, "the task ended before its units were created");
            return true;
        };
        if wait && self.jobs.wait(&job, JOB_TIMEOUT).await.is_none() {
            tracing::warn!(atenia_task = %id, "the task's slice did not stop in time");
        }
        tracing::info!(atenia_task = %id, slice = %run.names.slice, cancel = wait, "task units stopped");
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(n: u32) -> OwnedObjectPath {
        OwnedObjectPath::try_from(format!("/org/freedesktop/systemd1/job/{n}")).unwrap()
    }

    #[tokio::test]
    async fn a_job_that_ended_before_its_waiter_asked_is_found() {
        let jobs = Jobs::default();
        jobs.removed(job(1), "done".into());
        jobs.removed(job(2), "canceled".into());
        assert_eq!(
            jobs.wait(&job(2), Duration::ZERO).await.as_deref(),
            Some("canceled")
        );
        assert_eq!(
            jobs.wait(&job(1), Duration::ZERO).await.as_deref(),
            Some("done")
        );
        // Each end is handed out once.
        assert_eq!(jobs.wait(&job(1), Duration::ZERO).await, None);
    }

    #[tokio::test]
    async fn a_waiter_gets_the_end_that_comes_later() {
        let jobs = Arc::new(Jobs::default());
        let feed = Arc::clone(&jobs);
        let waiter = tokio::spawn(async move { jobs.wait(&job(7), Duration::from_secs(10)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        feed.removed(job(6), "done".into());
        feed.removed(job(7), "failed".into());
        assert_eq!(waiter.await.unwrap().as_deref(), Some("failed"));
        assert!(feed.state().waiting.is_empty());
    }

    #[tokio::test]
    async fn a_job_that_does_not_end_times_out_and_leaves_no_waiter() {
        let jobs = Jobs::default();
        assert_eq!(jobs.wait(&job(3), Duration::from_millis(20)).await, None);
        assert!(jobs.state().waiting.is_empty());
    }

    #[tokio::test]
    async fn without_the_subscription_nobody_waits() {
        let jobs = Arc::new(Jobs::default());
        let feed = Arc::clone(&jobs);
        let waiter = tokio::spawn({
            let jobs = Arc::clone(&jobs);
            async move { jobs.wait(&job(4), Duration::from_secs(60)).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        feed.close();
        assert_eq!(waiter.await.unwrap(), None);
        // Later waits return at once.
        let started = Instant::now();
        assert_eq!(jobs.wait(&job(5), Duration::from_secs(60)).await, None);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn only_the_last_early_ends_are_kept() {
        let jobs = Jobs::default();
        for n in 0..u32::try_from(EARLY_JOBS).unwrap() + 10 {
            jobs.removed(job(n), "done".into());
        }
        assert_eq!(jobs.state().early.len(), EARLY_JOBS);
        assert_eq!(jobs.wait(&job(0), Duration::ZERO).await, None);
        assert_eq!(
            jobs.wait(&job(u32::try_from(EARLY_JOBS).unwrap() + 9), Duration::ZERO)
                .await
                .as_deref(),
            Some("done")
        );
    }
}
