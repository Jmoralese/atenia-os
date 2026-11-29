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
//! `timed_out`. Cancelling stops the slice, and with it every process of the
//! task. When taskd starts, it stops every task unit left from before,
//! because none has a channel to it ([`Executor::reconcile`]).
//!
//! What this version does not start: the tools and egress services of
//! ADR-0004. They need an issued grant (the decision flow) and the toolhost,
//! so a task runs its agent only, and `Resume` of a task that already has a
//! grant answers `Unavailable`.

pub mod outcome;
pub mod runtime;
pub mod systemd;
pub mod units;

use std::collections::HashMap;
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

use self::outcome::End;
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
}

impl StartError {
    /// The task's state reason for this failure.
    #[must_use]
    pub const fn reason(&self) -> Code {
        match self {
            Self::Manager(_) => Code::Unavailable,
            Self::Channel(_) => Code::Internal,
            Self::NoWallTime => Code::WallTimeExceeded,
        }
    }
}

/// One started agent service.
#[derive(Debug)]
struct Run {
    names: UnitNames,
    /// Set by [`Executor::stop`]: the person cancelled, so the end of the
    /// units is not the agent's outcome.
    cancelled: AtomicBool,
    session: Arc<Session>,
}

/// Starts, watches and stops the units of tasks. See the [module
/// documentation](self).
#[derive(Debug)]
pub struct Executor {
    me: Weak<Self>,
    taskd: Weak<Taskd>,
    conn: Connection,
    manager: ManagerProxy<'static>,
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
    /// Returns an error if the bus cannot be asked, or the manager refuses
    /// to send this client its signals.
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
        manager.subscribe().await?;
        Ok(Some(Arc::new_cyclic(|me| Self {
            me: me.clone(),
            taskd,
            conn: conn.clone(),
            manager,
            planning,
            runs: Mutex::new(HashMap::new()),
        })))
    }

    fn runs(&self) -> std::sync::MutexGuard<'_, HashMap<TaskId, Arc<Run>>> {
        self.runs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether task `id` has units that this taskd started and that have not
    /// ended yet.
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
        // Subscribed before the first stop, so no JobRemoved is missed.
        let mut removed = self.manager.receive_job_removed().await?;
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
        let waited = tokio::time::timeout(JOB_TIMEOUT, async {
            while !jobs.is_empty() {
                let Some(signal) = removed.next().await else {
                    return;
                };
                if let Ok(args) = signal.args() {
                    jobs.retain(|j| args.job != *j);
                }
            }
        })
        .await;
        if waited.is_err() {
            tracing::warn!(
                left = jobs.len(),
                "task units left from before did not stop in time"
            );
        }
        Ok(tasks)
    }

    /// Starts the units of the task in `record`, which is `planning` or
    /// `running`, and watches them until they end. `resume_seq` is the last
    /// trace event of a resumed task, else 0. On success the task's `Units`
    /// name the slice and the agent service.
    ///
    /// # Errors
    ///
    /// Returns a [`StartError`]; then no unit of the task is left running.
    pub async fn start(&self, record: &TaskRecord, resume_seq: u64) -> Result<(), StartError> {
        let id = &record.task.id;
        let limits = match (&record.task.budget, record.task.state) {
            (Some(budget), TaskState::Running) => {
                Limits::from_budget(budget, record.task.usage.wall_seconds)
                    .ok_or(StartError::NoWallTime)?
            }
            _ => self.planning.limits(),
        };
        let names = UnitNames::of(id);
        let session = Arc::new(Session::default());
        let run = Arc::new(Run {
            names: names.clone(),
            cancelled: AtomicBool::new(false),
            session: Arc::clone(&session),
        });
        self.runs().insert(id.clone(), Arc::clone(&run));
        match self.launch(record, resume_seq, &limits, &run).await {
            Ok(()) => Ok(()),
            Err(e) => {
                self.runs().remove(id);
                let _ = self.manager.stop_unit(&names.slice, "replace").await;
                Err(e)
            }
        }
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
        let mut jobs = self.manager.receive_job_removed().await?;
        let props = PropertiesProxy::builder(&self.conn)
            .destination(systemd::BUS_NAME)
            .path(systemd::unit_path(&names.agent))
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let changes = props.receive_properties_changed().await?;

        let slice = units::slice_properties(&id, limits);
        self.manager
            .start_transient_unit(
                &names.slice,
                "fail",
                &systemd::wire_properties(&slice, theirs.as_fd()),
                &[],
            )
            .await?;
        let hidden = units::hidden_system_dirs(|d| std::path::Path::new(d).is_dir());
        let agent = units::agent_properties(&id, names, limits, &hidden);
        let job = self
            .manager
            .start_transient_unit(
                &names.agent,
                "fail",
                &systemd::wire_properties(&agent, theirs.as_fd()),
                &[],
            )
            .await?;
        // The manager holds its own copies now; taskd keeps only its end.
        drop(theirs);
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
            let end = me.watch(&watched, &job, &mut jobs, changes).await;
            drop(end_tx);
            me.ended(&id, &watched, end, counts_wall.then(|| started.elapsed()))
                .await;
        });

        if let Some(taskd) = self.taskd.upgrade() {
            let units = TaskUnits {
                slice: Some(names.slice.clone()),
                agent: Some(names.agent.clone()),
                tools: None,
            };
            if let Err(e) = taskd.set_units(&record.task.id, units).await {
                tracing::warn!(atenia_task = %record.task.id, error = %e, "units not recorded");
            }
        }
        // A cancel that came while the units were being created stopped
        // nothing; stop them now.
        if run.cancelled.load(Ordering::SeqCst) {
            let _ = self.manager.stop_unit(&names.slice, "replace").await;
        }
        Ok(())
    }

    /// Waits for the agent service's start job, confirms its main process,
    /// then for the service to become inactive or failed, and returns how it
    /// ended; `None` if the manager could not be asked.
    async fn watch(
        &self,
        run: &Run,
        job: &OwnedObjectPath,
        jobs: &mut systemd::JobRemovedStream,
        mut changes: zbus::fdo::PropertiesChangedStream,
    ) -> Option<End> {
        let agent = &run.names.agent;
        let waited = tokio::time::timeout(JOB_TIMEOUT, async {
            while let Some(signal) = jobs.next().await {
                if let Ok(args) = signal.args()
                    && args.job == *job
                {
                    return Some(args.result);
                }
            }
            None
        })
        .await;
        match waited {
            Ok(Some(result)) if result == "done" => self.confirm(agent).await,
            Ok(Some(result)) => {
                tracing::warn!(unit = %agent, %result, "agent service did not start");
            }
            Ok(None) | Err(_) => {
                tracing::warn!(unit = %agent, "no end of the agent's start job; stopping it");
                let _ = self.manager.stop_unit(&run.names.slice, "replace").await;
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
                    let _ = self.manager.stop_unit(&slice, "replace").await;
                }
            }
            Err(e) => tracing::debug!(unit = %agent, error = %e, "main process not confirmed"),
        }
    }

    /// The units of task `id` ended with `end`: stops the slice and moves the
    /// task to its outcome, unless the person cancelled it.
    async fn ended(&self, id: &TaskId, run: &Run, end: Option<End>, active: Option<Duration>) {
        self.runs().remove(id);
        let _ = self.manager.stop_unit(&run.names.slice, "replace").await;
        if run.cancelled.load(Ordering::SeqCst) {
            return;
        }
        let Some(taskd) = self.taskd.upgrade() else {
            return;
        };
        let finished = run.session.finished();
        let result = finished.as_ref().map(|(_, r)| r.clone());
        let wall = active.map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
        let outcome = match taskd.task(id).await {
            Ok(r) if !r.task.state.is_final() && r.task.state != TaskState::Interrupted => end
                .as_ref()
                .map(|e| outcome::task_end(r.task.state, e, finished.map(|(f, _)| f))),
            _ => return,
        };
        let (to, reason) = outcome.unwrap_or((TaskState::Failed, Some(Code::Unavailable)));
        tracing::info!(
            atenia_task = %id,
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

    /// Stops the units of task `id` because the person cancelled it, and
    /// waits until the user manager has stopped them. Returns whether the
    /// task had units.
    pub async fn stop(&self, id: &TaskId) -> bool {
        let Some(run) = self.runs().get(id).cloned() else {
            return false;
        };
        run.cancelled.store(true, Ordering::SeqCst);
        let Ok(mut jobs) = self.manager.receive_job_removed().await else {
            return true;
        };
        match self.manager.stop_unit(&run.names.slice, "replace").await {
            Ok(job) => {
                let waited = tokio::time::timeout(JOB_TIMEOUT, async {
                    while let Some(signal) = jobs.next().await {
                        if signal.args().is_ok_and(|a| a.job == job) {
                            return;
                        }
                    }
                })
                .await;
                if waited.is_err() {
                    tracing::warn!(atenia_task = %id, "the task's slice did not stop in time");
                }
            }
            Err(e) => tracing::warn!(atenia_task = %id, error = %e, "slice not stopped"),
        }
        tracing::info!(atenia_task = %id, slice = %run.names.slice, "task units stopped");
        true
    }
}
