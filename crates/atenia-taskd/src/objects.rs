//! The root objects of `org.atenia.Tasks1` and `org.atenia.Decisions1`, and
//! the `org.atenia.Task1` and `org.atenia.Decision1` object of each task and
//! decision, over [`Taskd`].
//!
//! Until task execution exists (T013), a task stays `created` until the
//! person cancels it: `Resume` and `Undo` answer `Unavailable` where the
//! state machine would allow them, and their state checks already apply.

use std::os::fd::OwnedFd;
use std::sync::Arc;

use atenia_proto::Error;
use atenia_proto::capability::Sha256Digest;
use atenia_proto::dbus::decisions::{
    DecideOptions, Decision1Service, DecisionSummary, Decisions1Service,
};
use atenia_proto::dbus::tasks::{
    CreateOptions, Task1Service, TaskSummary, TaskUnits, Tasks1Service, TracePage, UndoOptions,
};
use atenia_proto::dbus::{Caller, Page, page_limit};
use atenia_proto::decision::{Decision, DecisionState};
use atenia_proto::id::{DecisionId, TaskId};
use atenia_proto::task::{Plan, Task, TaskState};

use crate::service::{Taskd, VERSION};

/// The service behind `/org/atenia/Tasks1`.
#[derive(Debug, Clone)]
pub struct TasksRoot {
    taskd: Arc<Taskd>,
}

impl TasksRoot {
    /// The root object over `taskd`.
    #[must_use]
    pub const fn new(taskd: Arc<Taskd>) -> Self {
        Self { taskd }
    }
}

/// Reads a listing cursor: empty for the first page, else the ID of the
/// last item of the previous page.
pub(crate) fn parse_cursor<T: std::str::FromStr>(cursor: &str) -> Result<Option<T>, Error> {
    if cursor.is_empty() {
        return Ok(None);
    }
    cursor
        .parse()
        .map(Some)
        .map_err(|_| Error::InvalidArgument("cursor: not a cursor of this listing".to_owned()))
}

impl Tasks1Service for TasksRoot {
    async fn create(
        &self,
        _caller: Caller,
        request: String,
        options: CreateOptions,
    ) -> Result<TaskId, Error> {
        self.taskd.create_task(request, options).await
    }

    async fn list(
        &self,
        _caller: Caller,
        states: Vec<TaskState>,
        cursor: String,
        limit: u32,
    ) -> Result<Page<TaskSummary>, Error> {
        let cursor: Option<TaskId> = parse_cursor(&cursor)?;
        let limit = page_limit(limit);
        self.taskd
            .with_store(move |s| s.list_tasks(&states, cursor.as_ref(), limit))
            .await
    }

    async fn get(&self, _caller: Caller, id: TaskId) -> Result<(), Error> {
        self.taskd.task(&id).await.map(|_| ())
    }

    fn version(&self) -> u32 {
        VERSION
    }

    async fn running_count(&self) -> Result<u32, Error> {
        self.taskd
            .with_store(|s| s.count_tasks(&[TaskState::Running]))
            .await
    }

    async fn waiting_count(&self) -> Result<u32, Error> {
        self.taskd
            .with_store(|s| {
                s.count_tasks(&[TaskState::AwaitingApproval, TaskState::WaitingDecision])
            })
            .await
    }
}

/// The service behind one `/org/atenia/Tasks1/task/<id>`.
#[derive(Debug, Clone)]
pub struct TaskObject {
    id: TaskId,
    taskd: Arc<Taskd>,
}

impl TaskObject {
    /// The object of task `id`.
    #[must_use]
    pub const fn new(id: TaskId, taskd: Arc<Taskd>) -> Self {
        Self { id, taskd }
    }
}

/// The answer for a method that needs task execution (T013).
fn needs_execution(what: &str) -> Error {
    Error::Unavailable(format!(
        "{what} needs task execution, which this version of atenia-taskd does not have"
    ))
}

impl Task1Service for TaskObject {
    async fn task(&self) -> Result<Task, Error> {
        Ok(self.taskd.task(&self.id).await?.task)
    }

    async fn plan(&self) -> Result<Option<Plan>, Error> {
        Ok(self.taskd.task(&self.id).await?.plan)
    }

    async fn pending_decisions(&self) -> Result<Vec<DecisionId>, Error> {
        let id = self.id.clone();
        self.taskd
            .with_store(move |s| s.pending_decisions(&id))
            .await
    }

    async fn units(&self) -> Result<TaskUnits, Error> {
        Ok(self.taskd.task(&self.id).await?.units)
    }

    async fn cancel(&self, _caller: Caller) -> Result<(), Error> {
        self.taskd.cancel(&self.id).await
    }

    async fn resume(&self, _caller: Caller) -> Result<(), Error> {
        let state = self.taskd.task(&self.id).await?.task.state;
        if state != TaskState::Interrupted {
            return Err(Error::IllegalTransition(format!(
                "only an interrupted task resumes; this one is {state}"
            )));
        }
        Err(needs_execution("Resume"))
    }

    async fn undo(&self, _caller: Caller, _options: UndoOptions) -> Result<(), Error> {
        let state = self.taskd.task(&self.id).await?.task.state;
        if !state.is_final() {
            return Err(Error::IllegalTransition(format!(
                "only a finished task is undone; this one is {state}"
            )));
        }
        Err(needs_execution("Undo"))
    }

    async fn get_trace(
        &self,
        _caller: Caller,
        after_seq: u64,
        limit: u32,
    ) -> Result<TracePage, Error> {
        let id = self.id.clone();
        let limit = page_limit(limit);
        self.taskd
            .with_store(move |s| s.trace_page(&id, after_seq, limit))
            .await
    }

    async fn export_trace(&self, _caller: Caller, fd: OwnedFd) -> Result<(), Error> {
        self.taskd.export_trace(&self.id, fd).await
    }

    async fn get_result(&self, _caller: Caller) -> Result<String, Error> {
        let record = self.taskd.task(&self.id).await?;
        if !record.task.state.is_final() {
            return Err(Error::IllegalTransition(format!(
                "the task is {}; a result exists once it is final",
                record.task.state
            )));
        }
        Ok(record.result.unwrap_or_default())
    }

    async fn delete(&self, _caller: Caller) -> Result<(), Error> {
        self.taskd.delete(&self.id).await
    }
}

/// The service behind `/org/atenia/Decisions1`.
#[derive(Debug, Clone)]
pub struct DecisionsRoot {
    taskd: Arc<Taskd>,
}

impl DecisionsRoot {
    /// The root object over `taskd`.
    #[must_use]
    pub const fn new(taskd: Arc<Taskd>) -> Self {
        Self { taskd }
    }
}

impl Decisions1Service for DecisionsRoot {
    async fn list(
        &self,
        _caller: Caller,
        states: Vec<DecisionState>,
        cursor: String,
        limit: u32,
    ) -> Result<Page<DecisionSummary>, Error> {
        let cursor: Option<DecisionId> = parse_cursor(&cursor)?;
        let limit = page_limit(limit);
        self.taskd
            .with_store(move |s| s.list_decisions(&states, cursor.as_ref(), limit))
            .await
    }

    fn version(&self) -> u32 {
        VERSION
    }

    async fn pending_count(&self) -> Result<u32, Error> {
        self.taskd.with_store(|s| s.count_pending_decisions()).await
    }
}

/// The service behind one `/org/atenia/Decisions1/decision/<id>`.
#[derive(Debug, Clone)]
pub struct DecisionObject {
    id: DecisionId,
    taskd: Arc<Taskd>,
}

impl DecisionObject {
    /// The object of decision `id`.
    #[must_use]
    pub const fn new(id: DecisionId, taskd: Arc<Taskd>) -> Self {
        Self { id, taskd }
    }
}

impl Decision1Service for DecisionObject {
    async fn decision(&self) -> Result<Decision, Error> {
        let id = self.id.clone();
        self.taskd.with_store(move |s| s.decision(&id)).await
    }

    async fn decide(
        &self,
        _caller: Caller,
        _option_id: String,
        _binding_digest: Sha256Digest,
        _options: DecideOptions,
    ) -> Result<(), Error> {
        let id = self.id.clone();
        let decision = self.taskd.with_store(move |s| s.decision(&id)).await?;
        if decision.state != DecisionState::Pending {
            return Err(Error::IllegalTransition(format!(
                "the decision is {}; only a pending one is answered",
                decision.state
            )));
        }
        // Answering decisions (binding check, expiry, the task's next state)
        // is the decision flow of T024.
        Err(Error::Unavailable(
            "answering decisions needs the decision flow, which this version of atenia-taskd \
             does not have"
                .to_owned(),
        ))
    }
}
