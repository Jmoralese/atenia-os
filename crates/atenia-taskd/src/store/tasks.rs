//! Tasks: creating, reading, listing, the state machine, recovery and
//! deletion.

use std::fmt::Write as _;

use atenia_proto::capability::{Budget, Usage};
use atenia_proto::dbus::Page;
use atenia_proto::dbus::tasks::{TaskSummary, TaskUnits};
use atenia_proto::id::{DecisionId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::routing::PrivacyMode;
use atenia_proto::task::{Plan, Task, TaskClass, TaskState, UndoState};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{DecisionEvent, StateEvent, TracePayload};
use atenia_proto::{Code, Document};
use rusqlite::{Connection, OptionalExtension, Row, params};

use super::trace::append_lifecycle;
use super::{Flaw, Store, StoreError, Transition, parse_stored, read_count, read_time, sql_time};

/// What `Tasks1.Create` stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTask {
    /// The ID taskd made for it.
    pub id: TaskId,
    /// The person's request.
    pub request: String,
    /// Short title.
    pub title: String,
    /// Task class: the hint, or [`TaskClass::Plan`] until planning sets it.
    pub class: TaskClass,
    /// The task it follows from.
    pub parent: Option<TaskId>,
    /// The label of the request (ADR-0012); the parent's is joined in.
    pub labels: Label,
    /// A stricter privacy mode for this task.
    pub privacy_mode: Option<PrivacyMode>,
    /// Stop at `awaiting_approval` whatever a standing policy says.
    pub plan_only: bool,
}

/// A stored task: the `Task` record and what taskd keeps next to it.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskRecord {
    /// The record `Task1` presents.
    pub task: Task,
    /// The plan, once planning produced one.
    pub plan: Option<Plan>,
    /// The result as `atenia.surface/1` JSON, once the task finished with one.
    pub result: Option<String>,
    /// The task's units while they exist.
    pub units: TaskUnits,
    /// The privacy override of `Create`.
    pub privacy_mode: Option<PrivacyMode>,
    /// The `plan_only` option of `Create`.
    pub plan_only: bool,
    /// Bytes of context and trace stored.
    pub stored_bytes: u64,
    /// Sequence number of the last trace event; `0` for an empty trace.
    pub last_seq: u64,
}

/// One page of `Tasks1.List`.
pub type TaskPage = Page<TaskSummary>;

/// Every column of `tasks`, in the order [`read_task`] reads them.
const COLUMNS: &str = "id, parent, title, request, class, state, state_reason, created_at, \
     updated_at, finished_at, grant_id, budget_json, usage_json, integrity, confidentiality, \
     undo, plan_json, result_json, privacy_mode, plan_only, unit_slice, unit_agent, unit_tools, \
     stored_bytes, last_seq";

/// A row of `tasks` as SQLite returns it, before it is checked.
struct RawTask {
    id: String,
    parent: Option<String>,
    title: String,
    request: String,
    class: String,
    state: String,
    state_reason: Option<String>,
    created_at: i64,
    updated_at: i64,
    finished_at: Option<i64>,
    grant_id: Option<String>,
    budget_json: Option<String>,
    usage_json: String,
    integrity: String,
    confidentiality: String,
    undo: String,
    plan_json: Option<String>,
    result_json: Option<String>,
    privacy_mode: Option<String>,
    plan_only: bool,
    units: [Option<String>; 3],
    stored_bytes: i64,
    last_seq: i64,
}

impl RawTask {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            parent: r.get(1)?,
            title: r.get(2)?,
            request: r.get(3)?,
            class: r.get(4)?,
            state: r.get(5)?,
            state_reason: r.get(6)?,
            created_at: r.get(7)?,
            updated_at: r.get(8)?,
            finished_at: r.get(9)?,
            grant_id: r.get(10)?,
            budget_json: r.get(11)?,
            usage_json: r.get(12)?,
            integrity: r.get(13)?,
            confidentiality: r.get(14)?,
            undo: r.get(15)?,
            plan_json: r.get(16)?,
            result_json: r.get(17)?,
            privacy_mode: r.get(18)?,
            plan_only: r.get(19)?,
            units: [r.get(20)?, r.get(21)?, r.get(22)?],
            stored_bytes: r.get(23)?,
            last_seq: r.get(24)?,
        })
    }

    fn check(self) -> Result<TaskRecord, StoreError> {
        let budget: Option<Budget> = self
            .budget_json
            .map(|j| serde_json::from_str(&j).map_err(|e| StoreError::corrupt("budget", &e)))
            .transpose()?;
        let usage: Usage =
            serde_json::from_str(&self.usage_json).map_err(|e| StoreError::corrupt("usage", &e))?;
        let plan = self
            .plan_json
            .map(|j| Plan::from_json(&j).map_err(|e| StoreError::corrupt("plan", &e)))
            .transpose()?;
        let [slice, agent, tools] = self.units;
        let task = Task {
            id: parse_stored("task ID", &self.id)?,
            parent: self
                .parent
                .map(|p| parse_stored("parent ID", &p))
                .transpose()?,
            title: self.title,
            request: self.request,
            class: parse_stored("task class", &self.class)?,
            state: parse_stored("task state", &self.state)?,
            state_reason: self
                .state_reason
                .map(|c| parse_stored::<Code>("state reason", &c))
                .transpose()?,
            created_at: read_time(self.created_at)?,
            updated_at: read_time(self.updated_at)?,
            finished_at: self.finished_at.map(read_time).transpose()?,
            grant_id: self
                .grant_id
                .map(|g| parse_stored("grant ID", &g))
                .transpose()?,
            budget,
            usage,
            labels: Label::new(
                parse_stored("integrity", &self.integrity)?,
                parse_stored("confidentiality", &self.confidentiality)?,
            ),
            undo: parse_stored::<UndoState>("undo state", &self.undo)?,
        };
        Ok(TaskRecord {
            task,
            plan,
            result: self.result_json,
            units: TaskUnits {
                slice,
                agent,
                tools,
            },
            privacy_mode: self
                .privacy_mode
                .map(|m| parse_stored("privacy mode", &m))
                .transpose()?,
            plan_only: self.plan_only,
            stored_bytes: read_count(self.stored_bytes, "stored bytes")?,
            last_seq: read_count(self.last_seq, "sequence number")?,
        })
    }
}

/// Reads one task in a transaction or on the connection.
pub(super) fn load(conn: &Connection, id: &TaskId) -> Result<TaskRecord, StoreError> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM tasks WHERE id = ?1"),
        [id.as_str()],
        RawTask::from_row,
    )
    .optional()?
    .ok_or_else(|| StoreError::TaskNotFound(id.clone()))?
    .check()
}

/// Moves a task to `to` inside a transaction: the state, its `state` event,
/// and for a final or interrupted state the withdrawal of its pending
/// decisions and the end of its units.
pub(super) fn transition_in(
    conn: &Connection,
    id: &TaskId,
    to: TaskState,
    reason: Option<Code>,
    now: Timestamp,
) -> Result<Transition, StoreError> {
    let mut record = load(conn, id)?;
    let from = record.task.state;
    record.task.transition(to, reason, now)?;
    let ends_units = to.is_final() || to == TaskState::Interrupted;
    conn.execute(
        "UPDATE tasks SET state = ?2, state_reason = ?3, updated_at = ?4, finished_at = ?5 \
         WHERE id = ?1",
        params![
            id.as_str(),
            to.as_str(),
            reason.map(Code::name),
            sql_time(now)?,
            record.task.finished_at.map(sql_time).transpose()?,
        ],
    )?;
    let state = TracePayload::State(StateEvent { from, to, reason });
    let mut events = vec![append_lifecycle(conn, id, &state, now)?];
    let mut withdrawn = Vec::new();
    if ends_units {
        conn.execute(
            "UPDATE tasks SET unit_slice = NULL, unit_agent = NULL, unit_tools = NULL \
             WHERE id = ?1",
            [id.as_str()],
        )?;
        for (decision, kind) in super::decisions::withdraw_pending_in(conn, id, now)? {
            let event = TracePayload::Decision(DecisionEvent {
                decision_id: decision.clone(),
                kind,
                state: atenia_proto::decision::DecisionState::Withdrawn,
                chosen: None,
                caller_unit: None,
                note: None,
            });
            events.push(append_lifecycle(conn, id, &event, now)?);
            withdrawn.push(decision);
        }
    }
    Ok(Transition {
        task: id.clone(),
        from,
        to,
        withdrawn,
        events,
    })
}

/// What [`Store::delete`] removed.
#[derive(Debug)]
pub struct Deleted {
    /// The task's decisions, now gone.
    pub decisions: Vec<DecisionId>,
    /// Whether the write-ahead log was scrubbed afterwards. The rows are
    /// deleted either way.
    pub scrubbed: Result<(), StoreError>,
}

impl Store {
    /// Stores a new task in state `created`.
    ///
    /// The parent must exist; its label is joined into the new task's.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Invalid`] for a parent that does not exist, and
    /// [`StoreError::Sqlite`] if the task cannot be written.
    pub fn insert_task(&mut self, new: &NewTask, now: Timestamp) -> Result<Task, StoreError> {
        let tx = self.conn.transaction()?;
        let mut labels = new.labels;
        if let Some(parent) = &new.parent {
            let parent = load(&tx, parent).map_err(|e| match e {
                StoreError::TaskNotFound(id) => {
                    StoreError::Invalid(format!("parent: no task {id}"))
                }
                other => other,
            })?;
            labels = labels.join(parent.task.labels);
        }
        let usage = serde_json::to_string(&Usage::default())
            .map_err(|e| StoreError::corrupt("usage", &e))?;
        tx.execute(
            "INSERT INTO tasks (id, parent, title, request, class, state, created_at, \
             updated_at, usage_json, integrity, confidentiality, undo, privacy_mode, plan_only, \
             stored_bytes, last_seq) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, 0)",
            params![
                new.id.as_str(),
                new.parent.as_ref().map(TaskId::as_str),
                new.title,
                new.request,
                new.class.as_str(),
                TaskState::Created.as_str(),
                sql_time(now)?,
                usage,
                labels.integrity.as_str(),
                labels.confidentiality.as_str(),
                UndoState::Unavailable.as_str(),
                new.privacy_mode.map(PrivacyMode::as_str),
                new.plan_only,
            ],
        )?;
        let task = load(&tx, &new.id)?.task;
        tx.commit()?;
        Ok(task)
    }

    /// The stored task.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`] if there is none.
    pub fn task(&self, id: &TaskId) -> Result<TaskRecord, StoreError> {
        load(&self.conn, id)
    }

    /// Every task ID, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn task_ids(&self) -> Result<Vec<TaskId>, StoreError> {
        let mut stmt = self.conn.prepare("SELECT id FROM tasks ORDER BY id")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.iter().map(|s| parse_stored("task ID", s)).collect()
    }

    /// Tasks in `states` (all when empty), newest first, after `cursor` (the
    /// ID of the last task of the previous page).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn list_tasks(
        &self,
        states: &[TaskState],
        cursor: Option<&TaskId>,
        limit: u32,
    ) -> Result<TaskPage, StoreError> {
        let mut sql = "SELECT id, state, title, created_at, updated_at FROM tasks \
                       WHERE (?1 = '' OR id < ?1)"
            .to_owned();
        let mut args = vec![cursor.map_or("", TaskId::as_str).to_owned()];
        if !states.is_empty() {
            let marks: Vec<String> = (0..states.len()).map(|i| format!("?{}", i + 2)).collect();
            let _ = write!(sql, " AND state IN ({})", marks.join(", "));
            args.extend(states.iter().map(|s| s.as_str().to_owned()));
        }
        let _ = write!(sql, " ORDER BY id DESC LIMIT {}", u64::from(limit) + 1);
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(args.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut items = rows
            .into_iter()
            .map(|(id, state, title, created, updated)| {
                Ok(TaskSummary {
                    id: parse_stored("task ID", &id)?,
                    state: parse_stored("task state", &state)?,
                    title,
                    created_at: read_time(created)?,
                    updated_at: read_time(updated)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let more = items.len() > usize::try_from(limit).unwrap_or(usize::MAX);
        items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        let next_cursor = if more {
            items.last().map(|t| t.id.to_string())
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// How many tasks are in one of `states`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn count_tasks(&self, states: &[TaskState]) -> Result<u32, StoreError> {
        let marks: Vec<String> = (1..=states.len()).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "SELECT count(*) FROM tasks WHERE state IN ({})",
            marks.join(", ")
        );
        let n: i64 = self.conn.query_row(
            &sql,
            rusqlite::params_from_iter(states.iter().map(|s| s.as_str())),
            |r| r.get(0),
        )?;
        u32::try_from(n).map_err(|_| StoreError::corrupt("count", Flaw::Value))
    }

    /// Moves a task to `to`, recording `reason`, and appends the `state`
    /// event. A final or `interrupted` state also withdraws the task's
    /// pending decisions and forgets its units.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], or
    /// [`StoreError::IllegalTransition`] without changing anything.
    pub fn transition(
        &mut self,
        id: &TaskId,
        to: TaskState,
        reason: Option<Code>,
        now: Timestamp,
    ) -> Result<Transition, StoreError> {
        let tx = self.conn.transaction()?;
        let t = transition_in(&tx, id, to, reason, now)?;
        tx.commit()?;
        Ok(t)
    }

    /// The end of an active period of a task (ADR-0004, "Lifecycle"), in one
    /// transaction: adds `wall_seconds` to the wall time it used, stores the
    /// result document when `to` is `done`, and moves it to `to` as
    /// [`Store::transition`] does.
    ///
    /// # Errors
    ///
    /// As [`Store::transition`]; then nothing changes.
    pub fn end_run(
        &mut self,
        id: &TaskId,
        to: TaskState,
        reason: Option<Code>,
        result: Option<&str>,
        wall_seconds: u32,
        now: Timestamp,
    ) -> Result<Transition, StoreError> {
        let tx = self.conn.transaction()?;
        let mut usage = load(&tx, id)?.task.usage;
        usage.wall_seconds = usage.wall_seconds.saturating_add(wall_seconds);
        let usage_json =
            serde_json::to_string(&usage).map_err(|e| StoreError::corrupt("usage", &e))?;
        let result = result.filter(|_| to == TaskState::Done);
        tx.execute(
            "UPDATE tasks SET usage_json = ?2, result_json = COALESCE(?3, result_json) \
             WHERE id = ?1",
            params![id.as_str(), usage_json, result],
        )?;
        let t = transition_in(&tx, id, to, reason, now)?;
        tx.commit()?;
        Ok(t)
    }

    /// Crash recovery, run before taskd serves anything (ADR-0004).
    ///
    /// No task unit has a live channel to a taskd that just started, so
    /// every task whose units may have been alive becomes `interrupted`
    /// (reason `taskd_stopped`): `planning` and `running` always, and a
    /// waiting state (`awaiting_approval`, `waiting_decision`) when the task
    /// still had units, that is during the grace period. A waiting task whose
    /// units were already stopped keeps its state and its pending decision.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read or written; then
    /// nothing changes.
    pub fn recover(&mut self, now: Timestamp) -> Result<Vec<Transition>, StoreError> {
        let tx = self.conn.transaction()?;
        let candidates = {
            let mut stmt = tx.prepare(
                "SELECT id, state, unit_slice IS NOT NULL OR unit_agent IS NOT NULL \
                 OR unit_tools IS NOT NULL FROM tasks \
                 WHERE state IN ('planning', 'running', 'awaiting_approval', 'waiting_decision') \
                 ORDER BY id",
            )?;
            stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut done = Vec::new();
        for (id, state, has_units) in candidates {
            let id: TaskId = parse_stored("task ID", &id)?;
            let state: TaskState = parse_stored("task state", &state)?;
            let alive = matches!(state, TaskState::Planning | TaskState::Running) || has_units;
            if alive {
                done.push(transition_in(
                    &tx,
                    &id,
                    TaskState::Interrupted,
                    Some(Code::TaskdStopped),
                    now,
                )?);
            }
        }
        tx.commit()?;
        Ok(done)
    }

    /// Joins `label` into the task's context label (ADR-0012). Labels are
    /// sticky: this is the only way a stored label changes, and a join never
    /// raises integrity or lowers confidentiality. Returns the new label.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`].
    pub fn join_label(
        &mut self,
        id: &TaskId,
        label: Label,
        now: Timestamp,
    ) -> Result<Label, StoreError> {
        let tx = self.conn.transaction()?;
        let joined = load(&tx, id)?.task.labels.join(label);
        tx.execute(
            "UPDATE tasks SET integrity = ?2, confidentiality = ?3, updated_at = ?4 WHERE id = ?1",
            params![
                id.as_str(),
                joined.integrity.as_str(),
                joined.confidentiality.as_str(),
                sql_time(now)?
            ],
        )?;
        tx.commit()?;
        Ok(joined)
    }

    /// Records the task's units (ADR-0004), or their end with
    /// `TaskUnits::default()`. Only a task that is not final has units.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], or [`StoreError::Invalid`] for a
    /// final task.
    pub fn set_units(
        &mut self,
        id: &TaskId,
        units: &TaskUnits,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        if load(&tx, id)?.task.state.is_final() && *units != TaskUnits::default() {
            return Err(StoreError::Invalid(format!(
                "task {id} is final and has no units"
            )));
        }
        tx.execute(
            "UPDATE tasks SET unit_slice = ?2, unit_agent = ?3, unit_tools = ?4, updated_at = ?5 \
             WHERE id = ?1",
            params![
                id.as_str(),
                units.slice,
                units.agent,
                units.tools,
                sql_time(now)?
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes a final task with its trace and decisions, then scrubs the
    /// write-ahead log (ADR-0016).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], or [`StoreError::NotFinal`] for
    /// a task that is not final; both change nothing.
    pub fn delete(&mut self, id: &TaskId) -> Result<Deleted, StoreError> {
        let tx = self.conn.transaction()?;
        let state = load(&tx, id)?.task.state;
        if !state.is_final() {
            return Err(StoreError::NotFinal(state));
        }
        let decisions = super::decisions::ids_of_task(&tx, id)?;
        // Trace and decisions go with the task (ON DELETE CASCADE).
        tx.execute("DELETE FROM tasks WHERE id = ?1", [id.as_str()])?;
        tx.commit()?;
        let scrubbed = self.checkpoint();
        self.scrub_pending = scrubbed.is_err();
        Ok(Deleted {
            decisions,
            scrubbed,
        })
    }
}
