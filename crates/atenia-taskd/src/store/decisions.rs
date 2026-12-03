//! Decisions: storing, reading and listing them, and withdrawing a task's
//! pending ones when the task ends or is interrupted.
//!
//! The decision flow (`crate::decisions`) raises, answers and expires them
//! through [`Store::raise_decision`], [`Store::answer_decision`] and
//! [`Store::expire_decision`]. Each is one transaction that also moves the
//! task, so a task is never waiting without its pending decision, nor
//! running on with one (ADR-0015 section 6, Decisions1).

use std::fmt::Write as _;

use atenia_proto::Code;
use atenia_proto::capability::{Budget, Sha256Digest};
use atenia_proto::dbus::Page;
use atenia_proto::dbus::decisions::DecisionSummary;
use atenia_proto::decision::{Binding, DENY, Decision, DecisionKind, DecisionState};
use atenia_proto::id::{DecisionId, GrantId, TaskId};
use atenia_proto::task::TaskState;
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{DecisionEvent, TraceKind, TracePayload};
use rusqlite::{Connection, OptionalExtension, params};

use super::tasks::{load, transition_in};
use super::trace::append_lifecycle;
use super::{Flaw, Store, StoreError, Transition, parse_stored, read_count};

/// What [`Store::raise_decision`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Raised {
    /// The decision is stored and pending, and the task waits for it.
    Stored {
        /// The decision's `decision` event.
        event: (u64, TraceKind),
        /// The task's move to `awaiting_approval` or `waiting_decision`.
        transition: Transition,
    },
    /// No decision was raised, and the call is refused with this code
    /// (ADR-0015 section 6): `decision_pending` while the task has a pending
    /// decision, `denied_by_person` for an action whose digest the person
    /// denied earlier in the task.
    Refused(Code),
    /// The task has raised its limit of decisions: no decision was raised,
    /// and the task failed with `decision_limit` (ADR-0015 section 6).
    LimitReached(Transition),
}

/// The person's answer, as [`Store::answer_decision`] records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The option chosen; `deny` denies, any other option approves.
    pub chosen: String,
    /// The systemd unit of the process that answered.
    pub caller_unit: String,
    /// The person's note.
    pub note: Option<String>,
    /// The task's next state.
    pub task_to: TaskState,
    /// Its reason.
    pub reason: Option<Code>,
    /// For an approved `grant` decision: the grant capd issued, and its
    /// budget, which the task records.
    pub grant: Option<(GrantId, Budget)>,
}

/// What [`Store::answer_decision`] and [`Store::expire_decision`] changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The decision in its final state.
    pub decision: Decision,
    /// Its `decision` event.
    pub event: (u64, TraceKind),
    /// The task's move, if it moved.
    pub transition: Option<Transition>,
}

/// The state a task waits in for a decision of `kind`, and whether a task
/// in `from` may raise one.
const fn waits_in(kind: DecisionKind, from: TaskState) -> Option<TaskState> {
    match (kind, from) {
        // A plan is ready, or a running task needs more authority (ADR-0005,
        // "Lifetime").
        (DecisionKind::Grant, TaskState::Planning | TaskState::Running) => {
            Some(TaskState::AwaitingApproval)
        }
        (DecisionKind::Action | DecisionKind::Escalation, TaskState::Running) => {
            Some(TaskState::WaitingDecision)
        }
        _ => None,
    }
}

/// Counts a task's decisions in `state` (all states when `None`).
fn count_of_task(
    conn: &Connection,
    task: &TaskId,
    state: Option<DecisionState>,
) -> Result<u64, StoreError> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM decisions WHERE task_id = ?1 AND (?2 IS NULL OR state = ?2)",
        params![task.as_str(), state.map(DecisionState::as_str)],
        |r| r.get(0),
    )?;
    read_count(n, "count")
}

/// Whether the person denied an `action` decision of `task` bound to
/// `digest`.
fn denied_digest(
    conn: &Connection,
    task: &TaskId,
    digest: &Sha256Digest,
) -> Result<bool, StoreError> {
    let mut stmt =
        conn.prepare("SELECT document FROM decisions WHERE task_id = ?1 AND state = 'denied'")?;
    let documents = stmt
        .query_map([task.as_str()], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for document in documents {
        if let Binding::Action { args_digest, .. } = parse(&document)?.binding
            && &args_digest == digest
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Inserts a pending decision and appends its `decision` event, inside a
/// transaction.
fn insert_in(
    conn: &Connection,
    decision: &Decision,
    now: Timestamp,
) -> Result<(u64, TraceKind), StoreError> {
    let document =
        serde_json::to_string(decision).map_err(|e| StoreError::corrupt("decision", &e))?;
    let inserted = conn.execute(
        "INSERT INTO decisions (id, task_id, state, document) VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT (id) DO NOTHING",
        params![
            decision.id.as_str(),
            decision.task_id.as_str(),
            decision.state.as_str(),
            document
        ],
    )?;
    if inserted == 0 {
        return Err(StoreError::Invalid(format!(
            "decision {} exists",
            decision.id
        )));
    }
    let event = TracePayload::Decision(DecisionEvent {
        decision_id: decision.id.clone(),
        kind: decision.kind(),
        state: DecisionState::Pending,
        chosen: None,
        caller_unit: None,
        note: None,
    });
    append_lifecycle(conn, &decision.task_id, &event, now)
}

/// Reads one decision inside a transaction.
fn load_decision(conn: &Connection, id: &DecisionId) -> Result<Decision, StoreError> {
    let document: String = conn
        .query_row(
            "SELECT document FROM decisions WHERE id = ?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| StoreError::DecisionNotFound(id.clone()))?;
    parse(&document)
}

/// One page of `Decisions1.List`.
pub type DecisionPage = Page<DecisionSummary>;

/// Reads a stored decision document.
fn parse(document: &str) -> Result<Decision, StoreError> {
    let d: Decision =
        serde_json::from_str(document).map_err(|e| StoreError::corrupt("decision", &e))?;
    d.validate()
        .map_err(|_| StoreError::corrupt("decision", Flaw::Value))?;
    Ok(d)
}

/// Writes a decision document back with its state column.
fn save(conn: &Connection, d: &Decision) -> Result<(), StoreError> {
    let document = serde_json::to_string(d).map_err(|e| StoreError::corrupt("decision", &e))?;
    conn.execute(
        "UPDATE decisions SET state = ?2, document = ?3 WHERE id = ?1",
        params![d.id.as_str(), d.state.as_str(), document],
    )?;
    Ok(())
}

/// The IDs of a task's decisions.
pub(super) fn ids_of_task(conn: &Connection, task: &TaskId) -> Result<Vec<DecisionId>, StoreError> {
    let mut stmt = conn.prepare("SELECT id FROM decisions WHERE task_id = ?1 ORDER BY id")?;
    let ids = stmt
        .query_map([task.as_str()], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    ids.iter().map(|s| parse_stored("decision ID", s)).collect()
}

/// Marks a task's pending decisions `withdrawn`, inside a transaction.
pub(super) fn withdraw_pending_in(
    conn: &Connection,
    task: &TaskId,
    now: Timestamp,
) -> Result<Vec<(DecisionId, DecisionKind)>, StoreError> {
    let documents = {
        let mut stmt = conn.prepare(
            "SELECT document FROM decisions WHERE task_id = ?1 AND state = 'pending' ORDER BY id",
        )?;
        stmt.query_map([task.as_str()], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut withdrawn = Vec::new();
    for document in documents {
        let mut d = parse(&document)?;
        d.state = DecisionState::Withdrawn;
        d.decided_at = Some(now);
        save(conn, &d)?;
        withdrawn.push((d.id.clone(), d.kind()));
    }
    Ok(withdrawn)
}

impl Store {
    /// Stores a new `pending` decision of a task that is not final, and
    /// appends its `decision` event. Returns the event.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], [`StoreError::NotFinal`]'s
    /// counterpart [`StoreError::Invalid`] for a final task, a decision that
    /// is not pending or does not validate (`Decision::validate`), or one
    /// whose ID exists.
    pub fn insert_decision(
        &mut self,
        decision: &Decision,
        now: Timestamp,
    ) -> Result<(u64, TraceKind), StoreError> {
        decision
            .validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        if decision.state != DecisionState::Pending {
            return Err(StoreError::Invalid("a new decision is pending".to_owned()));
        }
        let tx = self.conn.transaction()?;
        let task = load(&tx, &decision.task_id)?.task;
        if task.state.is_final() {
            return Err(StoreError::Invalid(format!(
                "task {} is final and raises no decisions",
                task.id
            )));
        }
        let appended = insert_in(&tx, decision, now)?;
        tx.commit()?;
        Ok(appended)
    }

    /// Raises a new `pending` decision under the limits of ADR-0015 section
    /// 6, in one transaction:
    ///
    /// 1. a task with a pending decision raises no other one
    ///    ([`Raised::Refused`] with `decision_pending`);
    /// 2. an `action` bound to a digest the person denied earlier in the task
    ///    is refused without a decision (`denied_by_person`);
    /// 3. the task must be in a state that waits for this kind: `planning`
    ///    or `running` for `grant` (it becomes `awaiting_approval`),
    ///    `running` for `action` and `escalation` (it becomes
    ///    `waiting_decision`);
    /// 4. a task that has raised `limit` decisions fails with
    ///    `decision_limit` instead ([`Raised::LimitReached`]);
    /// 5. otherwise the decision is stored with its `decision` event and the
    ///    task moves to its waiting state.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TaskNotFound`], [`StoreError::Invalid`] for a
    /// decision that is not pending, does not validate, exists, is an
    /// `undo_conflict` (raised by undo, not by this flow) or belongs to a
    /// final task, and [`StoreError::IllegalTransition`] for a task in a
    /// state that raises no decision of this kind. Nothing changes then.
    pub fn raise_decision(
        &mut self,
        decision: &Decision,
        limit: u32,
        now: Timestamp,
    ) -> Result<Raised, StoreError> {
        decision
            .validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        if decision.state != DecisionState::Pending {
            return Err(StoreError::Invalid("a new decision is pending".to_owned()));
        }
        let kind = decision.kind();
        if kind == DecisionKind::UndoConflict {
            return Err(StoreError::Invalid(
                "undo_conflict decisions are raised by undo".to_owned(),
            ));
        }
        let tx = self.conn.transaction()?;
        let task = load(&tx, &decision.task_id)?.task;
        if task.state.is_final() {
            return Err(StoreError::Invalid(format!(
                "task {} is final and raises no decisions",
                task.id
            )));
        }
        if count_of_task(&tx, &task.id, Some(DecisionState::Pending))? > 0 {
            return Ok(Raised::Refused(Code::DecisionPending));
        }
        if let Binding::Action { args_digest, .. } = &decision.binding
            && denied_digest(&tx, &task.id, args_digest)?
        {
            return Ok(Raised::Refused(Code::DeniedByPerson));
        }
        let to = waits_in(kind, task.state).ok_or(atenia_proto::task::IllegalTransition {
            from: task.state,
            to: if kind == DecisionKind::Grant {
                TaskState::AwaitingApproval
            } else {
                TaskState::WaitingDecision
            },
        })?;
        if count_of_task(&tx, &task.id, None)? >= u64::from(limit) {
            let t = transition_in(
                &tx,
                &task.id,
                TaskState::Failed,
                Some(Code::DecisionLimit),
                now,
            )?;
            tx.commit()?;
            return Ok(Raised::LimitReached(t));
        }
        let event = insert_in(&tx, decision, now)?;
        let transition = transition_in(&tx, &task.id, to, None, now)?;
        tx.commit()?;
        Ok(Raised::Stored { event, transition })
    }

    /// Records the person's answer to a pending decision and moves its task,
    /// in one transaction: the decision becomes `denied` for `deny` and
    /// `approved` for any other option, its `decision` event names the
    /// option, the answering unit and the note, an approved grant is
    /// recorded on the task, and the task moves to `answer.task_to`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DecisionNotFound`],
    /// [`StoreError::DecisionNotPending`], [`StoreError::Invalid`] for an
    /// option the decision does not have, and
    /// [`StoreError::IllegalTransition`] for a task that cannot move there.
    /// Nothing changes then.
    pub fn answer_decision(
        &mut self,
        id: &DecisionId,
        answer: &Answer,
        now: Timestamp,
    ) -> Result<Settled, StoreError> {
        let tx = self.conn.transaction()?;
        let mut d = load_decision(&tx, id)?;
        if d.state != DecisionState::Pending {
            return Err(StoreError::DecisionNotPending(d.state));
        }
        d.state = if answer.chosen == DENY {
            DecisionState::Denied
        } else {
            DecisionState::Approved
        };
        d.decided_at = Some(now);
        d.chosen = Some(answer.chosen.clone());
        d.validate()
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        save(&tx, &d)?;
        let event = append_lifecycle(
            &tx,
            &d.task_id,
            &TracePayload::Decision(DecisionEvent {
                decision_id: d.id.clone(),
                kind: d.kind(),
                state: d.state,
                chosen: d.chosen.clone(),
                caller_unit: Some(answer.caller_unit.clone()),
                note: answer.note.clone(),
            }),
            now,
        )?;
        if let Some((grant, budget)) = &answer.grant {
            let budget =
                serde_json::to_string(budget).map_err(|e| StoreError::corrupt("budget", &e))?;
            tx.execute(
                "UPDATE tasks SET grant_id = ?2, budget_json = ?3 WHERE id = ?1",
                params![d.task_id.as_str(), grant.as_str(), budget],
            )?;
        }
        let transition = transition_in(&tx, &d.task_id, answer.task_to, answer.reason, now)?;
        tx.commit()?;
        Ok(Settled {
            decision: d,
            event,
            transition: Some(transition),
        })
    }

    /// Expires a pending decision whose `expires_at` has passed: it becomes
    /// `expired`, and its task, unless final, `failed` with
    /// `decision_expired` (Decisions1, `atenia_proto::task`). Returns `None`
    /// for a decision that is not pending or not yet due, and changes
    /// nothing then.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DecisionNotFound`], or a failure of the store.
    pub fn expire_decision(
        &mut self,
        id: &DecisionId,
        now: Timestamp,
    ) -> Result<Option<Settled>, StoreError> {
        let tx = self.conn.transaction()?;
        let mut d = load_decision(&tx, id)?;
        if d.state != DecisionState::Pending || now < d.expires_at {
            return Ok(None);
        }
        d.state = DecisionState::Expired;
        d.decided_at = Some(now);
        save(&tx, &d)?;
        let event = append_lifecycle(
            &tx,
            &d.task_id,
            &TracePayload::Decision(DecisionEvent {
                decision_id: d.id.clone(),
                kind: d.kind(),
                state: d.state,
                chosen: None,
                caller_unit: None,
                note: None,
            }),
            now,
        )?;
        let state = load(&tx, &d.task_id)?.task.state;
        let transition = if state.is_final() {
            None
        } else {
            Some(transition_in(
                &tx,
                &d.task_id,
                TaskState::Failed,
                Some(Code::DecisionExpired),
                now,
            )?)
        };
        tx.commit()?;
        Ok(Some(Settled {
            decision: d,
            event,
            transition,
        }))
    }

    /// Every pending decision with its expiry, oldest first, for the expiry
    /// timers taskd starts.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn pending_expiries(&self) -> Result<Vec<(DecisionId, Timestamp)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT document FROM decisions WHERE state = 'pending' ORDER BY id")?;
        let documents = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        documents
            .iter()
            .map(|doc| parse(doc).map(|d| (d.id, d.expires_at)))
            .collect()
    }

    /// How many decisions a task has raised, in every state.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn decisions_raised(&self, task: &TaskId) -> Result<u64, StoreError> {
        count_of_task(&self.conn, task, None)
    }

    /// The stored decision.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DecisionNotFound`] if there is none.
    pub fn decision(&self, id: &DecisionId) -> Result<Decision, StoreError> {
        load_decision(&self.conn, id)
    }

    /// Every decision ID, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn decision_ids(&self) -> Result<Vec<DecisionId>, StoreError> {
        let mut stmt = self.conn.prepare("SELECT id FROM decisions ORDER BY id")?;
        let ids = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.iter().map(|s| parse_stored("decision ID", s)).collect()
    }

    /// The pending decisions of a task, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn pending_decisions(&self, task: &TaskId) -> Result<Vec<DecisionId>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id FROM decisions WHERE task_id = ?1 AND state = 'pending' ORDER BY id",
        )?;
        let ids = stmt
            .query_map([task.as_str()], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.iter().map(|s| parse_stored("decision ID", s)).collect()
    }

    /// How many decisions are pending.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn count_pending_decisions(&self) -> Result<u32, StoreError> {
        let n: i64 = self.conn.query_row(
            "SELECT count(*) FROM decisions WHERE state = 'pending'",
            [],
            |r| r.get(0),
        )?;
        u32::try_from(n).map_err(|_| StoreError::corrupt("count", Flaw::Value))
    }

    /// Decisions in `states` (all when empty), newest first, after `cursor`
    /// (the ID of the last decision of the previous page).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the table cannot be read.
    pub fn list_decisions(
        &self,
        states: &[DecisionState],
        cursor: Option<&DecisionId>,
        limit: u32,
    ) -> Result<DecisionPage, StoreError> {
        let mut sql = "SELECT document FROM decisions WHERE (?1 = '' OR id < ?1)".to_owned();
        let mut args = vec![cursor.map_or("", DecisionId::as_str).to_owned()];
        if !states.is_empty() {
            let marks: Vec<String> = (0..states.len()).map(|i| format!("?{}", i + 2)).collect();
            let _ = write!(sql, " AND state IN ({})", marks.join(", "));
            args.extend(states.iter().map(|s| s.as_str().to_owned()));
        }
        let _ = write!(sql, " ORDER BY id DESC LIMIT {}", u64::from(limit) + 1);
        let mut stmt = self.conn.prepare(&sql)?;
        let documents = stmt
            .query_map(rusqlite::params_from_iter(args.iter()), |r| {
                r.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let more = documents.len() > limit;
        let items = documents
            .iter()
            .take(limit)
            .map(|doc| {
                let d = parse(doc)?;
                Ok(DecisionSummary {
                    kind: d.kind(),
                    id: d.id,
                    task_id: d.task_id,
                    state: d.state,
                    irreversible: d.irreversible,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let next_cursor = if more {
            items.last().map(|d| d.id.to_string())
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }
}
