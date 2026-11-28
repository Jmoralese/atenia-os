//! Decisions: storing, reading and listing them, and withdrawing a task's
//! pending ones when the task ends or is interrupted.
//!
//! Raising and answering decisions is the decision flow (T024), which calls
//! [`Store::insert_decision`]; this module keeps them.

use std::fmt::Write as _;

use atenia_proto::dbus::Page;
use atenia_proto::dbus::decisions::DecisionSummary;
use atenia_proto::decision::{Decision, DecisionKind, DecisionState};
use atenia_proto::id::{DecisionId, TaskId};
use atenia_proto::time::Timestamp;
use atenia_proto::trace::{DecisionEvent, TraceKind, TracePayload};
use rusqlite::{Connection, OptionalExtension, params};

use super::tasks::load;
use super::trace::append_lifecycle;
use super::{Flaw, Store, StoreError, parse_stored};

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
        let document =
            serde_json::to_string(decision).map_err(|e| StoreError::corrupt("decision", &e))?;
        let inserted = tx.execute(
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
        let appended = append_lifecycle(&tx, &decision.task_id, &event, now)?;
        tx.commit()?;
        Ok(appended)
    }

    /// The stored decision.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DecisionNotFound`] if there is none.
    pub fn decision(&self, id: &DecisionId) -> Result<Decision, StoreError> {
        let document: String = self
            .conn
            .query_row(
                "SELECT document FROM decisions WHERE id = ?1",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::DecisionNotFound(id.clone()))?;
        parse(&document)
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
