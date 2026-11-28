//! Tasks: their state machine, class and stored record.
//!
//! # State machine
//!
//! [`TaskState`] is the authoritative lifecycle of a task (the
//! `org.atenia.Task1.State` property, `docs/architecture/dbus/Tasks1.md`).
//! [`TaskState::can_transition_to`] answers for every pair of states, and
//! [`TaskState::transition`] refuses an illegal one with
//! [`IllegalTransition`]. The legal transitions are:
//!
//! | From | To |
//! |---|---|
//! | `created` | `planning`, `failed`, `cancelled` |
//! | `planning` | `awaiting_approval`, `failed`, `cancelled`, `timed_out`, `interrupted` |
//! | `awaiting_approval` | `running`, `failed`, `cancelled`, `timed_out`, `interrupted` |
//! | `running` | `awaiting_approval`, `waiting_decision`, `done`, `failed`, `cancelled`, `timed_out`, `budget_exhausted`, `interrupted` |
//! | `waiting_decision` | `running`, `failed`, `cancelled`, `timed_out`, `interrupted` |
//! | `interrupted` | `planning`, `running`, `failed`, `cancelled` |
//! | `done`, `failed`, `cancelled`, `timed_out`, `budget_exhausted` | none (final) |
//!
//! The reasoning behind the table:
//!
//! * Every non-final state can become `failed` and `cancelled`: an error or
//!   the person can end a task at any point. No state transitions to itself.
//! * A task runs only through `awaiting_approval`, because running needs a
//!   grant and a grant is issued only after its `grant` decision is approved
//!   (ADR-0005). An approval by a standing policy is the same transition, so
//!   there is a single path to issuing. A running task that needs more
//!   authority proposes a new grant and returns to `awaiting_approval`
//!   (ADR-0005, "Lifetime").
//! * **Both waiting states keep their units for a grace period.**
//!   `awaiting_approval` and `waiting_decision` each wait for a decision, and
//!   ADR-0004 stops a waiting task's units only after a grace period (default
//!   60 s). When `awaiting_approval` follows `planning` or `running`, the
//!   agent's units are still alive during that period, exactly as for
//!   `waiting_decision`.
//! * `timed_out` happens to states whose units may be alive, because it is
//!   systemd's `Result=timeout` of `RuntimeMaxSec=` (ADR-0004): `planning`,
//!   `running`, and both waiting states during their grace period. The grace
//!   period is wall time of live units, so it counts towards the wall-time
//!   budget; only the time after taskd has stopped the units costs nothing
//!   (ADR-0004). A timeout during the grace period therefore ends the task as
//!   `timed_out`, and its pending decisions are withdrawn.
//! * `budget_exhausted` needs a budget, which exists once the grant does, and
//!   a step, token or money charge, which only a running agent makes; so only
//!   `running` exhausts it.
//! * `interrupted` happens to states whose units may be alive when taskd or
//!   the session stops: `planning`, `running`, and both waiting states during
//!   their grace period (ADR-0004: on startup taskd stops the agent units it
//!   has no channel to and marks those tasks `interrupted`). A waiting task
//!   whose units taskd had already stopped has nothing to interrupt and keeps
//!   its state and its pending decision across a restart. `created` has no
//!   units. When a task becomes `interrupted`, taskd withdraws its pending
//!   decisions: the agent that asked is gone.
//! * `Resume` returns an interrupted task to the state its stored context
//!   allows: `planning` if no grant has been issued yet (the agent proposes
//!   it again), `running` otherwise (a withdrawn decision is raised again
//!   when the agent repeats its call, ADR-0004).
//! * Denying the `grant` decision cancels the task (reason `grant_denied`);
//!   its expiry fails it (reason `decision_expired`).

use serde::{Deserialize, Serialize};

use crate::capability::{Budget, Usage};
use crate::catalog::Code;
use crate::document::Document;
use crate::enums::wire_enum;
use crate::id::{GrantId, TaskId};
use crate::label::Label;
use crate::time::Timestamp;

wire_enum! {
    /// The state of a task. See the [module documentation](self).
    pub enum TaskState ("task state") {
        /// Stored, not yet planned.
        Created = "created",
        /// The agent is turning the request into a plan and a proposed grant.
        Planning = "planning",
        /// A `grant` decision is pending; units stop after a grace period.
        AwaitingApproval = "awaiting_approval",
        /// The task's units are running (ADR-0004).
        Running = "running",
        /// A call needs the person; units stop after a grace period.
        WaitingDecision = "waiting_decision",
        /// Finished successfully. Final.
        Done = "done",
        /// Finished with an error; the state reason says which. Final.
        Failed = "failed",
        /// Stopped by the person. Final.
        Cancelled = "cancelled",
        /// Wall-time budget reached (`RuntimeMaxSec=`). Final.
        TimedOut = "timed_out",
        /// Steps, tokens or money used up. Final.
        BudgetExhausted = "budget_exhausted",
        /// taskd or the session stopped while it ran; can be resumed. Not final.
        Interrupted = "interrupted",
    }
}

/// A transition that the state machine does not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a task cannot go from {from} to {to}")]
pub struct IllegalTransition {
    /// The current state.
    pub from: TaskState,
    /// The state that was asked for.
    pub to: TaskState,
}

impl TaskState {
    /// Whether the state is final: nothing follows it.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Failed | Self::Cancelled | Self::TimedOut | Self::BudgetExhausted
        )
    }

    /// The states this state may become, in declaration order.
    #[must_use]
    pub const fn successors(self) -> &'static [Self] {
        use TaskState::{
            AwaitingApproval, BudgetExhausted, Cancelled, Done, Failed, Interrupted, Planning,
            Running, TimedOut, WaitingDecision,
        };
        match self {
            Self::Created => &[Planning, Failed, Cancelled],
            Self::Planning => &[AwaitingApproval, Failed, Cancelled, TimedOut, Interrupted],
            // Both wait for a decision with their units in a grace period.
            Self::AwaitingApproval | Self::WaitingDecision => {
                &[Running, Failed, Cancelled, TimedOut, Interrupted]
            }
            Self::Running => &[
                AwaitingApproval,
                WaitingDecision,
                Done,
                Failed,
                Cancelled,
                TimedOut,
                BudgetExhausted,
                Interrupted,
            ],
            Self::Interrupted => &[Planning, Running, Failed, Cancelled],
            Self::Done
            | Self::Failed
            | Self::Cancelled
            | Self::TimedOut
            | Self::BudgetExhausted => &[],
        }
    }

    /// Whether `self` may become `to`.
    #[must_use]
    pub fn can_transition_to(self, to: Self) -> bool {
        self.successors().contains(&to)
    }

    /// The state after the transition to `to`.
    ///
    /// # Errors
    ///
    /// Returns [`IllegalTransition`] if the state machine does not allow it.
    pub fn transition(self, to: Self) -> Result<Self, IllegalTransition> {
        if self.can_transition_to(to) {
            Ok(to)
        } else {
            Err(IllegalTransition { from: self, to })
        }
    }
}

impl From<IllegalTransition> for crate::catalog::Error {
    fn from(e: IllegalTransition) -> Self {
        Self::IllegalTransition(e.to_string())
    }
}

wire_enum! {
    /// The class of a task or of one model call; the router's main input
    /// (ADR-0007). Adding a class is a compatible change.
    pub enum TaskClass ("task class") {
        /// Assign one of a fixed set of labels.
        Classify = "classify",
        /// Pull structured data out of text.
        Extract = "extract",
        /// Shorten text.
        Summarise = "summarise",
        /// Write new text.
        Draft = "draft",
        /// Turn a request into steps.
        Plan = "plan",
        /// Act through tools.
        ToolUse = "tool_use",
    }
}

wire_enum! {
    /// The undo status of a task (the `org.atenia.Task1.Undo` property,
    /// ADR-0009). Undo never changes the task's state.
    pub enum UndoState ("undo state") {
        /// Nothing the task did can be undone.
        Unavailable = "unavailable",
        /// Undo can be started.
        Available = "available",
        /// Undo is running.
        InProgress = "in_progress",
        /// Everything was restored.
        Done = "done",
        /// Some paths were restored, some skipped.
        Partial = "partial",
        /// An `undo_conflict` decision is pending.
        Conflict = "conflict",
    }
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStep {
    /// What the step does, in plain text written by the model, so untrusted:
    /// clients render it as plain text.
    pub description: String,
    /// The tools the step expects to use, by tool ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<crate::capability::ToolId>,
}

/// A task's plan: its steps and the grant it proposes (`atenia.plan/1`,
/// the `org.atenia.Task1.Plan` property).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// Short summary, plain text.
    pub summary: String,
    /// The steps, in order.
    pub steps: Vec<PlanStep>,
    /// The grant the plan needs; the `grant` decision shows it.
    pub grant: crate::capability::GrantRequest,
}

impl Document for Plan {
    const SCHEMA: &'static str = "atenia.plan/1";
}

/// The stored record of a task, as `org.atenia.Task1` presents it.
///
/// The record holds identifiers, state and accounting. The plan, the trace
/// and the result are separate documents that taskd stores next to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    /// Task ID.
    pub id: TaskId,
    /// The task this one follows from; its labels were inherited (ADR-0012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<TaskId>,
    /// Short title, plain text; may derive from untrusted content.
    pub title: String,
    /// The person's original request.
    pub request: String,
    /// Task class.
    pub class: TaskClass,
    /// Current state.
    pub state: TaskState,
    /// Catalog code of the last transition, if it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<Code>,
    /// When the task was created.
    pub created_at: Timestamp,
    /// When the record last changed.
    pub updated_at: Timestamp,
    /// When the task reached a final state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// The issued grant, once approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<GrantId>,
    /// Limits, once the grant is proposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<Budget>,
    /// Amounts used so far.
    #[serde(default)]
    pub usage: Usage,
    /// The context label: the join of everything in the task's context.
    pub labels: Label,
    /// Undo status.
    pub undo: UndoState,
}

impl Task {
    /// Moves the task to `to`, recording `reason` and `now`.
    ///
    /// Sets `finished_at` when `to` is final.
    ///
    /// # Errors
    ///
    /// Returns [`IllegalTransition`] and changes nothing if the state machine
    /// does not allow the transition.
    pub fn transition(
        &mut self,
        to: TaskState,
        reason: Option<Code>,
        now: Timestamp,
    ) -> Result<(), IllegalTransition> {
        self.state = self.state.transition(to)?;
        self.state_reason = reason;
        self.updated_at = now;
        if to.is_final() {
            self.finished_at = Some(now);
        }
        Ok(())
    }
}
