//! The decision flow (T024): raising decisions, answering them, expiring
//! them, and pausing and resuming the task that waits for one
//! (`docs/architecture/dbus/Decisions1.md`, ADR-0005, ADR-0015 section 6).
//!
//! # Raising
//!
//! Decisions are raised through [`Taskd::raise_action`],
//! [`Taskd::raise_grant`] and [`Taskd::raise_escalation`]. The parts of
//! taskd that will call them, `TaskRuntime1.ToolCall` and the model call
//! of a running task, are not served yet (T043); today only tests call
//! them. Each builds the decision from a fixed
//! template ([`templates`]), with the exact bytes it binds as `Arguments`,
//! and stores it in one transaction with the task's move to its waiting
//! state (`waiting_decision`, or `awaiting_approval` for a grant). The limits
//! of ADR-0015 section 6 apply there (threat model C44):
//!
//! * one pending decision per task: another is [`Asked::Refused`] with
//!   `decision_pending`;
//! * an `action` whose `args_digest` the person denied earlier in the task
//!   is refused with `denied_by_person`, without a new decision;
//! * a task that has raised `decision_limit` decisions (default 20) fails
//!   with `decision_limit` when it asks for one more.
//!
//! A new decision is exported on the bus before anything else learns of it,
//! then the person is told through a desktop notification whose text is
//! fixed ([`notify`]). Every decision expires: after 24 hours, never later
//! than its grant.
//!
//! # Answering
//!
//! `Decision1.Decide` ([`Taskd::decide`]) is accepted only from the session
//! user, from a process outside every task slice ([`caller`]); its unit is
//! recorded in the trace. The client must quote the bound digest, so
//! approving decision A can never authorize anything else (threat model
//! C29):
//!
//! * `action`: capd's `RecordApproval` with the `grant_id` and `check_id`
//!   bound in the decision ([`broker`]); capd then allows that one call,
//!   with that digest, once;
//! * `grant`: the roots are resolved again without following links and must
//!   have the identity the decision showed ([`roots`], C28), then capd's
//!   `Issue` gets the exact bytes the person saw;
//! * `escalation`: the approval is kept for the next model call of the task
//!   to the named provider and model, and used once
//!   ([`Taskd::take_escalation`]).
//!
//! If capd refuses, nothing changes: the decision stays pending. Otherwise
//! the decision, its trace event and the task's next state are one
//! transaction. An answered `action` or `escalation` resumes the task
//! (`running`); a denied `grant` cancels it (`grant_denied`); an expired
//! decision fails it (`decision_expired`).
//!
//! # Waiting
//!
//! [`Taskd::wait_decision`] blocks until a decision is final or a timeout
//! passes, and refuses a decision of another task as `NotFound`. It is
//! what `TaskRuntime1.WaitDecision` (internal interfaces) is to call once
//! taskd serves that method (T043); until then that method answers
//! `UnknownMethod`.

pub mod broker;
pub mod caller;
pub mod notify;
pub mod roots;
pub mod templates;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use atenia_proto::capability::{
    ActionName, Budget, CheckEscalationReason, Expiry, GrantRequest, NeedsDecisionReason,
    Sha256Digest, ToolId,
};
use atenia_proto::dbus::Caller;
use atenia_proto::dbus::decisions::DecideOptions;
use atenia_proto::decision::{Binding, DENY, Decision, DecisionState, Highlight};
use atenia_proto::document::{Document, MAX_DOCUMENT_BYTES};
use atenia_proto::id::{CallId, CheckId, DecisionId, GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::routing::ProviderId;
use atenia_proto::task::TaskState;
use atenia_proto::time::Timestamp;
use atenia_proto::{Code, Error};
use tokio::sync::watch;
use zbus::Connection;

use self::broker::{Broker, SystemBroker};
use self::caller::{BusCallers, IdentifyCaller};
use self::notify::{BusNotify, Notify};
use self::roots::RootError;
use crate::service::Taskd;
use crate::store::{Answer, Raised, Settled};

/// A boxed future, for the traits the flow's dependencies implement.
pub type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How long a decision waits for the person at most (Decisions1).
pub const DEFAULT_EXPIRY: Duration = Duration::from_hours(24);

/// Most bytes of the `note` of `Decide`. The note goes into the trace as a
/// lifecycle event, which the trace limit does not stop.
pub const MAX_NOTE_BYTES: usize = 1024;

/// Most bytes of a highlight's `origin`.
pub const MAX_ORIGIN_BYTES: usize = 1024;

/// How often an expiry timer looks at the clock again, so that a change of
/// the wall clock moves the expiry with it.
const EXPIRY_RECHECK: Duration = Duration::from_secs(60);

/// What the flow uses outside taskd. A `None` takes the production one: capd
/// on the system bus, the notification server and the credentials of the
/// session bus.
#[derive(Debug, Clone, Default)]
pub struct Dependencies {
    /// capd.
    pub broker: Option<Arc<dyn Broker>>,
    /// The desktop notification.
    pub notifier: Option<Arc<dyn Notify>>,
    /// Who calls `Decide`.
    pub callers: Option<Arc<dyn IdentifyCaller>>,
}

/// An approved `escalation` not yet used.
#[derive(Debug, Clone)]
struct Escalation {
    provider: ProviderId,
    model: String,
    decision: DecisionId,
}

/// The state of the flow inside [`Taskd`].
#[derive(Debug)]
pub struct Flow {
    broker: Arc<dyn Broker>,
    notifier: Arc<dyn Notify>,
    callers: Arc<dyn IdentifyCaller>,
    /// The final state of a decision, for its waiters.
    waiters: Mutex<HashMap<DecisionId, watch::Sender<Option<DecisionState>>>>,
    /// Approved escalations, per task. Kept in memory only: after a restart
    /// the task is interrupted and asks again (fail closed).
    escalations: Mutex<HashMap<TaskId, Escalation>>,
    /// One `Decide` at a time, so two answers to one decision cannot both
    /// reach capd.
    deciding: tokio::sync::Mutex<()>,
}

impl Flow {
    /// The flow with `deps`, the production ones taken from `conn`, the
    /// session bus.
    #[must_use]
    pub fn new(deps: Dependencies, conn: &Connection) -> Self {
        Self {
            broker: deps.broker.unwrap_or_else(|| Arc::new(SystemBroker::new())),
            notifier: deps
                .notifier
                .unwrap_or_else(|| Arc::new(BusNotify::new(conn.clone()))),
            callers: deps
                .callers
                .unwrap_or_else(|| Arc::new(BusCallers::new(conn.clone()))),
            waiters: Mutex::new(HashMap::new()),
            escalations: Mutex::new(HashMap::new()),
            deciding: tokio::sync::Mutex::new(()),
        }
    }

    /// Tells the waiters of `id` that it reached `state`.
    pub(crate) fn wake(&self, id: &DecisionId, state: DecisionState) {
        if let Some(tx) = self
            .waiters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
        {
            let _ = tx.send(Some(state));
        }
    }

    /// Forgets the unused escalation of a task that stopped.
    pub(crate) fn task_stopped(&self, task: &TaskId) {
        self.escalations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(task);
    }
}

/// A call that capd answered `needs_decision`, as the task runtime reports
/// it (internal interfaces, `ToolCall` step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRequest {
    /// The task.
    pub task: TaskId,
    /// Its grant.
    pub grant: GrantId,
    /// When the grant expires; the decision expires no later.
    pub grant_expires_at: Timestamp,
    /// The tool.
    pub tool: ToolId,
    /// The action.
    pub action: ActionName,
    /// The check that answered `needs_decision`.
    pub check_id: CheckId,
    /// The digest capd computed.
    pub args_digest: Sha256Digest,
    /// The canonical arguments capd returned.
    pub canonical_arguments: String,
    /// capd's reasons.
    pub reasons: Vec<NeedsDecisionReason>,
    /// Set when taskd turned an `allow` into this decision with `Escalate`.
    pub escalated: Option<CheckEscalationReason>,
    /// The label of the arguments (ADR-0012).
    pub labels: Label,
    /// Argument values that came from untrusted content.
    pub highlights: Vec<Highlight>,
}

/// A model call that would send private content to a remote provider
/// (Router1, `routing` event `needs_decision`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscalationRequest {
    /// The task.
    pub task: TaskId,
    /// The provider routerd would use.
    pub provider: ProviderId,
    /// The model.
    pub model: String,
    /// The call that needed the decision.
    pub call_id: CallId,
    /// When the task's grant expires, if it has one.
    pub grant_expires_at: Option<Timestamp>,
}

/// What asking the person gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A decision is pending; the task waits for it.
    Raised(DecisionId),
    /// No decision: the call is refused with this code (`decision_pending`
    /// or `denied_by_person`).
    Refused(Code),
    /// No decision: the task reached its limit and failed with this code.
    TaskEnded(Code),
    /// No decision: a grant root cannot be granted as proposed.
    RootRefused(RootError),
}

/// How waiting for a decision ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The person approved it.
    Approved,
    /// The person denied it.
    Denied,
    /// It expired.
    Expired,
    /// The task ended or was interrupted first.
    Withdrawn,
    /// The timeout passed; it is still pending.
    Pending,
}

impl From<DecisionState> for Outcome {
    fn from(s: DecisionState) -> Self {
        match s {
            DecisionState::Approved => Self::Approved,
            DecisionState::Denied => Self::Denied,
            DecisionState::Expired => Self::Expired,
            DecisionState::Withdrawn => Self::Withdrawn,
            DecisionState::Pending => Self::Pending,
        }
    }
}

/// The current time, or a failure if the clock is unusable.
fn now() -> Result<Timestamp, Error> {
    Timestamp::now().ok_or_else(|| {
        zbus::fdo::Error::Failed("the system clock is before 1970".to_owned()).into()
    })
}

/// The expiry of a decision raised at `now`: [`DEFAULT_EXPIRY`] later, and
/// no later than `limit`.
fn expiry(now: Timestamp, limit: Option<Timestamp>) -> Result<Timestamp, Error> {
    let default = now
        .checked_add(DEFAULT_EXPIRY)
        .ok_or_else(|| Error::from(zbus::fdo::Error::Failed("clock overflow".to_owned())))?;
    let at = limit.map_or(default, |l| l.min(default));
    if at <= now {
        return Err(Error::Expired(
            "the grant expires before a decision could be answered".to_owned(),
        ));
    }
    Ok(at)
}

/// Checks the highlights against the arguments they point into.
fn check_highlights(arguments: &str, highlights: &[Highlight]) -> Result<(), Error> {
    let invalid = |m: &str| Error::InvalidArgument(m.to_owned());
    let value: serde_json::Value =
        serde_json::from_str(arguments).map_err(|_| invalid("the arguments are not JSON"))?;
    if !value.is_object() {
        return Err(invalid("the arguments are not a JSON object"));
    }
    for h in highlights {
        if value.pointer(&h.json_pointer).is_none() {
            return Err(invalid("a highlight points to no argument"));
        }
        if h.origin.is_empty() || h.origin.len() > MAX_ORIGIN_BYTES {
            return Err(invalid("a highlight's origin is empty or too long"));
        }
    }
    Ok(())
}

impl Taskd {
    /// Raises an `action` decision for a call capd answered
    /// `needs_decision` (or that taskd escalated with `Escalate`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for a request without reasons,
    /// arguments that are not a JSON object or over the document limit,
    /// highlights that point to no argument, [`Error::Expired`] for a grant
    /// that expires now, and the store's errors (a task that is not
    /// `running`, a missing task).
    pub async fn raise_action(self: &Arc<Self>, request: ActionRequest) -> Result<Asked, Error> {
        let mut reasons = request.reasons.clone();
        if let Some(r) = request.escalated {
            reasons.push(r.decision_reason());
        }
        reasons.sort_unstable();
        reasons.dedup();
        if reasons.is_empty() {
            return Err(Error::InvalidArgument(
                "an action decision needs a reason".to_owned(),
            ));
        }
        if request.canonical_arguments.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::InvalidArgument(
                "the arguments are over the document limit".to_owned(),
            ));
        }
        check_highlights(&request.canonical_arguments, &request.highlights)?;
        let text = templates::action(
            &request.tool,
            &request.action,
            &reasons,
            request.escalated.is_some(),
            request.labels.integrity,
            &request.highlights,
        );
        let at = now()?;
        let decision = self.decision(
            request.task.clone(),
            at,
            expiry(at, Some(request.grant_expires_at))?,
            text,
            Binding::Action {
                grant_id: request.grant,
                tool: request.tool,
                action: request.action,
                args_digest: request.args_digest,
                check_id: request.check_id,
            },
            request.canonical_arguments,
            request.highlights,
        )?;
        self.raise(decision, at).await
    }

    /// Raises the `grant` decision for a task's proposed grant. Every root
    /// is resolved without following links first and its identity recorded
    /// in the request ([`roots::record`]); a root that cannot be granted is
    /// [`Asked::RootRefused`] and raises nothing.
    ///
    /// `Arguments` is the request as `atenia.grant-request/1` text, with its
    /// preapproved calls' arguments as the planner wrote them: these bytes
    /// are what the person sees, what `grant_request_digest` covers and what
    /// capd's `Issue` parses, so nothing between the planner and capd merges
    /// a repeated member or rounds a number that capd's strict parser would
    /// refuse.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for a request that cannot be
    /// written as a document or that expires now, and the store's errors (a
    /// task that is not `planning` or `running`, a missing task).
    pub async fn raise_grant(
        self: &Arc<Self>,
        task: &TaskId,
        request: GrantRequest,
    ) -> Result<Asked, Error> {
        let integrity = self.task(task).await?.task.labels.integrity;
        let resolved = tokio::task::spawn_blocking(move || {
            let mut request = request;
            roots::record(&mut request).map(|()| request)
        })
        .await
        .map_err(|e| Error::from(zbus::fdo::Error::Failed(format!("resolving roots: {e}"))))?;
        let request = match resolved {
            Ok(r) => r,
            Err(e) => return Ok(Asked::RootRefused(e)),
        };
        let arguments = request
            .to_json()
            .map_err(|e| Error::InvalidArgument(format!("the grant request: {e}")))?;
        let at = now()?;
        let limit = match request.expiry {
            Expiry::TaskEnd => None,
            Expiry::At(t) => Some(t),
        };
        let text = templates::grant(&request, integrity);
        let decision = self.decision(
            task.clone(),
            at,
            expiry(at, limit)?,
            text,
            Binding::Grant {
                grant_request_digest: templates::sha256(arguments.as_bytes()),
            },
            arguments,
            Vec::new(),
        )?;
        self.raise(decision, at).await
    }

    /// Raises an `escalation` decision: the call would send the task's
    /// private content to `provider` (ADR-0007, `prefer-local`). `Arguments`
    /// binds the provider, the model and the call, so approving it allows
    /// nothing else.
    ///
    /// # Errors
    ///
    /// As [`Taskd::raise_action`].
    pub async fn raise_escalation(
        self: &Arc<Self>,
        request: EscalationRequest,
    ) -> Result<Asked, Error> {
        // Members in sorted order, ASCII names, no whitespace: the RFC 8785
        // form of this object.
        let arguments = serde_json::json!({
            "call_id": request.call_id.as_str(),
            "model": request.model,
            "provider": request.provider.as_str(),
        })
        .to_string();
        let text = templates::escalation(&request.provider, &request.model);
        let at = now()?;
        let decision = self.decision(
            request.task,
            at,
            expiry(at, request.grant_expires_at)?,
            text,
            Binding::Escalation {
                provider: request.provider,
                model: request.model,
                call_id: request.call_id,
            },
            arguments,
            Vec::new(),
        )?;
        self.raise(decision, at).await
    }

    /// The approved, unused `escalation` of `task` for `provider` and
    /// `model`, which the task's next model call carries as
    /// `escalation_decision` (Router1). It is used up by this call. An
    /// approval for another provider or model is never returned (follow-up
    /// #74), and nothing the agent sends is ever one.
    #[must_use]
    pub fn take_escalation(
        &self,
        task: &TaskId,
        provider: &ProviderId,
        model: &str,
    ) -> Option<DecisionId> {
        let mut map = self
            .flow()
            .escalations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match map.get(task) {
            Some(e) if &e.provider == provider && e.model == model => {
                map.remove(task).map(|e| e.decision)
            }
            _ => None,
        }
    }

    /// Waits until decision `id` of `task` is final, or `timeout` passes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for a decision that does not exist or
    /// belongs to another task.
    pub async fn wait_decision(
        &self,
        task: &TaskId,
        id: &DecisionId,
        timeout: Duration,
    ) -> Result<Outcome, Error> {
        // Subscribe before reading the store: the flow wakes waiters only
        // after it committed, so no answer falls between the two.
        let mut rx = self
            .flow()
            .waiters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id.clone())
            .or_insert_with(|| watch::channel(None).0)
            .subscribe();
        let key = id.clone();
        let d = self.with_store(move |s| s.decision(&key)).await?;
        if &d.task_id != task {
            return Err(Error::NotFound(format!("no decision {id}")));
        }
        if d.state.is_final() {
            self.flow().wake(id, d.state);
            return Ok(d.state.into());
        }
        match tokio::time::timeout(timeout, rx.wait_for(Option::is_some)).await {
            Ok(Ok(state)) => Ok(state.map_or(Outcome::Pending, Outcome::from)),
            Ok(Err(_)) | Err(_) => Ok(Outcome::Pending),
        }
    }

    /// `Decision1.Decide`; see the [module documentation](self).
    ///
    /// # Errors
    ///
    /// Returns [`Error::AccessDenied`] for a caller that may not answer,
    /// [`Error::InvalidArgument`] for a note over [`MAX_NOTE_BYTES`] or an
    /// option the decision does not have, [`Error::NotFound`],
    /// [`Error::IllegalTransition`] for a decision that is not pending,
    /// [`Error::Expired`] for one past its expiry (it becomes `expired`),
    /// [`Error::BindingMismatch`] when `binding_digest` is not the bound
    /// digest, capd's error when it refuses, and [`Error::Unavailable`] for
    /// an `undo_conflict` (answered by undo) or a grant root that changed
    /// since the decision was raised (the task then fails with
    /// `root_identity_mismatch`). Every error but the last changes nothing.
    pub async fn decide(
        self: &Arc<Self>,
        caller: &Caller,
        id: &DecisionId,
        option: String,
        binding_digest: &Sha256Digest,
        options: DecideOptions,
    ) -> Result<(), Error> {
        let answerer = self
            .flow()
            .callers
            .identify(caller.sender.as_deref())
            .await?;
        if options
            .note
            .as_ref()
            .is_some_and(|n| n.len() > MAX_NOTE_BYTES)
        {
            return Err(Error::InvalidArgument(format!(
                "the note is longer than {MAX_NOTE_BYTES} bytes"
            )));
        }
        let _one = self.flow().deciding.lock().await;
        let key = id.clone();
        let d = self.with_store(move |s| s.decision(&key)).await?;
        if d.state != DecisionState::Pending {
            return Err(Error::IllegalTransition(format!(
                "the decision is {}; only a pending one is answered",
                d.state
            )));
        }
        if now()? >= d.expires_at {
            self.expire(id).await;
            return Err(Error::Expired(format!("decision {id} has expired")));
        }
        let shown = templates::sha256(d.arguments.as_bytes());
        if d.binding.digest(&shown) != binding_digest {
            tracing::warn!(
                atenia_decision = %id,
                caller_unit = %answerer.unit,
                "decision answered for another binding"
            );
            return Err(Error::BindingMismatch(
                "the digest is not the one bound to this decision".to_owned(),
            ));
        }
        if !d.options.iter().any(|o| o.id == option) {
            return Err(Error::InvalidArgument(
                "the decision has no such option".to_owned(),
            ));
        }
        let (task_to, reason, grant) = self.apply(&d, option != DENY).await?;
        let answer = Answer {
            chosen: option,
            caller_unit: answerer.unit.clone(),
            note: options.note,
            task_to,
            reason,
            grant: grant.clone(),
        };
        let at = now()?;
        let key = id.clone();
        let settled = match self
            .with_store(move |s| s.answer_decision(&key, &answer, at))
            .await
        {
            Ok(s) => s,
            Err(e) => {
                if let Some((g, _)) = &grant
                    && let Err(r) = self.flow().broker.revoke(g, "decision_not_recorded").await
                {
                    tracing::error!(atenia_grant = %g, error = %r, "issued grant not revoked");
                }
                return Err(e);
            }
        };
        if let (
            Binding::Escalation {
                provider, model, ..
            },
            DecisionState::Approved,
        ) = (&settled.decision.binding, settled.decision.state)
        {
            self.flow()
                .escalations
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    settled.decision.task_id.clone(),
                    Escalation {
                        provider: provider.clone(),
                        model: model.clone(),
                        decision: settled.decision.id.clone(),
                    },
                );
        }
        tracing::info!(
            atenia_task = %settled.decision.task_id,
            atenia_decision = %id,
            kind = %settled.decision.kind(),
            state = %settled.decision.state,
            caller_unit = %answerer.unit,
            "decision answered"
        );
        self.publish_settled(&settled, reason).await;
        Ok(())
    }

    /// Starts an expiry timer for every pending decision, at start-up.
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be read.
    pub async fn start_expiry_timers(self: &Arc<Self>) -> Result<(), Error> {
        for (id, at) in self.with_store(|s| s.pending_expiries()).await? {
            self.schedule_expiry(id, at);
        }
        Ok(())
    }

    // -----------------------------------------------------------------

    /// A pending decision of `task` with `text`.
    #[allow(clippy::too_many_arguments, reason = "the parts of one decision")]
    fn decision(
        &self,
        task: TaskId,
        created_at: Timestamp,
        expires_at: Timestamp,
        text: templates::Text,
        binding: Binding,
        arguments: String,
        highlights: Vec<Highlight>,
    ) -> Result<Decision, Error> {
        let id = self
            .ids()
            .decision_id()
            .map_err(|e| Error::from(zbus::fdo::Error::Failed(format!("no decision ID: {e}"))))?;
        Ok(Decision {
            id,
            task_id: task,
            state: DecisionState::Pending,
            created_at,
            expires_at,
            decided_at: None,
            irreversible: text.irreversible,
            title: text.title,
            explanation: text.explanation,
            reasons: text.reasons,
            options: text.options,
            recommendation: text.recommendation,
            binding,
            arguments,
            highlights,
            chosen: None,
        })
    }

    /// Stores `decision` under the limits and publishes what happened.
    async fn raise(self: &Arc<Self>, decision: Decision, at: Timestamp) -> Result<Asked, Error> {
        let limit = self.config().decision_limit;
        let id = decision.id.clone();
        let task = decision.task_id.clone();
        let kind = decision.kind();
        let expires_at = decision.expires_at;
        let raised = self
            .with_store(move |s| s.raise_decision(&decision, limit, at))
            .await?;
        match raised {
            Raised::Stored { event, transition } => {
                tracing::info!(
                    atenia_task = %task,
                    atenia_decision = %id,
                    kind = %kind,
                    "decision raised"
                );
                self.export_decision(&id).await?;
                self.trace_appended(&task, event.0, event.1).await;
                self.published(&transition, None).await;
                self.pending_decisions_changed(&task).await;
                self.pending_count_changed().await;
                self.schedule_expiry(id.clone(), expires_at);
                let notifier = Arc::clone(&self.flow().notifier);
                tokio::spawn(async move { notifier.decision_raised().await });
                Ok(Asked::Raised(id))
            }
            Raised::Refused(code) => {
                tracing::info!(atenia_task = %task, kind = %kind, reason = %code, "decision refused");
                Ok(Asked::Refused(code))
            }
            Raised::LimitReached(t) => {
                self.published(&t, Some(Code::DecisionLimit)).await;
                Ok(Asked::TaskEnded(Code::DecisionLimit))
            }
        }
    }

    /// What answering `d` does outside the store, before the answer is
    /// recorded: capd's part for an approval. Returns the task's next state,
    /// its reason, and an issued grant.
    async fn apply(
        self: &Arc<Self>,
        d: &Decision,
        approve: bool,
    ) -> Result<(TaskState, Option<Code>, Option<(GrantId, Budget)>), Error> {
        match (&d.binding, approve) {
            (
                Binding::Action {
                    grant_id, check_id, ..
                },
                true,
            ) => {
                // Only what this decision binds reaches capd.
                self.flow()
                    .broker
                    .record_approval(grant_id, check_id, &d.id)
                    .await?;
                Ok((TaskState::Running, None, None))
            }
            (Binding::Action { .. } | Binding::Escalation { .. }, _) => {
                Ok((TaskState::Running, None, None))
            }
            (Binding::Grant { .. }, true) => {
                let issued = self.issue(d).await?;
                Ok((TaskState::Running, None, Some(issued)))
            }
            (Binding::Grant { .. }, false) => {
                Ok((TaskState::Cancelled, Some(Code::GrantDenied), None))
            }
            (Binding::UndoConflict, _) => Err(Error::Unavailable(
                "undo conflicts are answered by undo, which this version of atenia-taskd does \
                 not have"
                    .to_owned(),
            )),
        }
    }

    /// For an approved `grant` decision: checks the roots again, then has
    /// capd issue exactly the bytes the person saw.
    async fn issue(self: &Arc<Self>, d: &Decision) -> Result<(GrantId, Budget), Error> {
        let request = GrantRequest::from_json(&d.arguments).map_err(|_| {
            Error::from(zbus::fdo::Error::Failed(
                "a stored grant decision does not hold a grant request".to_owned(),
            ))
        })?;
        let budget = request.budget.clone();
        let verified = tokio::task::spawn_blocking(move || roots::verify(&request))
            .await
            .map_err(|e| Error::from(zbus::fdo::Error::Failed(format!("resolving roots: {e}"))))?;
        if let Err(e) = verified {
            tracing::warn!(atenia_task = %d.task_id, atenia_decision = %d.id, "a grant root changed");
            if let Err(t) = self
                .transition(
                    &d.task_id,
                    TaskState::Failed,
                    Some(Code::RootIdentityMismatch),
                )
                .await
            {
                tracing::error!(atenia_task = %d.task_id, error = %t, "task not failed");
            }
            return Err(Error::Unavailable(format!(
                "the grant cannot be issued as decided: {e}"
            )));
        }
        let grant = self.flow().broker.issue(&d.task_id, &d.arguments).await?;
        Ok((grant, budget))
    }

    /// Expires decision `id` if it is pending and due, and publishes it.
    async fn expire(self: &Arc<Self>, id: &DecisionId) {
        let Ok(at) = now() else {
            return;
        };
        let key = id.clone();
        match self.with_store(move |s| s.expire_decision(&key, at)).await {
            Ok(Some(settled)) => {
                tracing::info!(
                    atenia_task = %settled.decision.task_id,
                    atenia_decision = %id,
                    "decision expired"
                );
                self.publish_settled(&settled, Some(Code::DecisionExpired))
                    .await;
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(atenia_decision = %id, error = %e, "decision not expired"),
        }
    }

    /// Expires decision `id` at `at`. The timer holds no reference to taskd,
    /// so a stopped taskd stops its timers.
    fn schedule_expiry(self: &Arc<Self>, id: DecisionId, at: Timestamp) {
        let me: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let left = Timestamp::now()
                    .map_or(EXPIRY_RECHECK, |n| {
                        Duration::from_micros(at.as_micros().saturating_sub(n.as_micros()))
                    })
                    .min(EXPIRY_RECHECK);
                if left.is_zero() {
                    break;
                }
                tokio::time::sleep(left).await;
                if me.strong_count() == 0 {
                    return;
                }
            }
            if let Some(taskd) = me.upgrade() {
                taskd.expire(&id).await;
            }
        });
    }

    /// Publishes a decision that became final: its properties, its trace
    /// event, the task's move, the counts, and its waiters.
    async fn publish_settled(&self, settled: &Settled, reason: Option<Code>) {
        let d = &settled.decision;
        self.decision_changed(&d.id).await;
        self.trace_appended(&d.task_id, settled.event.0, settled.event.1)
            .await;
        if let Some(t) = &settled.transition {
            self.published(t, reason).await;
        }
        self.pending_decisions_changed(&d.task_id).await;
        self.pending_count_changed().await;
        self.flow().wake(&d.id, d.state);
    }
}

#[cfg(test)]
mod tests {
    use atenia_proto::decision::Highlight;
    use atenia_proto::time::Timestamp;

    use super::{DEFAULT_EXPIRY, check_highlights, expiry};

    #[test]
    fn a_decision_expires_after_a_day_and_never_after_its_grant() {
        let now = Timestamp::from_micros(1_700_000_000_000_000).unwrap();
        let day = now.checked_add(DEFAULT_EXPIRY).unwrap();
        assert_eq!(expiry(now, None).unwrap(), day);
        let hour = now.checked_add(std::time::Duration::from_hours(1)).unwrap();
        assert_eq!(expiry(now, Some(hour)).unwrap(), hour);
        let later = day.checked_add(std::time::Duration::from_hours(1)).unwrap();
        assert_eq!(expiry(now, Some(later)).unwrap(), day);
        assert!(expiry(now, Some(now)).is_err());
    }

    #[test]
    fn highlights_point_into_the_arguments() {
        let h = |p: &str, o: &str| Highlight {
            json_pointer: p.into(),
            origin: o.into(),
        };
        let args = r#"{"path":"/home/a/x","list":[1,{"k":"v"}]}"#;
        check_highlights(args, &[h("/path", "example.org"), h("/list/1/k", "x")]).unwrap();
        assert!(check_highlights(args, &[h("/missing", "x")]).is_err());
        assert!(check_highlights(args, &[h("/path", "")]).is_err());
        assert!(check_highlights("[1]", &[]).is_err());
    }
}
