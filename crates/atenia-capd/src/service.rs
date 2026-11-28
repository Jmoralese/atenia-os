//! `org.atenia.Capabilities1` as capd serves it: who may call what
//! (ADR-0005 "Who may do what"), the per-uid limits (ADR-0015 section 7),
//! and each method applied in one transaction of the grant store, followed by
//! its audit record and, when a grant's state changes, a unicast
//! `GrantStateChanged` to the taskd that issued it.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::Instant;

use atenia_proto::capability::{
    Arguments, Grant, GrantPath, GrantRequest, GrantState, Preapproved, Verdict,
};
use atenia_proto::capability::{CheckEscalationReason, PreapprovedRequest, ToolId};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::capabilities::{
    Capabilities1Server, Capabilities1Service, ChargeAmounts, CheckRequest, CheckResponse,
    GrantSummary, IssueOptions, PATH,
};
use atenia_proto::dbus::{Caller, Page, page_limit};
use atenia_proto::id::{CheckId, DecisionId, GrantId, TaskId};
use atenia_proto::time::{Timestamp, duration_to_wire};
use zbus::Connection;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;

use crate::audit::{self, Record};
use crate::caller::{Identify, Identity, Unit};
use crate::config::Config;
use crate::digest::args_digest;
use crate::ids::new_ulid;
use crate::ijson;
use crate::limits::RateLimiter;
use crate::manifest::Manifests;
use crate::policy::{self, CheckInput, ExactMatch, IssueError, Target};
use crate::polkit::Authorize;
use crate::store::{CheckKind, CheckRecord, GrantRecord, Store, StoreError};

/// The implementation revision (`Version` property).
pub const VERSION: u32 = 1;

/// The owner's home directory, from the user database.
pub type HomeOf = Arc<dyn Fn(u32) -> Option<GrantPath> + Send + Sync>;

/// The current time.
pub type Clock = Arc<dyn Fn() -> Option<Timestamp> + Send + Sync>;

/// The home directory of `uid` from the user database (`getpwuid_r`, so
/// NSS modules such as `systemd-userdb` are asked too).
#[must_use]
pub fn home_from_user_database(uid: u32) -> Option<GrantPath> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok()??;
    GrantPath::parse(user.dir.to_str()?).ok()
}

/// What a service needs besides its configuration.
pub struct Parts<I, A> {
    /// The grant store.
    pub store: Store,
    /// The trusted tool manifests.
    pub manifests: Manifests,
    /// Who is calling.
    pub identify: I,
    /// polkit.
    pub authorize: A,
    /// Homes from the user database.
    pub home_of: HomeOf,
    /// The clock.
    pub clock: Clock,
}

impl<I, A> std::fmt::Debug for Parts<I, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Parts").finish_non_exhaustive()
    }
}

/// atenia-capd.
pub struct Capd<I, A> {
    store: Mutex<Store>,
    manifests: RwLock<Arc<Manifests>>,
    config: Config,
    identify: I,
    authorize: A,
    home_of: HomeOf,
    clock: Clock,
    limiter: RateLimiter,
    signals: OnceLock<Connection>,
}

impl<I, A> std::fmt::Debug for Capd<I, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Capd")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn unavailable(e: &StoreError) -> Error {
    tracing::error!(error = %e, "grant store failed");
    Error::Unavailable("the grant store failed; see capd's journal".into())
}

fn denied(m: impl Into<String>) -> Error {
    Error::AccessDenied(m.into())
}

/// The error for a grant that is not usable any more.
fn state_error(state: GrantState) -> Option<Error> {
    match state {
        GrantState::Active => None,
        GrantState::Revoked => Some(Error::Revoked("the grant was revoked".into())),
        GrantState::Expired => Some(Error::Expired("the grant has expired".into())),
        GrantState::Exhausted => Some(Error::BudgetExhausted(
            "the grant's budget is used up".into(),
        )),
    }
}

/// A call capd refused: the error the caller receives and the catalog code
/// its audit record names.
#[derive(Debug)]
struct Refusal {
    error: Error,
    reason: &'static str,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        // Every error capd itself returns has a catalog code; only an error
        // of the D-Bus layer has none.
        let reason = error.code().map_or("dbus_error", Code::name);
        Self { error, reason }
    }
}

/// `PolicyDenied` with the catalog code first in its message, and that code
/// as the reason of the audit record.
fn policy_denied(code: Code, detail: &str) -> Refusal {
    Refusal {
        error: Error::PolicyDenied(format!("{}: {detail}", code.name())),
        reason: code.name(),
    }
}

/// What the audit record of a refused call names besides its operation,
/// caller and reason. Nothing here comes from the call's arguments.
#[derive(Debug, Default, Clone, Copy)]
struct About<'a> {
    grant: Option<&'a GrantId>,
    task: Option<&'a TaskId>,
    tool: Option<&'a str>,
    action: Option<&'a str>,
    check: Option<&'a CheckId>,
}

impl<I: Identify, A: Authorize> Capd<I, A> {
    /// A service with `config` and `parts`.
    pub fn new(config: Config, parts: Parts<I, A>) -> Self {
        Self {
            store: Mutex::new(parts.store),
            manifests: RwLock::new(Arc::new(parts.manifests)),
            limiter: RateLimiter::new(config.limits.max_calls_per_second),
            config,
            identify: parts.identify,
            authorize: parts.authorize,
            home_of: parts.home_of,
            clock: parts.clock,
            signals: OnceLock::new(),
        }
    }

    /// Sends `GrantStateChanged` on `conn` from now on.
    pub fn set_signal_connection(&self, conn: Connection) {
        // Set once at start-up; a second call changes nothing.
        let _ = self.signals.set(conn);
    }

    /// Replaces the trusted manifests (on `SIGHUP`).
    pub fn set_manifests(&self, manifests: Manifests) {
        *self
            .manifests
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(manifests);
    }

    fn manifests(&self) -> Arc<Manifests> {
        self.manifests
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        // Every write is one transaction that rolls back when dropped, so a
        // panic in another call leaves nothing half done.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Result<Timestamp, Error> {
        (self.clock)().ok_or_else(|| Error::Unavailable("the clock is before 1970".into()))
    }

    /// Identifies the caller and applies the per-uid call rate.
    async fn caller(&self, caller: &Caller) -> Result<Identity, Error> {
        let id = self.identify.identify(caller.sender.as_deref()).await?;
        if !self.limiter.admit(id.uid, Instant::now()) {
            audit::write(&Record {
                operation: "rate_limit",
                caller_uid: Some(id.uid),
                result: "refused",
                reason: Some(Code::RateLimited.name()),
                ..Record::default()
            });
            return Err(policy_denied(
                Code::RateLimited,
                "too many calls to capd in one second from this uid",
            )
            .error);
        }
        Ok(id)
    }

    /// Writes the audit record of a call refused after its caller was
    /// identified (threat model C32, ADV-AUD-01): an attempt on a grant from
    /// another unit, a task slice or another uid is an operation on capd too.
    /// The record names the grant's task when the grant exists, even when
    /// the caller may not see it.
    fn audit_refused(&self, operation: &str, uid: u32, about: About<'_>, refusal: &Refusal) {
        let looked_up = match (about.task, about.grant) {
            (None, Some(grant)) => self.task_of(grant),
            _ => None,
        };
        audit::write(&Record {
            operation,
            caller_uid: Some(uid),
            grant: about.grant.map(GrantId::as_str),
            task: about.task.or(looked_up.as_ref()).map(TaskId::as_str),
            tool: about.tool,
            action: about.action,
            result: "refused",
            reason: Some(refusal.reason),
            args_digest: None,
            check: about.check.map(CheckId::as_str),
        });
    }

    /// The task of a stored grant, for an audit record; `None` when the
    /// grant does not exist or the store cannot be read.
    fn task_of(&self, grant: &GrantId) -> Option<TaskId> {
        let mut store = self.store();
        let tx = store.transaction().ok()?;
        let record = tx.grant(grant).ok()??;
        Some(record.grant.task_id)
    }

    /// Sends `GrantStateChanged` to the grant's taskd.
    async fn signal(&self, record: &GrantRecord, reason: &str) {
        let Some(conn) = self.signals.get() else {
            return;
        };
        let result = async {
            let dest = BusName::try_from(record.taskd.as_str())?;
            let emitter = SignalEmitter::new(conn, PATH)?.set_destination(dest);
            Capabilities1Server::<Self>::grant_state_changed(
                &emitter,
                record.grant.id.as_str(),
                record.grant.state.as_str(),
                reason,
            )
            .await
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, grant = %record.grant.id, "GrantStateChanged not sent");
        }
    }

    /// Marks every active grant past its expiry as expired, with its audit
    /// record and signal. capd calls it periodically; checks also see
    /// expiry on their own.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] when the store fails.
    pub async fn expire_due(&self) -> Result<usize, Error> {
        let now = self.now()?;
        let changed = {
            let mut store = self.store();
            let tx = store.transaction().map_err(|e| unavailable(&e))?;
            let mut changed = Vec::new();
            for id in tx.expired_active(now).map_err(|e| unavailable(&e))? {
                if let Some(mut r) = tx.grant(&id).map_err(|e| unavailable(&e))? {
                    r.grant.state = GrantState::Expired;
                    tx.update_grant(&r).map_err(|e| unavailable(&e))?;
                    changed.push(r);
                }
            }
            tx.commit().map_err(|e| unavailable(&e))?;
            changed
        };
        for r in &changed {
            audit_state(None, "expire", &r.grant, Code::Expired.name());
            self.signal(r, Code::Expired.name()).await;
        }
        Ok(changed.len())
    }

    /// Loads a grant for a method of the owner: `NotFound` when it does not
    /// exist, `AccessDenied` when it belongs to another uid and the caller is
    /// not root (threat model C23). A grant whose expiry has passed is
    /// returned as `expired`.
    fn load(
        store: &crate::store::Tx<'_>,
        id: &GrantId,
        uid: u32,
        now: Timestamp,
    ) -> Result<(GrantRecord, bool), Error> {
        let mut record = store
            .grant(id)
            .map_err(|e| unavailable(&e))?
            .ok_or_else(|| Error::NotFound(format!("grant {id}")))?;
        if record.grant.owner_uid != uid && uid != 0 {
            return Err(denied("the grant belongs to another user"));
        }
        let expired_now =
            record.grant.state == GrantState::Active && now >= record.grant.expires_at;
        if expired_now {
            record.grant.state = GrantState::Expired;
        }
        Ok((record, expired_now))
    }
}

/// The preapproved calls as the grant stores them: canonical arguments and
/// the digest capd computed, never the caller's text.
fn preapproved_calls(
    grant_id: &GrantId,
    requested: &[PreapprovedRequest],
    parsed: &[ijson::Value],
) -> Result<Vec<Preapproved>, Error> {
    requested
        .iter()
        .zip(parsed)
        .map(|(p, value)| {
            Ok(Preapproved {
                tool: p.tool.clone(),
                action: p.action.clone(),
                arguments: Arguments::from_json(&value.canonical()).map_err(Error::invalid)?,
                uses: p.uses,
                args_digest: args_digest(grant_id, &p.tool, &p.action, value),
            })
        })
        .collect()
}

fn audit_state(caller_uid: Option<u32>, operation: &str, g: &Grant, reason: &str) {
    audit::write(&Record {
        operation,
        caller_uid,
        grant: Some(g.id.as_str()),
        task: Some(g.task_id.as_str()),
        result: g.state.as_str(),
        reason: Some(reason),
        ..Record::default()
    });
}

/// Requires the owner's taskd (or routerd) for a method.
fn require(id: &Identity, owner: u32, unit: Unit) -> Result<(), Error> {
    if id.uid != owner {
        return Err(denied("the grant belongs to another user"));
    }
    match id.unit {
        Some(u) if u == unit => Ok(()),
        Some(Unit::InTask) => Err(denied("processes of a task cannot call capd")),
        Some(_) => Err(denied(match unit {
            Unit::Routerd => "only atenia-routerd.service of the owner may call this",
            _ => "only atenia-taskd.service of the owner may call this",
        })),
        None => Err(denied(
            "the bus gave no ProcessFD, so the caller's unit is unknown",
        )),
    }
}

fn is_reason_token(s: &str) -> bool {
    s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// The methods that act on authority, each refusing with a [`Refusal`] that
/// the D-Bus method of the same name audits.
impl<I: Identify, A: Authorize> Capd<I, A> {
    async fn issue_call(
        &self,
        id: &Identity,
        task_id: &TaskId,
        request: GrantRequest,
        options: IssueOptions,
    ) -> Result<GrantId, Refusal> {
        require(id, id.uid, Unit::Taskd)?;
        let home = (self.home_of)(id.uid).ok_or_else(|| {
            Error::Unavailable(format!(
                "uid {} has no home directory in the user database",
                id.uid
            ))
        })?;
        let manifests = self.manifests();
        let plan = match policy::validate_issue(&request, &home, &self.config, &manifests) {
            Ok(p) => p,
            Err(IssueError::Invalid(m)) => return Err(Error::InvalidArgument(m).into()),
            Err(IssueError::Policy(m)) => return Err(Error::PolicyDenied(m).into()),
        };
        let privileged = !plan.privileged.is_empty();
        if privileged
            && !self
                .authorize
                .authorize(&id.sender, options.interactive)
                .await
        {
            return Err(denied(format!(
                "privileged scope not authorized by polkit ({}): {}",
                atenia_proto::dbus::capabilities::POLKIT_GRANT_PRIVILEGED,
                plan.privileged.join("; ")
            ))
            .into());
        }
        let now = self.now()?;
        let expires_at = request
            .expiry
            .resolve(now, self.config.limits.max_grant_duration)
            .map_err(Error::invalid)?;
        let grant_id = GrantId::parse(&new_ulid().map_err(|e| Error::Unavailable(e.to_string()))?)
            .map_err(Error::invalid)?;
        let preapproved = preapproved_calls(&grant_id, &request.preapproved, &plan.preapproved)?;
        let record = GrantRecord {
            grant: Grant {
                id: grant_id.clone(),
                task_id: task_id.clone(),
                owner_uid: id.uid,
                issued_at: now,
                expires_at,
                state: GrantState::Active,
                scope: request.scope,
                budget: request.budget,
                usage: atenia_proto::capability::Usage::default(),
                preapproved,
                undo: request.undo,
            },
            protected: plan.protected,
            taskd: id.sender.clone(),
        };
        {
            let mut store = self.store();
            let tx = store.transaction().map_err(|e| unavailable(&e))?;
            let active = tx.active_grants(id.uid, now).map_err(|e| unavailable(&e))?;
            if active >= self.config.limits.max_active_grants {
                return Err(policy_denied(
                    Code::TooManyGrants,
                    &format!("uid {} already has {active} active grants", id.uid),
                ));
            }
            tx.insert_grant(&record).map_err(|e| unavailable(&e))?;
            tx.commit().map_err(|e| unavailable(&e))?;
        }
        audit::write(&Record {
            operation: "issue",
            caller_uid: Some(id.uid),
            grant: Some(grant_id.as_str()),
            task: Some(task_id.as_str()),
            result: "ok",
            reason: Some(if privileged { "privileged" } else { "ordinary" }),
            ..Record::default()
        });
        Ok(grant_id)
    }

    #[allow(clippy::too_many_lines, reason = "one transaction, read in order")]
    async fn check_call(
        &self,
        id: &Identity,
        request: CheckRequest,
    ) -> Result<CheckResponse, Refusal> {
        let cap = &request.capability;
        let unit = if cap.tool.as_str() == ToolId::MODEL {
            Unit::Routerd
        } else {
            Unit::Taskd
        };
        let manifests = self.manifests();
        let now = self.now()?;
        let check_id = CheckId::parse(&new_ulid().map_err(|e| Error::Unavailable(e.to_string()))?)
            .map_err(Error::invalid)?;

        let (response, record, state_changed) = {
            let mut store = self.store();
            let tx = store.transaction().map_err(|e| unavailable(&e))?;
            let (mut record, expired_now) = Self::load(&tx, &request.grant_id, id.uid, now)?;
            require(id, record.grant.owner_uid, unit)?;

            let arguments = ijson::parse(&request.arguments_json).map_err(Error::invalid)?;
            if !arguments.is_object() {
                return Err(Error::invalid("tool arguments must be a JSON object").into());
            }
            let target = policy::target(&manifests, cap, &arguments).map_err(Error::invalid)?;
            let paths = match target {
                Target::Tool { action, .. } => {
                    policy::extract_paths(action, &arguments).map_err(Error::invalid)?
                }
                Target::Model { .. } | Target::Memory => Vec::new(),
            };
            let canonical = arguments.canonical();
            let digest = args_digest(&record.grant.id, &cap.tool, &cap.action, &arguments);
            let approval = tx
                .approval(&record.grant.id, &digest)
                .map_err(|e| unavailable(&e))?;
            let eval = policy::evaluate(&CheckInput {
                grant: &record.grant,
                capability: cap,
                protected: &record.protected,
                target,
                paths: &paths,
                labels: request.labels,
                digest: &digest,
                approved: approval.is_some(),
                now,
            });

            let mut changed = expired_now;
            match &eval.verdict {
                Verdict::Allow { exact_match } => {
                    if eval.debit_step {
                        record.grant.usage.steps = record.grant.usage.steps.saturating_add(1);
                        changed = true;
                    }
                    match eval.consume {
                        Some(ExactMatch::Approval) => {
                            if let Some(approval) = &approval {
                                tx.consume_approval(approval).map_err(|e| unavailable(&e))?;
                            }
                        }
                        Some(ExactMatch::Preapproved(i)) => {
                            if let Some(p) = record.grant.preapproved.get_mut(i) {
                                p.uses -= 1;
                                changed = true;
                            }
                        }
                        None => {}
                    }
                    if !exact_match {
                        tx.insert_check(&CheckRecord {
                            id: check_id.clone(),
                            grant_id: record.grant.id.clone(),
                            owner_uid: record.grant.owner_uid,
                            digest: digest.clone(),
                            kind: CheckKind::Allow,
                            exact_match: false,
                            escalated: false,
                        })
                        .map_err(|e| unavailable(&e))?;
                    }
                }
                Verdict::NeedsDecision { .. } => {
                    let pending = tx
                        .pending_approvals(record.grant.owner_uid)
                        .map_err(|e| unavailable(&e))?;
                    if pending >= self.config.limits.max_pending_approvals {
                        return Err(policy_denied(
                            Code::RateLimited,
                            &format!(
                                "uid {} has {pending} pending approvals",
                                record.grant.owner_uid
                            ),
                        ));
                    }
                    tx.insert_check(&CheckRecord {
                        id: check_id.clone(),
                        grant_id: record.grant.id.clone(),
                        owner_uid: record.grant.owner_uid,
                        digest: digest.clone(),
                        kind: CheckKind::Pending,
                        exact_match: false,
                        escalated: false,
                    })
                    .map_err(|e| unavailable(&e))?;
                }
                Verdict::Deny { .. } => {}
            }
            if changed {
                tx.update_grant(&record).map_err(|e| unavailable(&e))?;
            }
            tx.commit().map_err(|e| unavailable(&e))?;
            let response = CheckResponse {
                verdict: eval.verdict,
                check_id: check_id.clone(),
                args_digest: digest,
                canonical_arguments: canonical,
                paths: eval.paths,
                journal_paths: eval.journal_paths,
            };
            (response, record, expired_now)
        };

        let (verdict, reason, reasons, _) = response.verdict.to_wire();
        let reason_field = if reason.is_empty() {
            reasons.join(",")
        } else {
            reason
        };
        audit::write(&Record {
            operation: "check",
            caller_uid: Some(id.uid),
            grant: Some(record.grant.id.as_str()),
            task: Some(record.grant.task_id.as_str()),
            tool: Some(cap.tool.as_str()),
            action: Some(cap.action.as_str()),
            result: &verdict,
            reason: (!reason_field.is_empty()).then_some(reason_field.as_str()),
            args_digest: Some(response.args_digest.as_str()),
            check: Some(check_id.as_str()),
        });
        if state_changed {
            audit_state(None, "expire", &record.grant, Code::Expired.name());
            self.signal(&record, Code::Expired.name()).await;
        }
        Ok(response)
    }

    async fn charge_call(
        &self,
        id: &Identity,
        grant_id: &GrantId,
        amounts: ChargeAmounts,
    ) -> Result<(), Refusal> {
        let now = self.now()?;
        let (record, exhausted, expired_now) = {
            let mut store = self.store();
            let tx = store.transaction().map_err(|e| unavailable(&e))?;
            let (mut record, expired_now) = Self::load(&tx, grant_id, id.uid, now)?;
            require(id, record.grant.owner_uid, Unit::Routerd)?;
            if expired_now {
                tx.update_grant(&record).map_err(|e| unavailable(&e))?;
                tx.commit().map_err(|e| unavailable(&e))?;
                (record, false, true)
            } else {
                if let Some(e) = state_error(record.grant.state) {
                    return Err(e.into());
                }
                let u = &mut record.grant.usage;
                u.input_tokens = u.input_tokens.saturating_add(amounts.input_tokens);
                u.output_tokens = u.output_tokens.saturating_add(amounts.output_tokens);
                u.money_micros = u.money_micros.saturating_add(amounts.money_micros);
                let b = &record.grant.budget;
                let used_up = |used: u64, limit: u64| used > 0 && used >= limit;
                let exhausted = used_up(u.input_tokens, b.input_tokens)
                    || used_up(u.output_tokens, b.output_tokens)
                    || used_up(u.money_micros, b.money.micros);
                if exhausted {
                    record.grant.state = GrantState::Exhausted;
                }
                tx.update_grant(&record).map_err(|e| unavailable(&e))?;
                tx.commit().map_err(|e| unavailable(&e))?;
                (record, exhausted, false)
            }
        };
        if expired_now {
            audit_state(None, "expire", &record.grant, Code::Expired.name());
            self.signal(&record, Code::Expired.name()).await;
            return Err(Error::Expired("the grant has expired".into()).into());
        }
        let reason = format!(
            "input_tokens={},output_tokens={},money_micros={}",
            amounts.input_tokens, amounts.output_tokens, amounts.money_micros
        );
        audit::write(&Record {
            operation: "charge",
            caller_uid: Some(id.uid),
            grant: Some(record.grant.id.as_str()),
            task: Some(record.grant.task_id.as_str()),
            result: "ok",
            reason: Some(&reason),
            ..Record::default()
        });
        if exhausted {
            audit_state(None, "exhaust", &record.grant, Code::BudgetExhausted.name());
            self.signal(&record, Code::BudgetExhausted.name()).await;
        }
        Ok(())
    }

    fn record_approval_call(
        &self,
        id: &Identity,
        grant_id: &GrantId,
        check_id: &CheckId,
        decision_id: &DecisionId,
    ) -> Result<(), Refusal> {
        let now = self.now()?;
        let record = {
            let mut store = self.store();
            let tx = store.transaction().map_err(|e| unavailable(&e))?;
            let (record, _) = Self::load(&tx, grant_id, id.uid, now)?;
            require(id, record.grant.owner_uid, Unit::Taskd)?;
            if let Some(e) = state_error(record.grant.state) {
                return Err(e.into());
            }
            let mut check = tx
                .check(check_id)
                .map_err(|e| unavailable(&e))?
                .filter(|c| c.grant_id == *grant_id && c.kind == CheckKind::Pending)
                .ok_or_else(|| {
                    Error::invalid("check_id is not a pending needs_decision of this grant")
                })?;
            check.kind = CheckKind::Approved;
            tx.update_check(&check).map_err(|e| unavailable(&e))?;
            tx.insert_approval(&check, decision_id.as_str())
                .map_err(|e| unavailable(&e))?;
            tx.commit().map_err(|e| unavailable(&e))?;
            record
        };
        audit::write(&Record {
            operation: "record_approval",
            caller_uid: Some(id.uid),
            grant: Some(record.grant.id.as_str()),
            task: Some(record.grant.task_id.as_str()),
            result: "ok",
            reason: Some(decision_id.as_str()),
            check: Some(check_id.as_str()),
            ..Record::default()
        });
        Ok(())
    }

    fn escalate_call(
        &self,
        id: &Identity,
        grant_id: &GrantId,
        check_id: &CheckId,
        reason: CheckEscalationReason,
    ) -> Result<(), Refusal> {
        let now = self.now()?;
        let record = {
            let mut store = self.store();
            let tx = store.transaction().map_err(|e| unavailable(&e))?;
            let (record, _) = Self::load(&tx, grant_id, id.uid, now)?;
            require(id, record.grant.owner_uid, Unit::Taskd)?;
            if let Some(e) = state_error(record.grant.state) {
                return Err(e.into());
            }
            let mut check = tx
                .check(check_id)
                .map_err(|e| unavailable(&e))?
                .filter(|c| {
                    c.grant_id == *grant_id
                        && c.kind == CheckKind::Allow
                        && !c.exact_match
                        && !c.escalated
                })
                .ok_or_else(|| {
                    Error::invalid(
                        "check_id is not an allow of this grant without an exact match that was not escalated",
                    )
                })?;
            let pending = tx
                .pending_approvals(record.grant.owner_uid)
                .map_err(|e| unavailable(&e))?;
            if pending >= self.config.limits.max_pending_approvals {
                return Err(policy_denied(
                    Code::RateLimited,
                    &format!(
                        "uid {} has {pending} pending approvals",
                        record.grant.owner_uid
                    ),
                ));
            }
            check.kind = CheckKind::Pending;
            check.escalated = true;
            tx.update_check(&check).map_err(|e| unavailable(&e))?;
            tx.commit().map_err(|e| unavailable(&e))?;
            record
        };
        audit::write(&Record {
            operation: "escalate",
            caller_uid: Some(id.uid),
            grant: Some(record.grant.id.as_str()),
            task: Some(record.grant.task_id.as_str()),
            result: "needs_decision",
            reason: Some(&format!(
                "{}:{}",
                reason.as_str(),
                reason.decision_reason().as_str()
            )),
            check: Some(check_id.as_str()),
            ..Record::default()
        });
        Ok(())
    }

    async fn revoke_call(
        &self,
        id: &Identity,
        grant_id: &GrantId,
        reason: &str,
    ) -> Result<(), Refusal> {
        if !is_reason_token(reason) {
            return Err(Error::invalid(
                "a revoke reason is at most 64 characters of a-z, 0-9, '_', '.' and '-'",
            )
            .into());
        }
        let now = self.now()?;
        let (record, changed) = {
            let mut store = self.store();
            let tx = store.transaction().map_err(|e| unavailable(&e))?;
            let (mut record, expired_now) = Self::load(&tx, grant_id, id.uid, now)?;
            // Only the owner revokes, from any of its processes, including
            // in-task ones: reducing authority is always safe.
            if record.grant.owner_uid != id.uid {
                return Err(denied("the grant belongs to another user").into());
            }
            let changed = record.grant.state == GrantState::Active;
            if changed {
                record.grant.state = GrantState::Revoked;
            }
            if changed || expired_now {
                tx.update_grant(&record).map_err(|e| unavailable(&e))?;
            }
            tx.commit().map_err(|e| unavailable(&e))?;
            (record, changed)
        };
        let reason = if reason.is_empty() { "revoked" } else { reason };
        audit::write(&Record {
            operation: "revoke",
            caller_uid: Some(id.uid),
            grant: Some(record.grant.id.as_str()),
            task: Some(record.grant.task_id.as_str()),
            result: if changed {
                "ok"
            } else {
                record.grant.state.as_str()
            },
            reason: Some(reason),
            ..Record::default()
        });
        if changed {
            self.signal(&record, reason).await;
        }
        Ok(())
    }
}

/// Every method but `Get` and `List` (which only read) audits what it
/// refuses after identifying the caller ([`Capd::audit_refused`]); a refusal
/// by the per-uid call rate is audited by [`Capd::caller`] as `rate_limit`.
impl<I: Identify, A: Authorize> Capabilities1Service for Capd<I, A> {
    async fn issue(
        &self,
        caller: Caller,
        task_id: TaskId,
        request: GrantRequest,
        options: IssueOptions,
    ) -> Result<GrantId, Error> {
        let id = self.caller(&caller).await?;
        self.issue_call(&id, &task_id, request, options)
            .await
            .map_err(|r| {
                let about = About {
                    task: Some(&task_id),
                    ..About::default()
                };
                self.audit_refused("issue", id.uid, about, &r);
                r.error
            })
    }

    async fn check(&self, caller: Caller, request: CheckRequest) -> Result<CheckResponse, Error> {
        let id = self.caller(&caller).await?;
        let grant = request.grant_id.clone();
        let tool = request.capability.tool.clone();
        let action = request.capability.action.clone();
        self.check_call(&id, request).await.map_err(|r| {
            let about = About {
                grant: Some(&grant),
                tool: Some(tool.as_str()),
                action: Some(action.as_str()),
                ..About::default()
            };
            self.audit_refused("check", id.uid, about, &r);
            r.error
        })
    }

    async fn charge(
        &self,
        caller: Caller,
        grant_id: GrantId,
        amounts: ChargeAmounts,
    ) -> Result<(), Error> {
        let id = self.caller(&caller).await?;
        self.charge_call(&id, &grant_id, amounts)
            .await
            .map_err(|r| {
                let about = About {
                    grant: Some(&grant_id),
                    ..About::default()
                };
                self.audit_refused("charge", id.uid, about, &r);
                r.error
            })
    }

    async fn record_approval(
        &self,
        caller: Caller,
        grant_id: GrantId,
        check_id: CheckId,
        decision_id: DecisionId,
    ) -> Result<(), Error> {
        let id = self.caller(&caller).await?;
        self.record_approval_call(&id, &grant_id, &check_id, &decision_id)
            .map_err(|r| {
                let about = About {
                    grant: Some(&grant_id),
                    check: Some(&check_id),
                    ..About::default()
                };
                self.audit_refused("record_approval", id.uid, about, &r);
                r.error
            })
    }

    async fn escalate(
        &self,
        caller: Caller,
        grant_id: GrantId,
        check_id: CheckId,
        reason: CheckEscalationReason,
    ) -> Result<(), Error> {
        let id = self.caller(&caller).await?;
        self.escalate_call(&id, &grant_id, &check_id, reason)
            .map_err(|r| {
                let about = About {
                    grant: Some(&grant_id),
                    check: Some(&check_id),
                    ..About::default()
                };
                self.audit_refused("escalate", id.uid, about, &r);
                r.error
            })
    }

    async fn revoke(&self, caller: Caller, grant_id: GrantId, reason: String) -> Result<(), Error> {
        let id = self.caller(&caller).await?;
        self.revoke_call(&id, &grant_id, &reason)
            .await
            .map_err(|r| {
                let about = About {
                    grant: Some(&grant_id),
                    ..About::default()
                };
                self.audit_refused("revoke", id.uid, about, &r);
                r.error
            })
    }

    async fn get(&self, caller: Caller, grant_id: GrantId) -> Result<Grant, Error> {
        let id = self.caller(&caller).await?;
        if id.unit == Some(Unit::InTask) {
            return Err(denied("processes of a task cannot call capd"));
        }
        let now = self.now()?;
        let mut store = self.store();
        let tx = store.transaction().map_err(|e| unavailable(&e))?;
        let (record, _) = Self::load(&tx, &grant_id, id.uid, now)?;
        Ok(record.grant)
    }

    async fn list(
        &self,
        caller: Caller,
        cursor: String,
        limit: u32,
    ) -> Result<Page<GrantSummary>, Error> {
        let id = self.caller(&caller).await?;
        if id.unit == Some(Unit::InTask) {
            return Err(denied("processes of a task cannot call capd"));
        }
        let after = if cursor.is_empty() {
            None
        } else {
            Some(GrantId::parse(&cursor).map_err(|e| Error::invalid(format!("cursor: {e}")))?)
        };
        let limit = page_limit(limit);
        let uid = (id.uid != 0).then_some(id.uid);
        let mut store = self.store();
        let tx = store.transaction().map_err(|e| unavailable(&e))?;
        let mut items = tx
            .list(uid, after.as_ref(), limit + 1)
            .map_err(|e| unavailable(&e))?;
        let next_cursor = if items.len() > usize::try_from(limit).unwrap_or(usize::MAX) {
            items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
            items.last().map(|s| s.grant_id.to_string())
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    fn version(&self) -> u32 {
        VERSION
    }

    fn max_grant_duration(&self) -> u64 {
        duration_to_wire(self.config.limits.max_grant_duration)
    }
}
