//! `org.atenia.TaskRuntime1`, served by taskd to one agent over its
//! peer-to-peer channel (docs/architecture/dbus/internal.md).
//!
//! The peer is the agent service taskd started with the other end of the
//! socket pair; nothing else holds that end, so no caller check is needed
//! (ADR-0004, "Communication"). Everything the agent sends is untrusted.
//!
//! This version serves `Hello`, `Note` and `Finish`: what the lifecycle of a
//! task needs. `ModelCall`, `ToolCall`, `WaitDecision` and `GetContext`
//! forward to routerd, capd, the toolhost and the decision flow, and are not
//! served yet; calling them gives `org.freedesktop.DBus.Error.UnknownMethod`.

use std::sync::{Arc, Mutex, PoisonError, Weak};

use atenia_proto::Error;
use atenia_proto::dbus::tasks::{budget_to_wire, usage_to_wire};
use atenia_proto::dbus::{Dict, owned_value, string_value};
use atenia_proto::document::{Document, MAX_DOCUMENT_BYTES};
use atenia_proto::id::TaskId;
use atenia_proto::trace::{TraceKind, TracePayload, TraceSource};

use super::outcome::Finished;
use crate::service::Taskd;

/// The object path of the interface on the channel.
pub const PATH: &str = "/org/atenia/TaskRuntime1";

/// The protocol revision of `TaskRuntime1`; `Hello` refuses any other.
pub const PROTOCOL: u32 = 1;

/// What one agent's channel has seen, shared with the executor that reads
/// it when the agent's service ends.
#[derive(Debug, Default)]
pub struct Session {
    state: Mutex<SessionState>,
}

#[derive(Debug, Default)]
struct SessionState {
    hello: bool,
    finished: Option<(Finished, String)>,
}

impl Session {
    /// What the agent said in `Finish`, with the result document (empty when
    /// it gave none).
    #[must_use]
    pub fn finished(&self) -> Option<(Finished, String)> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finished
            .clone()
    }
}

/// The `TaskRuntime1` object of one task.
#[derive(Debug)]
pub struct Runtime {
    task: TaskId,
    taskd: Weak<Taskd>,
    session: Arc<Session>,
    resume_seq: u64,
}

impl Runtime {
    /// The object for `task`, recording into `session`. `resume_seq` is the
    /// last trace event before this start when the task resumes, else 0.
    #[must_use]
    pub const fn new(
        task: TaskId,
        taskd: Weak<Taskd>,
        session: Arc<Session>,
        resume_seq: u64,
    ) -> Self {
        Self {
            task,
            taskd,
            session,
            resume_seq,
        }
    }

    fn taskd(&self) -> Result<Arc<Taskd>, Error> {
        self.taskd
            .upgrade()
            .ok_or_else(|| Error::Unavailable("atenia-taskd is stopping".to_owned()))
    }

    fn require_hello(&self) -> Result<(), Error> {
        if self
            .session
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hello
        {
            Ok(())
        } else {
            Err(Error::IllegalTransition("Hello comes first".to_owned()))
        }
    }
}

#[zbus::interface(name = "org.atenia.TaskRuntime1")]
impl Runtime {
    /// `Hello(u protocol) -> a{sv} task`: the task the agent works on.
    #[zbus(out_args("task"))]
    async fn hello(&self, protocol: u32) -> Result<Dict, Error> {
        if protocol != PROTOCOL {
            return Err(Error::InvalidArgument(format!(
                "protocol_mismatch: atenia-taskd speaks TaskRuntime1 revision {PROTOCOL}, \
                 not {protocol}"
            )));
        }
        {
            let mut s = self
                .session
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if s.hello {
                return Err(Error::IllegalTransition(
                    "Hello was already called".to_owned(),
                ));
            }
            s.hello = true;
        }
        let record = self.taskd()?.task(&self.task).await?;
        let plan_json = match &record.plan {
            Some(p) => p
                .to_json()
                .map_err(|e| Error::from(zbus::fdo::Error::Failed(format!("stored plan: {e}"))))?,
            None => String::new(),
        };
        let mut d = Dict::new();
        d.insert("task_id".into(), string_value(record.task.id.as_str()));
        d.insert("class".into(), string_value(record.task.class.as_str()));
        d.insert("request".into(), string_value(&record.task.request));
        d.insert("plan_json".into(), string_value(&plan_json));
        d.insert(
            "budget".into(),
            owned_value(budget_to_wire(record.task.budget.as_ref())?)?,
        );
        // What the earlier active periods used: the agent's count of the
        // budget starts there, so a resumed task gets no fresh budget.
        d.insert(
            "usage".into(),
            owned_value(usage_to_wire(
                &record.task.usage,
                record.task.budget.as_ref(),
            )?)?,
        );
        d.insert("resume_seq".into(), owned_value(self.resume_seq)?);
        // No tools without a grant and a toolhost.
        d.insert("tools_json".into(), string_value("[]"));
        Ok(d)
    }

    /// `Note(s kind, s payload_json)`: an agent-side trace event, `note` or
    /// `plan`, stored with source `agent`.
    async fn note(&self, kind: String, payload_json: String) -> Result<(), Error> {
        self.require_hello()?;
        let kind: TraceKind = kind
            .parse()
            .map_err(|e| Error::InvalidArgument(format!("kind: {e}")))?;
        if !matches!(kind, TraceKind::Note | TraceKind::Plan) {
            return Err(Error::InvalidArgument(format!(
                "the agent reports only note and plan events, not {kind}"
            )));
        }
        let payload = TracePayload::from_json(kind, &payload_json)
            .map_err(|e| Error::InvalidArgument(format!("payload_json: {e}")))?;
        self.taskd()?
            .append_trace(&self.task, TraceSource::Agent, payload)
            .await
            .map(|_| ())
    }

    /// `Finish(s outcome, s result_surface_json)`: the agent's last call,
    /// `done` with the result, or the name of the catalog code the task
    /// failed with (`steps_exhausted`). Any catalog code is accepted, as
    /// the contract says; the task's reason keeps it only if an agent may
    /// report it and the exit status names the same reason
    /// ([`super::outcome::task_end`]), so `Finish("cancelled")` cannot make
    /// the task look cancelled (issue #125).
    fn finish(&self, outcome: &str, result_surface_json: String) -> Result<(), Error> {
        self.require_hello()?;
        let finished: Finished = outcome.parse().map_err(|_| {
            Error::InvalidArgument(format!(
                "outcome must be done or the name of a catalog code, not {outcome:?}"
            ))
        })?;
        if result_surface_json.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::InvalidArgument(format!(
                "the result is {} bytes, more than the limit of {MAX_DOCUMENT_BYTES}",
                result_surface_json.len()
            )));
        }
        if !result_surface_json.is_empty()
            && !serde_json::from_str::<serde_json::Value>(&result_surface_json)
                .is_ok_and(|v| v.is_object())
        {
            return Err(Error::InvalidArgument(
                "the result is not a JSON object".to_owned(),
            ));
        }
        let mut s = self
            .session
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if s.finished.is_some() {
            return Err(Error::IllegalTransition(
                "Finish was already called".to_owned(),
            ));
        }
        s.finished = Some((finished, result_surface_json));
        Ok(())
    }
}
