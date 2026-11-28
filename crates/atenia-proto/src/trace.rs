//! A task's trace: the ordered record of what happened (`Task1.GetTrace`).
//!
//! Each [`TraceEvent`] has a sequence number, a time, a source and a typed
//! payload. On D-Bus an event is `(seq, kind, at, source, payload_json)`,
//! where `payload_json` is a document whose schema is
//! `atenia.trace/<kind>/1` ([`TracePayload::to_wire`],
//! [`TracePayload::from_wire`]).
//!
//! Traces stay on the person's machine and are shown to them, so payloads may
//! hold content (tool arguments, results); signals never do (ADR-0003).

use serde::{Deserialize, Serialize};

use crate::capability::{Capability, Sha256Digest, Verdict};
use crate::catalog::Code;
use crate::decision::{DecisionKind, DecisionState};
use crate::document::{Document, DocumentError};
use crate::enums::{UnknownValue, wire_enum};
use crate::id::{CallId, CheckId, DecisionId};
use crate::label::Label;
use crate::routing::RoutingDecision;
use crate::task::{Plan, TaskClass, TaskState};
use crate::time::Timestamp;
use crate::tool::{ToolCall, ToolResult};

wire_enum! {
    /// The kind of a trace event.
    pub enum TraceKind ("trace kind") {
        /// The plan was produced or changed.
        Plan = "plan",
        /// A model call was made.
        ModelCall = "model_call",
        /// A model call was routed.
        Routing = "routing",
        /// The agent asked for a tool call.
        ToolCall = "tool_call",
        /// A tool call returned.
        ToolResult = "tool_result",
        /// capd checked a call.
        Check = "check",
        /// A decision was raised or answered.
        Decision = "decision",
        /// The task changed state.
        State = "state",
        /// A short note.
        Note = "note",
    }
}

wire_enum! {
    /// Who wrote a trace event. Events from the agent come from a process
    /// that reads model output, so shells mark them as such.
    pub enum TraceSource ("trace source") {
        /// taskd.
        Taskd = "taskd",
        /// The agent, through `TaskRuntime1.Note`.
        Agent = "agent",
    }
}

/// Payload of a `plan` event (`atenia.trace/plan/1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanEvent {
    /// The plan.
    pub plan: Plan,
}

/// Payload of a `model_call` event (`atenia.trace/model_call/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCallEvent {
    /// The call.
    pub call_id: CallId,
    /// Its class.
    pub class: TaskClass,
    /// The join of the labels of its messages.
    pub label: Label,
    /// Number of messages sent.
    pub messages: u32,
}

/// Payload of a `routing` event (`atenia.trace/routing/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingEvent {
    /// The routing decision.
    pub decision: RoutingDecision,
}

/// Payload of a `tool_call` event (`atenia.trace/tool_call/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallEvent {
    /// The call as the agent asked for it, with its label.
    pub call: ToolCall,
}

/// Payload of a `tool_result` event (`atenia.trace/tool_result/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResultEvent {
    /// The check that allowed the call, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_id: Option<CheckId>,
    /// What the agent got back.
    pub result: ToolResult,
}

/// Payload of a `check` event (`atenia.trace/check/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckEvent {
    /// The audit record of the check.
    pub check_id: CheckId,
    /// The tool and action checked.
    pub capability: Capability,
    /// capd's verdict.
    pub verdict: Verdict,
    /// The digest capd computed.
    pub args_digest: Sha256Digest,
}

/// Payload of a `decision` event (`atenia.trace/decision/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionEvent {
    /// The decision.
    pub decision_id: DecisionId,
    /// Its kind.
    pub kind: DecisionKind,
    /// Its state after the event.
    pub state: DecisionState,
    /// The option chosen, when answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen: Option<String>,
    /// The systemd unit of the process that answered (`Decide`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_unit: Option<String>,
    /// The person's note (`Decide` option `note`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Payload of a `state` event (`atenia.trace/state/1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateEvent {
    /// The state before.
    pub from: TaskState,
    /// The state after.
    pub to: TaskState,
    /// The catalog code of the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Code>,
}

/// Payload of a `note` event (`atenia.trace/note/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteEvent {
    /// Plain text.
    pub text: String,
}

macro_rules! trace_payloads {
    ($( $variant:ident($ty:ty) = $schema:literal, )+) => {
        $(
            impl Document for $ty {
                const SCHEMA: &'static str = $schema;
            }
        )+

        /// The typed payload of a trace event; its variant is the event's kind.
        #[derive(Debug, Clone, PartialEq)]
        pub enum TracePayload {
            $(
                #[doc = concat!("`", $schema, "`.")]
                $variant($ty),
            )+
        }

        impl TracePayload {
            /// The kind of event this payload belongs to.
            #[must_use]
            pub const fn kind(&self) -> TraceKind {
                match self {
                    $(Self::$variant(_) => TraceKind::$variant,)+
                }
            }

            /// The payload as the JSON document of `GetTrace`.
            ///
            /// # Errors
            ///
            /// Returns [`DocumentError`] if the document cannot be written.
            pub fn to_json(&self) -> Result<String, DocumentError> {
                match self {
                    $(Self::$variant(p) => p.to_json(),)+
                }
            }

            /// Reads the payload of an event of `kind`; the document's schema
            /// must be that kind's.
            ///
            /// # Errors
            ///
            /// Returns [`DocumentError`] for a document of another schema or
            /// content that does not match it.
            pub fn from_json(kind: TraceKind, json: &str) -> Result<Self, DocumentError> {
                Ok(match kind {
                    $(TraceKind::$variant => Self::$variant(<$ty>::from_json(json)?),)+
                })
            }
        }
    };
}

trace_payloads! {
    Plan(PlanEvent) = "atenia.trace/plan/1",
    ModelCall(ModelCallEvent) = "atenia.trace/model_call/1",
    Routing(RoutingEvent) = "atenia.trace/routing/1",
    ToolCall(ToolCallEvent) = "atenia.trace/tool_call/1",
    ToolResult(ToolResultEvent) = "atenia.trace/tool_result/1",
    Check(CheckEvent) = "atenia.trace/check/1",
    Decision(DecisionEvent) = "atenia.trace/decision/1",
    State(StateEvent) = "atenia.trace/state/1",
    Note(NoteEvent) = "atenia.trace/note/1",
}

/// One event of a task's trace.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceEvent {
    /// Position in the trace, from 1, without gaps.
    pub seq: u64,
    /// When it happened.
    pub at: Timestamp,
    /// Who wrote it.
    pub source: TraceSource,
    /// What happened.
    pub payload: TracePayload,
}

/// A D-Bus trace event that cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    /// A string is not a known value.
    #[error(transparent)]
    Unknown(#[from] UnknownValue),
    /// The payload does not match its kind.
    #[error(transparent)]
    Document(#[from] DocumentError),
    /// `seq` or `at` is zero.
    #[error("trace events have a non-zero sequence number and time")]
    Zero,
}

/// A trace event as `GetTrace` returns it: `(seq, kind, at, source,
/// payload_json)`.
pub type WireTraceEvent = (u64, String, u64, String, String);

impl TraceEvent {
    /// The kind, from the payload.
    #[must_use]
    pub const fn kind(&self) -> TraceKind {
        self.payload.kind()
    }

    /// The event as `GetTrace` returns it.
    ///
    /// # Errors
    ///
    /// Returns [`DocumentError`] if the payload cannot be written.
    pub fn to_wire(&self) -> Result<WireTraceEvent, DocumentError> {
        Ok((
            self.seq,
            self.kind().as_str().to_owned(),
            self.at.as_micros(),
            self.source.as_str().to_owned(),
            self.payload.to_json()?,
        ))
    }

    /// Reads an event as `GetTrace` returns it.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError`] for unknown strings, zero numbers or a payload
    /// that does not match its kind.
    pub fn from_wire(event: &WireTraceEvent) -> Result<Self, TraceError> {
        let (seq, kind, at, source, payload) = event;
        if *seq == 0 {
            return Err(TraceError::Zero);
        }
        let kind: TraceKind = kind.parse()?;
        Ok(Self {
            seq: *seq,
            at: Timestamp::from_wire(*at).ok_or(TraceError::Zero)?,
            source: source.parse()?,
            payload: TracePayload::from_json(kind, payload)?,
        })
    }
}
