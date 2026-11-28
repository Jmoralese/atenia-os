//! Tool calls and their results, as taskd records them (`TaskRuntime1.ToolCall`,
//! the `tool_call` and `tool_result` trace events).
//!
//! A [`ToolCall`] is what the agent asked for, labelled with the context
//! label taskd computed at that moment (ADR-0012). A [`ToolResult`] is what
//! the agent gets back. Only results that come from a tool carry a label, and
//! taskd sets it from the manifest and the sandbox's paths; nothing a tool or
//! the toolhost returns is a label (ADR-0012).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::capability::{ActionName, Arguments, ToolId};
use crate::catalog::Code;
use crate::enums::wire_enum;
use crate::id::DecisionId;
use crate::label::Label;

/// One call the agent asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    /// The tool.
    pub tool: ToolId,
    /// The action (the MCP tool name).
    pub action: ActionName,
    /// The arguments exactly as the model produced them, which taskd passes
    /// to capd's `Check` unchanged. capd parses and canonicalizes them
    /// itself; these are never the bytes that run.
    pub arguments: Arguments,
    /// The context label at the moment of the call (ADR-0012).
    pub label: Label,
}

wire_enum! {
    /// The `outcome` of `TaskRuntime1.ToolCall`.
    pub enum ToolOutcome ("tool outcome") {
        /// The tool ran and succeeded.
        Ok = "ok",
        /// The tool ran and reported an error (MCP `isError`), or taskd
        /// refused to forward the call (`path_unresolvable`).
        ToolError = "tool_error",
        /// capd denied the call.
        Denied = "denied",
        /// The call waits for a decision.
        NeedsDecision = "needs_decision",
    }
}

/// What a tool call returned to the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolResult {
    /// The tool succeeded; `result` is the MCP result.
    Ok {
        /// The MCP `CallToolResult` as a parsed JSON value. Parsing keeps
        /// the last of two members with the same name and reads integers
        /// beyond `u64` as floating point; capd never checks results, so
        /// nothing is decided on these bytes. (It is not a [`RawJson`]
        /// because this enum is internally tagged, and serde buffers the
        /// fields of such an enum before reading them.)
        ///
        /// [`RawJson`]: crate::document::RawJson
        result: Value,
        /// The label taskd gave the result.
        label: Label,
    },
    /// The tool failed, or taskd refused to forward the call.
    ToolError {
        /// The MCP result with `isError`, or `null` when taskd refused the
        /// call before it reached the tool.
        result: Value,
        /// Set when taskd refused the call itself (`path_unresolvable`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<Code>,
        /// The label taskd gave the result.
        label: Label,
    },
    /// capd denied the call; the model sees a refusal with this reason.
    Denied {
        /// The catalog code of the `deny` verdict.
        reason: Code,
    },
    /// The call waits for the person.
    NeedsDecision {
        /// The decision taskd raised.
        decision_id: DecisionId,
    },
}

impl ToolResult {
    /// The outcome as `TaskRuntime1.ToolCall` reports it.
    #[must_use]
    pub const fn outcome(&self) -> ToolOutcome {
        match self {
            Self::Ok { .. } => ToolOutcome::Ok,
            Self::ToolError { .. } => ToolOutcome::ToolError,
            Self::Denied { .. } => ToolOutcome::Denied,
            Self::NeedsDecision { .. } => ToolOutcome::NeedsDecision,
        }
    }

    /// The label of the result, for outcomes that put content into the
    /// context. A refusal or a pending decision adds only AtenIA's own text.
    #[must_use]
    pub const fn label(&self) -> Option<Label> {
        match self {
            Self::Ok { label, .. } | Self::ToolError { label, .. } => Some(*label),
            Self::Denied { .. } | Self::NeedsDecision { .. } => None,
        }
    }
}
