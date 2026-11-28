//! Routing of model calls (ADR-0007).
//!
//! Every model call yields a [`RoutingDecision`]: which rule of routerd's
//! table matched, the inputs that decided it (labels, never content), where
//! the call went and what it cost. It is the `routing` event of the call's
//! stream, the `routing` trace event, and the answer of
//! `Router1.GetRoutingDecision` (`atenia.routing/1`).

use serde::{Deserialize, Serialize};

use crate::capability::{Money, RemotePolicy, SyntaxError, ToolId};
use crate::document::Document;
use crate::enums::wire_enum;
use crate::id::{CallId, DecisionId, TaskId};
use crate::label::Confidentiality;
use crate::task::TaskClass;

/// The ID of a configured model provider (`Router1.AddProvider`).
///
/// It names the provider's configuration and credential files (ADR-0007), so
/// it has the syntax of a [`ToolId`]: 1 to 64 lower-case letters, digits,
/// `.`, `_` and `-`, starting with a letter or digit. No path separator or
/// `..` can appear in it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderId(String);

impl ProviderId {
    /// Parses and validates a provider ID.
    ///
    /// # Errors
    ///
    /// Returns [`SyntaxError`] for a string that is not a valid ID.
    pub fn parse(s: &str) -> Result<Self, SyntaxError> {
        ToolId::parse(s)
            .map(|t| Self(t.into()))
            .map_err(|e| SyntaxError {
                kind: "provider ID",
                ..e
            })
    }

    /// The ID as written on the wire.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for ProviderId {
    type Err = SyntaxError;

    fn from_str(s: &str) -> Result<Self, SyntaxError> {
        Self::parse(s)
    }
}

impl TryFrom<String> for ProviderId {
    type Error = SyntaxError;

    fn try_from(s: String) -> Result<Self, SyntaxError> {
        Self::parse(&s)
    }
}

impl From<ProviderId> for String {
    fn from(p: ProviderId) -> String {
        p.0
    }
}

impl std::fmt::Display for ProviderId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

wire_enum! {
    /// The person's privacy mode (ADR-0007). These values keep the
    /// hyphenated spelling of ADR-0007, the one exception to snake case.
    pub enum PrivacyMode ("privacy mode") {
        /// Never remote.
        LocalOnly = "local-only",
        /// Local first; private content goes remote only after a decision.
        PreferLocal = "prefer-local",
        /// Remote for the classes the vendor table marks, local for the rest.
        PreferRemote = "prefer-remote",
    }
}

impl PrivacyMode {
    /// Whether `self` is at least as strict as `other`. A task may override
    /// the mode only towards stricter (`Tasks1.Create`, option
    /// `privacy_mode`).
    #[must_use]
    pub const fn is_at_least_as_strict_as(self, other: Self) -> bool {
        const fn rank(m: PrivacyMode) -> u8 {
            match m {
                PrivacyMode::LocalOnly => 2,
                PrivacyMode::PreferLocal => 1,
                PrivacyMode::PreferRemote => 0,
            }
        }
        rank(self) >= rank(other)
    }
}

wire_enum! {
    /// The state of the local model runtime (`Router1.LocalStatus`).
    pub enum LocalStatus ("local status") {
        /// Loaded and answering.
        Ready = "ready",
        /// Being loaded.
        Loading = "loading",
        /// Installed but failing.
        Unavailable = "unavailable",
        /// No local model installed.
        Absent = "absent",
    }
}

wire_enum! {
    /// The machine's hardware tier (`Router1.HardwareTier`, T016).
    pub enum HardwareTier ("hardware tier") {
        /// The minimum tier.
        Minimum = "minimum",
        /// The recommended tier.
        Recommended = "recommended",
        /// The comfortable tier.
        Comfortable = "comfortable",
    }
}

wire_enum! {
    /// Where a call went.
    pub enum RoutingOutcome ("routing outcome") {
        /// To the local model.
        Local = "local",
        /// To a remote provider.
        Remote = "remote",
        /// Nowhere yet: an `escalation` decision is needed.
        NeedsDecision = "needs_decision",
        /// Nowhere: the policy forbids every route (for example `local-only`
        /// with no local model).
        Refused = "refused",
    }
}

wire_enum! {
    /// Why a call escalated from local to remote. ADR-0007 names one
    /// cause; others are compatible additions.
    pub enum EscalationReason ("escalation reason") {
        /// The local result failed its self-check.
        SelfCheckFailed = "self_check_failed",
        /// The local model is absent, loading or failing, so the call could
        /// not be tried locally (OVERVIEW section 5: without a usable local
        /// model the system sends everything to the remote model).
        LocalUnavailable = "local_unavailable",
    }
}

/// The inputs that decided a route, as labels and states, never content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingInputs {
    /// Class of the call.
    pub class: TaskClass,
    /// Confidentiality of the request's content, from taskd.
    pub confidentiality: Confidentiality,
    /// The grant's `scope.model.remote`.
    pub remote: RemotePolicy,
    /// Health of the local runtime.
    pub local_status: LocalStatus,
}

/// Tokens and cost of one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallUsage {
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Estimated cost from the provider's dated price table; absent for
    /// local calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_cost: Option<Money>,
}

/// The record of how one model call was routed (`atenia.routing/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingDecision {
    /// The call.
    pub call_id: CallId,
    /// The task it belongs to.
    pub task_id: TaskId,
    /// The privacy mode in force.
    pub mode: PrivacyMode,
    /// The ID of the rule that matched in routerd's table.
    pub rule: String,
    /// The inputs that decided it.
    pub inputs: RoutingInputs,
    /// Where the call went.
    pub outcome: RoutingOutcome,
    /// Provider ID; absent for local calls and refusals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderId>,
    /// Model ID; absent for refusals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Why it escalated, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation: Option<EscalationReason>,
    /// The `escalation` decision that allowed private content to go to a
    /// remote provider under `prefer-local`, if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_decision: Option<DecisionId>,
    /// Tokens and cost, once the call finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<CallUsage>,
}

impl Document for RoutingDecision {
    const SCHEMA: &'static str = "atenia.routing/1";
}

#[cfg(test)]
mod tests {
    use super::PrivacyMode;

    #[test]
    fn strictness_order() {
        use PrivacyMode::{LocalOnly, PreferLocal, PreferRemote};
        assert!(LocalOnly.is_at_least_as_strict_as(PreferLocal));
        assert!(PreferLocal.is_at_least_as_strict_as(PreferRemote));
        assert!(!PreferRemote.is_at_least_as_strict_as(PreferLocal));
        assert!(!PreferLocal.is_at_least_as_strict_as(LocalOnly));
        for &m in PrivacyMode::ALL {
            assert!(m.is_at_least_as_strict_as(m));
        }
    }
}
