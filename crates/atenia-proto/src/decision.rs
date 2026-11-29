//! Decisions: questions to the person, with options and a binding
//! (`docs/architecture/dbus/Decisions1.md`).
//!
//! A decision of kind `grant`, `action` or `escalation` is **bound** to what
//! approving it allows; `Decide` must quote the bound digest, so approving one
//! decision can never authorize anything else (ADR-0005, T024).

use serde::{Deserialize, Serialize};

use crate::capability::{ActionName, Sha256Digest, ToolId};
use crate::enums::wire_enum;
use crate::id::{CallId, CheckId, DecisionId, GrantId, TaskId};
use crate::time::Timestamp;

wire_enum! {
    /// What a decision is about.
    pub enum DecisionKind ("decision kind") {
        /// A task's plan and proposed grant are ready.
        Grant = "grant",
        /// capd answered `needs_decision` for a call.
        Action = "action",
        /// routerd would send private content to a remote provider.
        Escalation = "escalation",
        /// Undo found paths it must not restore silently.
        UndoConflict = "undo_conflict",
    }
}

wire_enum! {
    /// The state of a decision. Only `pending` can be answered, and every
    /// other state is final.
    pub enum DecisionState ("decision state") {
        /// Waiting for the person.
        Pending = "pending",
        /// The person chose an approving option.
        Approved = "approved",
        /// The person chose `deny`.
        Denied = "denied",
        /// Past `ExpiresAt` without an answer.
        Expired = "expired",
        /// The task ended, was cancelled or was interrupted before the
        /// person decided.
        Withdrawn = "withdrawn",
    }
}

impl DecisionState {
    /// Whether the state is final.
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Pending)
    }

    /// Whether `self` may become `to`: only from `pending` to a final state.
    #[must_use]
    pub const fn can_transition_to(self, to: Self) -> bool {
        matches!(self, Self::Pending) && to.is_final()
    }
}

wire_enum! {
    /// Why a decision was raised (`org.atenia.Decision1.Reasons`).
    pub enum DecisionReason ("decision reason") {
        /// The action cannot be undone.
        Irreversible = "irreversible",
        /// The call follows untrusted content.
        UntrustedOrigin = "untrusted_origin",
        /// Private data could leave the machine.
        PrivateEgress = "private_egress",
        /// Private data would be written into a public directory.
        Declassify = "declassify",
        /// Private content would go to a remote model.
        RemoteEscalation = "remote_escalation",
        /// A plan and grant need approval.
        GrantApproval = "grant_approval",
        /// Undo found conflicting paths.
        UndoConflict = "undo_conflict",
    }
}

/// The ID of the option that approves (`grant`, `action`, `escalation`).
pub const APPROVE: &str = "approve";
/// The ID of the option that denies (`grant`, `action`, `escalation`).
pub const DENY: &str = "deny";

/// One answer the person can give.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionOption {
    /// Stable ID, for example `approve`.
    pub id: String,
    /// Short label, from a fixed template.
    pub label: String,
    /// What choosing it does; the recommended option says why.
    pub description: String,
    /// Whether this is the recommendation.
    pub recommended: bool,
}

/// What approving a decision allows (`org.atenia.Decision1.Binding`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Binding {
    /// The proposed grant.
    Grant {
        /// SHA-256 of the canonical grant request shown in `Arguments`.
        grant_request_digest: Sha256Digest,
    },
    /// One call capd answered with `needs_decision`.
    Action {
        /// The grant.
        grant_id: GrantId,
        /// The tool.
        tool: ToolId,
        /// The action.
        action: ActionName,
        /// The digest capd computed.
        args_digest: Sha256Digest,
        /// The check that answered `needs_decision`.
        check_id: CheckId,
    },
    /// One model call to a remote provider.
    Escalation {
        /// Provider ID.
        provider: crate::routing::ProviderId,
        /// Model ID.
        model: String,
        /// The call.
        call_id: CallId,
    },
    /// Undo conflicts; the digest is that of `Arguments`.
    UndoConflict,
}

impl Binding {
    /// The kind of decision this binding belongs to.
    #[must_use]
    pub const fn kind(&self) -> DecisionKind {
        match self {
            Self::Grant { .. } => DecisionKind::Grant,
            Self::Action { .. } => DecisionKind::Action,
            Self::Escalation { .. } => DecisionKind::Escalation,
            Self::UndoConflict => DecisionKind::UndoConflict,
        }
    }

    /// The digest `Decide` must quote, given the SHA-256 of the decision's
    /// `Arguments` (used for `escalation` and `undo_conflict`).
    #[must_use]
    pub fn digest<'a>(&'a self, arguments_digest: &'a Sha256Digest) -> &'a Sha256Digest {
        match self {
            Self::Grant {
                grant_request_digest,
            } => grant_request_digest,
            Self::Action { args_digest, .. } => args_digest,
            Self::Escalation { .. } | Self::UndoConflict => arguments_digest,
        }
    }
}

/// An argument value that appeared in untrusted content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Highlight {
    /// RFC 6901 pointer into `Arguments`.
    pub json_pointer: String,
    /// Where the value came from, for example a host name.
    pub origin: String,
}

/// A decision as taskd stores it and `org.atenia.Decision1` presents it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// Decision ID.
    pub id: DecisionId,
    /// The task it belongs to.
    pub task_id: TaskId,
    /// Its state.
    pub state: DecisionState,
    /// When it was raised.
    pub created_at: Timestamp,
    /// When it expires unanswered.
    pub expires_at: Timestamp,
    /// When it was answered, expired or withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<Timestamp>,
    /// Whether the bound action cannot be undone.
    pub irreversible: bool,
    /// Short question from a fixed template.
    pub title: String,
    /// Why it was raised, from fixed templates.
    pub explanation: String,
    /// Reason codes.
    pub reasons: Vec<DecisionReason>,
    /// The possible answers.
    pub options: Vec<DecisionOption>,
    /// The ID of the recommended option.
    pub recommendation: String,
    /// What approving allows; its variant is the decision's kind.
    pub binding: Binding,
    /// The bound content as canonical JSON (RFC 8785), shown verbatim.
    pub arguments: String,
    /// Values that came from untrusted content.
    #[serde(default)]
    pub highlights: Vec<Highlight>,
    /// The option the person chose, once answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen: Option<String>,
}

/// A decision whose fields contradict each other.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid decision: {0}")]
pub struct InvalidDecision(pub &'static str);

impl Decision {
    /// The kind, from the binding.
    #[must_use]
    pub const fn kind(&self) -> DecisionKind {
        self.binding.kind()
    }

    /// Checks the rules of `Decisions1`: option IDs are distinct; `approve`
    /// and `deny` exist for `grant`, `action` and `escalation`; exactly the
    /// recommended option is flagged `recommended`; the expiry follows the
    /// creation; a final decision has `decided_at` and a pending one has not;
    /// a chosen option exists.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidDecision`] naming the first rule that fails.
    pub fn validate(&self) -> Result<(), InvalidDecision> {
        let has = |id: &str| self.options.iter().any(|o| o.id == id);
        for (i, o) in self.options.iter().enumerate() {
            if self.options[..i].iter().any(|p| p.id == o.id) {
                return Err(InvalidDecision("option IDs must be distinct"));
            }
        }
        if self.kind() != DecisionKind::UndoConflict && !(has(APPROVE) && has(DENY)) {
            return Err(InvalidDecision("approve and deny must be options"));
        }
        if !has(&self.recommendation) {
            return Err(InvalidDecision("the recommendation must be an option"));
        }
        if self
            .options
            .iter()
            .any(|o| o.recommended != (o.id == self.recommendation))
        {
            return Err(InvalidDecision("only the recommendation is recommended"));
        }
        if self.expires_at <= self.created_at {
            return Err(InvalidDecision("a decision expires after it is created"));
        }
        if self.state.is_final() != self.decided_at.is_some() {
            return Err(InvalidDecision(
                "decided_at is set exactly for final states",
            ));
        }
        if let Some(chosen) = &self.chosen
            && !has(chosen)
        {
            return Err(InvalidDecision("the chosen option must exist"));
        }
        self.validate_answer()
    }

    /// Ties `state` to `chosen` (follow-up #44): an answered decision
    /// (`approved`, `denied`) has a chosen option and no other state has
    /// one; for `grant`, `action` and `escalation`, `denied` is exactly the
    /// choice of `deny` and `approved` the choice of any other option. An
    /// `undo_conflict` has no `deny` and is never `denied`.
    fn validate_answer(&self) -> Result<(), InvalidDecision> {
        let answered = matches!(self.state, DecisionState::Approved | DecisionState::Denied);
        let Some(chosen) = &self.chosen else {
            return if answered {
                Err(InvalidDecision("an answered decision has a chosen option"))
            } else {
                Ok(())
            };
        };
        if !answered {
            return Err(InvalidDecision(
                "only an approved or denied decision has a chosen option",
            ));
        }
        let denies = chosen == DENY;
        match (self.kind(), self.state) {
            (DecisionKind::UndoConflict, DecisionState::Denied) => {
                Err(InvalidDecision("an undo_conflict decision is never denied"))
            }
            (DecisionKind::UndoConflict, _) => Ok(()),
            (_, DecisionState::Denied) if !denies => {
                Err(InvalidDecision("a denied decision has chosen deny"))
            }
            (_, DecisionState::Approved) if denies => {
                Err(InvalidDecision("an approved decision has not chosen deny"))
            }
            _ => Ok(()),
        }
    }
}
