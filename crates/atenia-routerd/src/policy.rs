//! The routing policy (ADR-0007, "Routing policy"; threat model C51): a
//! deterministic, ordered rule table in code. The first rule whose condition
//! holds decides, so the table can be tested exhaustively
//! (`tests/policy.rs` walks every combination of inputs).
//!
//! The table is asked twice at most for one call: at the start
//! ([`Stage::Initial`]) and, when the local attempt failed, again with
//! [`Stage::LocalFailed`]. Every rule that sends a call to a remote provider
//! requires that the grant allows remote calls and that a remote provider
//! with a key is configured; under `local-only` no rule does; under
//! `prefer-local` private content reaches a remote provider only when the
//! person approved an `escalation` decision.

use atenia_proto::capability::RemotePolicy;
use atenia_proto::catalog::Code;
use atenia_proto::label::Confidentiality;
use atenia_proto::routing::{EscalationReason, LocalStatus, PrivacyMode};

/// Which question the table answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    /// Where the call goes first.
    Initial,
    /// Where it goes after the local attempt failed its self-check (after
    /// one retry) or the local runtime failed.
    LocalFailed,
}

/// The inputs of one decision. They are labels and states, never content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyInputs {
    /// The effective privacy mode: the stricter of the person's and the
    /// task's.
    pub mode: PrivacyMode,
    /// Confidentiality of the request's content.
    pub confidentiality: Confidentiality,
    /// The grant's `scope.model.remote`; `deny` without a grant.
    pub remote: RemotePolicy,
    /// Health of the local runtime.
    pub local_status: LocalStatus,
    /// Whether a remote provider with a stored key is configured.
    pub remote_available: bool,
    /// Whether the vendor table marks the call's class remote-preferred.
    pub remote_preferred: bool,
    /// Whether the person approved an `escalation` decision for this task.
    pub escalation_approved: bool,
    /// Which question.
    pub stage: Stage,
}

impl PolicyInputs {
    fn local_ready(self) -> bool {
        self.stage == Stage::Initial && self.local_status == LocalStatus::Ready
    }

    fn remote_possible(self) -> bool {
        self.remote == RemotePolicy::Allow && self.remote_available
    }

    /// Why a call that leaves the local model escalates.
    fn escalation(self) -> EscalationReason {
        match self.stage {
            Stage::LocalFailed => EscalationReason::SelfCheckFailed,
            Stage::Initial => EscalationReason::LocalUnavailable,
        }
    }

    /// The code of a refusal after the local model could not answer.
    fn local_failure(self) -> Code {
        match self.stage {
            Stage::LocalFailed => Code::ProviderError,
            Stage::Initial => Code::Unavailable,
        }
    }
}

/// Where a call goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// To the local model.
    Local,
    /// To the remote provider, escalating for this reason if it does.
    Remote {
        /// `None` when remote is the first choice.
        escalation: Option<EscalationReason>,
    },
    /// Nowhere until the person decides an `escalation`.
    NeedsDecision {
        /// Why the call would escalate.
        escalation: EscalationReason,
    },
    /// Nowhere: the call fails with this catalog code.
    Refused(Code),
}

/// One rule of the table.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Its stable ID, recorded in every routing decision it makes.
    pub id: &'static str,
    when: fn(&PolicyInputs) -> bool,
    route: fn(&PolicyInputs) -> Route,
}

impl Rule {
    /// The route this rule gives `inputs`.
    #[must_use]
    pub fn route(&self, inputs: &PolicyInputs) -> Route {
        (self.route)(inputs)
    }
}

use PrivacyMode::{LocalOnly, PreferLocal, PreferRemote};

/// The table, first match wins. The last rule matches everything, so every
/// input has a decision.
pub const RULES: &[Rule] = &[
    // local-only: never remote.
    Rule {
        id: "local_only.local",
        when: |i| i.mode == LocalOnly && i.local_ready(),
        route: |_| Route::Local,
    },
    Rule {
        id: "local_only.refuse",
        when: |i| i.mode == LocalOnly,
        route: |i| {
            Route::Refused(match i.stage {
                Stage::Initial => Code::PolicyDenied,
                Stage::LocalFailed => Code::ProviderError,
            })
        },
    },
    // prefer-remote: remote for remote-preferred classes, local for the
    // rest, remote when local cannot answer. Private content may go remote.
    Rule {
        id: "prefer_remote.remote_class",
        when: |i| {
            i.mode == PreferRemote
                && i.stage == Stage::Initial
                && i.remote_preferred
                && i.remote_possible()
        },
        route: |_| Route::Remote { escalation: None },
    },
    Rule {
        id: "prefer_remote.local",
        when: |i| i.mode == PreferRemote && i.local_ready(),
        route: |_| Route::Local,
    },
    Rule {
        id: "prefer_remote.escalate",
        when: |i| i.mode == PreferRemote && i.remote_possible(),
        route: |i| Route::Remote {
            escalation: Some(i.escalation()),
        },
    },
    Rule {
        id: "prefer_remote.refuse",
        when: |i| i.mode == PreferRemote,
        route: |i| Route::Refused(i.local_failure()),
    },
    // prefer-local: local first; remote only when local cannot answer, the
    // grant allows it and the content is public or the person approved.
    Rule {
        id: "prefer_local.local",
        when: |i| i.mode == PreferLocal && i.local_ready(),
        route: |_| Route::Local,
    },
    Rule {
        id: "prefer_local.grant_denies_remote",
        when: |i| i.mode == PreferLocal && i.remote == RemotePolicy::Deny,
        route: |i| Route::Refused(i.local_failure()),
    },
    Rule {
        id: "prefer_local.no_remote_provider",
        when: |i| i.mode == PreferLocal && !i.remote_available,
        route: |i| Route::Refused(i.local_failure()),
    },
    Rule {
        id: "prefer_local.private_needs_decision",
        when: |i| {
            i.mode == PreferLocal
                && i.confidentiality == Confidentiality::Private
                && !i.escalation_approved
        },
        route: |i| Route::NeedsDecision {
            escalation: i.escalation(),
        },
    },
    Rule {
        id: "prefer_local.escalate",
        when: |i| i.mode == PreferLocal,
        route: |i| Route::Remote {
            escalation: Some(i.escalation()),
        },
    },
];

/// The first rule that matches `inputs`, and its route.
#[must_use]
pub fn decide(inputs: &PolicyInputs) -> (&'static Rule, Route) {
    // The three modes are exhaustive and each section ends with a rule that
    // matches its whole mode, so `find` always succeeds; the fallback keeps
    // a future gap failing closed rather than panicking.
    RULES
        .iter()
        .find(|r| (r.when)(inputs))
        .map_or((&FALLBACK, Route::Refused(Code::Internal)), |r| {
            (r, r.route(inputs))
        })
}

const FALLBACK: Rule = Rule {
    id: "no_rule",
    when: |_| true,
    route: |_| Route::Refused(Code::Internal),
};
