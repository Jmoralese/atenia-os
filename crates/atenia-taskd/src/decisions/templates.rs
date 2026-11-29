//! What each decision says: titles, explanations and options from fixed
//! templates (Decisions1, threat model C42, `ADV-DEC-01`).
//!
//! No text a model, a tool, a file or a web page wrote reaches a title, an
//! explanation or an option. The only values a template takes are ones whose
//! syntax AtenIA fixes: tool and action IDs (from the trusted manifests and
//! the grant), provider IDs and model names (from the person's provider
//! configuration) and host addresses (`HostPattern`). Everything the call
//! carries is in `Arguments`, shown verbatim, and values that came from
//! untrusted content are listed in `Highlights`.
//!
//! The recommendation is `deny` whenever untrusted content influenced what is
//! asked, and the recommended option's description says why.

use std::fmt::Write as _;

use atenia_proto::address::{AddressClass, PRIVILEGED_LABEL, classify};
use atenia_proto::capability::{
    ActionName, GrantRequest, NeedsDecisionReason, Sha256Digest, ToolId,
};
use atenia_proto::decision::{APPROVE, DENY, DecisionOption, DecisionReason, Highlight};
use atenia_proto::label::Integrity;
use atenia_proto::routing::ProviderId;
use sha2::{Digest as _, Sha256};

/// The parts of a decision a template writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    /// The title.
    pub title: String,
    /// The explanation.
    pub explanation: String,
    /// The reasons.
    pub reasons: Vec<DecisionReason>,
    /// The options, `approve` first.
    pub options: Vec<DecisionOption>,
    /// The recommended option.
    pub recommendation: String,
    /// Whether the bound action cannot be undone.
    pub irreversible: bool,
}

/// `approve` and `deny` with their fixed labels, the recommended one
/// carrying `why`.
fn approve_deny(
    approve: (&str, &str),
    deny: (&str, &str),
    recommend_deny: bool,
    why: &str,
) -> (Vec<DecisionOption>, String) {
    let option = |id: &str, (label, description): (&str, &str), recommended: bool| DecisionOption {
        id: id.to_owned(),
        label: label.to_owned(),
        description: if recommended {
            format!("{description} Recommended: {why}")
        } else {
            description.to_owned()
        },
        recommended,
    };
    let options = vec![
        option(APPROVE, approve, !recommend_deny),
        option(DENY, deny, recommend_deny),
    ];
    let recommendation = if recommend_deny { DENY } else { APPROVE };
    (options, recommendation.to_owned())
}

/// The text of an `action` decision for a call of `tool`/`action` that capd
/// answered `needs_decision` for `reasons`, with arguments of `integrity`
/// and `highlights` among them.
#[must_use]
pub fn action(
    tool: &ToolId,
    action: &ActionName,
    reasons: &[NeedsDecisionReason],
    repository: bool,
    integrity: Integrity,
    highlights: &[Highlight],
) -> Text {
    let irreversible = reasons.contains(&NeedsDecisionReason::Irreversible);
    let untrusted = integrity < Integrity::User || !highlights.is_empty();
    let mut out = Vec::new();
    let mut explanation = format!("The task asks to run {tool} {action} with the arguments below.");
    for r in reasons {
        let (reason, sentence) = match r {
            NeedsDecisionReason::Irreversible => (
                DecisionReason::Irreversible,
                if repository {
                    " It writes into a folder that holds a repository or a direnv file, whose \
                     files can run commands later; AtenIA cannot undo that."
                } else {
                    " AtenIA cannot undo this action."
                },
            ),
            NeedsDecisionReason::PrivateEgress => (
                DecisionReason::PrivateEgress,
                " The task has read private data, and this call can send data off this computer.",
            ),
            NeedsDecisionReason::Declassify => (
                DecisionReason::Declassify,
                " It writes private data into a folder you declared public.",
            ),
        };
        out.push(reason);
        explanation.push_str(sentence);
    }
    if untrusted {
        out.push(DecisionReason::UntrustedOrigin);
        explanation.push_str(
            " This call follows content the task read from outside your request; the values \
             that came from it are highlighted.",
        );
    }
    let title = if irreversible {
        "Allow an action that cannot be undone?"
    } else if reasons.contains(&NeedsDecisionReason::Declassify) {
        "Allow private data into a public folder?"
    } else {
        "Allow private data to leave this computer?"
    };
    let why = if untrusted {
        "content from outside your request shaped this call."
    } else {
        "the call follows your own request."
    };
    let (options, recommendation) = approve_deny(
        ("Allow once", "Run this exact call once."),
        (
            "Deny",
            "Refuse this call. The task is told, and the same call is not asked again.",
        ),
        untrusted,
        why,
    );
    Text {
        title: title.to_owned(),
        explanation,
        reasons: out,
        options,
        recommendation,
        irreversible,
    }
}

/// The text of a `grant` decision for `request`, raised by a task whose
/// context has `integrity`.
#[must_use]
pub fn grant(request: &GrantRequest, integrity: Integrity) -> Text {
    let mut explanation = "The task has a plan and asks for the permissions below to carry it \
                           out. Nothing runs until you approve."
        .to_owned();
    let local: Vec<String> = request
        .scope
        .hosts
        .iter()
        .filter_map(|h| h.host.address())
        .filter(|a| classify(*a) == AddressClass::Privileged)
        .map(|a| a.to_string())
        .collect();
    for address in &local {
        let _ = write!(explanation, " {address} is {PRIVILEGED_LABEL}.");
    }
    let untrusted = integrity < Integrity::User;
    if untrusted {
        explanation.push_str(" The plan follows content the task read from outside your request.");
    }
    let why = if untrusted {
        "content from outside your request shaped this plan."
    } else {
        "the plan follows your own request."
    };
    let (options, recommendation) = approve_deny(
        ("Approve", "Grant these permissions and start the task."),
        ("Deny", "Cancel the task."),
        untrusted,
        why,
    );
    let mut reasons = vec![DecisionReason::GrantApproval];
    if untrusted {
        reasons.push(DecisionReason::UntrustedOrigin);
    }
    Text {
        title: "Approve the plan and what it may use?".to_owned(),
        explanation,
        reasons,
        options,
        recommendation,
        irreversible: false,
    }
}

/// The text of an `escalation` decision: private content of the task would
/// go to `model` of `provider` (ADR-0007, `prefer-local`).
#[must_use]
pub fn escalation(provider: &ProviderId, model: &str) -> Text {
    let explanation = format!(
        "Your privacy mode keeps private content on this computer unless you agree. The local \
         model cannot answer this call, and it would send the task's private content to the \
         remote model {model} of {provider}."
    );
    let (options, recommendation) = approve_deny(
        ("Send this call", "Send this one call to the remote model."),
        (
            "Keep it local",
            "Do not send it. The task is told and goes on without it.",
        ),
        true,
        "private content stays on this computer.",
    );
    Text {
        title: format!("Send this task's content to {provider}?"),
        explanation,
        reasons: vec![DecisionReason::RemoteEscalation],
        options,
        recommendation,
        irreversible: false,
    }
}

/// The SHA-256 of `bytes`.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Sha256Digest {
    let mut hex = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(hex, "{b:02x}");
    }
    // 64 lower-case hexadecimal digits are always a valid digest.
    Sha256Digest::parse(&hex).unwrap_or_else(|_| unreachable!("SHA-256 is 64 hex digits"))
}

#[cfg(test)]
mod tests {
    use atenia_proto::capability::{ActionName, NeedsDecisionReason, ToolId};
    use atenia_proto::decision::{DENY, DecisionReason, Highlight};
    use atenia_proto::label::Integrity;

    use super::{action, sha256};

    #[test]
    fn sha256_is_lower_case_hex() {
        assert_eq!(
            sha256(b"abc").as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn an_untrusted_call_recommends_deny_and_names_no_argument() {
        let t = ToolId::parse("fs").unwrap();
        let a = ActionName::parse("delete").unwrap();
        let h = [Highlight {
            json_pointer: "/path".into(),
            origin: "example.org".into(),
        }];
        let text = action(
            &t,
            &a,
            &[NeedsDecisionReason::Irreversible],
            false,
            Integrity::Untrusted,
            &h,
        );
        assert_eq!(text.recommendation, DENY);
        assert!(text.irreversible);
        assert_eq!(
            text.reasons,
            [
                DecisionReason::Irreversible,
                DecisionReason::UntrustedOrigin
            ]
        );
        assert!(!text.explanation.contains("example.org"));
        assert!(!text.title.contains("fs"));
    }
}
