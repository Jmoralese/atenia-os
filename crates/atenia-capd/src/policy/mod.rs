//! The policy: what `Issue` accepts and what `Check` answers (ADR-0005).
//!
//! Both are pure functions of their inputs (the grant, the request, the
//! trusted manifests, the configuration and the time), so they can be
//! property-tested; the service ([`crate::service`]) only loads the inputs,
//! applies the result in one transaction and writes the audit record.
//!
//! [`evaluate`] reads ADR-0005 rules 1 to 7 in order. Rule 6, the
//! irreversibility and taint policy of ADR-0012, is [`taint`].

pub mod taint;

use atenia_proto::capability::{
    Access, Capability, Grant, GrantPath, GrantRequest, GrantState, Preapproved, RemotePolicy,
    Scope, Sha256Digest, ToolId, Verdict,
};
use atenia_proto::catalog::Code;
use atenia_proto::label::{Confidentiality, Label};
use atenia_proto::reversibility::Effect;
use atenia_proto::time::Timestamp;

use crate::config::Config;
use crate::hosts::{AddressClass, classify};
use crate::ijson::{self, Value};
use crate::manifest::{ActionManifest, Manifests, Network, ToolManifest};
use crate::protect::{Protected, is_execution_point};

/// What a checked call is, once its tool and action are known.
#[derive(Debug, Clone, Copy)]
pub enum Target<'a> {
    /// An action of a tool with a trusted manifest.
    Tool {
        /// The tool's manifest.
        tool: &'a ToolManifest,
        /// The action's manifest.
        action: &'a ActionManifest,
    },
    /// `atenia.model`, action `call`.
    Model {
        /// The `remote` argument.
        remote: bool,
    },
    /// `atenia.memory`.
    Memory,
}

/// Why a request is refused before any policy applies
/// (`org.atenia.Error.InvalidArgument`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Invalid(pub String);

fn invalid(m: impl Into<String>) -> Invalid {
    Invalid(m.into())
}

/// Finds what `capability` names: the reserved tools, or a tool and action
/// of the trusted manifests.
///
/// # Errors
///
/// [`Invalid`] for an unknown tool or action, or model-call arguments that
/// are not `{"provider", "model", "remote"}` with two strings and a boolean.
pub fn target<'a>(
    manifests: &'a Manifests,
    capability: &Capability,
    arguments: &Value,
) -> Result<Target<'a>, Invalid> {
    match capability.tool.as_str() {
        ToolId::MODEL => {
            if capability.action.as_str() != "call" {
                return Err(invalid("atenia.model has only the action call"));
            }
            model_remote(arguments).map(|remote| Target::Model { remote })
        }
        ToolId::MEMORY => match capability.action.as_str() {
            "search" | "remember" => Ok(Target::Memory),
            _ => Err(invalid("atenia.memory has the actions search and remember")),
        },
        _ => {
            let tool = manifests
                .tool(&capability.tool)
                .ok_or_else(|| invalid(format!("unknown tool {}", capability.tool)))?;
            let action = tool.actions.get(&capability.action).ok_or_else(|| {
                invalid(format!(
                    "tool {} has no action {}",
                    capability.tool, capability.action
                ))
            })?;
            Ok(Target::Tool { tool, action })
        }
    }
}

/// Reads `{"provider": s, "model": s, "remote": b}` (Capabilities1.md).
fn model_remote(arguments: &Value) -> Result<bool, Invalid> {
    let Value::Object(members) = arguments else {
        return Err(invalid("model-call arguments must be an object"));
    };
    let mut remote = None;
    let (mut provider, mut model) = (false, false);
    for (name, value) in members {
        match (name.as_str(), value) {
            ("remote", Value::Bool(b)) => remote = Some(*b),
            ("provider", Value::String(_)) => provider = true,
            ("model", Value::String(_)) => model = true,
            _ => {
                return Err(invalid(
                    "model-call arguments are provider and model (strings) and remote (boolean)",
                ));
            }
        }
    }
    match remote {
        Some(r) if provider && model => Ok(r),
        _ => Err(invalid(
            "model-call arguments need provider, model and remote",
        )),
    }
}

/// The paths an action's pointers name in `arguments`, with their access.
///
/// # Errors
///
/// [`Invalid`] when a pointer names nothing, or something that is not a
/// string holding an absolute, normalized path. capd cannot check a path it
/// cannot see, so it refuses the call rather than guess.
pub fn extract_paths(
    action: &ActionManifest,
    arguments: &Value,
) -> Result<Vec<(GrantPath, Access)>, Invalid> {
    let mut out = Vec::new();
    for p in &action.paths {
        match arguments.pointer(&p.pointer) {
            Some(Value::String(s)) => {
                let path = GrantPath::parse(s)
                    .map_err(|_| invalid("a path argument is not an absolute, normalized path"))?;
                out.push((path, p.access));
            }
            Some(_) => return Err(invalid("a path argument is not a string")),
            None => return Err(invalid("a path argument the manifest declares is missing")),
        }
    }
    Ok(out)
}

/// An exact match a `Check` consumes (ADR-0005 rules 6 and 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExactMatch {
    /// A recorded approval for the digest.
    Approval,
    /// One use of the `preapproved` entry at this index.
    Preapproved(usize),
}

/// The inputs of one check.
#[derive(Debug, Clone, Copy)]
pub struct CheckInput<'a> {
    /// The grant, with its current state and usage.
    pub grant: &'a Grant,
    /// The tool and action called.
    pub capability: &'a Capability,
    /// Its protected paths.
    pub protected: &'a Protected,
    /// What the call is.
    pub target: Target<'a>,
    /// The paths extracted from the canonical arguments.
    pub paths: &'a [(GrantPath, Access)],
    /// The labels taskd computed for the arguments.
    pub labels: Label,
    /// The call's digest.
    pub digest: &'a Sha256Digest,
    /// Whether an approval for the digest is recorded.
    pub approved: bool,
    /// Now.
    pub now: Timestamp,
}

/// The answer of one check, before capd applies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// The verdict.
    pub verdict: Verdict,
    /// On `allow` and `needs_decision`, every extracted path.
    pub paths: Vec<(GrantPath, Access)>,
    /// On `allow`, the paths taskd journals first.
    pub journal_paths: Vec<GrantPath>,
    /// The exact match an `allow` consumes.
    pub consume: Option<ExactMatch>,
    /// Whether the `allow` debits one step.
    pub debit_step: bool,
}

impl Evaluation {
    fn deny(reason: Code) -> Self {
        Self {
            verdict: Verdict::Deny { reason },
            paths: Vec::new(),
            journal_paths: Vec::new(),
            consume: None,
            debit_step: false,
        }
    }
}

/// Whether `path` is public: equal to or below a directory of
/// `scope.public` (ADR-0005, ADR-0012).
fn is_public(scope: &Scope, path: &GrantPath) -> bool {
    scope.public.iter().any(|d| d.path.is_prefix_of(path))
}

/// Whether a scope entry covers `path` lexically, ignoring access.
fn lexically_covers(entry: &atenia_proto::capability::PathScope, path: &GrantPath) -> bool {
    entry.path == *path || (entry.recursive && entry.path.is_prefix_of(path))
}

/// ADR-0005 rule 3 for one path: `None` when covered, the deny reason
/// otherwise.
fn path_in_scope(
    grant: &Grant,
    protected: &Protected,
    path: &GrantPath,
    access: Access,
) -> Option<Code> {
    let mut lexical = false;
    let mut covered = false;
    for e in &grant.scope.paths {
        if !lexically_covers(e, path) {
            continue;
        }
        lexical = true;
        if e.access.contains(access) && protected.entry_may_cover(&e.path, path) {
            covered = true;
        }
    }
    if covered {
        None
    } else if lexical && protected.is_protected(path) {
        Some(Code::ProtectedPath)
    } else {
        Some(Code::OutOfScope)
    }
}

/// Whether undo covers a file change of `path` by `action`; and whether it
/// is the journal that covers it (ADR-0005 rule 5).
fn undo_cover(grant: &Grant, action: &ActionManifest, path: &GrantPath) -> (bool, bool) {
    let snapshot = grant
        .undo
        .snapshots
        .iter()
        .any(|s| s.path.is_prefix_of(path) && !s.excluded.iter().any(|x| x.is_prefix_of(path)));
    if snapshot {
        return (true, false);
    }
    let journal = action.journal && grant.undo.journal.iter().any(|r| r.is_prefix_of(path));
    (journal, journal)
}

/// ADR-0005 rules 1 to 7 for one call.
#[must_use]
pub fn evaluate(input: &CheckInput<'_>) -> Evaluation {
    let grant = input.grant;
    // Rule 1: the grant is usable. The caller was authorized before.
    match grant.state {
        GrantState::Active => {}
        GrantState::Revoked => return Evaluation::deny(Code::Revoked),
        GrantState::Expired => return Evaluation::deny(Code::Expired),
        GrantState::Exhausted => return Evaluation::deny(Code::BudgetExhausted),
    }
    if input.now >= grant.expires_at {
        return Evaluation::deny(Code::Expired);
    }

    // Rule 2: tool and action in scope, and a remote model call only when
    // the scope allows remote providers.
    let in_scope = grant.scope.allows(input.capability)
        && match input.target {
            Target::Tool { .. } | Target::Memory => true,
            Target::Model { remote } => !remote || grant.scope.model.remote == RemotePolicy::Allow,
        };
    if !in_scope {
        return Evaluation::deny(Code::OutOfScope);
    }

    // Rule 3: every resource in scope.
    for (path, access) in input.paths {
        if let Some(reason) = path_in_scope(grant, input.protected, path, *access) {
            return Evaluation::deny(reason);
        }
    }

    // Rule 4: budget for the dimension the call consumes.
    let usage = &grant.usage;
    let budget = &grant.budget;
    let (available, debit_step) = match input.target {
        Target::Tool { .. } | Target::Memory => (usage.steps < budget.steps, true),
        Target::Model { remote } => (
            usage.input_tokens < budget.input_tokens
                && usage.output_tokens < budget.output_tokens
                && (!remote || usage.money_micros < budget.money.micros),
            false,
        ),
    };
    if !available {
        return Evaluation::deny(Code::BudgetExhausted);
    }

    // Rule 5: the effective class, from the trusted manifest and the paths.
    let class = classify_call(input);

    // Rule 6: an exact match, or the reasons that need the person.
    let exact = if input.approved {
        Some(ExactMatch::Approval)
    } else {
        grant
            .preapproved
            .iter()
            .position(|p: &Preapproved| p.args_digest == *input.digest && p.uses > 0)
            .map(ExactMatch::Preapproved)
    };
    let paths = input.paths.to_vec();
    let reasons = taint::reasons(class.flow, input.labels, exact.is_some());
    if !reasons.is_empty() {
        return Evaluation {
            verdict: Verdict::NeedsDecision { reasons },
            paths,
            journal_paths: Vec::new(),
            consume: None,
            debit_step: false,
        };
    }

    // Rule 7: allow, consuming the exact match if there is one.
    Evaluation {
        verdict: Verdict::Allow {
            exact_match: exact.is_some(),
        },
        paths,
        journal_paths: class.journal_paths,
        consume: exact,
        debit_step,
    }
}

/// The effective class of a call (ADR-0005 rule 5).
#[derive(Debug, Default)]
struct Class {
    /// What rule 6 reads.
    flow: taint::Flow,
    /// The paths taskd journals before forwarding an allowed call.
    journal_paths: Vec<GrantPath>,
}

/// Whether the action's declared effect alone makes a call irreversible.
///
/// An action declared `irreversible` is. So is one declared
/// `reversible_if_undo` that names no path it writes, creates or deletes:
/// it says it changes files, but capd cannot see which, so no snapshot or
/// journal can be shown to cover them. ADR-0012 allows only
/// `reversible_if_undo` *with coverage* without a decision; conservative by
/// default (ADR-0012, T023), the uncovered case is irreversible.
fn declared_irreversible(action: &ActionManifest) -> bool {
    match action.effect {
        Effect::Irreversible => true,
        Effect::ReversibleIfUndo => !action.changes_files(),
        Effect::ReadOnly | Effect::Reversible | Effect::Egress => false,
    }
}

fn classify_call(input: &CheckInput<'_>) -> Class {
    let grant = input.grant;
    let mut class = Class {
        flow: taint::Flow {
            confidentiality: input.labels.confidentiality,
            ..taint::Flow::default()
        },
        ..Class::default()
    };
    let Target::Tool { tool, action } = input.target else {
        return class;
    };
    let flow = &mut class.flow;
    flow.irreversible = declared_irreversible(action);
    flow.egress = action.effect == Effect::Egress || tool.network == Network::Proxy;
    for (path, access) in input.paths {
        if access.changes_files() {
            // The class of a file change comes from the pointers, never
            // from the declared effect.
            let (covered, by_journal) = undo_cover(grant, action, path);
            if !covered
                || !action.journal
                || !input.protected.tier2_roots(path).is_empty()
                || is_execution_point(path)
            {
                flow.irreversible = true;
            } else if by_journal {
                class.journal_paths.push(path.clone());
            }
        }
        if matches!(access, Access::Write | Access::Create) && is_public(&grant.scope, path) {
            flow.declassify = true;
        }
    }
    // Everything bound into the tool's sandbox: every grant path when its
    // actions name paths, and the paths this call names.
    let bound = tool
        .uses_paths()
        .then_some(grant.scope.paths.iter().map(|e| &e.path))
        .into_iter()
        .flatten()
        .chain(input.paths.iter().map(|(p, _)| p));
    for path in bound {
        if !is_public(&grant.scope, path) {
            flow.confidentiality = Confidentiality::Private;
        }
    }
    class
}

/// Why `Issue` refuses a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    /// Malformed (`InvalidArgument`).
    #[error("{0}")]
    Invalid(String),
    /// Never grantable (`PolicyDenied`).
    #[error("{0}")]
    Policy(String),
}

/// What `Issue` learned from a valid request.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuePlan {
    /// Whether the request has a privileged scope, which needs polkit.
    pub privileged: Vec<String>,
    /// The grant's protected paths.
    pub protected: Protected,
    /// The strictly parsed arguments of each preapproved call.
    pub preapproved: Vec<Value>,
}

fn is_polkit_action_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !s.starts_with('.')
        && !s.ends_with('.')
}

/// Validates a grant request for the owner whose home is `home`
/// (ADR-0005 "Who may do what", "Protected paths"; ADR-0015 section 3).
///
/// # Errors
///
/// [`IssueError`] for a malformed request or a never-grantable scope.
#[allow(
    clippy::too_many_lines,
    reason = "the rules of ADR-0005 are read in order in one place"
)]
pub fn validate_issue(
    request: &GrantRequest,
    home: &GrantPath,
    config: &Config,
    manifests: &Manifests,
) -> Result<IssuePlan, IssueError> {
    let bad = |m: String| IssueError::Invalid(m);
    let protected = Protected::compute(home, &request.protected_additions(), &config.protected);
    let scope = &request.scope;
    let mut privileged = Vec::new();

    for e in &scope.paths {
        if e.ino == 0 || e.mount_id == 0 {
            return Err(bad(format!(
                "path {} has no identity (dev, ino, mount_id)",
                e.path
            )));
        }
        if protected.is_never_grantable(&e.path) {
            return Err(IssueError::Policy(format!(
                "path {} can never be granted",
                e.path
            )));
        }
        let outside = !home.is_prefix_of(&e.path)
            && !config
                .allowed_outside_home
                .iter()
                .any(|a| a.is_prefix_of(&e.path));
        if outside {
            privileged.push(format!("path {} is outside the home", e.path));
        }
        if !protected.tier2_roots(&e.path).is_empty() {
            privileged.push(format!("path {} is protected", e.path));
        }
    }
    for d in &scope.public {
        if d.ino == 0 {
            return Err(bad(format!("public directory {} has no identity", d.path)));
        }
    }
    for t in &scope.tools {
        if t.tool.is_reserved() {
            return Err(bad(format!(
                "{} is granted through scope.model or scope.memory",
                t.tool
            )));
        }
        let tool = manifests
            .tool(&t.tool)
            .ok_or_else(|| bad(format!("unknown tool {}", t.tool)))?;
        for a in &t.actions {
            if !tool.actions.contains_key(a) {
                return Err(bad(format!("tool {} has no action {a}", t.tool)));
            }
        }
    }
    for h in &scope.hosts {
        if h.port == 0 {
            return Err(bad(format!("host {} has port 0", h.host)));
        }
        if let Some(tools) = &h.tools {
            for t in tools {
                if !scope.tools.iter().any(|s| s.tool == *t) {
                    return Err(bad(format!(
                        "host {} names tool {t}, which is not in scope",
                        h.host
                    )));
                }
            }
        }
        if let Some(addr) = h.host.address() {
            match classify(addr) {
                AddressClass::Refused => {
                    return Err(IssueError::Policy(format!(
                        "host {} is a loopback, unspecified, link-local, multicast or broadcast address",
                        h.host
                    )));
                }
                AddressClass::Privileged => privileged.push(format!(
                    "host {} is a device on your local network or VPN",
                    h.host
                )),
                AddressClass::Global => {}
            }
        }
    }
    for id in &scope.privileged {
        if !is_polkit_action_id(id) {
            return Err(bad(format!("{id:?} is not a polkit action ID")));
        }
        privileged.push(format!("privileged scope {id}"));
    }
    let mut parsed = Vec::new();
    for p in &request.preapproved {
        let capability = Capability {
            tool: p.tool.clone(),
            action: p.action.clone(),
        };
        if !scope.allows(&capability) {
            return Err(bad(format!(
                "preapproved call {}/{} is not in scope",
                p.tool, p.action
            )));
        }
        if p.uses == 0 {
            return Err(bad("a preapproved call has uses = 0".into()));
        }
        let value = ijson::parse(p.arguments.as_str())
            .map_err(|e| bad(format!("preapproved call: {e}")))?;
        if !value.is_object() {
            return Err(bad("preapproved arguments must be an object".into()));
        }
        match target(manifests, &capability, &value).map_err(|e| bad(e.0))? {
            Target::Tool { action, .. } => {
                extract_paths(action, &value).map_err(|e| bad(e.0))?;
            }
            Target::Model { .. } | Target::Memory => {}
        }
        parsed.push(value);
    }
    privileged.sort();
    privileged.dedup();
    Ok(IssuePlan {
        privileged,
        protected,
        preapproved: parsed,
    })
}
