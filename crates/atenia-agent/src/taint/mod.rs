//! Taint tracking for one task (ADR-0012, threat model C34): the labels
//! taskd computes, on taskd's side of `TaskRuntime1`.
//!
//! **Who uses this.** taskd, and nothing else. The agent loop never calls
//! it and never learns a label: the [`crate::protocol`] server resets every
//! label the agent sends to `(untrusted, private)` before the service runs,
//! and `ToolCall` returns no label. The module lives in this crate because
//! the service of `TaskRuntime1` that taskd implements lives here; a test
//! double for taskd uses it the way taskd does.
//!
//! **What it computes** (ADR-0012, "Propagation"):
//!
//! * [`Taint`] is the context label of one task: the join of everything the
//!   model has seen in it, lowest integrity and highest confidentiality. It
//!   starts with AtenIA's own instructions `(system, public)` and the
//!   person's request, `(user, private)` unless the person marked it public,
//!   and it only grows. It is **sticky**: once untrusted content enters, every
//!   later model output and every later tool call of the task is
//!   `untrusted`, because in a single-model loop any output may have been
//!   influenced by any input.
//! * Every message of a model request, and every tool call, carries the
//!   context label at that moment ([`Taint::label_request`],
//!   [`Taint::tool_call`]). capd's `Check` receives it; an exact match of
//!   what the person approved is `user` by construction, which capd decides,
//!   not this module.
//! * A tool's result is labelled by [`result_label`] from the tool's
//!   root-owned manifest (integrity `output_integrity`, default
//!   `untrusted`) and the confidentiality of every path bound into the
//!   tool's sandbox, never from anything the tool or the toolhost returned.
//!   As a second layer, the result is `private` when one of the call's read
//!   paths does not resolve beneath its grant root without links, or is a
//!   file with a second hard link ([`paths`]).
//!
//! What fails closed: confidentiality without a public source is `private`;
//! a stored label read back on resume never has integrity above `user`; a
//! follow-up task starts with its parent's label joined in.

pub mod paths;

use atenia_proto::capability::{Access, ActionName, Arguments, GrantPath, Scope, ToolId};
use atenia_proto::label::{Confidentiality, Integrity, Label};
use atenia_proto::model::ModelRequest;
use atenia_proto::tool::{ToolCall, ToolResult};

/// The context label of one task (ADR-0012): it starts from the request
/// and only grows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taint {
    context: Label,
}

impl Taint {
    /// A new task: AtenIA's instructions and the person's request, which is
    /// `(user, public)` only when the person marked it public
    /// (`Tasks1.Create` option `public_request`), else `(user, private)`.
    #[must_use]
    pub fn new(public_request: bool) -> Self {
        let request = if public_request {
            Label::USER_PUBLIC
        } else {
            Label::USER_PRIVATE
        };
        Self {
            context: Label::SYSTEM.join(request),
        }
    }

    /// A follow-up task started "from" an earlier one: it starts with the
    /// earlier task's context label joined in, so a task started from a
    /// tainted task is tainted from its first call.
    #[must_use]
    pub fn follow_up(parent: Label, public_request: bool) -> Self {
        let mut t = Self::new(public_request);
        t.join(parent);
        t
    }

    /// The label taskd stored for a task, read back when the task resumes.
    ///
    /// Nothing in a task's context is above `user` integrity, because the
    /// person's request is `user`; a stored `system` is lowered to `user`,
    /// so a damaged store can never raise a resumed task above its request.
    #[must_use]
    pub fn restore(stored: Label) -> Self {
        Self {
            context: Label::new(
                stored.integrity.min(Integrity::User),
                stored.confidentiality,
            ),
        }
    }

    /// The context label now: what taskd stores and shows as the task's
    /// `Labels`.
    #[must_use]
    pub const fn label(&self) -> Label {
        self.context
    }

    /// Whether untrusted content has entered the context.
    #[must_use]
    pub fn is_tainted(&self) -> bool {
        self.context.integrity == Integrity::Untrusted
    }

    /// Adds an item that entered the context with `label` (a tool result, a
    /// memory fact). The label never shrinks.
    pub fn join(&mut self, label: Label) {
        self.context = self.context.join(label);
    }

    /// Adds what a tool call put into the context: the result's label for
    /// an outcome that carries content, nothing for a refusal or a pending
    /// decision, whose text is AtenIA's own.
    pub fn observe(&mut self, result: &ToolResult) {
        if let Some(label) = result.label() {
            self.join(label);
        }
    }

    /// The label of a model's output: the context label at the call. It is
    /// already part of the context, so joining it changes nothing.
    #[must_use]
    pub const fn model_output(&self) -> Label {
        self.context
    }

    /// Labels every message of a model request with the context label, the
    /// labels taskd forwards to `Router1.Complete` (ADR-0012, ADR-0007).
    ///
    /// The agent wrote the request, so no message can be trusted to hold
    /// only what its role suggests; every message gets the join of all that
    /// the task has seen, which is at least the label of anything it can
    /// contain. Returns the request's label.
    pub fn label_request(&self, request: &mut ModelRequest) -> Label {
        for m in &mut request.messages {
            m.label = self.context;
        }
        self.context
    }

    /// The call as taskd records it and checks it with capd: the arguments
    /// carry the context label at the moment of the call.
    #[must_use]
    pub fn tool_call(&self, tool: ToolId, action: ActionName, arguments: Arguments) -> ToolCall {
        ToolCall {
            tool,
            action,
            arguments,
            label: self.context,
        }
    }
}

/// What a tool's root-owned manifest says about its results (ADR-0006,
/// ADR-0012). The toolhost never supplies any of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolOutput {
    /// `output_integrity` and `output_confidentiality` of the manifest,
    /// whose defaults are `untrusted` and `private`.
    pub declared: Label,
    /// Whether some action of the tool names a path, so that every grant
    /// path is bound into its sandbox (ADR-0006, step 1).
    pub binds_grant_paths: bool,
}

impl Default for ToolOutput {
    /// A manifest that declares nothing: `(untrusted, private)`, and every
    /// grant path in the sandbox.
    fn default() -> Self {
        Self {
            declared: Label::UNTRUSTED_PRIVATE,
            binds_grant_paths: true,
        }
    }
}

/// Whether `path` is equal to or below a directory of `scope.public`.
#[must_use]
pub fn is_public(scope: &Scope, path: &GrantPath) -> bool {
    scope.public.iter().any(|d| d.path.is_prefix_of(path))
}

/// The confidentiality of everything bound into a tool's sandbox for one
/// call: every grant path if the tool's actions name paths, and the paths
/// the call names. A path is `private` unless it is in a directory the
/// person declared public (ADR-0005 rule 5).
#[must_use]
pub fn sandbox_confidentiality(
    scope: &Scope,
    binds_grant_paths: bool,
    call_paths: &[(GrantPath, Access)],
) -> Confidentiality {
    let grant_paths = scope
        .paths
        .iter()
        .map(|e| &e.path)
        .filter(|_| binds_grant_paths);
    let mut bound = grant_paths.chain(call_paths.iter().map(|(p, _)| p));
    if bound.any(|p| !is_public(scope, p)) {
        Confidentiality::Private
    } else {
        Confidentiality::Public
    }
}

/// The label of one tool result (ADR-0012, "Who computes labels").
///
/// * Integrity is the manifest's `output_integrity`.
/// * Confidentiality is the join of the manifest's
///   `output_confidentiality` and [`sandbox_confidentiality`]: the tool's
///   server holds every bound path and follows whatever links it meets, so
///   a public name is no proof of public content while the sandbox holds a
///   private path.
/// * `reads_plainly` is the second layer, from [`paths::reads_plainly`]:
///   when it is `false`, some read path of the call did not resolve beneath
///   its root without links, or is a file with a second hard link, and the
///   result is `private` whatever the rest says.
///
/// Nothing the tool returned is an input: a result that claims to be
/// public, or carries a label of its own, labels nothing.
#[must_use]
pub fn result_label(
    tool: ToolOutput,
    scope: &Scope,
    call_paths: &[(GrantPath, Access)],
    reads_plainly: bool,
) -> Label {
    let mut confidentiality = tool.declared.confidentiality.max(sandbox_confidentiality(
        scope,
        tool.binds_grant_paths,
        call_paths,
    ));
    if !reads_plainly {
        confidentiality = Confidentiality::Private;
    }
    Label::new(tool.declared.integrity, confidentiality)
}

#[cfg(test)]
mod tests {
    use atenia_proto::capability::{
        Access, AccessSet, ActionName, Arguments, GrantPath, PathScope, PublicDir, Scope, ToolId,
    };
    use atenia_proto::id::DecisionId;
    use atenia_proto::label::{Confidentiality, Integrity, Label};
    use atenia_proto::model::{ContentBlock, Limits, Message, ModelRequest, Role};
    use atenia_proto::task::TaskClass;
    use atenia_proto::tool::ToolResult;
    use serde_json::json;

    use super::{Taint, ToolOutput, result_label, sandbox_confidentiality};

    const UNTRUSTED_PUBLIC: Label = Label::new(Integrity::Untrusted, Confidentiality::Public);

    fn path(s: &str) -> GrantPath {
        GrantPath::parse(s).unwrap()
    }

    fn entry(p: &str) -> PathScope {
        PathScope {
            path: path(p),
            access: AccessSet::new(&[Access::Read]).unwrap(),
            recursive: true,
            dev: 1,
            ino: 2,
            mount_id: 3,
        }
    }

    fn scope(paths: &[&str], public: &[&str]) -> Scope {
        Scope {
            paths: paths.iter().map(|p| entry(p)).collect(),
            public: public
                .iter()
                .map(|p| PublicDir {
                    path: path(p),
                    dev: 1,
                    ino: 4,
                })
                .collect(),
            ..Scope::default()
        }
    }

    fn ok(label: Label) -> ToolResult {
        ToolResult::Ok {
            result: json!({"content": []}),
            label,
        }
    }

    #[test]
    fn a_task_starts_from_its_request() {
        assert_eq!(Taint::new(false).label(), Label::USER_PRIVATE);
        assert_eq!(Taint::new(true).label(), Label::USER_PUBLIC);
        assert!(!Taint::new(false).is_tainted());
    }

    #[test]
    fn the_context_label_is_sticky() {
        let mut t = Taint::new(true);
        t.observe(&ok(UNTRUSTED_PUBLIC));
        assert_eq!(t.label(), UNTRUSTED_PUBLIC);
        // Nothing lowers it again: not a trusted result, not a public one.
        t.observe(&ok(Label::SYSTEM));
        t.join(Label::USER_PUBLIC);
        assert_eq!(t.label(), UNTRUSTED_PUBLIC);
        t.observe(&ok(Label::USER_PRIVATE));
        assert_eq!(t.label(), Label::UNTRUSTED_PRIVATE);
        t.observe(&ok(UNTRUSTED_PUBLIC));
        assert_eq!(t.label(), Label::UNTRUSTED_PRIVATE);
        assert_eq!(t.model_output(), Label::UNTRUSTED_PRIVATE);
    }

    #[test]
    fn refusals_and_pending_decisions_add_nothing() {
        let mut t = Taint::new(true);
        t.observe(&ToolResult::Denied {
            reason: atenia_proto::catalog::Code::OutOfScope,
        });
        t.observe(&ToolResult::NeedsDecision {
            decision_id: DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab51").unwrap(),
        });
        assert_eq!(t.label(), Label::USER_PUBLIC);
        // A tool error carries content and its label.
        t.observe(&ToolResult::ToolError {
            result: json!({"isError": true}),
            reason: None,
            label: Label::UNTRUSTED_PRIVATE,
        });
        assert_eq!(t.label(), Label::UNTRUSTED_PRIVATE);
    }

    #[test]
    fn a_follow_up_of_a_tainted_task_starts_tainted() {
        let t = Taint::follow_up(Label::UNTRUSTED_PRIVATE, true);
        assert_eq!(t.label(), Label::UNTRUSTED_PRIVATE);
        assert!(t.is_tainted());
        let t = Taint::follow_up(UNTRUSTED_PUBLIC, true);
        assert_eq!(t.label(), UNTRUSTED_PUBLIC);
        // A clean parent leaves a private request private.
        assert_eq!(
            Taint::follow_up(Label::USER_PUBLIC, false).label(),
            Label::USER_PRIVATE
        );
    }

    #[test]
    fn a_restored_label_is_never_above_the_request() {
        assert_eq!(Taint::restore(Label::SYSTEM).label(), Label::USER_PUBLIC);
        assert_eq!(
            Taint::restore(Label::UNTRUSTED_PRIVATE).label(),
            Label::UNTRUSTED_PRIVATE
        );
    }

    #[test]
    fn every_message_and_call_carries_the_context_label() {
        let mut t = Taint::new(false);
        let message = |role, label| Message {
            role,
            content: vec![ContentBlock::Text { text: "x".into() }],
            label,
        };
        let mut request = ModelRequest {
            class: TaskClass::ToolUse,
            // What a compromised agent might claim.
            messages: vec![
                message(Role::System, Label::SYSTEM),
                message(Role::User, Label::USER_PUBLIC),
            ],
            tools: Vec::new(),
            response_schema: None,
            limits: Limits {
                max_output_tokens: 1,
            },
            grant_id: None,
            privacy_mode: None,
            escalation_decision: None,
        };
        assert_eq!(t.label_request(&mut request), Label::USER_PRIVATE);
        assert_eq!(request.label(), Label::USER_PRIVATE);
        t.observe(&ok(UNTRUSTED_PUBLIC));
        t.label_request(&mut request);
        assert!(
            request
                .messages
                .iter()
                .all(|m| m.label == Label::UNTRUSTED_PRIVATE)
        );
        let call = t.tool_call(
            ToolId::parse("fs").unwrap(),
            ActionName::parse("delete").unwrap(),
            Arguments::from_json(r#"{"path":"/home/u/a"}"#).unwrap(),
        );
        assert_eq!(call.label, Label::UNTRUSTED_PRIVATE);
    }

    #[test]
    fn a_manifest_without_output_labels_yields_untrusted_private_results() {
        let s = scope(&["/home/u/Public"], &["/home/u/Public"]);
        let l = result_label(ToolOutput::default(), &s, &[], true);
        assert_eq!(l, Label::UNTRUSTED_PRIVATE);
    }

    #[test]
    fn a_public_manifest_is_public_only_while_the_sandbox_holds_only_public_paths() {
        let web = ToolOutput {
            declared: UNTRUSTED_PUBLIC,
            binds_grant_paths: false,
        };
        let s = scope(&["/home/u/Documents"], &[]);
        // A path-less tool holds no grant path.
        assert_eq!(result_label(web, &s, &[], true), UNTRUSTED_PUBLIC);
        // A tool with paths holds every grant path.
        let files = ToolOutput {
            declared: UNTRUSTED_PUBLIC,
            binds_grant_paths: true,
        };
        let public_file = [(path("/home/u/Public/a.txt"), Access::Read)];
        let s = scope(
            &["/home/u/Public", "/home/u/Documents"],
            &["/home/u/Public"],
        );
        assert_eq!(
            result_label(files, &s, &public_file, true),
            Label::UNTRUSTED_PRIVATE
        );
        let s = scope(&["/home/u/Public"], &["/home/u/Public"]);
        assert_eq!(
            result_label(files, &s, &public_file, true),
            UNTRUSTED_PUBLIC
        );
        // The second layer: a read through a link, or of a hard-linked file.
        assert_eq!(
            result_label(files, &s, &public_file, false),
            Label::UNTRUSTED_PRIVATE
        );
    }

    #[test]
    fn a_trusted_manifest_keeps_its_integrity_and_never_lowers_confidentiality() {
        let tool = ToolOutput {
            declared: Label::new(Integrity::User, Confidentiality::Private),
            binds_grant_paths: false,
        };
        let s = scope(&[], &[]);
        assert_eq!(result_label(tool, &s, &[], true), Label::USER_PRIVATE);
    }

    #[test]
    fn the_sandbox_is_private_when_any_bound_path_is() {
        let s = scope(&["/home/u/Public", "/home/u/src"], &["/home/u/Public"]);
        assert_eq!(
            sandbox_confidentiality(&s, true, &[]),
            Confidentiality::Private
        );
        assert_eq!(
            sandbox_confidentiality(&s, false, &[]),
            Confidentiality::Public
        );
        assert_eq!(
            sandbox_confidentiality(&s, false, &[(path("/home/u/src/a"), Access::Read)]),
            Confidentiality::Private
        );
        // `/home/u/Publicity` is not below `/home/u/Public`.
        assert_eq!(
            sandbox_confidentiality(&s, false, &[(path("/home/u/Publicity"), Access::Read)]),
            Confidentiality::Private
        );
    }
}
