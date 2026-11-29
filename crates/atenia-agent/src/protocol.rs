//! `org.atenia.TaskRuntime1`, the peer-to-peer interface between taskd and
//! the agent (`docs/architecture/dbus/internal.md`, ADR-0004).
//!
//! taskd is the server and the agent the client, on the socket pair whose
//! other end taskd passed to the agent unit as its standard input and
//! output. There is no bus and no well-known name. The interface is
//! internal: taskd and the agent are always shipped together, and
//! [`PROTOCOL`] in `Hello` detects a mismatch between installed binaries.
//!
//! This module has the three parts `atenia-proto` has for every public
//! interface: a service trait in domain types ([`TaskRuntime1Service`]),
//! for taskd and for test doubles; a zbus server ([`TaskRuntime1Server`])
//! that parses every argument before the service runs; and a zbus proxy
//! ([`TaskRuntime1Proxy`]) for the agent.
//!
//! What the agent sends is untrusted to taskd (it is derived from model
//! output): the server refuses anything malformed with
//! `org.atenia.Error.InvalidArgument`. A model request that sets one of the
//! fields only taskd sets (`grant_id`, `privacy_mode`,
//! `escalation_decision`) is refused too, and every message label the agent
//! sent is replaced with the fail-closed `(untrusted, private)` before the
//! service runs, so the service never learns a label, a grant, a privacy
//! mode or a decision from the agent (ADR-0012, `Router1.md`). What taskd
//! sends is trusted by the agent, except the content it relays (model
//! output, tool results), which the agent only ever passes back to the
//! model.

use std::collections::HashMap;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atenia_proto::capability::{ActionName, Arguments, Budget, Currency, Money, ToolId, Usage};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::Dict;
use atenia_proto::dbus::tasks::{budget_to_wire, usage_to_wire};
use atenia_proto::decision::DecisionState;
use atenia_proto::document::Document;
use atenia_proto::id::{CallId, DecisionId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::model::{MAX_CALL_ID, ModelRequest};
use atenia_proto::task::{Plan, TaskClass};
use atenia_proto::time::{duration_from_wire, duration_to_wire};
use atenia_proto::tool::ToolOutcome;
use atenia_proto::trace::{TraceKind, TracePayload};
use serde_json::Value;
use zbus::{OwnedVariant, interface, proxy};

use crate::tools::OfferedTool;

/// The object path of the interface on the peer-to-peer connection.
pub const PATH: &str = "/org/atenia/TaskRuntime1";
/// The interface name.
pub const INTERFACE: &str = "org.atenia.TaskRuntime1";
/// The protocol revision this agent speaks; `Hello` fails with
/// `protocol_mismatch` when taskd speaks another.
pub const PROTOCOL: u32 = 1;

/// Whether `id` is a model call ID a request can carry: 1 to
/// [`MAX_CALL_ID`] bytes without control characters, the rule of
/// `ModelRequest::validate`.
#[must_use]
pub fn valid_call_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_CALL_ID && !id.chars().any(char::is_control)
}

/// The fields of `request` that only taskd sets and the agent set anyway.
fn taskd_fields(request: &ModelRequest) -> Vec<&'static str> {
    [
        ("grant_id", request.grant_id.is_some()),
        ("privacy_mode", request.privacy_mode.is_some()),
        ("escalation_decision", request.escalation_decision.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, set)| set.then_some(name))
    .collect()
}

/// What `Hello` returns: the task the agent runs.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskInfo {
    /// `task_id` `s`.
    pub task_id: TaskId,
    /// `class` `s`.
    pub class: TaskClass,
    /// `request` `s`: the person's request.
    pub request: String,
    /// `plan_json` `s` (`atenia.plan/1`); empty on the wire when the task
    /// has no plan.
    pub plan: Option<Plan>,
    /// `budget` `a{sv}`, in the form of `Task1.Budget`; empty on the wire
    /// when the task has no grant yet.
    pub budget: Option<Budget>,
    /// `usage` `a{sv}`, in the form of `Task1.Usage`: what the task used
    /// before this agent started (earlier active periods). Absent on the
    /// wire means nothing.
    pub usage: Usage,
    /// `resume_seq` `t`: non-zero when the agent resumes after a decision
    /// or an interruption; it then reads the stored context with
    /// `GetContext`.
    pub resume_seq: u64,
    /// `tools_json` `s`: the tools the grant allows, from
    /// `ToolHost1.ListTools`.
    pub tools: Vec<OfferedTool>,
}

fn variant_of<T>(key: &str, value: OwnedVariant) -> Result<T, Error>
where
    T: TryFrom<OwnedVariant>,
{
    let signature = value.value_signature().to_string();
    T::try_from(value)
        .map_err(|_| Error::InvalidArgument(format!("{key:?} has the wrong type ({signature})")))
}

fn owned<'a>(v: impl Into<zbus::Variant<'a>>) -> Result<OwnedVariant, Error> {
    OwnedVariant::try_from(v.into()).map_err(Error::ZBus)
}

fn parsed<T>(what: &str, s: &str) -> Result<T, Error>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    s.parse()
        .map_err(|e| Error::InvalidArgument(format!("{what}: {e}")))
}

/// Reads a `Task1.Budget` dictionary (`budget_to_wire`); `None` when empty.
///
/// # Errors
///
/// `InvalidArgument` for a missing, unknown or mistyped key.
pub fn budget_from_dict(dict: Dict) -> Result<Option<Budget>, Error> {
    if dict.is_empty() {
        return Ok(None);
    }
    let mut steps = None;
    let mut input_tokens = None;
    let mut output_tokens = None;
    let mut money_micros = None;
    let mut currency = None;
    let mut wall_us: Option<u64> = None;
    let mut memory_max_bytes = None;
    let mut cpu_quota_percent = None;
    let mut tasks_max = None;
    for (key, value) in dict {
        match key.as_str() {
            "steps" => steps = Some(variant_of::<u32>(&key, value)?),
            "input_tokens" => input_tokens = Some(variant_of::<u64>(&key, value)?),
            "output_tokens" => output_tokens = Some(variant_of::<u64>(&key, value)?),
            "money_micros" => money_micros = Some(variant_of::<u64>(&key, value)?),
            "currency" => {
                let s: String = variant_of(&key, value)?;
                currency = Some(parsed::<Currency>("budget currency", &s)?);
            }
            "wall_us" => wall_us = Some(variant_of(&key, value)?),
            "memory_max_bytes" => memory_max_bytes = Some(variant_of::<u64>(&key, value)?),
            "cpu_quota_percent" => cpu_quota_percent = Some(variant_of::<u32>(&key, value)?),
            "tasks_max" => tasks_max = Some(variant_of::<u32>(&key, value)?),
            other => {
                return Err(Error::InvalidArgument(format!(
                    "budget has an unknown key {other:?}"
                )));
            }
        }
    }
    let missing = |k: &str| Error::InvalidArgument(format!("budget has no {k:?}"));
    let wall_us = wall_us.ok_or_else(|| missing("wall_us"))?;
    Ok(Some(Budget {
        steps: steps.ok_or_else(|| missing("steps"))?,
        input_tokens: input_tokens.ok_or_else(|| missing("input_tokens"))?,
        output_tokens: output_tokens.ok_or_else(|| missing("output_tokens"))?,
        money: Money {
            micros: money_micros.ok_or_else(|| missing("money_micros"))?,
            currency: currency.ok_or_else(|| missing("currency"))?,
        },
        // Whole seconds, rounded down: the agent never assumes more time
        // than it was given.
        wall_seconds: u32::try_from(wall_us / 1_000_000).unwrap_or(u32::MAX),
        memory_max_bytes: memory_max_bytes.ok_or_else(|| missing("memory_max_bytes"))?,
        cpu_quota_percent: cpu_quota_percent.ok_or_else(|| missing("cpu_quota_percent"))?,
        tasks_max: tasks_max.ok_or_else(|| missing("tasks_max"))?,
    }))
}

/// Reads a `Task1.Usage` dictionary (`usage_to_wire`). Missing counters
/// are zero; `currency`, when present, must be the budget's.
///
/// # Errors
///
/// `InvalidArgument` for an unknown or mistyped key, or a currency other
/// than the budget's.
pub fn usage_from_dict(dict: Dict, budget: Option<&Budget>) -> Result<Usage, Error> {
    let mut usage = Usage::default();
    for (key, value) in dict {
        match key.as_str() {
            "steps" => usage.steps = variant_of(&key, value)?,
            "input_tokens" => usage.input_tokens = variant_of(&key, value)?,
            "output_tokens" => usage.output_tokens = variant_of(&key, value)?,
            "money_micros" => usage.money_micros = variant_of(&key, value)?,
            "wall_us" => {
                // Rounded up: time already used is never under-counted.
                let us: u64 = variant_of(&key, value)?;
                usage.wall_seconds = u32::try_from(us.div_ceil(1_000_000)).unwrap_or(u32::MAX);
            }
            "currency" => {
                let s: String = variant_of(&key, value)?;
                let c = parsed::<Currency>("usage currency", &s)?;
                if budget.is_some_and(|b| b.money.currency != c) {
                    return Err(Error::InvalidArgument(
                        "usage is in another currency than the budget".to_owned(),
                    ));
                }
            }
            other => {
                return Err(Error::InvalidArgument(format!(
                    "usage has an unknown key {other:?}"
                )));
            }
        }
    }
    Ok(usage)
}

impl TaskInfo {
    /// Reads `Hello`'s dictionary. Unknown keys are refused: taskd and the
    /// agent ship together, so an unknown key is a mismatch, not an
    /// extension.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` naming the first key that is missing or wrong.
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut task_id = None;
        let mut class = None;
        let mut request = None;
        let mut plan_json = String::new();
        let mut budget = Dict::new();
        let mut usage = Dict::new();
        let mut resume_seq = 0;
        let mut tools_json = None;
        for (key, value) in dict {
            match key.as_str() {
                "task_id" => {
                    let s: String = variant_of(&key, value)?;
                    task_id = Some(parsed::<TaskId>("task_id", &s)?);
                }
                "class" => {
                    let s: String = variant_of(&key, value)?;
                    class = Some(parsed::<TaskClass>("class", &s)?);
                }
                "request" => request = Some(variant_of::<String>(&key, value)?),
                "plan_json" => plan_json = variant_of(&key, value)?,
                "budget" => budget = variant_of(&key, value)?,
                "usage" => usage = variant_of(&key, value)?,
                "resume_seq" => resume_seq = variant_of(&key, value)?,
                "tools_json" => tools_json = Some(variant_of::<String>(&key, value)?),
                other => {
                    return Err(Error::InvalidArgument(format!(
                        "Hello returned an unknown key {other:?}"
                    )));
                }
            }
        }
        let missing = |k: &str| Error::InvalidArgument(format!("Hello returned no {k:?}"));
        let plan = if plan_json.is_empty() {
            None
        } else {
            Some(
                Plan::from_json(&plan_json)
                    .map_err(|e| Error::invalid(format!("plan_json: {e}")))?,
            )
        };
        let budget = budget_from_dict(budget)?;
        let usage = usage_from_dict(usage, budget.as_ref())?;
        let tools = crate::tools::parse_offered(&tools_json.ok_or_else(|| missing("tools_json"))?)
            .map_err(|e| Error::invalid(format!("tools_json: {e}")))?;
        Ok(Self {
            task_id: task_id.ok_or_else(|| missing("task_id"))?,
            class: class.ok_or_else(|| missing("class"))?,
            request: request.ok_or_else(|| missing("request"))?,
            plan,
            budget,
            usage,
            resume_seq,
            tools,
        })
    }

    /// The dictionary `Hello` returns.
    ///
    /// # Errors
    ///
    /// When a value cannot be written, which no valid task does.
    pub fn to_dict(&self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        d.insert("task_id".into(), owned(self.task_id.as_str())?);
        d.insert("class".into(), owned(self.class.as_str())?);
        d.insert("request".into(), owned(self.request.as_str())?);
        let plan = match &self.plan {
            Some(p) => p
                .to_json()
                .map_err(|e| Error::invalid(format!("plan: {e}")))?,
            None => String::new(),
        };
        d.insert("plan_json".into(), owned(plan)?);
        d.insert(
            "budget".into(),
            owned(budget_to_wire(self.budget.as_ref())?)?,
        );
        d.insert(
            "usage".into(),
            owned(usage_to_wire(&self.usage, self.budget.as_ref())?)?,
        );
        d.insert("resume_seq".into(), owned(self.resume_seq)?);
        let tools = serde_json::to_string(&self.tools)
            .map_err(|e| Error::invalid(format!("tools: {e}")))?;
        d.insert("tools_json".into(), owned(tools)?);
        Ok(d)
    }
}

/// What `ToolCall` returned to the agent. Labels never travel to the
/// agent: taskd keeps them (ADR-0012).
#[derive(Debug, Clone, PartialEq)]
pub enum ToolReply {
    /// `ok`: the MCP result.
    Ok(Value),
    /// `tool_error`: the MCP result with `isError`, or `null` when taskd
    /// refused to forward the call (`path_unresolvable`).
    ToolError(Value),
    /// `denied`: capd's reason.
    Denied(Code),
    /// `needs_decision`: the decision taskd raised.
    NeedsDecision(DecisionId),
}

impl ToolReply {
    /// The reply as `ToolCall` returns it: `(outcome, result_json,
    /// decision_id)`. A refusal's `result_json` is its reason as a JSON
    /// string (`"out_of_scope"`).
    #[must_use]
    pub fn to_wire(&self) -> (String, String, String) {
        let outcome = |o: ToolOutcome| o.as_str().to_owned();
        match self {
            Self::Ok(v) => (outcome(ToolOutcome::Ok), v.to_string(), String::new()),
            Self::ToolError(v) => (
                outcome(ToolOutcome::ToolError),
                v.to_string(),
                String::new(),
            ),
            Self::Denied(code) => (
                outcome(ToolOutcome::Denied),
                Value::String(code.name().to_owned()).to_string(),
                String::new(),
            ),
            Self::NeedsDecision(id) => (
                outcome(ToolOutcome::NeedsDecision),
                "null".to_owned(),
                id.as_str().to_owned(),
            ),
        }
    }

    /// Reads `ToolCall`'s reply.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for an unknown outcome, a result that is not JSON,
    /// a refusal without a catalog reason, or a decision without an ID.
    pub fn from_wire(outcome: &str, result_json: &str, decision_id: &str) -> Result<Self, Error> {
        let outcome: ToolOutcome = parsed("outcome", outcome)?;
        let value = || -> Result<Value, Error> {
            serde_json::from_str(result_json)
                .map_err(|e| Error::invalid(format!("result_json is not JSON: {e}")))
        };
        Ok(match outcome {
            ToolOutcome::Ok => Self::Ok(value()?),
            ToolOutcome::ToolError => Self::ToolError(value()?),
            ToolOutcome::Denied => match value()? {
                Value::String(s) => Self::Denied(parsed("denial reason", &s)?),
                _ => {
                    return Err(Error::invalid(
                        "a denial's result_json is its catalog reason as a JSON string",
                    ));
                }
            },
            ToolOutcome::NeedsDecision => Self::NeedsDecision(parsed("decision_id", decision_id)?),
        })
    }
}

/// How the agent ends (`Finish`'s `outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishOutcome {
    /// `done`.
    Done,
    /// `failed`, with the catalog code that says why; on the wire the
    /// code's name.
    Failed(Code),
}

impl FinishOutcome {
    /// The wire string: `done` or the code's name (`steps_exhausted`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Failed(code) => code.name(),
        }
    }

    /// The agent's exit status for this outcome: 0, or the code's number
    /// (ADR-0004, "Lifecycle").
    #[must_use]
    pub fn exit_status(self) -> u8 {
        match self {
            Self::Done => 0,
            Self::Failed(code) => code.number(),
        }
    }
}

impl std::str::FromStr for FinishOutcome {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        if s == "done" {
            Ok(Self::Done)
        } else {
            Ok(Self::Failed(parsed("outcome", s)?))
        }
    }
}

/// The service behind `TaskRuntime1`, implemented by taskd (and by test
/// doubles). Every argument has been parsed into domain types.
pub trait TaskRuntime1Service: Send + Sync + 'static {
    /// `Hello`: `protocol` is the agent's [`PROTOCOL`]; a service that
    /// speaks another revision answers an error whose message starts with
    /// `protocol_mismatch`.
    fn hello(&self, protocol: u32) -> impl Future<Output = Result<TaskInfo, Error>> + Send;

    /// `GetContext`: writes the stored context to `fd` as JSON Lines, one
    /// [`atenia_proto::model::Message`] per line, and closes it. The layout
    /// is the one `internal.md` gives under `GetContext`: the messages of
    /// the latest `ModelCall` request; then, if that call ended with
    /// `tool_use`, its answer as one assistant message (the text, then
    /// every `tool_call` event in stream order); then, once a call of that
    /// answer has returned, one user message with a
    /// [`atenia_proto::model::ContentBlock::ToolResult`] for each call that
    /// returned, under the `call_id` of its `ToolCall`.
    fn get_context(&self, fd: OwnedFd) -> impl Future<Output = Result<(), Error>> + Send;

    /// `ModelCall`: relays `request` to the router and its stream to
    /// `stream` as JSON Lines of [`atenia_proto::model::ModelEvent`].
    ///
    /// `request` never carries a value the agent chose for a field only
    /// taskd sets: the server refuses a request with `grant_id`,
    /// `privacy_mode` or `escalation_decision`, and every message label is
    /// `(untrusted, private)`. Before forwarding, taskd sets `grant_id` from
    /// the task's grant, `privacy_mode` from the task (`Tasks1.Create`),
    /// `escalation_decision` only from an `escalation` decision the person
    /// approved through `Decisions1` for this task, and replaces every
    /// label with the one it computed (ADR-0012).
    fn model_call(
        &self,
        request: ModelRequest,
        stream: OwnedFd,
    ) -> impl Future<Output = Result<CallId, Error>> + Send;

    /// `ToolCall`: checks the call with capd and forwards it if allowed.
    /// `call_id` is the model's ID of the call (a `tool_call` block of the
    /// latest answer, checked with [`valid_call_id`]); taskd stores the
    /// call's result in the context under it.
    fn tool_call(
        &self,
        call_id: String,
        tool: ToolId,
        action: ActionName,
        arguments: Arguments,
    ) -> impl Future<Output = Result<ToolReply, Error>> + Send;

    /// `WaitDecision`: the decision's state when it was answered, or
    /// `pending` when `timeout` passed first.
    fn wait_decision(
        &self,
        decision: DecisionId,
        timeout: Duration,
    ) -> impl Future<Output = Result<DecisionState, Error>> + Send;

    /// `Note`: an agent trace event, `note` or `plan` only.
    fn note(&self, payload: TracePayload) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Finish`: the last call.
    fn finish(
        &self,
        outcome: FinishOutcome,
        result_surface_json: String,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

/// The zbus server of `TaskRuntime1` for a [`TaskRuntime1Service`], to
/// serve at [`PATH`] on the peer-to-peer connection.
#[derive(Debug)]
pub struct TaskRuntime1Server<S> {
    service: S,
}

impl<S> TaskRuntime1Server<S> {
    /// A server for `service`.
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.TaskRuntime1", introspection_docs = false)]
impl<S: TaskRuntime1Service> TaskRuntime1Server<S> {
    #[zbus(out_args("task"))]
    async fn hello(&self, protocol: u32) -> Result<Dict, Error> {
        self.service.hello(protocol).await?.to_dict()
    }

    async fn get_context(&self, fd: zbus::OwnedFd) -> Result<(), Error> {
        self.service.get_context(fd.into()).await
    }

    #[zbus(out_args("call_id"))]
    async fn model_call(
        &self,
        request_json: String,
        stream: zbus::OwnedFd,
    ) -> Result<String, Error> {
        let mut request = ModelRequest::from_json(&request_json)
            .map_err(|e| Error::invalid(format!("request_json: {e}")))?;
        request.validate().map_err(Error::invalid)?;
        let set = taskd_fields(&request);
        if !set.is_empty() {
            // Router1.md: these never come from the agent. An agent that
            // could set `escalation_decision` would send private content to
            // a remote provider without the person's decision; one that
            // could set `grant_id` would spend another grant.
            return Err(Error::invalid(format!(
                "request_json: {} {} taskd's to set",
                set.join(", "),
                if set.len() == 1 { "is" } else { "are" }
            )));
        }
        for message in &mut request.messages {
            // Fail closed (ADR-0012): taskd computes every label itself.
            message.label = Label::default();
        }
        let id = self.service.model_call(request, stream.into()).await?;
        Ok(id.into())
    }

    #[zbus(out_args("outcome", "result_json", "decision_id"))]
    async fn tool_call(
        &self,
        call_id: String,
        tool: String,
        name: String,
        arguments_json: String,
    ) -> Result<(String, String, String), Error> {
        if !valid_call_id(&call_id) {
            return Err(Error::invalid(format!(
                "call_id is 1 to {MAX_CALL_ID} bytes without control characters"
            )));
        }
        let tool: ToolId = parsed("tool", &tool)?;
        let action: ActionName = parsed("name", &name)?;
        let arguments = Arguments::from_json(&arguments_json)
            .map_err(|e| Error::invalid(format!("arguments_json: {e}")))?;
        Ok(self
            .service
            .tool_call(call_id, tool, action, arguments)
            .await?
            .to_wire())
    }

    #[zbus(out_args("outcome"))]
    async fn wait_decision(&self, decision_id: String, timeout_us: u64) -> Result<String, Error> {
        let decision: DecisionId = parsed("decision_id", &decision_id)?;
        let state = self
            .service
            .wait_decision(decision, duration_from_wire(timeout_us))
            .await?;
        Ok(state.as_str().to_owned())
    }

    async fn note(&self, kind: String, payload_json: String) -> Result<(), Error> {
        let kind: TraceKind = parsed("kind", &kind)?;
        if !matches!(kind, TraceKind::Note | TraceKind::Plan) {
            return Err(Error::invalid(
                "the agent reports only note and plan events",
            ));
        }
        let payload = TracePayload::from_json(kind, &payload_json)
            .map_err(|e| Error::invalid(format!("payload_json: {e}")))?;
        self.service.note(payload).await
    }

    async fn finish(&self, outcome: String, result_surface_json: String) -> Result<(), Error> {
        let outcome: FinishOutcome = outcome.parse()?;
        self.service.finish(outcome, result_surface_json).await
    }
}

/// Client of `TaskRuntime1`, for the agent.
#[proxy(
    interface = "org.atenia.TaskRuntime1",
    default_service = "org.atenia.TaskRuntime1",
    default_path = "/org/atenia/TaskRuntime1"
)]
pub trait TaskRuntime1 {
    /// `Hello(in u protocol, out a{sv} task)`.
    fn hello(&self, protocol: u32) -> Result<HashMap<String, OwnedVariant>, Error>;

    /// `GetContext(in h fd)`.
    fn get_context(&self, fd: zbus::Fd<'_>) -> Result<(), Error>;

    /// `ModelCall(in s request_json, in h stream, out s call_id)`.
    fn model_call(&self, request_json: &str, stream: zbus::Fd<'_>) -> Result<String, Error>;

    /// `ToolCall(in s call_id, in s tool, in s name, in s arguments_json,
    /// out s outcome, out s result_json, out s decision_id)`.
    fn tool_call(
        &self,
        call_id: &str,
        tool: &str,
        name: &str,
        arguments_json: &str,
    ) -> Result<(String, String, String), Error>;

    /// `WaitDecision(in s decision_id, in t timeout_us, out s outcome)`.
    fn wait_decision(&self, decision_id: &str, timeout_us: u64) -> Result<String, Error>;

    /// `Note(in s kind, in s payload_json)`.
    fn note(&self, kind: &str, payload_json: &str) -> Result<(), Error>;

    /// `Finish(in s outcome, in s result_surface_json)`.
    fn finish(&self, outcome: &str, result_surface_json: &str) -> Result<(), Error>;
}

/// `timeout` as `WaitDecision` carries it.
#[must_use]
pub fn timeout_to_wire(timeout: Duration) -> u64 {
    duration_to_wire(timeout)
}

/// Whether `e` says that the two ends speak different revisions.
#[must_use]
pub fn is_protocol_mismatch(e: &Error) -> bool {
    let name = Code::ProtocolMismatch.name();
    match e {
        Error::InvalidArgument(m) | Error::Unavailable(m) => m.starts_with(name),
        _ => false,
    }
}
