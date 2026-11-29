//! The agent loop for one task (ADR-0004, `docs/architecture/dbus/internal.md`).
//!
//! ```text
//! Hello ─► context ─► ModelCall ─► tool calls? ─yes─► ToolCall (each) ─► results ─┐
//!                        ▲               │no                                        │
//!                        │               ▼                                          │
//!                        │        final answer ─► Finish(done)                     │
//!                        └──────────────────────────────────────────────────────────┘
//! ```
//!
//! Before every model call and every tool call the agent checks its own
//! count of the budget ([`crate::budget`]) for the dimensions that call
//! needs, and stops with the one that ran out: a model call needs no step,
//! so the last allowed tool call is still followed by the model call that
//! can give the final answer (ADR-0005 rule 4). Every model call and every tool call adds a `note` to the trace
//! (`TaskRuntime1.Note`, source `agent`); taskd records the calls
//! themselves, their checks and results (threat model C63, AG-4).
//!
//! **Unusable answers.** An answer the agent cannot act on is not an error
//! of the task at first: a tool name that was not offered, arguments that
//! are not an object, a repeated or invalid call ID, more than
//! [`crate::session::MAX_TOOL_CALLS`] calls, no text and no call, an answer
//! cut at the token limit, a broken stream, or a provider error. The model
//! is told what was wrong (for content problems) and asked again; nothing
//! of a rejected call reaches taskd. After [`Limits::max_unusable`] such
//! answers in a row the task fails with `provider_error`. Each answer also
//! spends tokens, so the token budget bounds this too.
//!
//! **Decisions.** A call that needs the person's decision waits with
//! `WaitDecision`; taskd may stop the agent's unit meanwhile and start it
//! again with `resume_seq` set. The agent then reads the stored context
//! (`GetContext`, in the layout `internal.md` gives there), checks the
//! calls of the latest answer as it checks a fresh answer, and makes, in
//! their order, only the calls that have no `tool_result` in a later stored
//! message: taskd stores a result for every call that reached the tool, so
//! no call runs twice. Their results join the stored ones in the same
//! message, so the next request carries one result for each call.

use std::collections::HashSet;
use std::time::Duration;

use atenia_proto::capability::Capability;
use atenia_proto::catalog::Code;
use atenia_proto::decision::DecisionState;
use atenia_proto::document::{Document, MAX_DOCUMENT_BYTES};
use atenia_proto::id::DecisionId;
use atenia_proto::model::{
    ContentBlock, Limits as RequestLimits, Message, ModelRequest, Role, StopReason,
};
use atenia_proto::task::TaskClass;
use serde_json::Value;
use tokio::time::Instant;

use crate::budget::{Next, Tracker};
use crate::context::{self, message, text};
use crate::protocol::{FinishOutcome, TaskInfo, ToolReply, valid_call_id};
use crate::session::{End, ModelReply, RawToolCall, Session, SessionError};
use crate::tools::{Toolbox, show};

/// The loop's own limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most output tokens one model call may ask for (less when the
    /// output budget has less left).
    pub max_output_tokens: u32,
    /// Unusable answers in a row before the task fails.
    pub max_unusable: u32,
    /// Longest wait for one decision. Waiting is not active time, so it
    /// does not count against the wall-time budget (ADR-0004).
    pub max_decision_wait: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_output_tokens: 4096,
            max_unusable: 3,
            max_decision_wait: Duration::from_hours(24),
        }
    }
}

/// How the loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ending {
    /// The outcome, which is also the exit status.
    pub outcome: FinishOutcome,
    /// Whether taskd accepted `Finish`. It is `false` when taskd went away
    /// or refused the agent before the loop began; the exit status is then
    /// the only report.
    pub finished: bool,
}

impl Ending {
    const fn without_finish(code: Code) -> Self {
        Self {
            outcome: FinishOutcome::Failed(code),
            finished: false,
        }
    }
}

/// Runs the loop for the task taskd describes in `Hello`, until it is done,
/// fails or its budget runs out.
pub async fn run(session: &Session, limits: Limits) -> Ending {
    let info = match session.hello().await {
        Ok(info) => info,
        Err(e) if Session::is_protocol_mismatch(&e) => {
            tracing::error!("taskd speaks another TaskRuntime1 revision");
            return Ending::without_finish(Code::ProtocolMismatch);
        }
        Err(e) if e.is_disconnect() => return Ending::without_finish(Code::TaskdStopped),
        Err(e) => {
            tracing::error!(error = %e, "Hello failed");
            return Ending::without_finish(Code::Internal);
        }
    };
    tracing::info!(
        atenia_task = %info.task_id,
        class = %info.class,
        resume_seq = info.resume_seq,
        tools = info.tools.len(),
        "agent started"
    );
    let Some(budget) = info.budget.clone() else {
        // The loop runs only under a grant: without a budget nothing would
        // bound it. taskd starting the agent without one is a bug.
        tracing::error!(atenia_task = %info.task_id, "the task has no budget");
        return finish(session, FinishOutcome::Failed(Code::Internal), None).await;
    };
    let tracker = Tracker::new(budget, info.usage, Instant::now());
    let toolbox = Toolbox::new(&info.tools);
    let mut agent = Agent {
        session,
        limits,
        tracker,
        toolbox,
        messages: Vec::new(),
        unusable: 0,
        step: 0,
    };
    match agent.prepare(&info).await {
        Ok(pending) => match agent.run(pending).await {
            Ok(never) => match never {},
            Err(stop) => stop.into_ending(session).await,
        },
        Err(stop) => stop.into_ending(session).await,
    }
}

/// Why the loop stopped.
#[derive(Debug)]
enum Stop {
    /// Finish with this outcome and this text for the person.
    Finish(FinishOutcome, Option<String>),
    /// End without `Finish` (taskd is gone or ended the task).
    Quiet(Code),
}

impl Stop {
    const fn failed(code: Code) -> Self {
        Self::Finish(FinishOutcome::Failed(code), None)
    }

    async fn into_ending(self, session: &Session) -> Ending {
        match self {
            Self::Finish(outcome, text) => finish(session, outcome, text).await,
            Self::Quiet(code) => Ending::without_finish(code),
        }
    }
}

/// Sends `Finish`, with `text` (or a fixed sentence naming the reason) as
/// the result.
async fn finish(session: &Session, outcome: FinishOutcome, text: Option<String>) -> Ending {
    let text = text.unwrap_or_else(|| match outcome {
        FinishOutcome::Done => "Done.".to_owned(),
        FinishOutcome::Failed(code) => format!("The task stopped: {code}."),
    });
    let finished = match session.finish(outcome, &context::surface(&text)).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "Finish failed");
            false
        }
    };
    tracing::info!(outcome = outcome.as_str(), finished, "agent finished");
    Ending { outcome, finished }
}

/// A checked call of the last answer.
#[derive(Debug, Clone)]
struct Call {
    /// The provider's ID, echoed in the result.
    id: String,
    /// The model's name for the tool.
    name: String,
    /// What it stands for.
    capability: Capability,
    /// The arguments, a JSON object.
    arguments: Value,
}

impl Call {
    /// The call as a block of the assistant message.
    fn block(&self) -> ContentBlock {
        ContentBlock::ToolCall {
            id: self.id.clone(),
            name: self.name.clone(),
            arguments: self.arguments.clone(),
        }
    }
}

/// The calls of an answer still to make, and what to tell the model about
/// the calls of that answer that were rejected.
#[derive(Debug, Default)]
struct Pending {
    calls: Vec<Call>,
    explain: Option<String>,
    /// The results go into the last message, which already holds the
    /// stored results of the same answer (resuming), not into a new one.
    into_last: bool,
}

/// What the model is told about the calls of its answer that were not made.
fn not_made(rejected: &[String]) -> Option<String> {
    (!rejected.is_empty()).then(|| {
        format!(
            "These tool calls were not made: {}. Use only the tools offered, each call \
             with its own ID and a JSON object as arguments.",
            rejected.join("; ")
        )
    })
}

/// Runs `f` for at most `left`: `None` when the time ran out first.
async fn within<T>(left: Duration, f: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(left, f).await.ok()
}

/// A result block for a call that did not run.
fn refused(call: &Call, why: impl Into<String>) -> ContentBlock {
    ContentBlock::ToolResult {
        call_id: call.id.clone(),
        content: why.into(),
        is_error: true,
    }
}

struct Agent<'a> {
    session: &'a Session,
    limits: Limits,
    tracker: Tracker,
    toolbox: Toolbox,
    messages: Vec<Message>,
    unusable: u32,
    step: u64,
}

impl Agent<'_> {
    fn fresh_context(&mut self, info: &TaskInfo) {
        self.messages = vec![
            context::system_message(self.tracker.budget(), &self.toolbox),
            context::request_message(&info.request, info.plan.as_ref()),
        ];
    }

    /// Builds the context, or reads it back when resuming; returns the
    /// calls of the last answer that still need a result.
    async fn prepare(&mut self, info: &TaskInfo) -> Result<Pending, Stop> {
        if info.resume_seq == 0 {
            self.fresh_context(info);
            return Ok(Pending::default());
        }
        let stored = self
            .session
            .context()
            .await
            .map_err(|e| self.bus_stop(&e, Next::Tool))?;
        if stored.is_empty() {
            self.fresh_context(info);
            return Ok(Pending::default());
        }
        self.messages = stored;
        let pending = self.resume().await?;
        tracing::info!(
            messages = self.messages.len(),
            repeated = pending.calls.len(),
            "resumed from the stored context"
        );
        Ok(pending)
    }

    /// The calls of the stored latest answer that still need a result
    /// (`internal.md`, `GetContext`). The latest answer is the last
    /// assistant message: every earlier answer's calls have their results
    /// in the request that followed it, which the agent itself sent. Its
    /// calls are checked as a fresh answer's are, and the message keeps,
    /// as on the fresh path, its text and only the calls that are made.
    /// A call is pending when no later stored message has a `tool_result`
    /// for its ID; taskd stores one for every call that reached the tool,
    /// so a pending call never ran.
    async fn resume(&mut self) -> Result<Pending, Stop> {
        let Some(k) = self
            .messages
            .iter()
            .rposition(|m| m.role == Role::Assistant)
        else {
            return Ok(Pending::default());
        };
        let raw: Vec<RawToolCall> = self.messages[k]
            .content
            .iter()
            .filter_map(|b| match b {
                ContentBlock::ToolCall {
                    id,
                    name,
                    arguments,
                } => Some(RawToolCall {
                    id: id.clone(),
                    name: name.clone(),
                    arguments: arguments.clone(),
                }),
                _ => None,
            })
            .collect();
        if raw.is_empty() {
            return Ok(Pending::default());
        }
        let (calls, rejected) = self.check(&raw);
        let answered = self.stored_results(k, &calls)?;
        let explain = not_made(&rejected);
        let mut content: Vec<ContentBlock> = self.messages[k]
            .content
            .iter()
            .filter(|b| !matches!(b, ContentBlock::ToolCall { .. }))
            .cloned()
            .collect();
        content.extend(calls.iter().map(Call::block));
        if calls.is_empty() {
            // As a fresh answer with no usable call: the model is told.
            if content.is_empty() {
                self.messages.remove(k);
            } else {
                self.messages[k].content = content;
            }
            self.unusable("resumed answer: no usable tool call".to_owned(), explain)
                .await?;
            return Ok(Pending::default());
        }
        self.messages[k].content = content;
        let into_last = k + 1 < self.messages.len();
        let calls: Vec<Call> = calls
            .into_iter()
            .filter(|c| !answered.contains(c.id.as_str()))
            .collect();
        if calls.is_empty() {
            // Every call has its result; the explanation joins them.
            if let (Some(e), Some(last)) = (explain, self.messages.last_mut()) {
                last.content.push(text(e));
            }
            return Ok(Pending::default());
        }
        Ok(Pending {
            calls,
            explain,
            into_last,
        })
    }

    /// The IDs of the stored results that follow the answer at `k`: every
    /// message after it is a user message, and its `tool_result` blocks
    /// answer each of some of `calls` once (the layout of `GetContext`).
    /// A stored context of another
    /// shape cannot be continued safely: taskd's store is broken, and the
    /// task fails rather than guess which calls ran.
    fn stored_results(&self, k: usize, calls: &[Call]) -> Result<HashSet<String>, Stop> {
        let broken = |why: &str| {
            tracing::error!(
                why,
                "the stored context does not have the GetContext layout"
            );
            Stop::failed(Code::Internal)
        };
        let ids: HashSet<&str> = calls.iter().map(|c| c.id.as_str()).collect();
        let mut answered = HashSet::new();
        for m in &self.messages[k + 1..] {
            if m.role != Role::User {
                return Err(broken(
                    "a message after the latest answer is not the person's",
                ));
            }
            for block in &m.content {
                // Text is the agent's own: when the latest answer is part of
                // the latest request, its results may carry the explanation
                // of the calls that were not made.
                let ContentBlock::ToolResult { call_id, .. } = block else {
                    continue;
                };
                if !ids.contains(call_id.as_str()) {
                    return Err(broken(
                        "a stored result answers no call of the latest answer",
                    ));
                }
                if !answered.insert(call_id.clone()) {
                    return Err(broken("a call has two stored results"));
                }
            }
        }
        Ok(answered)
    }

    /// Adds the result blocks of an answer's calls to the context.
    fn add_results(&mut self, results: Vec<ContentBlock>, into_last: bool) {
        match self.messages.last_mut() {
            Some(last) if into_last && last.role == Role::User => last.content.extend(results),
            _ => self.messages.push(message(Role::User, results)),
        }
    }

    /// The stop for a call to taskd that failed; `next` is the kind of call
    /// it was part of, which decides the dimension a budget refusal names.
    fn bus_stop(&self, e: &SessionError, next: Next) -> Stop {
        if e.is_disconnect() {
            tracing::warn!("taskd closed the connection");
            return Stop::Quiet(Code::TaskdStopped);
        }
        match e {
            SessionError::Bus(b) => match b.code() {
                Some(Code::BudgetExhausted) => {
                    Stop::failed(self.exhausted_or(next, Code::BudgetExhausted))
                }
                Some(
                    c @ (Code::Expired | Code::Revoked | Code::PolicyDenied | Code::Unavailable),
                ) => Stop::failed(c),
                _ => {
                    tracing::error!(error = %e, "taskd refused a call");
                    Stop::failed(Code::Internal)
                }
            },
            SessionError::Stream(_) | SessionError::Pipe(_) => {
                tracing::error!(error = %e, "taskd's stream failed");
                Stop::failed(Code::Internal)
            }
        }
    }

    /// The dimension the tracker sees exhausted for `next`, or `fallback`.
    fn exhausted_or(&self, next: Next, fallback: Code) -> Code {
        self.tracker
            .exhausted_before(next, Instant::now())
            .unwrap_or(fallback)
    }

    /// Adds a `note` to the trace. A note that taskd does not take is
    /// logged and the loop goes on: the calls themselves are in taskd's
    /// own record.
    async fn note(&self, text: String) {
        if let Err(e) = self.session.note(text).await {
            tracing::warn!(error = %e, "Note failed");
        }
    }

    async fn run(&mut self, mut pending: Pending) -> Result<std::convert::Infallible, Stop> {
        loop {
            if !pending.calls.is_empty() {
                let mut results = self.execute(&pending.calls).await?;
                if let Some(e) = pending.explain.take() {
                    results.push(text(e));
                }
                self.add_results(results, pending.into_last);
            }
            pending = Pending::default();
            if let Some(code) = self.tracker.exhausted_before(Next::Model, Instant::now()) {
                self.note(format!("budget: {code}")).await;
                return Err(Stop::failed(code));
            }
            let request = self.request()?;
            self.step += 1;
            let left = self.tracker.wall_left(Instant::now());
            let reply = within(left, self.session.model_call(&request))
                .await
                .ok_or(Stop::failed(Code::WallTimeExceeded))?;
            let reply = match reply {
                Ok(reply) => reply,
                Err(SessionError::Stream(e)) => {
                    let why = format!("model call {}: broken stream ({e})", self.step);
                    self.unusable(why, None).await?;
                    continue;
                }
                Err(e) => return Err(self.bus_stop(&e, Next::Model)),
            };
            self.tracker.record_model(&reply.usage);
            match reply.end {
                End::Error(code) => self.model_error(code).await?,
                End::Done(StopReason::NeedsDecision) => return Err(self.wait_escalation().await),
                End::Done(StopReason::Refusal) => {
                    self.note(format!("model call {}: the model refused", self.step))
                        .await;
                    return Err(Stop::failed(Code::ProviderError));
                }
                End::Done(stop) => pending = self.answer(reply, stop).await?,
            }
        }
    }

    /// The next model request.
    fn request(&self) -> Result<ModelRequest, Stop> {
        let request = ModelRequest {
            class: TaskClass::ToolUse,
            messages: self.messages.clone(),
            tools: self.toolbox.schemas(),
            response_schema: None,
            limits: RequestLimits {
                max_output_tokens: self
                    .tracker
                    .max_output_tokens(self.limits.max_output_tokens),
            },
            grant_id: None,
            privacy_mode: None,
            escalation_decision: None,
        };
        let size = request.to_json().map_or(usize::MAX, |j| j.len());
        if size > MAX_DOCUMENT_BYTES {
            // taskd would refuse it: the context no longer fits a request.
            tracing::warn!(bytes = size, "the context is larger than one request");
            return Err(Stop::failed(Code::InvalidArgument));
        }
        Ok(request)
    }

    /// Counts an unusable answer; tells the model why when `tell` is set.
    async fn unusable(&mut self, why: String, tell: Option<String>) -> Result<(), Stop> {
        self.unusable += 1;
        tracing::info!(
            step = self.step,
            unusable = self.unusable,
            "unusable answer"
        );
        self.note(format!(
            "{why}; unusable answer {} of {}",
            self.unusable, self.limits.max_unusable
        ))
        .await;
        if self.unusable >= self.limits.max_unusable {
            return Err(Stop::failed(Code::ProviderError));
        }
        if let Some(t) = tell {
            self.messages.push(message(Role::User, vec![text(t)]));
        }
        Ok(())
    }

    /// A model call that ended with an `error` event.
    async fn model_error(&mut self, code: Code) -> Result<(), Stop> {
        match code {
            Code::BudgetExhausted
            | Code::StepsExhausted
            | Code::TokensExhausted
            | Code::MoneyExhausted => {
                let code = self.exhausted_or(Next::Model, code);
                self.note(format!("model call {}: budget: {code}", self.step))
                    .await;
                Err(Stop::failed(code))
            }
            Code::WallTimeExceeded | Code::Expired | Code::Revoked | Code::PolicyDenied => {
                self.note(format!("model call {}: {code}", self.step)).await;
                Err(Stop::failed(code))
            }
            // The person cancelled; taskd ends the task and stops the unit.
            Code::Cancelled => Err(Stop::Quiet(Code::Cancelled)),
            other => {
                self.unusable(format!("model call {}: error {other}", self.step), None)
                    .await
            }
        }
    }

    /// The model call needs an `escalation` decision, which taskd raises
    /// itself (`Router1.md`). taskd stops the agent's unit while the person
    /// decides and starts it again with `resume_seq`; until then the agent
    /// waits, at most [`Limits::max_decision_wait`], and that wait is not
    /// active time (ADR-0004).
    async fn wait_escalation(&mut self) -> Stop {
        self.note(format!(
            "model call {}: waits for an escalation decision",
            self.step
        ))
        .await;
        tokio::time::sleep(self.limits.max_decision_wait).await;
        Stop::failed(Code::DecisionExpired)
    }

    /// Acts on an answer: the final message, or the checked calls to make.
    async fn answer(&mut self, reply: ModelReply, reason: StopReason) -> Result<Pending, Stop> {
        let step = self.step;
        if reply.tool_calls.is_empty() {
            if reason == StopReason::MaxTokens {
                if !reply.text.is_empty() {
                    self.messages
                        .push(message(Role::Assistant, vec![text(reply.text)]));
                }
                self.unusable(
                    format!("model call {step}: cut at the output token limit"),
                    Some(
                        "Your answer was cut off at the output token limit. Answer more \
                         briefly."
                            .to_owned(),
                    ),
                )
                .await?;
                return Ok(Pending::default());
            }
            if reply.text.trim().is_empty() {
                self.unusable(
                    format!("model call {step}: no text and no tool call"),
                    Some("Your answer was empty. Call a tool or give the final answer.".to_owned()),
                )
                .await?;
                return Ok(Pending::default());
            }
            self.note(format!("model call {step}: final answer")).await;
            self.messages
                .push(message(Role::Assistant, vec![text(reply.text.clone())]));
            return Err(Stop::Finish(FinishOutcome::Done, Some(reply.text)));
        }

        let (calls, rejected) = self.check(&reply.tool_calls);
        self.note(format!(
            "model call {step}: {} tool call(s), {} rejected",
            calls.len(),
            rejected.len()
        ))
        .await;
        let explain = not_made(&rejected);
        let mut content = Vec::new();
        if !reply.text.is_empty() {
            content.push(text(reply.text));
        }
        if calls.is_empty() {
            if !content.is_empty() {
                self.messages.push(message(Role::Assistant, content));
            }
            self.unusable(format!("model call {step}: no usable tool call"), explain)
                .await?;
            return Ok(Pending::default());
        }
        self.unusable = 0;
        content.extend(calls.iter().map(Call::block));
        self.messages.push(message(Role::Assistant, content));
        Ok(Pending {
            calls,
            explain,
            into_last: false,
        })
    }

    /// Splits an answer's calls into those to make and the reasons the
    /// others are not made. Rejected calls never reach taskd, and the
    /// reasons quote nothing the model wrote but a granted tool's name.
    fn check(&self, raw: &[RawToolCall]) -> (Vec<Call>, Vec<String>) {
        let mut seen = HashSet::new();
        let mut calls = Vec::new();
        let mut rejected = Vec::new();
        for (i, r) in raw.iter().enumerate() {
            let n = i + 1;
            let fresh = seen.insert(r.id.as_str());
            if !valid_call_id(&r.id) || !fresh {
                rejected.push(format!("call {n}: its ID is invalid or repeated"));
                continue;
            }
            let Some(capability) = self.toolbox.resolve(&r.name) else {
                rejected.push(format!("call {n}: no tool of that name is offered"));
                continue;
            };
            if !r.arguments.is_object() {
                rejected.push(format!(
                    "call {n} ({}): the arguments are not a JSON object",
                    r.name
                ));
                continue;
            }
            calls.push(Call {
                id: r.id.clone(),
                name: r.name.clone(),
                capability: capability.clone(),
                arguments: r.arguments.clone(),
            });
        }
        (calls, rejected)
    }

    /// Makes `calls` one after the other and returns a result block for
    /// each.
    async fn execute(&mut self, calls: &[Call]) -> Result<Vec<ContentBlock>, Stop> {
        let mut blocks = Vec::with_capacity(calls.len());
        for call in calls {
            if let Some(code) = self.tracker.exhausted_before(Next::Tool, Instant::now()) {
                self.note(format!("budget: {code}")).await;
                return Err(Stop::failed(code));
            }
            self.tracker.record_step();
            let what = show(&call.capability);
            let mut reply = self.call_once(call).await?;
            if let ToolReply::NeedsDecision(id) = &reply {
                self.note(format!("tool call {what}: waits for decision {id}"))
                    .await;
                if self.decide(id).await? == DecisionState::Approved {
                    // capd now allows this exact call once (ADR-0005).
                    reply = self.call_once(call).await?;
                } else {
                    self.note(format!("tool call {what}: denied by the person"))
                        .await;
                    blocks.push(refused(call, "The person denied this call."));
                    continue;
                }
            }
            let (block, outcome) = match reply {
                ToolReply::Ok(v) => (
                    ContentBlock::ToolResult {
                        call_id: call.id.clone(),
                        content: context::result_text(&v),
                        is_error: context::is_error(&v),
                    },
                    "ok",
                ),
                ToolReply::ToolError(v) if v.is_null() => (
                    refused(call, "The call was refused before it reached the tool."),
                    "tool_error",
                ),
                ToolReply::ToolError(v) => (
                    ContentBlock::ToolResult {
                        call_id: call.id.clone(),
                        content: context::result_text(&v),
                        is_error: true,
                    },
                    "tool_error",
                ),
                ToolReply::Denied(Code::BudgetExhausted) => {
                    let code = self.exhausted_or(Next::Tool, Code::StepsExhausted);
                    self.note(format!("tool call {what}: budget: {code}")).await;
                    return Err(Stop::failed(code));
                }
                ToolReply::Denied(code @ (Code::Expired | Code::Revoked | Code::DecisionLimit)) => {
                    self.note(format!("tool call {what}: {code}")).await;
                    return Err(Stop::failed(code));
                }
                ToolReply::Denied(code) => (
                    refused(call, format!("The call was refused: {code}.")),
                    "denied",
                ),
                ToolReply::NeedsDecision(_) => (
                    refused(
                        call,
                        "The call still waits for a decision; it was not made.",
                    ),
                    "needs_decision",
                ),
            };
            self.note(format!("tool call {what}: {outcome}")).await;
            blocks.push(block);
        }
        Ok(blocks)
    }

    /// One `ToolCall`. taskd refusing this call (its arguments, its tool)
    /// is a refusal the model sees; anything else stops the loop.
    async fn call_once(&self, call: &Call) -> Result<ToolReply, Stop> {
        let left = self.tracker.wall_left(Instant::now());
        let arguments = call.arguments.to_string();
        let reply = within(
            left,
            self.session
                .tool_call(&call.id, &call.capability, &arguments),
        )
        .await
        .ok_or(Stop::failed(Code::WallTimeExceeded))?;
        match reply {
            Ok(reply) => Ok(reply),
            Err(SessionError::Bus(e))
                if matches!(
                    e.code(),
                    Some(
                        Code::InvalidArgument
                            | Code::NotFound
                            | Code::AccessDenied
                            | Code::Unavailable
                    )
                ) =>
            {
                Ok(ToolReply::Denied(e.code().unwrap_or(Code::InvalidArgument)))
            }
            Err(e) => Err(self.bus_stop(&e, Next::Tool)),
        }
    }

    /// Waits for the person's answer to `decision`. The wait is not active
    /// time (ADR-0004), so it does not count against the wall-time budget.
    async fn decide(&mut self, decision: &DecisionId) -> Result<DecisionState, Stop> {
        let wait = self.limits.max_decision_wait;
        let started = Instant::now();
        // taskd answers `pending` when `wait` passes; the agent's own timer
        // is a margin above it in case taskd does not.
        let reply = within(
            wait.saturating_add(Duration::from_secs(5)),
            self.session.wait_decision(decision, wait),
        )
        .await;
        self.tracker.exclude(started.elapsed());
        let state = reply
            .ok_or(Stop::failed(Code::DecisionExpired))?
            .map_err(|e| self.bus_stop(&e, Next::Tool))?;
        match state {
            DecisionState::Approved | DecisionState::Denied => Ok(state),
            DecisionState::Expired | DecisionState::Pending => {
                Err(Stop::failed(Code::DecisionExpired))
            }
            // The task ended or was cancelled; taskd stops the unit.
            DecisionState::Withdrawn => Err(Stop::Quiet(Code::TaskdStopped)),
        }
    }
}
