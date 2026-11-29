//! The agent's connection to taskd: `TaskRuntime1` over peer-to-peer D-Bus
//! on the socket taskd passed as standard input and output.
//!
//! The agent unit has no address family at all (`RestrictAddressFamilies=none`,
//! ADR-0004), so the agent never creates a socket: the stream of a model
//! call and the stored context come back through **pipes** it creates and
//! whose write end it passes to taskd.
//!
//! Everything read from those pipes is bounded: a line is at most
//! [`MAX_LINE_BYTES`] and a model call's stream at most
//! [`MAX_STREAM_BYTES`]. A stream that breaks those limits, holds a line
//! that is not an event, or ends without a last event (`done` or `error`)
//! is a [`StreamError`]; the loop treats it as an unusable model answer.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atenia_proto::capability::{Capability, Money};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::decision::DecisionState;
use atenia_proto::document::{Document, MAX_DOCUMENT_BYTES};
use atenia_proto::id::DecisionId;
use atenia_proto::model::{Message, ModelEvent, ModelRequest, StopReason};
use atenia_proto::routing::CallUsage;
use atenia_proto::trace::{NoteEvent, TraceKind};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::net::unix::pipe;
use zbus::connection::Builder;
use zbus::proxy::CacheProperties;

use crate::protocol::{
    FinishOutcome, PROTOCOL, TaskInfo, TaskRuntime1Proxy, ToolReply, is_protocol_mismatch,
    timeout_to_wire,
};

/// Longest line of a stream or of the context, with its newline: a document
/// of the largest size plus room for the event around it.
pub const MAX_LINE_BYTES: usize = MAX_DOCUMENT_BYTES + 4096;

/// Most bytes one model call's stream may carry.
pub const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;

/// Most bytes the stored context may have when resuming.
pub const MAX_CONTEXT_BYTES: usize = 32 * 1024 * 1024;

/// Most tool calls one answer may hold; more makes the answer unusable.
pub const MAX_TOOL_CALLS: usize = 16;

/// Why a stream could not be read.
#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    /// Reading the pipe failed.
    #[error("reading the stream: {0}")]
    Io(#[from] std::io::Error),
    /// A line longer than [`MAX_LINE_BYTES`].
    #[error("a line of the stream is longer than {MAX_LINE_BYTES} bytes")]
    LineTooLong,
    /// More than [`MAX_STREAM_BYTES`] (or [`MAX_CONTEXT_BYTES`]).
    #[error("the stream is longer than {0} bytes")]
    TooLong(usize),
    /// A line that is not what the stream carries.
    #[error("line {line} of the stream is not valid: {message}")]
    Line {
        /// Line number from 1.
        line: usize,
        /// What is wrong, without the line's content.
        message: String,
    },
    /// More than [`MAX_TOOL_CALLS`] tool calls.
    #[error("more than {MAX_TOOL_CALLS} tool calls in one answer")]
    TooManyCalls,
    /// The stream ended without `done` or `error`.
    #[error("the stream ended without a last event")]
    Truncated,
}

/// Why a call to taskd failed.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// taskd answered with an error, or the connection failed.
    #[error(transparent)]
    Bus(#[from] Error),
    /// The stream of a model call could not be read.
    #[error(transparent)]
    Stream(#[from] StreamError),
    /// The pipe for a stream could not be made.
    #[error("cannot create a pipe: {0}")]
    Pipe(std::io::Error),
}

impl SessionError {
    /// Whether the connection to taskd is gone (taskd stopped, ADR-0004
    /// "Lifecycle"), as opposed to taskd refusing one call.
    #[must_use]
    pub const fn is_disconnect(&self) -> bool {
        matches!(
            self,
            Self::Bus(Error::ZBus(
                zbus::Error::InputOutput(_) | zbus::Error::Handshake(_)
            ))
        )
    }
}

/// One tool call as the model wrote it, before the agent checks it.
#[derive(Debug, Clone, PartialEq)]
pub struct RawToolCall {
    /// The provider's ID.
    pub id: String,
    /// The model's name for the tool.
    pub name: String,
    /// The arguments as the router parsed them.
    pub arguments: Value,
}

/// How a model call ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// `done`.
    Done(StopReason),
    /// `error`, with the catalog code (the message is not kept: it is for
    /// people and logs, and the agent logs only the code).
    Error(Code),
}

/// A model call's stream, collected.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelReply {
    /// The answer text, the deltas joined.
    pub text: String,
    /// The tool calls, in order.
    pub tool_calls: Vec<RawToolCall>,
    /// Every `usage` event, summed.
    pub usage: ReplyUsage,
    /// The last event.
    pub end: End,
}

/// What the `usage` events of one model call reported, summed.
///
/// Unlike [`CallUsage`], it keeps one sum per currency: costs in two
/// currencies cannot be added, and dropping either would lose a cost the
/// budget must see ([`crate::budget`] counts a cost in a currency other
/// than the budget's as the whole money budget).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplyUsage {
    /// Input tokens, saturating.
    pub input_tokens: u64,
    /// Output tokens, saturating.
    pub output_tokens: u64,
    /// The estimated costs, one saturating sum per currency, in the order
    /// the currencies first appear. Empty when no event reported a cost, as
    /// for local calls.
    pub costs: Vec<Money>,
}

impl ReplyUsage {
    /// Adds one `usage` event.
    pub fn add(&mut self, usage: CallUsage) {
        self.input_tokens = self.input_tokens.saturating_add(usage.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(usage.output_tokens);
        if let Some(cost) = usage.estimated_cost {
            match self.costs.iter_mut().find(|c| c.currency == cost.currency) {
                Some(sum) => sum.micros = sum.micros.saturating_add(cost.micros),
                None => self.costs.push(cost),
            }
        }
    }
}

/// Reads lines of at most [`MAX_LINE_BYTES`] and at most `total` bytes in
/// all; `None` at the end.
async fn next_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    buf: &mut Vec<u8>,
    read: &mut usize,
    total: usize,
) -> Result<Option<()>, StreamError> {
    buf.clear();
    let limit = u64::try_from(MAX_LINE_BYTES + 1).unwrap_or(u64::MAX);
    let n = (&mut *reader).take(limit).read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(None);
    }
    *read += n;
    if *read > total {
        return Err(StreamError::TooLong(total));
    }
    if n > MAX_LINE_BYTES {
        return Err(StreamError::LineTooLong);
    }
    Ok(Some(()))
}

/// Collects a model call's events from `reader` until the last one.
///
/// # Errors
///
/// [`StreamError`] as the module documentation describes.
pub async fn read_reply<R: AsyncRead + Unpin>(reader: R) -> Result<ModelReply, StreamError> {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut read = 0;
    let mut reply = ModelReply {
        text: String::new(),
        tool_calls: Vec::new(),
        usage: ReplyUsage::default(),
        end: End::Error(Code::ProviderError),
    };
    let mut line = 0;
    while next_line(&mut reader, &mut buf, &mut read, MAX_STREAM_BYTES)
        .await?
        .is_some()
    {
        line += 1;
        let text = std::str::from_utf8(&buf).map_err(|_| StreamError::Line {
            line,
            message: "not UTF-8".to_owned(),
        })?;
        let event = ModelEvent::from_line(text).map_err(|e| StreamError::Line {
            line,
            message: format!("not an event ({})", e.classify_name()),
        })?;
        match event {
            ModelEvent::Routing { .. } => {}
            ModelEvent::Delta { text } => reply.text.push_str(&text),
            ModelEvent::ToolCall {
                id,
                name,
                arguments,
            } => {
                if reply.tool_calls.len() == MAX_TOOL_CALLS {
                    return Err(StreamError::TooManyCalls);
                }
                reply.tool_calls.push(RawToolCall {
                    id,
                    name,
                    arguments,
                });
            }
            ModelEvent::Usage { usage } => reply.usage.add(usage),
            ModelEvent::Done { stop_reason } => {
                reply.end = End::Done(stop_reason);
                return Ok(reply);
            }
            ModelEvent::Error { code, .. } => {
                reply.end = End::Error(code);
                return Ok(reply);
            }
        }
    }
    Err(StreamError::Truncated)
}

/// Reads the stored context: one message per line.
///
/// # Errors
///
/// [`StreamError`] for a line that is not a message, or limits broken.
pub async fn read_context<R: AsyncRead + Unpin>(reader: R) -> Result<Vec<Message>, StreamError> {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut read = 0;
    let mut messages = Vec::new();
    let mut line = 0;
    while next_line(&mut reader, &mut buf, &mut read, MAX_CONTEXT_BYTES)
        .await?
        .is_some()
    {
        line += 1;
        let message: Message = serde_json::from_slice(&buf).map_err(|e| StreamError::Line {
            line,
            message: format!("not a message ({})", e.classify_name()),
        })?;
        messages.push(message);
    }
    Ok(messages)
}

trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    /// The kind of a JSON error, without the position or any content.
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "i/o",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "data",
            serde_json::error::Category::Eof => "eof",
        }
    }
}

/// Runs a method call that passes a pipe and the read of that pipe side by
/// side, because taskd may write before it answers. When the call fails,
/// its error is returned at once without waiting for the stream, whose
/// write end taskd may still hold.
async fn call_and_read<C, R, T>(call: C, read: R) -> (Result<(), Error>, Result<T, StreamError>)
where
    C: Future<Output = Result<(), Error>>,
    R: Future<Output = Result<T, StreamError>>,
{
    tokio::pin!(call, read);
    tokio::select! {
        called = &mut call => match called {
            Ok(()) => (Ok(()), read.await),
            Err(e) => (Err(e), Err(StreamError::Truncated)),
        },
        result = &mut read => (call.await, result),
    }
}

/// A pipe whose read end the agent keeps and whose write end it passes.
fn new_pipe() -> Result<(pipe::Receiver, OwnedFd), SessionError> {
    let (reader, writer) = std::io::pipe().map_err(SessionError::Pipe)?;
    let receiver =
        pipe::Receiver::from_owned_fd(OwnedFd::from(reader)).map_err(SessionError::Pipe)?;
    Ok((receiver, OwnedFd::from(writer)))
}

/// The agent's side of `TaskRuntime1`.
#[derive(Debug, Clone)]
pub struct Session {
    proxy: TaskRuntime1Proxy<'static>,
}

impl Session {
    /// Connects to taskd on `stream`, the agent's end of taskd's socket
    /// pair.
    ///
    /// # Errors
    ///
    /// When the stream cannot be made non-blocking or the D-Bus handshake
    /// fails.
    pub async fn connect(stream: UnixStream) -> Result<Self, Error> {
        stream
            .set_nonblocking(true)
            .map_err(|e| Error::ZBus(zbus::Error::InputOutput(std::sync::Arc::new(e))))?;
        let connection = Builder::unix_stream(stream).p2p().build().await?;
        Self::on(&connection).await
    }

    /// The session on an existing connection.
    ///
    /// # Errors
    ///
    /// When the proxy cannot be built.
    pub async fn on(connection: &zbus::Connection) -> Result<Self, Error> {
        let proxy = TaskRuntime1Proxy::builder(connection)
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        Ok(Self { proxy })
    }

    /// `Hello` with [`PROTOCOL`].
    ///
    /// # Errors
    ///
    /// taskd's error; a revision mismatch is the [`Code::ProtocolMismatch`]
    /// the caller reads with [`is_protocol_mismatch`].
    pub async fn hello(&self) -> Result<TaskInfo, SessionError> {
        let dict = self.proxy.hello(PROTOCOL).await?;
        Ok(TaskInfo::from_dict(dict)?)
    }

    /// Whether `e` is taskd refusing the agent's protocol revision.
    #[must_use]
    pub fn is_protocol_mismatch(e: &SessionError) -> bool {
        matches!(e, SessionError::Bus(b) if is_protocol_mismatch(b))
    }

    /// `GetContext`: the stored context.
    ///
    /// # Errors
    ///
    /// taskd's error or a [`StreamError`].
    pub async fn context(&self) -> Result<Vec<Message>, SessionError> {
        let (receiver, writer) = new_pipe()?;
        let call = async move {
            let r = self.proxy.get_context(zbus::Fd::from(&writer)).await;
            drop(writer);
            r
        };
        let (called, read) = call_and_read(call, read_context(receiver)).await;
        called?;
        Ok(read?)
    }

    /// `ModelCall`: sends `request` and collects its stream.
    ///
    /// # Errors
    ///
    /// taskd's error or a [`StreamError`].
    pub async fn model_call(&self, request: &ModelRequest) -> Result<ModelReply, SessionError> {
        let json = request
            .to_json()
            .map_err(|e| Error::invalid(format!("model request: {e}")))?;
        let (receiver, writer) = new_pipe()?;
        let call = async move {
            let r = self.proxy.model_call(&json, zbus::Fd::from(&writer)).await;
            // taskd holds its own copy now; the stream ends when it closes it.
            drop(writer);
            // The call ID is taskd's record; the agent does not need it.
            r.map(drop)
        };
        let (called, reply) = call_and_read(call, read_reply(receiver)).await;
        called?;
        Ok(reply?)
    }

    /// `ToolCall` for the model's call `call_id` of `capability`, with the
    /// arguments as JSON text.
    ///
    /// # Errors
    ///
    /// taskd's error.
    pub async fn tool_call(
        &self,
        call_id: &str,
        capability: &Capability,
        arguments_json: &str,
    ) -> Result<ToolReply, SessionError> {
        let (outcome, result, decision) = self
            .proxy
            .tool_call(
                call_id,
                capability.tool.as_str(),
                capability.action.as_str(),
                arguments_json,
            )
            .await?;
        Ok(ToolReply::from_wire(&outcome, &result, &decision)?)
    }

    /// `WaitDecision`.
    ///
    /// # Errors
    ///
    /// taskd's error, or an outcome that is not a decision state.
    pub async fn wait_decision(
        &self,
        decision: &DecisionId,
        timeout: Duration,
    ) -> Result<DecisionState, SessionError> {
        let outcome = self
            .proxy
            .wait_decision(decision.as_str(), timeout_to_wire(timeout))
            .await?;
        Ok(outcome
            .parse()
            .map_err(|e| Error::invalid(format!("WaitDecision outcome: {e}")))?)
    }

    /// `Note` with a `note` event of `text`.
    ///
    /// # Errors
    ///
    /// taskd's error.
    pub async fn note(&self, text: String) -> Result<(), SessionError> {
        let payload = NoteEvent { text }
            .to_json()
            .map_err(|e| Error::invalid(format!("note: {e}")))?;
        self.proxy.note(TraceKind::Note.as_str(), &payload).await?;
        Ok(())
    }

    /// `Finish`.
    ///
    /// # Errors
    ///
    /// taskd's error.
    pub async fn finish(
        &self,
        outcome: FinishOutcome,
        result_surface_json: &str,
    ) -> Result<(), SessionError> {
        self.proxy
            .finish(outcome.as_str(), result_surface_json)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{End, MAX_LINE_BYTES, MAX_TOOL_CALLS, StreamError, read_context, read_reply};
    use atenia_proto::catalog::Code;
    use atenia_proto::model::StopReason;

    async fn reply(text: &str) -> Result<super::ModelReply, StreamError> {
        read_reply(text.as_bytes()).await
    }

    #[tokio::test]
    async fn a_stream_is_collected() {
        let r = reply(concat!(
            r#"{"type":"delta","text":"Hel"}"#,
            "\n",
            r#"{"type":"delta","text":"lo"}"#,
            "\n",
            r#"{"type":"tool_call","id":"c1","name":"t","arguments":{"a":1}}"#,
            "\n",
            r#"{"type":"usage","usage":{"input_tokens":3,"output_tokens":4}}"#,
            "\n",
            r#"{"type":"usage","usage":{"input_tokens":1,"output_tokens":1}}"#,
            "\n",
            r#"{"type":"done","stop_reason":"tool_use"}"#,
            "\n",
            "ignored after the last event\n",
        ))
        .await
        .unwrap();
        assert_eq!(r.text, "Hello");
        assert_eq!(r.tool_calls.len(), 1);
        assert_eq!((r.usage.input_tokens, r.usage.output_tokens), (4, 5));
        assert_eq!(r.end, End::Done(StopReason::ToolUse));
        let r = reply("{\"type\":\"error\",\"code\":\"budget_exhausted\",\"message\":\"m\"}\n")
            .await
            .unwrap();
        assert_eq!(r.end, End::Error(Code::BudgetExhausted));
    }

    #[tokio::test]
    async fn costs_are_summed_per_currency_and_none_is_dropped() {
        let cost = |micros: u64, currency: &str| {
            format!(
                "{{\"type\":\"usage\",\"usage\":{{\"input_tokens\":1,\"output_tokens\":1,\
                 \"estimated_cost\":{{\"micros\":{micros},\"currency\":\"{currency}\"}}}}}}\n"
            )
        };
        let s = [
            cost(2, "EUR"),
            cost(3, "USD"),
            cost(4, "EUR"),
            cost(u64::MAX, "USD"),
            "{\"type\":\"done\",\"stop_reason\":\"end_turn\"}\n".to_owned(),
        ]
        .concat();
        let r = reply(&s).await.unwrap();
        let costs: Vec<(u64, &str)> = r
            .usage
            .costs
            .iter()
            .map(|c| (c.micros, c.currency.as_str()))
            .collect();
        assert_eq!(costs, [(6, "EUR"), (u64::MAX, "USD")]);
        assert_eq!((r.usage.input_tokens, r.usage.output_tokens), (4, 4));
        // A local call reports no cost.
        let r = reply(concat!(
            r#"{"type":"usage","usage":{"input_tokens":1,"output_tokens":1}}"#,
            "\n",
            r#"{"type":"done","stop_reason":"end_turn"}"#,
            "\n",
        ))
        .await
        .unwrap();
        assert_eq!(r.usage.costs, []);
    }

    #[tokio::test]
    async fn broken_streams_are_errors() {
        assert!(matches!(reply("").await, Err(StreamError::Truncated)));
        assert!(matches!(
            reply("{\"type\":\"delta\",\"text\":\"x\"}\n").await,
            Err(StreamError::Truncated)
        ));
        assert!(matches!(
            reply("not json\n").await,
            Err(StreamError::Line { line: 1, .. })
        ));
        assert!(matches!(
            reply("{\"type\":\"delta\",\"text\":\"x\",\"more\":1}\n").await,
            Err(StreamError::Line { .. })
        ));
        let long = format!(
            "{{\"type\":\"delta\",\"text\":\"{}\"}}\n",
            "x".repeat(MAX_LINE_BYTES)
        );
        assert!(matches!(reply(&long).await, Err(StreamError::LineTooLong)));
        let call = "{\"type\":\"tool_call\",\"id\":\"c\",\"name\":\"t\",\"arguments\":{}}\n";
        let many = call.repeat(MAX_TOOL_CALLS + 1);
        assert!(matches!(reply(&many).await, Err(StreamError::TooManyCalls)));
        let mut bad_utf8 = b"{\"type\":\"delta\",\"text\":\"".to_vec();
        bad_utf8.extend_from_slice(&[0xff, b'"', b'}', b'\n']);
        assert!(matches!(
            read_reply(bad_utf8.as_slice()).await,
            Err(StreamError::Line { .. })
        ));
    }

    #[tokio::test]
    async fn context_lines_are_messages() {
        let ctx = concat!(
            r#"{"role":"system","content":[{"type":"text","text":"s"}],"label":{"integrity":"system","confidentiality":"public"}}"#,
            "\n",
            r#"{"role":"user","content":[{"type":"text","text":"u"}]}"#,
            "\n"
        );
        assert_eq!(read_context(ctx.as_bytes()).await.unwrap().len(), 2);
        assert!(
            read_context(&b"{\"role\":\"robot\",\"content\":[]}\n"[..])
                .await
                .is_err()
        );
    }
}
