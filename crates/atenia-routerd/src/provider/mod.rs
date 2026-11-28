//! The provider trait and its four adapters (ADR-0007).
//!
//! | Adapter | Module | Wire API |
//! |---|---|---|
//! | `openai-compatible` | [`openai`] | `POST /v1/chat/completions`, tools, streaming |
//! | `anthropic` | [`anthropic`] | `POST /v1/messages`, tool use, streaming |
//! | `local` | [`openai`] ([`openai::Flavour::Local`]) | the same, over `/run/atenia-llm/llm.sock` |
//! | `mock` | [`mock`] | scripted replies, for tests |
//!
//! A [`Provider`] turns one [`ModelRequest`] into a stream of
//! [`ProviderEvent`]s: text fragments as they arrive, each tool call once
//! complete (its arguments parsed as a JSON object), the call's usage and
//! why it stopped, always in that order at the end. Responses are untrusted
//! input (threat model A3, C62): adapters parse them with `serde_json`,
//! accept only what the pinned API defines, bound every size, and turn
//! anything else into [`ProviderError::Protocol`], whose message never
//! contains response content. A non-200 status is [`ProviderError::Status`];
//! its body is never read, so an error page that echoes the request cannot
//! reach a log.

pub mod anthropic;
pub mod mock;
pub mod openai;

use std::collections::VecDeque;
use std::fmt;

use atenia_common::credentials::Secret;
use atenia_proto::model::{ModelRequest, StopReason};
use futures_util::future::BoxFuture;
use futures_util::stream::{self, BoxStream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::{BodyStream, TransportError};
use crate::sse::{SseDecoder, SseEvent};

/// Largest arguments of one tool call, in bytes of JSON: 1 MiB.
pub const MAX_TOOL_ARGUMENTS: usize = 1024 * 1024;

/// Most tool calls in one answer.
pub const MAX_TOOL_CALLS: usize = 128;

/// What a provider produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderEvent {
    /// A fragment of answer text.
    Text {
        /// The fragment.
        text: String,
    },
    /// One complete tool call.
    ToolCall {
        /// The provider's ID of the call.
        id: String,
        /// The tool name.
        name: String,
        /// The arguments, a JSON object.
        arguments: Value,
    },
    /// Tokens the call used, as the provider counted them.
    Usage {
        /// Input tokens.
        input_tokens: u64,
        /// Output tokens.
        output_tokens: u64,
    },
    /// Why the model stopped; the last event.
    Stop {
        /// The reason.
        reason: StopReason,
    },
}

/// Why a call to a provider failed. No variant carries response content or
/// a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    /// The request could not be sent or the response not received.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// The provider answered with this HTTP status.
    #[error("the provider answered HTTP {0}")]
    Status(u16),
    /// The response does not follow the provider's API.
    #[error("malformed provider response: {0}")]
    Protocol(&'static str),
    /// The key cannot be used (for example, it is not UTF-8).
    #[error("the provider key cannot be used: {0}")]
    Key(&'static str),
}

/// The events of one call.
pub type EventStream = BoxStream<'static, Result<ProviderEvent, ProviderError>>;

/// A model provider.
pub trait Provider: Send + Sync + fmt::Debug {
    /// Starts a call to `model`. `key` is the provider's key, decrypted for
    /// this call only; the adapter copies it into the one header that needs
    /// it.
    fn call(
        &self,
        model: &str,
        request: &ModelRequest,
        key: Option<&Secret>,
    ) -> BoxFuture<'static, Result<EventStream, ProviderError>>;
}

/// Turns server-sent events into provider events.
pub(crate) trait StreamParser: Send + 'static {
    /// Handles one event.
    fn event(&mut self, event: SseEvent) -> Result<Vec<ProviderEvent>, ProviderError>;
    /// Whether the provider ended the message; later bytes are ignored.
    fn finished(&self) -> bool;
}

/// Drives `parser` over `body`.
pub(crate) fn parse_stream<P: StreamParser>(body: BodyStream, parser: P) -> EventStream {
    struct State<P> {
        body: BodyStream,
        decoder: SseDecoder,
        parser: P,
        pending: VecDeque<ProviderEvent>,
        failed: bool,
    }
    let state = State {
        body,
        decoder: SseDecoder::new(),
        parser,
        pending: VecDeque::new(),
        failed: false,
    };
    stream::unfold(state, |mut s| async move {
        loop {
            if let Some(event) = s.pending.pop_front() {
                return Some((Ok(event), s));
            }
            if s.failed || s.parser.finished() {
                return None;
            }
            let fail = |s: State<P>, e| {
                let mut s = s;
                s.failed = true;
                Some((Err(e), s))
            };
            match s.body.next().await {
                None => {
                    return fail(
                        s,
                        ProviderError::Protocol("the stream ended before the message did"),
                    );
                }
                Some(Err(e)) => return fail(s, ProviderError::Transport(e)),
                Some(Ok(chunk)) => {
                    let Ok(events) = s.decoder.feed(&chunk) else {
                        return fail(s, ProviderError::Protocol("invalid event stream"));
                    };
                    for event in events {
                        if s.parser.finished() {
                            break;
                        }
                        match s.parser.event(event) {
                            Ok(out) => s.pending.extend(out),
                            Err(e) => return fail(s, e),
                        }
                    }
                }
            }
        }
    })
    .boxed()
}

/// Parses accumulated tool-call arguments: an object, or `{}` when the model
/// sent none.
pub(crate) fn parse_arguments(json: &str) -> Result<Value, ProviderError> {
    if json.trim().is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    match serde_json::from_str::<Value>(json) {
        Ok(v @ Value::Object(_)) => Ok(v),
        _ => Err(ProviderError::Protocol(
            "tool call arguments are not a JSON object",
        )),
    }
}

/// The text of every text block of a message, joined with blank lines.
pub(crate) fn joined_text(content: &[atenia_proto::model::ContentBlock]) -> Option<String> {
    let texts: Vec<&str> = content
        .iter()
        .filter_map(|b| match b {
            atenia_proto::model::ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    (!texts.is_empty()).then(|| texts.join("\n\n"))
}
