//! The `anthropic` adapter.
//!
//! Pinned to API version [`API_VERSION`] (ADR-0007), sent as the
//! `anthropic-version` header with the key in `x-api-key`, against the
//! Messages API (<https://platform.claude.com/docs/en/api/messages/create>) and its
//! streaming format
//! (<https://platform.claude.com/docs/en/build-with-claude/streaming>,
//! retrieved 2026-11-28): `message_start` (input usage), for each content
//! block `content_block_start`, `content_block_delta` (`text_delta`, or
//! `input_json_delta` fragments of a `tool_use` input) and
//! `content_block_stop`, then `message_delta` (stop reason, cumulative output
//! usage) and `message_stop`. `ping` and unknown event types are ignored, as
//! the versioning policy asks; an `error` event fails the call.
//!
//! The request sends only fields version `2026-10-21` accepts: `model`,
//! `max_tokens`, `stream`, `system`, `messages` and `tools`. Sampling
//! settings (`temperature`, `top_p`, `top_k`) are never sent; that version
//! rejects them. System messages are joined into the top-level `system`
//! text; tool calls and results become `tool_use` and `tool_result` blocks.

use std::collections::HashMap;
use std::sync::Arc;

use atenia_common::credentials::Secret;
use atenia_proto::model::{ContentBlock, ModelRequest, Role, StopReason};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    EventStream, MAX_TOOL_ARGUMENTS, MAX_TOOL_CALLS, Provider, ProviderError, ProviderEvent,
    StreamParser, joined_text, parse_arguments, parse_stream,
};
use crate::egress::BaseUrl;
use crate::http::{HeaderText, Method, OutboundRequest, Transport};
use crate::sse::SseEvent;

/// The path below the base URL.
pub const PATH: &str = "/v1/messages";

/// The API version the adapter was written and tested against.
pub const API_VERSION: &str = "2026-10-21";

/// The adapter.
#[derive(Debug, Clone)]
pub struct Anthropic {
    base: BaseUrl,
    transport: Arc<dyn Transport>,
}

impl Anthropic {
    /// An adapter for the API at `base`.
    #[must_use]
    pub fn new(base: BaseUrl, transport: Arc<dyn Transport>) -> Self {
        Self { base, transport }
    }

    /// The JSON body for `request` to `model`.
    #[must_use]
    pub fn body(model: &str, request: &ModelRequest) -> Value {
        let mut system = Vec::new();
        let mut messages = Vec::new();
        for m in &request.messages {
            let role = match m.role {
                Role::System => {
                    system.extend(joined_text(&m.content));
                    continue;
                }
                Role::User => "user",
                Role::Assistant => "assistant",
            };
            let content: Vec<Value> = m
                .content
                .iter()
                .map(|b| match b {
                    ContentBlock::Text { text } => json!({"type": "text", "text": text}),
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                    } => json!({"type": "tool_use", "id": id, "name": name, "input": arguments}),
                    ContentBlock::ToolResult {
                        call_id,
                        content,
                        is_error,
                    } => json!({
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "content": content,
                        "is_error": is_error,
                    }),
                })
                .collect();
            messages.push(json!({"role": role, "content": content}));
        }
        let mut body = json!({
            "model": model,
            "max_tokens": request.limits.max_output_tokens,
            "stream": true,
            "messages": messages,
        });
        if !system.is_empty() {
            body["system"] = json!(system.join("\n\n"));
        }
        if !request.tools.is_empty() {
            body["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            "input_schema": t.input_schema,
                        })
                    })
                    .collect(),
            );
        }
        body
    }
}

impl Provider for Anthropic {
    fn call(
        &self,
        model: &str,
        request: &ModelRequest,
        key: Option<&Secret>,
    ) -> BoxFuture<'static, Result<EventStream, ProviderError>> {
        let Some(key) = key else {
            return Box::pin(async { Err(ProviderError::Key("no key is stored")) });
        };
        let Ok(key) = key.expose_str() else {
            return Box::pin(async { Err(ProviderError::Key("not UTF-8")) });
        };
        let request = OutboundRequest {
            method: Method::Post,
            endpoint: self.base.endpoint(PATH),
            headers: vec![
                (
                    "x-api-key",
                    HeaderText::Secret(Zeroizing::new(key.to_owned())),
                ),
                ("anthropic-version", HeaderText::Plain(API_VERSION.into())),
                ("content-type", HeaderText::Plain("application/json".into())),
                ("accept", HeaderText::Plain("text/event-stream".into())),
            ],
            body: Self::body(model, request).to_string().into_bytes(),
        };
        let transport = Arc::clone(&self.transport);
        Box::pin(async move {
            let response = transport.send(request).await?;
            if response.status != 200 {
                return Err(ProviderError::Status(response.status));
            }
            Ok(parse_stream(response.body, EventParser::default()))
        })
    }
}

#[derive(Debug)]
enum Block {
    Text,
    Tool {
        id: String,
        name: String,
        input: String,
    },
    Other,
}

/// The state of one streamed message.
#[derive(Debug, Default)]
pub(crate) struct EventParser {
    blocks: HashMap<u64, Block>,
    tool_calls: usize,
    input_tokens: u64,
    output_tokens: u64,
    stop: Option<StopReason>,
    finished: bool,
}

fn tokens(usage: &Value) -> (Option<u64>, Option<u64>) {
    let n = |k: &str| usage.get(k).and_then(Value::as_u64);
    // Cached input is input the model read; it counts against the budget.
    let input = n("input_tokens").map(|i| {
        i.saturating_add(n("cache_creation_input_tokens").unwrap_or(0))
            .saturating_add(n("cache_read_input_tokens").unwrap_or(0))
    });
    (input, n("output_tokens"))
}

fn index(data: &Value) -> Result<u64, ProviderError> {
    data.get("index")
        .and_then(Value::as_u64)
        .ok_or(ProviderError::Protocol(
            "a content block event without index",
        ))
}

impl EventParser {
    fn handle(&mut self, data: &Value) -> Result<Vec<ProviderEvent>, ProviderError> {
        let mut out = Vec::new();
        match data.get("type").and_then(Value::as_str).unwrap_or("") {
            "message_start" => {
                let usage = data
                    .get("message")
                    .and_then(|m| m.get("usage"))
                    .ok_or(ProviderError::Protocol("message_start without usage"))?;
                let (input, output) = tokens(usage);
                self.input_tokens = input.ok_or(ProviderError::Protocol(
                    "message_start without input_tokens",
                ))?;
                self.output_tokens = output.unwrap_or(0);
            }
            "content_block_start" => self.block_start(data, &mut out)?,
            "content_block_delta" => self.block_delta(data, &mut out)?,
            "content_block_stop" => match self.blocks.remove(&index(data)?) {
                Some(Block::Tool { id, name, input }) => out.push(ProviderEvent::ToolCall {
                    id,
                    name,
                    arguments: parse_arguments(&input)?,
                }),
                Some(_) => {}
                None => {
                    return Err(ProviderError::Protocol(
                        "a stop for a block that was not started",
                    ));
                }
            },
            "message_delta" => self.message_delta(data)?,
            "message_stop" => {
                self.finished = true;
                if !self.blocks.is_empty() {
                    return Err(ProviderError::Protocol(
                        "the message stopped inside a block",
                    ));
                }
                out.push(ProviderEvent::Usage {
                    input_tokens: self.input_tokens,
                    output_tokens: self.output_tokens,
                });
                out.push(ProviderEvent::Stop {
                    reason: self.stop.ok_or(ProviderError::Protocol(
                        "the message stopped without stop_reason",
                    ))?,
                });
            }
            "error" => {
                return Err(ProviderError::Protocol(
                    "the provider reported an error in the stream",
                ));
            }
            // `ping` and event types added after the pinned version.
            _ => {}
        }
        Ok(out)
    }

    fn block_start(
        &mut self,
        data: &Value,
        out: &mut Vec<ProviderEvent>,
    ) -> Result<(), ProviderError> {
        let index = index(data)?;
        let block = data.get("content_block").ok_or(ProviderError::Protocol(
            "content_block_start without a block",
        ))?;
        let block = match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = block.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    out.push(ProviderEvent::Text {
                        text: text.to_owned(),
                    });
                }
                Block::Text
            }
            Some("tool_use") => {
                self.tool_calls += 1;
                if self.tool_calls > MAX_TOOL_CALLS {
                    return Err(ProviderError::Protocol("too many tool calls"));
                }
                let s = |k: &str| block.get(k).and_then(Value::as_str).unwrap_or("");
                let (id, name) = (s("id"), s("name"));
                if id.is_empty()
                    || name.is_empty()
                    || id.len() > atenia_proto::model::MAX_CALL_ID
                    || name.len() > atenia_proto::model::MAX_TOOL_NAME
                {
                    return Err(ProviderError::Protocol(
                        "a tool_use block without a valid id or name",
                    ));
                }
                Block::Tool {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    input: String::new(),
                }
            }
            // Thinking, redacted thinking and server-tool blocks are not
            // part of the answer routerd relays.
            _ => Block::Other,
        };
        if self.blocks.insert(index, block).is_some() {
            return Err(ProviderError::Protocol("a block was started twice"));
        }
        Ok(())
    }

    fn block_delta(
        &mut self,
        data: &Value,
        out: &mut Vec<ProviderEvent>,
    ) -> Result<(), ProviderError> {
        let index = index(data)?;
        let delta = data.get("delta").ok_or(ProviderError::Protocol(
            "content_block_delta without a delta",
        ))?;
        let block = self.blocks.get_mut(&index).ok_or(ProviderError::Protocol(
            "a delta for a block that was not started",
        ))?;
        match (delta.get("type").and_then(Value::as_str), block) {
            (Some("text_delta"), Block::Text) => {
                let text = delta
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or(ProviderError::Protocol("text_delta without text"))?;
                if !text.is_empty() {
                    out.push(ProviderEvent::Text {
                        text: text.to_owned(),
                    });
                }
            }
            (Some("input_json_delta"), Block::Tool { input, .. }) => {
                let part = delta.get("partial_json").and_then(Value::as_str).ok_or(
                    ProviderError::Protocol("input_json_delta without partial_json"),
                )?;
                input.push_str(part);
                if input.len() > MAX_TOOL_ARGUMENTS {
                    return Err(ProviderError::Protocol("a tool call is too large"));
                }
            }
            (_, Block::Other) => {}
            _ => {
                return Err(ProviderError::Protocol(
                    "a delta that does not fit its block",
                ));
            }
        }
        Ok(())
    }

    fn message_delta(&mut self, data: &Value) -> Result<(), ProviderError> {
        if let Some(reason) = data
            .get("delta")
            .and_then(|d| d.get("stop_reason"))
            .and_then(Value::as_str)
        {
            self.stop = Some(match reason {
                "end_turn" | "stop_sequence" => StopReason::EndTurn,
                "max_tokens" | "model_context_window_exceeded" => StopReason::MaxTokens,
                "tool_use" => StopReason::ToolUse,
                "refusal" => StopReason::Refusal,
                _ => return Err(ProviderError::Protocol("unsupported stop_reason")),
            });
        }
        if let Some(usage) = data.get("usage") {
            let (input, output) = tokens(usage);
            if let Some(input) = input {
                self.input_tokens = input;
            }
            if let Some(output) = output {
                self.output_tokens = output;
            }
        }
        Ok(())
    }
}

impl StreamParser for EventParser {
    fn event(&mut self, event: SseEvent) -> Result<Vec<ProviderEvent>, ProviderError> {
        let data: Value = serde_json::from_str(&event.data)
            .map_err(|_| ProviderError::Protocol("an event is not JSON"))?;
        self.handle(&data)
    }

    fn finished(&self) -> bool {
        self.finished
    }
}
