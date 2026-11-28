//! The `openai-compatible` adapter, and `local` over the same wire API.
//!
//! Pinned to `OpenAI`'s Chat Completions reference
//! (<https://developers.openai.com/api/reference/resources/chat>, streaming
//! chunks at `.../chat/subresources/completions/streaming-events`, retrieved
//! 2026-11-28): `POST <base>/v1/chat/completions` with `stream: true` and
//! `stream_options.include_usage`, so the last chunk before `data: [DONE]`
//! carries `usage` with an empty `choices`. Tool calls arrive as
//! `delta.tool_calls[]` fragments keyed by `index`, the first with `id` and
//! `function.name`, the rest appending to `function.arguments`.
//!
//! Remote providers get `max_completion_tokens` (`OpenAI` deprecated
//! `max_tokens` in its favour) and `Authorization: Bearer <key>`. The local
//! model (llama.cpp's `llama-server`, ADR-0007) gets `max_tokens` and no
//! key: its socket is reachable only by the `atenia-llm` group.
//!
//! Mapping from the router's messages: system messages become `system`
//! messages; a user message's tool results become `tool` messages (a tool
//! error is prefixed with `[tool error] `, since the API has no error flag)
//! followed by its text, if any; an assistant message keeps its text and its
//! tool calls, whose arguments are sent as a JSON string.

use std::collections::BTreeMap;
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
pub const PATH: &str = "/v1/chat/completions";

/// Which kind of server the adapter speaks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
    /// A remote provider, with a key.
    Remote,
    /// The local model over its socket, without a key.
    Local,
}

/// The adapter.
#[derive(Debug, Clone)]
pub struct OpenAiCompatible {
    base: BaseUrl,
    flavour: Flavour,
    transport: Arc<dyn Transport>,
}

impl OpenAiCompatible {
    /// An adapter for the server at `base`.
    #[must_use]
    pub fn new(base: BaseUrl, flavour: Flavour, transport: Arc<dyn Transport>) -> Self {
        Self {
            base,
            flavour,
            transport,
        }
    }

    /// The JSON body for `request` to `model`.
    #[must_use]
    pub fn body(&self, model: &str, request: &ModelRequest) -> Value {
        let mut messages = Vec::new();
        for m in &request.messages {
            match m.role {
                Role::System => {
                    if let Some(text) = joined_text(&m.content) {
                        messages.push(json!({"role": "system", "content": text}));
                    }
                }
                Role::User => {
                    for block in &m.content {
                        if let ContentBlock::ToolResult {
                            call_id,
                            content,
                            is_error,
                        } = block
                        {
                            let content = if *is_error {
                                format!("[tool error] {content}")
                            } else {
                                content.clone()
                            };
                            messages.push(
                                json!({"role": "tool", "tool_call_id": call_id, "content": content}),
                            );
                        }
                    }
                    if let Some(text) = joined_text(&m.content) {
                        messages.push(json!({"role": "user", "content": text}));
                    }
                }
                Role::Assistant => {
                    let calls: Vec<Value> = m
                        .content
                        .iter()
                        .filter_map(|b| match b {
                            ContentBlock::ToolCall {
                                id,
                                name,
                                arguments,
                            } => Some(json!({
                                "id": id,
                                "type": "function",
                                "function": {"name": name, "arguments": arguments.to_string()},
                            })),
                            _ => None,
                        })
                        .collect();
                    let mut message = json!({
                        "role": "assistant",
                        "content": joined_text(&m.content),
                    });
                    if !calls.is_empty() {
                        message["tool_calls"] = Value::Array(calls);
                    }
                    messages.push(message);
                }
            }
        }
        let limit_key = match self.flavour {
            Flavour::Remote => "max_completion_tokens",
            Flavour::Local => "max_tokens",
        };
        let mut body = json!({
            "model": model,
            "messages": messages,
            "stream": true,
            "stream_options": {"include_usage": true},
        });
        body[limit_key] = json!(request.limits.max_output_tokens);
        if !request.tools.is_empty() {
            body["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|t| {
                        json!({"type": "function", "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.input_schema,
                        }})
                    })
                    .collect(),
            );
        }
        body
    }
}

impl Provider for OpenAiCompatible {
    fn call(
        &self,
        model: &str,
        request: &ModelRequest,
        key: Option<&Secret>,
    ) -> BoxFuture<'static, Result<EventStream, ProviderError>> {
        let mut headers = vec![
            ("content-type", HeaderText::Plain("application/json".into())),
            ("accept", HeaderText::Plain("text/event-stream".into())),
        ];
        if self.flavour == Flavour::Remote {
            let Some(key) = key else {
                return Box::pin(async { Err(ProviderError::Key("no key is stored")) });
            };
            let Ok(key) = key.expose_str() else {
                return Box::pin(async { Err(ProviderError::Key("not UTF-8")) });
            };
            let mut value = Zeroizing::new(String::with_capacity(7 + key.len()));
            value.push_str("Bearer ");
            value.push_str(key);
            headers.push(("authorization", HeaderText::Secret(value)));
        }
        let request = OutboundRequest {
            method: Method::Post,
            endpoint: self.base.endpoint(PATH),
            headers,
            body: self.body(model, request).to_string().into_bytes(),
        };
        let transport = Arc::clone(&self.transport);
        Box::pin(async move {
            let response = transport.send(request).await?;
            if response.status != 200 {
                return Err(ProviderError::Status(response.status));
            }
            Ok(parse_stream(response.body, ChunkParser::default()))
        })
    }
}

#[derive(Debug, Default)]
struct PartialCall {
    id: String,
    name: String,
    arguments: String,
}

/// The state of one streamed completion.
#[derive(Debug, Default)]
pub(crate) struct ChunkParser {
    calls: BTreeMap<u64, PartialCall>,
    stop: Option<StopReason>,
    refused: bool,
    usage: Option<(u64, u64)>,
    finished: bool,
}

impl ChunkParser {
    fn chunk(&mut self, chunk: &Value) -> Result<Vec<ProviderEvent>, ProviderError> {
        if chunk.get("error").is_some() {
            return Err(ProviderError::Protocol(
                "the provider reported an error in the stream",
            ));
        }
        let mut out = Vec::new();
        if let Some(usage) = chunk.get("usage").filter(|u| !u.is_null()) {
            let n = |k: &str| usage.get(k).and_then(Value::as_u64);
            match (n("prompt_tokens"), n("completion_tokens")) {
                (Some(i), Some(o)) => self.usage = Some((i, o)),
                _ => return Err(ProviderError::Protocol("usage without token counts")),
            }
        }
        let choices = chunk
            .get("choices")
            .and_then(Value::as_array)
            .ok_or(ProviderError::Protocol("a chunk without choices"))?;
        for choice in choices {
            if choice.get("index").and_then(Value::as_u64) != Some(0) {
                return Err(ProviderError::Protocol("a choice other than the first"));
            }
            if let Some(delta) = choice.get("delta") {
                if let Some(text) = delta.get("content").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    out.push(ProviderEvent::Text {
                        text: text.to_owned(),
                    });
                }
                if delta
                    .get("refusal")
                    .and_then(Value::as_str)
                    .is_some_and(|r| !r.is_empty())
                {
                    self.refused = true;
                }
                if let Some(calls) = delta.get("tool_calls").filter(|c| !c.is_null()) {
                    let calls = calls
                        .as_array()
                        .ok_or(ProviderError::Protocol("tool_calls is not an array"))?;
                    for call in calls {
                        self.tool_fragment(call)?;
                    }
                }
            }
            match choice.get("finish_reason") {
                None | Some(Value::Null) => {}
                Some(Value::String(reason)) => {
                    self.stop = Some(match reason.as_str() {
                        "stop" => StopReason::EndTurn,
                        "length" => StopReason::MaxTokens,
                        "tool_calls" => StopReason::ToolUse,
                        "content_filter" => StopReason::Refusal,
                        _ => return Err(ProviderError::Protocol("unknown finish_reason")),
                    });
                }
                Some(_) => return Err(ProviderError::Protocol("finish_reason is not a string")),
            }
        }
        Ok(out)
    }

    fn tool_fragment(&mut self, call: &Value) -> Result<(), ProviderError> {
        let index = call
            .get("index")
            .and_then(Value::as_u64)
            .ok_or(ProviderError::Protocol(
                "a tool call fragment without index",
            ))?;
        if !self.calls.contains_key(&index) && self.calls.len() >= MAX_TOOL_CALLS {
            return Err(ProviderError::Protocol("too many tool calls"));
        }
        let partial = self.calls.entry(index).or_default();
        if let Some(id) = call.get("id").and_then(Value::as_str) {
            partial.id.push_str(id);
        }
        if let Some(function) = call.get("function") {
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                partial.name.push_str(name);
            }
            if let Some(arguments) = function.get("arguments").and_then(Value::as_str) {
                partial.arguments.push_str(arguments);
            }
        }
        if partial.arguments.len() > MAX_TOOL_ARGUMENTS
            || partial.id.len() > atenia_proto::model::MAX_CALL_ID
            || partial.name.len() > atenia_proto::model::MAX_TOOL_NAME
        {
            return Err(ProviderError::Protocol("a tool call is too large"));
        }
        Ok(())
    }

    fn done(&mut self) -> Result<Vec<ProviderEvent>, ProviderError> {
        self.finished = true;
        let mut out = Vec::new();
        for call in std::mem::take(&mut self.calls).into_values() {
            if call.id.is_empty() || call.name.is_empty() {
                return Err(ProviderError::Protocol("a tool call without id or name"));
            }
            out.push(ProviderEvent::ToolCall {
                id: call.id,
                name: call.name,
                arguments: parse_arguments(&call.arguments)?,
            });
        }
        let (input_tokens, output_tokens) = self
            .usage
            .ok_or(ProviderError::Protocol("the stream reported no usage"))?;
        out.push(ProviderEvent::Usage {
            input_tokens,
            output_tokens,
        });
        let reason = if self.refused {
            StopReason::Refusal
        } else {
            self.stop.ok_or(ProviderError::Protocol(
                "the stream ended without finish_reason",
            ))?
        };
        out.push(ProviderEvent::Stop { reason });
        Ok(out)
    }
}

impl StreamParser for ChunkParser {
    fn event(&mut self, event: SseEvent) -> Result<Vec<ProviderEvent>, ProviderError> {
        if event.data == "[DONE]" {
            return self.done();
        }
        let chunk: Value = serde_json::from_str(&event.data)
            .map_err(|_| ProviderError::Protocol("a chunk is not JSON"))?;
        self.chunk(&chunk)
    }

    fn finished(&self) -> bool {
        self.finished
    }
}
