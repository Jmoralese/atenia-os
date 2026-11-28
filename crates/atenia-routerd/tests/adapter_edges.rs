//! The adapters at the edges of the two remote APIs (T015 acceptance
//! "adapter tests against recorded HTTP fixtures (no real keys) for both
//! remote APIs"; threat model C62): thinking blocks, parallel tool calls,
//! every stop reason, every line ending, bytes after the end, size limits,
//! events out of order and a connection that breaks.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::fmt::Write as _;
use std::sync::Arc;

use atenia_common::credentials::Secret;
use atenia_proto::label::Label;
use atenia_proto::model::{ModelRequest, StopReason, ToolSchema};
use atenia_proto::task::TaskClass;
use atenia_routerd::egress::BaseUrl;
use atenia_routerd::http::{InboundResponse, OutboundRequest, Transport, TransportError};
use atenia_routerd::provider::anthropic::Anthropic;
use atenia_routerd::provider::openai::{Flavour, OpenAiCompatible};
use atenia_routerd::provider::{
    MAX_TOOL_ARGUMENTS, MAX_TOOL_CALLS, Provider, ProviderError, ProviderEvent,
};
use common::{FakeTransport, KEY, fixture, request};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use serde_json::json;

fn key() -> Secret {
    KEY.to_owned().into()
}

fn req() -> ModelRequest {
    let mut r = request(TaskClass::ToolUse, Label::USER_PUBLIC, "Hi");
    for name in ["get_weather", "get_time"] {
        r.tools.push(ToolSchema {
            name: name.into(),
            description: String::new(),
            input_schema: json!({"type": "object"}),
        });
    }
    r
}

fn provider(is_anthropic: bool, transport: Arc<dyn Transport>) -> Box<dyn Provider> {
    if is_anthropic {
        Box::new(Anthropic::new(
            BaseUrl::parse("https://api.anthropic.example").unwrap(),
            transport,
        ))
    } else {
        Box::new(OpenAiCompatible::new(
            BaseUrl::parse("https://api.openai.example").unwrap(),
            Flavour::Remote,
            transport,
        ))
    }
}

/// The events of `body`, fed in chunks of `chunk` bytes.
async fn parse(
    is_anthropic: bool,
    body: &[u8],
    chunk: usize,
) -> Result<Vec<ProviderEvent>, ProviderError> {
    let t = FakeTransport::new(chunk);
    t.reply(200, body.to_vec());
    let p = provider(is_anthropic, Arc::new(t));
    let mut stream = p.call("fixture-model", &req(), Some(&key())).await?;
    let mut out = Vec::new();
    while let Some(e) = stream.next().await {
        out.push(e?);
    }
    Ok(out)
}

fn text_of(events: &[ProviderEvent]) -> String {
    events
        .iter()
        .filter_map(|e| match e {
            ProviderEvent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn stop_of(events: &[ProviderEvent]) -> StopReason {
    match events.last() {
        Some(ProviderEvent::Stop { reason }) => *reason,
        other => panic!("no stop event: {other:?}"),
    }
}

fn s(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn anthropic_drops_thinking_and_keeps_parallel_tool_calls() {
    let body = fixture("anthropic/thinking_two_tools.sse");
    let expected = vec![
        ProviderEvent::ToolCall {
            id: "toolu_fixture_a".into(),
            name: "get_weather".into(),
            arguments: json!({"location": "Paris"}),
        },
        ProviderEvent::ToolCall {
            id: "toolu_fixture_b".into(),
            name: "get_time".into(),
            arguments: json!({}),
        },
        // Cached input counts: 50 + 20 + 30.
        ProviderEvent::Usage {
            input_tokens: 100,
            output_tokens: 120,
        },
        ProviderEvent::Stop {
            reason: StopReason::ToolUse,
        },
    ];
    for chunk in (1..=200).chain([body.len()]) {
        let got = parse(true, &body, chunk).await.unwrap();
        assert_eq!(got, expected, "chunk size {chunk}");
        let debug = format!("{got:?}");
        assert!(!debug.contains("thinking-marker") && !debug.contains("c2lnbmF0dXJl"));
    }
}

#[tokio::test]
async fn openai_keeps_interleaved_parallel_tool_calls_in_index_order() {
    let body = fixture("openai/parallel_tools.sse");
    let expected = vec![
        ProviderEvent::ToolCall {
            id: "call_fixture_a".into(),
            name: "get_weather".into(),
            arguments: json!({"location": "Paris"}),
        },
        ProviderEvent::ToolCall {
            id: "call_fixture_b".into(),
            name: "get_time".into(),
            arguments: json!({"zone": "CET"}),
        },
        ProviderEvent::Usage {
            input_tokens: 90,
            output_tokens: 40,
        },
        ProviderEvent::Stop {
            reason: StopReason::ToolUse,
        },
    ];
    for chunk in (1..=200).chain([body.len()]) {
        let got = parse(false, &body, chunk).await.unwrap();
        assert_eq!(got, expected, "chunk size {chunk}");
    }
}

#[tokio::test]
async fn every_line_ending_and_comment_parses_the_same() {
    for (is_anthropic, name) in [(false, "openai/text.sse"), (true, "anthropic/text.sse")] {
        let lf = s(&fixture(name));
        let reference = parse(is_anthropic, lf.as_bytes(), 4096).await.unwrap();
        assert_eq!(text_of(&reference), "Hello, world.");
        let variants = [
            lf.replace('\n', "\r\n"),
            lf.replace('\n', "\r"),
            // Keep-alive comments between and inside events.
            lf.replace("\n\n", "\n\n: keep-alive\n\n"),
            lf.replace("data: ", ": comment\ndata: "),
            // `id` and `retry` fields mean nothing.
            lf.replace("data: ", "id: 7\nretry: 1000\ndata: "),
            // An event type the pinned version did not know.
            lf.replace(
                "\n\n",
                "\n\nevent: future_event\ndata: {\"type\":\"future_event\",\"choices\":[]}\n\n",
            ),
        ];
        for (i, body) in variants.iter().enumerate() {
            for chunk in [1, 3, 64, body.len()] {
                let got = parse(is_anthropic, body.as_bytes(), chunk).await;
                assert_eq!(
                    got.as_ref(),
                    Ok(&reference),
                    "{name} variant {i} chunk {chunk}"
                );
            }
        }
    }
}

#[tokio::test]
async fn stop_reasons_map_as_the_apis_document_them() {
    let anthropic = s(&fixture("anthropic/text.sse"));
    for (wire, reason) in [
        ("end_turn", Some(StopReason::EndTurn)),
        ("stop_sequence", Some(StopReason::EndTurn)),
        ("max_tokens", Some(StopReason::MaxTokens)),
        ("model_context_window_exceeded", Some(StopReason::MaxTokens)),
        ("tool_use", Some(StopReason::ToolUse)),
        ("refusal", Some(StopReason::Refusal)),
        ("pause_turn", None),
        ("something_new", None),
    ] {
        let body = anthropic.replace(
            "\"stop_reason\":\"end_turn\"",
            &format!("\"stop_reason\":\"{wire}\""),
        );
        let got = parse(true, body.as_bytes(), 17).await;
        match reason {
            Some(r) => assert_eq!(stop_of(&got.unwrap()), r, "{wire}"),
            None => assert!(
                matches!(got, Err(ProviderError::Protocol(_))),
                "{wire}: {got:?}"
            ),
        }
    }
    let openai = s(&fixture("openai/text.sse"));
    for (wire, reason) in [
        ("stop", Some(StopReason::EndTurn)),
        ("length", Some(StopReason::MaxTokens)),
        ("tool_calls", Some(StopReason::ToolUse)),
        ("content_filter", Some(StopReason::Refusal)),
        ("function_call", None),
    ] {
        let body = openai.replace(
            "\"finish_reason\":\"stop\"",
            &format!("\"finish_reason\":\"{wire}\""),
        );
        let got = parse(false, body.as_bytes(), 17).await;
        match reason {
            Some(r) => assert_eq!(stop_of(&got.unwrap()), r, "{wire}"),
            None => assert!(
                matches!(got, Err(ProviderError::Protocol(_))),
                "{wire}: {got:?}"
            ),
        }
    }
    // A refusal delta makes the answer a refusal whatever finish_reason says.
    let body = openai.replace(
        "{\"content\":\"Hello\"}",
        "{\"content\":\"Hello\",\"refusal\":\"I cannot help with that.\"}",
    );
    assert_eq!(
        stop_of(&parse(false, body.as_bytes(), 17).await.unwrap()),
        StopReason::Refusal
    );
}

#[tokio::test]
async fn bytes_after_the_end_of_the_message_are_ignored() {
    for (is_anthropic, name) in [(false, "openai/text.sse"), (true, "anthropic/text.sse")] {
        let body = fixture(name);
        let reference = parse(is_anthropic, &body, 4096).await.unwrap();
        let mut longer = body.clone();
        longer.extend_from_slice(
            b"data: {not json\n\nevent: error\ndata: {\"type\":\"error\"}\n\ndata: [DONE]\n\n",
        );
        for chunk in [1, 5, 64, longer.len()] {
            assert_eq!(
                parse(is_anthropic, &longer, chunk).await.as_ref(),
                Ok(&reference),
                "{name} chunk {chunk}"
            );
        }
    }
}

fn openai_chunk(delta: &serde_json::Value) -> String {
    format!(
        "data: {}\n\n",
        json!({"choices": [{"index": 0, "delta": delta, "finish_reason": null}]})
    )
}

const OPENAI_END: &str = "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n";

fn anthropic_start() -> String {
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n".into()
}

fn anthropic_end() -> String {
    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":2}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".into()
}

fn anthropic_tool(index: usize, id: &str, fragments: &[&str]) -> String {
    let mut out = format!(
        "event: content_block_start\ndata: {}\n\n",
        json!({"type": "content_block_start", "index": index,
               "content_block": {"type": "tool_use", "id": id, "name": "get_weather", "input": {}}})
    );
    for f in fragments {
        write!(
            out,
            "event: content_block_delta\ndata: {}\n\n",
            json!({"type": "content_block_delta", "index": index,
                   "delta": {"type": "input_json_delta", "partial_json": f}})
        )
        .unwrap();
    }
    write!(
        out,
        "event: content_block_stop\ndata: {}\n\n",
        json!({"type": "content_block_stop", "index": index})
    )
    .unwrap();
    out
}

#[tokio::test]
async fn tool_call_limits_hold_at_their_boundary() {
    // MAX_TOOL_CALLS calls are fine; one more fails.
    for (n, ok) in [(MAX_TOOL_CALLS, true), (MAX_TOOL_CALLS + 1, false)] {
        let calls: Vec<_> = (0..n)
            .map(|i| {
                json!({"index": i, "id": format!("c{i}"), "type": "function",
                            "function": {"name": "get_weather", "arguments": "{}"}})
            })
            .collect();
        let body = openai_chunk(&json!({"tool_calls": calls})) + OPENAI_END;
        let got = parse(false, body.as_bytes(), 4096).await;
        assert_eq!(got.is_ok(), ok, "openai {n}: {got:?}");
        if let Ok(events) = got {
            assert_eq!(events.len(), n + 2);
        }

        let mut body = anthropic_start();
        for i in 0..n {
            body.push_str(&anthropic_tool(i, &format!("t{i}"), &["{}"]));
        }
        body.push_str(&anthropic_end());
        let got = parse(true, body.as_bytes(), 4096).await;
        assert_eq!(got.is_ok(), ok, "anthropic {n}: {got:?}");
    }

    // Arguments larger than MAX_TOOL_ARGUMENTS, sent in fragments that each
    // fit in one event.
    let piece = "a".repeat(MAX_TOOL_ARGUMENTS / 3 + 1);
    let fragments = [
        "{\"x\":\"",
        piece.as_str(),
        piece.as_str(),
        piece.as_str(),
        "\"}",
    ];
    let mut body = openai_chunk(
        &json!({"tool_calls": [{"index": 0, "id": "c", "type": "function",
        "function": {"name": "get_weather", "arguments": ""}}]}),
    );
    for f in fragments {
        body.push_str(&openai_chunk(
            &json!({"tool_calls": [{"index": 0, "function": {"arguments": f}}]}),
        ));
    }
    body.push_str(OPENAI_END);
    assert!(matches!(
        parse(false, body.as_bytes(), 65536).await,
        Err(ProviderError::Protocol(_))
    ));
    let body = anthropic_start() + &anthropic_tool(0, "t", &fragments) + &anthropic_end();
    assert!(matches!(
        parse(true, body.as_bytes(), 65536).await,
        Err(ProviderError::Protocol(_))
    ));

    // Arguments just under the limit pass (in two fragments, each within
    // one event's limit).
    let half = "a".repeat((MAX_TOOL_ARGUMENTS - 16) / 2);
    let fragments = ["{\"x\":\"", half.as_str(), half.as_str(), "\"}"];
    let body = anthropic_start() + &anthropic_tool(0, "t", &fragments) + &anthropic_end();
    assert!(parse(true, body.as_bytes(), 65536).await.is_ok());
}

#[tokio::test]
async fn anthropic_events_out_of_order_fail() {
    let start = anthropic_start();
    let text_start = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n";
    let text_delta = |i: u64| {
        format!(
            "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":{i},\"delta\":{{\"type\":\"text_delta\",\"text\":\"x\"}}}}\n\n"
        )
    };
    let stop = |i: u64| {
        format!(
            "event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{i}}}\n\n"
        )
    };
    let json_into_text = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n";
    let end = anthropic_end();
    let bad = [
        // A delta for a block that never started.
        format!("{start}{}{end}", text_delta(3)),
        // A stop for a block that never started.
        format!("{start}{}{end}", stop(0)),
        // A block started twice.
        format!("{start}{text_start}{text_start}{}{end}", stop(0)),
        // message_stop while a block is open.
        format!("{start}{text_start}{}{end}", text_delta(0)),
        // Tool input into a text block.
        format!("{start}{text_start}{json_into_text}{}{end}", stop(0)),
        // A tool_use block without an id.
        format!("{start}{}{end}", anthropic_tool(0, "", &["{}"])),
        // Tool input that is not an object.
        format!("{start}{}{end}", anthropic_tool(0, "t", &["[1, 2]"])),
        // A message that stops without a stop reason.
        format!("{start}{text_start}{}{end}", stop(0))
            .replace("\"stop_reason\":\"tool_use\"", "\"x\":1"),
        // An event that is not JSON.
        format!("{start}event: content_block_start\ndata: {{\"type\":\n\n{end}"),
    ];
    for (i, body) in bad.iter().enumerate() {
        let got = parse(true, body.as_bytes(), 9).await;
        assert!(
            matches!(got, Err(ProviderError::Protocol(_))),
            "case {i}: {got:?}"
        );
    }
}

#[tokio::test]
async fn openai_streams_that_break_the_api_fail() {
    let bad = [
        // A tool call that never got an id or a name.
        openai_chunk(&json!({"tool_calls": [{"index": 0, "function": {"arguments": "{}"}}]}))
            + OPENAI_END,
        // No usage chunk before [DONE].
        openai_chunk(&json!({"content": "x"}))
            + "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        // No finish_reason before [DONE].
        openai_chunk(&json!({"content": "x"}))
            + "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n",
        // An error object in the stream.
        "data: {\"error\":{\"message\":\"echo of the prompt\"}}\n\n".to_owned(),
        // tool_calls that is not an array.
        openai_chunk(&json!({"tool_calls": {"index": 0}})) + OPENAI_END,
        // Usage with a negative count.
        openai_chunk(&json!({"content": "x"}))
            + "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":-1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n",
    ];
    for (i, body) in bad.iter().enumerate() {
        let got = parse(false, body.as_bytes(), 9).await;
        assert!(
            matches!(got, Err(ProviderError::Protocol(_))),
            "case {i}: {got:?}"
        );
        if let Err(e) = got {
            assert!(!e.to_string().contains("echo of the prompt"));
        }
    }
}

/// A transport whose body breaks after `cut` bytes.
#[derive(Debug)]
struct Breaking {
    body: Vec<u8>,
    cut: usize,
}

impl Transport for Breaking {
    fn send(
        &self,
        _request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        let head = self.body[..self.cut].to_vec();
        Box::pin(async move {
            let chunks: Vec<Result<Vec<u8>, TransportError>> = vec![
                Ok(head),
                Err(TransportError::Http("connection reset".into())),
            ];
            Ok(InboundResponse {
                status: 200,
                body: futures_util::stream::iter(chunks).boxed(),
            })
        })
    }
}

#[tokio::test]
async fn a_connection_that_breaks_mid_answer_is_a_transport_error() {
    for (is_anthropic, name) in [(false, "openai/text.sse"), (true, "anthropic/text.sse")] {
        let body = fixture(name);
        let p = provider(
            is_anthropic,
            Arc::new(Breaking {
                cut: body.len() / 2,
                body,
            }),
        );
        let mut stream = p.call("fixture-model", &req(), Some(&key())).await.unwrap();
        let mut last = None;
        while let Some(e) = stream.next().await {
            last = Some(e);
        }
        assert_eq!(
            last,
            Some(Err(ProviderError::Transport(TransportError::Http(
                "connection reset".into()
            )))),
            "{name}"
        );
    }
}
