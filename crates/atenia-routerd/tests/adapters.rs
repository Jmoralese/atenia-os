//! The adapters against hand-recorded HTTP fixtures (`tests/fixtures`, no
//! real keys): what they send, and what they make of what comes back.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::sync::Arc;

use atenia_common::credentials::Secret;
use atenia_proto::label::Label;
use atenia_proto::model::{ContentBlock, Message, ModelRequest, Role, StopReason, ToolSchema};
use atenia_proto::task::TaskClass;
use atenia_routerd::egress::BaseUrl;
use atenia_routerd::http::Method;
use atenia_routerd::provider::anthropic::{API_VERSION, Anthropic};
use atenia_routerd::provider::openai::{Flavour, OpenAiCompatible};
use atenia_routerd::provider::{Provider, ProviderError, ProviderEvent};
use common::{FakeTransport, KEY, fixture, request};
use futures_util::StreamExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn key() -> Secret {
    KEY.to_owned().into()
}

/// A request with a system message, a tool, an earlier tool call and its
/// result, so every mapping rule is exercised.
fn tool_request() -> ModelRequest {
    let mut r = request(TaskClass::ToolUse, Label::USER_PRIVATE, "Weather in Paris?");
    r.messages.insert(
        0,
        Message {
            role: Role::System,
            content: vec![ContentBlock::Text {
                text: "You are terse.".into(),
            }],
            label: Label::SYSTEM,
        },
    );
    r.messages.push(Message {
        role: Role::Assistant,
        content: vec![ContentBlock::ToolCall {
            id: "call_0".into(),
            name: "get_weather".into(),
            arguments: json!({"location": "Lyon"}),
        }],
        label: Label::UNTRUSTED_PRIVATE,
    });
    r.messages.push(Message {
        role: Role::User,
        content: vec![ContentBlock::ToolResult {
            call_id: "call_0".into(),
            content: "12 C".into(),
            is_error: false,
        }],
        label: Label::UNTRUSTED_PRIVATE,
    });
    r.tools.push(ToolSchema {
        name: "get_weather".into(),
        description: "Current weather".into(),
        input_schema: json!({"type": "object", "properties": {"location": {"type": "string"}}}),
    });
    r
}

async fn events(
    provider: &dyn Provider,
    request: &ModelRequest,
) -> Result<Vec<ProviderEvent>, ProviderError> {
    let mut stream = provider
        .call("fixture-model", request, Some(&key()))
        .await?;
    let mut out = Vec::new();
    while let Some(e) = stream.next().await {
        out.push(e?);
    }
    Ok(out)
}

fn openai(transport: &FakeTransport) -> OpenAiCompatible {
    OpenAiCompatible::new(
        BaseUrl::parse("https://api.openai.example").unwrap(),
        Flavour::Remote,
        Arc::new(transport.clone()),
    )
}

fn anthropic(transport: &FakeTransport) -> Anthropic {
    Anthropic::new(
        BaseUrl::parse("https://api.anthropic.example").unwrap(),
        Arc::new(transport.clone()),
    )
}

fn adapter(is_anthropic: bool, transport: &FakeTransport) -> Box<dyn Provider> {
    if is_anthropic {
        Box::new(anthropic(transport))
    } else {
        Box::new(openai(transport))
    }
}

fn text_events(text: &[&str], input: u64, output: u64, reason: StopReason) -> Vec<ProviderEvent> {
    let mut v: Vec<ProviderEvent> = text
        .iter()
        .map(|t| ProviderEvent::Text {
            text: (*t).to_owned(),
        })
        .collect();
    v.push(ProviderEvent::Usage {
        input_tokens: input,
        output_tokens: output,
    });
    v.push(ProviderEvent::Stop { reason });
    v
}

#[tokio::test]
async fn openai_streams_text_in_every_chunking() {
    let body = fixture("openai/text.sse");
    for chunk in 1..=body.len().min(400) {
        let t = FakeTransport::new(chunk);
        t.reply(200, body.clone());
        let got = events(
            &openai(&t),
            &request(TaskClass::Draft, Label::USER_PUBLIC, "Hi"),
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            text_events(&["Hello", ", world."], 12, 4, StopReason::EndTurn),
            "chunk size {chunk}"
        );
    }
}

#[tokio::test]
async fn openai_request_follows_the_chat_completions_reference() {
    let t = FakeTransport::new(64);
    t.reply(200, fixture("openai/tool_call.sse"));
    let got = events(&openai(&t), &tool_request()).await.unwrap();
    assert_eq!(
        got,
        vec![
            ProviderEvent::ToolCall {
                id: "call_fixture_1".into(),
                name: "get_weather".into(),
                arguments: json!({"location": "Paris"}),
            },
            ProviderEvent::Usage {
                input_tokens: 81,
                output_tokens: 17
            },
            ProviderEvent::Stop {
                reason: StopReason::ToolUse
            },
        ]
    );
    let sent = t.sent();
    assert_eq!(sent.len(), 1);
    let s = &sent[0];
    assert_eq!(s.method, Method::Post);
    assert_eq!(
        (s.host.as_str(), s.port, s.path.as_str()),
        ("api.openai.example", 443, "/v1/chat/completions")
    );
    assert_eq!(
        s.header("authorization"),
        Some(format!("Bearer {KEY}").as_str())
    );
    assert!(
        s.headers
            .iter()
            .any(|(n, _, secret)| n == "authorization" && *secret)
    );
    assert_eq!(
        s.json(),
        json!({
            "model": "fixture-model",
            "stream": true,
            "stream_options": {"include_usage": true},
            "max_completion_tokens": 256,
            "messages": [
                {"role": "system", "content": "You are terse."},
                {"role": "user", "content": "Weather in Paris?"},
                {"role": "assistant", "content": null, "tool_calls": [{
                    "id": "call_0", "type": "function",
                    "function": {"name": "get_weather", "arguments": "{\"location\":\"Lyon\"}"}
                }]},
                {"role": "tool", "tool_call_id": "call_0", "content": "12 C"},
            ],
            "tools": [{"type": "function", "function": {
                "name": "get_weather",
                "description": "Current weather",
                "parameters": {"type": "object", "properties": {"location": {"type": "string"}}},
            }}],
        })
    );
}

#[tokio::test]
async fn anthropic_streams_text_in_every_chunking() {
    let body = fixture("anthropic/text.sse");
    for chunk in 1..=body.len().min(400) {
        let t = FakeTransport::new(chunk);
        t.reply(200, body.clone());
        let got = events(
            &anthropic(&t),
            &request(TaskClass::Draft, Label::USER_PUBLIC, "Hi"),
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            text_events(&["Hello", ", world."], 25, 15, StopReason::EndTurn),
            "chunk size {chunk}"
        );
    }
}

#[tokio::test]
async fn anthropic_request_follows_the_messages_api() {
    let t = FakeTransport::new(5);
    t.reply(200, fixture("anthropic/tool_use.sse"));
    let got = events(&anthropic(&t), &tool_request()).await.unwrap();
    assert_eq!(
        got,
        vec![
            ProviderEvent::Text {
                text: "Okay, let's check the weather in Paris:".into()
            },
            ProviderEvent::ToolCall {
                id: "toolu_fixture_1".into(),
                name: "get_weather".into(),
                arguments: json!({"location": "Paris"}),
            },
            ProviderEvent::Usage {
                input_tokens: 472,
                output_tokens: 89
            },
            ProviderEvent::Stop {
                reason: StopReason::ToolUse
            },
        ]
    );
    let s = &t.sent()[0];
    assert_eq!(
        (s.host.as_str(), s.path.as_str()),
        ("api.anthropic.example", "/v1/messages")
    );
    assert_eq!(s.header("x-api-key"), Some(KEY));
    assert_eq!(s.header("anthropic-version"), Some(API_VERSION));
    assert_eq!(API_VERSION, "2026-10-21");
    assert!(s.header("authorization").is_none());
    let body = s.json();
    for absent in ["temperature", "top_p", "top_k"] {
        assert!(body.get(absent).is_none(), "{absent} is never sent");
    }
    assert_eq!(
        body,
        json!({
            "model": "fixture-model",
            "max_tokens": 256,
            "stream": true,
            "system": "You are terse.",
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "Weather in Paris?"}]},
                {"role": "assistant", "content": [{
                    "type": "tool_use", "id": "call_0", "name": "get_weather",
                    "input": {"location": "Lyon"}
                }]},
                {"role": "user", "content": [{
                    "type": "tool_result", "tool_use_id": "call_0", "content": "12 C",
                    "is_error": false
                }]},
            ],
            "tools": [{
                "name": "get_weather",
                "description": "Current weather",
                "input_schema": {"type": "object", "properties": {"location": {"type": "string"}}},
            }],
        })
    );
}

#[tokio::test]
async fn errors_carry_no_response_content() {
    // A non-200 status: the body (which could echo the request) is not read.
    for status in [400_u16, 401, 429, 500, 529] {
        for is_anthropic in [false, true] {
            let t = FakeTransport::new(8);
            t.reply(status, format!("{{\"error\":\"echo {KEY}\"}}").into_bytes());
            let err = events(
                adapter(is_anthropic, &t).as_ref(),
                &request(TaskClass::Draft, Label::USER_PUBLIC, "Hi"),
            )
            .await
            .unwrap_err();
            assert_eq!(err, ProviderError::Status(status));
            assert!(!err.to_string().contains(KEY));
        }
    }
    // An error event in the middle of an answer.
    let t = FakeTransport::new(3);
    t.reply(200, fixture("anthropic/error.sse"));
    let err = events(
        &anthropic(&t),
        &request(TaskClass::Draft, Label::USER_PUBLIC, "Hi"),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, ProviderError::Protocol(_)), "{err:?}");
    assert!(!err.to_string().contains("Overloaded"));
}

#[tokio::test]
async fn truncated_streams_fail() {
    for (name, body) in [
        ("openai/text.sse", "data: [DONE]"),
        ("anthropic/text.sse", "event: message_stop"),
    ] {
        let full = String::from_utf8(fixture(name)).unwrap();
        let cut = &full[..full.find(body).unwrap()];
        let t = FakeTransport::new(16);
        t.reply(200, cut.as_bytes().to_vec());
        let provider = adapter(name.starts_with("anthropic"), &t);
        let err = events(
            provider.as_ref(),
            &request(TaskClass::Draft, Label::USER_PUBLIC, "Hi"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProviderError::Protocol(_)), "{name}: {err:?}");
    }
}

#[tokio::test]
async fn bad_tool_arguments_and_unknown_finish_reasons_fail() {
    let bad = [
        // Arguments that are not a JSON object.
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"function\":{\"name\":\"t\",\"arguments\":\"[1]\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n",
        // An unknown finish reason.
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"surprise\"}]}\n\n",
        // Not JSON.
        "data: {nope\n\n",
        // A second choice.
        "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"x\"}}]}\n\n",
    ];
    for body in bad {
        let t = FakeTransport::new(4);
        t.reply(200, body.as_bytes().to_vec());
        let err = events(
            &openai(&t),
            &request(TaskClass::Draft, Label::USER_PUBLIC, "Hi"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProviderError::Protocol(_)), "{body}: {err:?}");
    }
}

#[tokio::test]
async fn remote_adapters_need_a_key() {
    let t = FakeTransport::new(4);
    let r = request(TaskClass::Draft, Label::USER_PUBLIC, "Hi");
    for provider in [
        Box::new(openai(&t)) as Box<dyn Provider>,
        Box::new(anthropic(&t)),
    ] {
        assert!(matches!(
            provider.call("fixture-model", &r, None).await,
            Err(ProviderError::Key(_))
        ));
    }
    assert!(t.sent().is_empty());
}

/// A one-shot HTTP/1.1 server on a UNIX socket: answers each request with
/// `body` (a fixture) for `POST`, and 200 for `GET /health`; returns the
/// request heads and bodies it read.
async fn serve_once(
    listener: tokio::net::UnixListener,
    body: Vec<u8>,
    requests: usize,
) -> Vec<String> {
    let mut seen = Vec::new();
    for _ in 0..requests {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf).to_string();
            if let Some(head_end) = text.find("\r\n\r\n") {
                let len = text[..head_end]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if buf.len() >= head_end + 4 + len || n == 0 {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let response = if text.starts_with("GET /health") {
            b"HTTP/1.1 200 OK\r\ncontent-length: 15\r\nconnection: close\r\n\r\n{\"status\":\"ok\"}"
                .to_vec()
        } else {
            let mut r = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(&body);
            r
        };
        stream.write_all(&response).await.unwrap();
        stream.shutdown().await.unwrap();
        seen.push(text);
    }
    seen
}

#[tokio::test]
async fn the_local_adapter_speaks_openai_over_the_socket_without_a_key() {
    use atenia_proto::routing::LocalStatus;
    use atenia_routerd::local::{LlamaServer, LocalRuntime};

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("llm.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(serve_once(listener, fixture("openai/text.sse"), 2));

    let local = LlamaServer::new(&socket, "local-model");
    assert_eq!(local.status().await, LocalStatus::Ready);
    let provider = local.provider();
    let mut stream = provider
        .call(
            local.model(),
            &request(TaskClass::Classify, Label::USER_PRIVATE, "Hi"),
            None,
        )
        .await
        .unwrap();
    let mut got = Vec::new();
    while let Some(e) = stream.next().await {
        got.push(e.unwrap());
    }
    assert_eq!(
        got,
        text_events(&["Hello", ", world."], 12, 4, StopReason::EndTurn)
    );
    let seen = server.await.unwrap();
    assert!(seen[0].starts_with("GET /health HTTP/1.1\r\n"));
    let post = &seen[1];
    assert!(post.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
    assert!(!post.to_ascii_lowercase().contains("authorization"));
    let body: serde_json::Value =
        serde_json::from_str(&post[post.find("\r\n\r\n").unwrap() + 4..]).unwrap();
    assert_eq!(body["model"], "local-model");
    assert_eq!(body["max_tokens"], 256);
    assert!(body.get("max_completion_tokens").is_none());

    // No socket: absent.
    let missing = LlamaServer::new(dir.path().join("none.sock"), "m");
    assert_eq!(missing.status().await, LocalStatus::Absent);
    // A socket nobody answers on: unavailable.
    std::fs::remove_file(&socket).unwrap();
    let dead = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    drop(dead);
    assert_eq!(local.status().await, LocalStatus::Unavailable);
}

/// A small deterministic generator, so a failure can be replayed.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[tokio::test]
async fn parsers_survive_arbitrary_bytes() {
    // Untrusted bytes (C62): random noise, and fixtures with random bytes
    // flipped, never panic; they end in events or an error.
    let mut rng = XorShift(0x5eed_a7e1_a05e_0001);
    let fixtures = [
        fixture("openai/text.sse"),
        fixture("openai/tool_call.sse"),
        fixture("anthropic/text.sse"),
        fixture("anthropic/tool_use.sse"),
    ];
    let r = request(TaskClass::Draft, Label::USER_PUBLIC, "Hi");
    for round in 0..400_u64 {
        let mut body = if round % 4 == 0 {
            #[allow(clippy::cast_possible_truncation, reason = "a byte of noise")]
            (0..(rng.next() % 2048))
                .map(|_| rng.next() as u8)
                .collect::<Vec<u8>>()
        } else {
            let index = usize::try_from(rng.next() % 4).unwrap();
            fixtures[index].clone()
        };
        for _ in 0..(rng.next() % 8) {
            if body.is_empty() {
                break;
            }
            let at = usize::try_from(rng.next() % body.len() as u64).unwrap();
            #[allow(clippy::cast_possible_truncation, reason = "a byte of noise")]
            let byte = rng.next() as u8;
            body[at] = byte;
        }
        let chunk = usize::try_from(rng.next() % 64 + 1).unwrap();
        for anthropic_adapter in [false, true] {
            let t = FakeTransport::new(chunk);
            t.reply(200, body.clone());
            let provider = adapter(anthropic_adapter, &t);
            let _ = events(provider.as_ref(), &r).await;
        }
    }
}
