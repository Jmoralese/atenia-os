//! The server side of MCP revision `2026-07-28` over stdio, as the built-in
//! tools speak it (ADR-0006, "Protocol").
//!
//! * One JSON-RPC message per line on standard input, one per line on
//!   standard output; nothing else is written there.
//! * There is no handshake: `server/discover` describes the server, and
//!   every request must carry `_meta["io.modelcontextprotocol/protocolVersion"]`
//!   equal to [`REVISION`]; any other version, or none, is refused with
//!   `UnsupportedProtocolVersionError` (`-32022`). `initialize`, the
//!   handshake of earlier revisions, is refused the same way: AtenIA's own
//!   tools speak `2026-07-28` only.
//! * Only the tools feature exists: `tools/list` and `tools/call`.
//! * A request line longer than [`MAX_REQUEST_BYTES`] is dropped and
//!   answered with a parse error. capd never forwards arguments larger than
//!   1 MiB, so only a broken client sends one.
//! * A response that would be longer than [`MAX_RESPONSE_BYTES`] is replaced
//!   by a tool error `too_large`, so the toolhost, which kills a server whose
//!   message exceeds 4 MiB, never sees one.

use std::io::{BufRead, Write};

use serde_json::{Map, Value, json};

/// The MCP revision the built-in tools speak.
pub const REVISION: &str = "2026-07-28";

/// The longest request line read (bytes, without the newline).
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// The longest response line written (bytes, without the newline): the
/// toolhost's 4 MiB limit, less room for the envelope.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024 - 4096;

/// `UnsupportedProtocolVersionError` (MCP `2026-07-28`).
pub const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// One action as `tools/list` describes it.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolSpec {
    /// The MCP tool name, which is the manifest's action name.
    pub name: &'static str,
    /// What it does, for the model.
    pub description: &'static str,
    /// The JSON Schema of its arguments (`type` is `object`).
    pub input_schema: Value,
}

/// What one call produced.
///
/// `summary` is a small JSON object (`{"ok": true, ...}` or
/// `{"ok": false, "error": code, ...}`), the first text block of the result.
/// `body`, when present, is the second: a file's or a page's text, kept out
/// of the summary so that it is escaped once.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// The summary object.
    pub summary: Map<String, Value>,
    /// The text of a file or a page.
    pub body: Option<String>,
}

impl Outcome {
    /// A success with `fields` after `"ok": true`.
    #[must_use]
    pub fn ok(fields: Value) -> Self {
        let mut summary = Map::new();
        summary.insert("ok".to_owned(), Value::Bool(true));
        if let Value::Object(m) = fields {
            summary.extend(m);
        }
        Self {
            summary,
            body: None,
        }
    }

    /// A failure with the error `code` and a human-readable `detail`.
    #[must_use]
    pub fn error(code: &str, detail: impl Into<String>) -> Self {
        let mut summary = Map::new();
        summary.insert("ok".to_owned(), Value::Bool(false));
        summary.insert("error".to_owned(), Value::String(code.to_owned()));
        summary.insert("detail".to_owned(), Value::String(detail.into()));
        Self {
            summary,
            body: None,
        }
    }

    /// The same outcome with `body`.
    #[must_use]
    pub fn with_body(mut self, body: String) -> Self {
        self.body = Some(body);
        self
    }

    /// Adds one field to the summary.
    #[must_use]
    pub fn with(mut self, key: &str, value: Value) -> Self {
        self.summary.insert(key.to_owned(), value);
        self
    }

    /// Whether the summary says `"ok": true`.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.summary.get("ok") == Some(&Value::Bool(true))
    }

    /// The `CallToolResult` of revision `2026-07-28`.
    #[must_use]
    pub fn to_result(&self) -> Value {
        let mut content =
            vec![json!({"type": "text", "text": Value::Object(self.summary.clone()).to_string()})];
        if let Some(body) = &self.body {
            content.push(json!({"type": "text", "text": body}));
        }
        json!({"resultType": "complete", "content": content, "isError": !self.is_ok()})
    }
}

/// A tool server: its name, its actions and how it runs one.
pub trait Tool {
    /// The server's name, for `server/discover`.
    fn server_name(&self) -> &'static str;

    /// Every action, for `tools/list`.
    fn tools(&self) -> Vec<ToolSpec>;

    /// Runs `name` with `arguments` (the object the toolhost placed in
    /// `params.arguments`). `None` when the server has no such action.
    fn call(&mut self, name: &str, arguments: &Value) -> Option<Outcome>;
}

fn response(id: &Value, result: Value) -> Value {
    let mut m = Map::new();
    m.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    m.insert("id".to_owned(), id.clone());
    m.insert("result".to_owned(), result);
    Value::Object(m)
}

fn rpc_error(id: &Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": message});
    if let Some(d) = data {
        error["data"] = d;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": error})
}

/// Answers one message (a parsed line). `None` for a notification, which
/// gets no answer.
pub fn handle(tool: &mut impl Tool, message: &Value) -> Option<Value> {
    let Some(obj) = message.as_object() else {
        return Some(rpc_error(&Value::Null, -32600, "Invalid Request", None));
    };
    let id = obj.get("id").cloned();
    let method = obj.get("method").and_then(Value::as_str);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || method.is_none() {
        // A response or garbage: a server sends no requests, so it expects
        // no responses. Only something with an ID can be answered.
        return id.map(|id| rpc_error(&id, -32600, "Invalid Request", None));
    }
    let id = id?;
    if !(id.is_string() || id.is_i64() || id.is_u64()) {
        return Some(rpc_error(&Value::Null, -32600, "Invalid Request", None));
    }
    let method = method.unwrap_or_default();
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    let version = params
        .get("_meta")
        .and_then(|m| m.get(META_VERSION))
        .and_then(Value::as_str);
    if version != Some(REVISION) {
        return Some(rpc_error(
            &id,
            UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
            Some(json!({"supported": [REVISION], "requested": version})),
        ));
    }
    Some(match method {
        "server/discover" => response(
            &id,
            json!({
                "resultType": "complete",
                "supportedVersions": [REVISION],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": tool.server_name(), "version": env!("CARGO_PKG_VERSION")},
                "ttlMs": 0,
                "cacheScope": "private",
            }),
        ),
        "tools/list" => {
            let tools: Vec<Value> = tool
                .tools()
                .into_iter()
                .map(|t| {
                    json!({"name": t.name, "description": t.description, "inputSchema": t.input_schema})
                })
                .collect();
            response(
                &id,
                json!({"resultType": "complete", "ttlMs": 0, "cacheScope": "private", "tools": tools}),
            )
        }
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_error(&id, -32602, "Invalid params: no tool name", None));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match tool.call(name, &arguments) {
                Some(outcome) => response(&id, outcome.to_result()),
                None => rpc_error(&id, -32602, "Invalid params: unknown tool", None),
            }
        }
        "ping" => response(&id, json!({"resultType": "complete"})),
        _ => rpc_error(&id, -32601, "Method not found", None),
    })
}

/// How [`read_line`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// A whole line is in the buffer, without its newline.
    Complete,
    /// The line was longer than the limit; it was read and dropped.
    TooLong,
    /// The input ended (a partial last line is dropped).
    End,
}

/// Reads one line of at most `max` bytes into `buf`, dropping the rest of a
/// longer one.
///
/// # Errors
///
/// The read error.
pub fn read_line(input: &mut impl BufRead, buf: &mut Vec<u8>, max: usize) -> std::io::Result<Line> {
    buf.clear();
    let mut too_long = false;
    loop {
        let available = match input.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(Line::End);
        }
        let (chunk, done) = match available.iter().position(|b| *b == b'\n') {
            Some(i) => (&available[..i], Some(i + 1)),
            None => (available, None),
        };
        if !too_long {
            if buf.len() + chunk.len() > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let used = done.unwrap_or(available.len());
        input.consume(used);
        if done.is_some() {
            return Ok(if too_long {
                Line::TooLong
            } else {
                Line::Complete
            });
        }
    }
}

/// Serializes `message` for the wire, replacing a call result that would be
/// too long by a `too_large` tool error.
#[must_use]
pub fn encode(message: &Value) -> String {
    let text = message.to_string();
    if text.len() <= MAX_RESPONSE_BYTES {
        return text;
    }
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let outcome = Outcome::error(
        "too_large",
        format!("the answer would be larger than {MAX_RESPONSE_BYTES} bytes"),
    );
    response(&id, outcome.to_result()).to_string()
}

/// Serves `tool` until `input` ends.
///
/// # Errors
///
/// An I/O error on `input` or `output`.
pub fn serve(
    tool: &mut impl Tool,
    mut input: impl BufRead,
    mut output: impl Write,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    loop {
        let answer = match read_line(&mut input, &mut buf, MAX_REQUEST_BYTES)? {
            Line::End => return Ok(()),
            Line::TooLong => Some(rpc_error(
                &Value::Null,
                -32700,
                "Parse error: line too long",
                None,
            )),
            Line::Complete => {
                if buf.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                match serde_json::from_slice::<Value>(&buf) {
                    Ok(message) => handle(tool, &message),
                    Err(_) => Some(rpc_error(&Value::Null, -32700, "Parse error", None)),
                }
            }
        };
        if let Some(a) = answer {
            let mut line = encode(&a);
            line.push('\n');
            output.write_all(line.as_bytes())?;
            output.flush()?;
        }
    }
}

/// Reads `arguments` as `T`, which refuses unknown members.
///
/// # Errors
///
/// An `invalid_arguments` outcome that says why.
pub fn arguments<T: serde::de::DeserializeOwned>(arguments: &Value) -> Result<T, Outcome> {
    T::deserialize(arguments).map_err(|e| Outcome::error("invalid_arguments", e.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use serde_json::{Value, json};

    use super::{
        Line, MAX_RESPONSE_BYTES, Outcome, REVISION, Tool, ToolSpec, encode, handle, read_line,
        serve,
    };

    struct Echo;

    impl Tool for Echo {
        fn server_name(&self) -> &'static str {
            "echo"
        }
        fn tools(&self) -> Vec<ToolSpec> {
            vec![ToolSpec {
                name: "echo",
                description: "Echo.",
                input_schema: json!({"type": "object"}),
            }]
        }
        fn call(&mut self, name: &str, arguments: &Value) -> Option<Outcome> {
            match name {
                "echo" => Some(Outcome::ok(json!({"arguments": arguments}))),
                "big" => Some(Outcome::ok(json!({})).with_body("x".repeat(MAX_RESPONSE_BYTES))),
                _ => None,
            }
        }
    }

    fn req(id: i64, method: &str, params: Value) -> Value {
        let mut p = params;
        p["_meta"] = json!({"io.modelcontextprotocol/protocolVersion": REVISION});
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": p})
    }

    #[test]
    fn requests_without_our_revision_are_refused() {
        let mut e = Echo;
        let none = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
        assert_eq!(handle(&mut e, &none).unwrap()["error"]["code"], -32022);
        let other = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
            "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2025-11-25"}}});
        assert_eq!(handle(&mut e, &other).unwrap()["error"]["code"], -32022);
        let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}});
        assert_eq!(handle(&mut e, &init).unwrap()["error"]["code"], -32022);
    }

    #[test]
    fn notifications_get_no_answer_and_unknown_methods_an_error() {
        let mut e = Echo;
        let n = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}});
        assert!(handle(&mut e, &n).is_none());
        assert_eq!(
            handle(&mut e, &req(2, "resources/list", json!({}))).unwrap()["error"]["code"],
            -32601
        );
        assert_eq!(
            handle(&mut e, &req(3, "tools/call", json!({"name": "nope"}))).unwrap()["error"]["code"],
            -32602
        );
        assert_eq!(
            handle(
                &mut e,
                &json!({"jsonrpc": "2.0", "id": null, "method": "ping"})
            )
            .unwrap()["error"]["code"],
            -32600
        );
    }

    #[test]
    fn an_answer_too_long_for_the_toolhost_becomes_a_too_large_error() {
        let mut e = Echo;
        let a = handle(
            &mut e,
            &req(4, "tools/call", json!({"name": "big", "arguments": {}})),
        )
        .unwrap();
        let line = encode(&a);
        assert!(line.len() <= MAX_RESPONSE_BYTES);
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 4);
        assert_eq!(v["result"]["isError"], true);
        let summary: Value =
            serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(summary["error"], "too_large");
    }

    #[test]
    fn long_lines_are_dropped_whole_and_the_next_line_is_read() {
        let mut input = std::io::BufReader::with_capacity(7, &b"aaaaaaaaaaaa\nbb\nccc"[..]);
        let mut buf = Vec::new();
        assert_eq!(read_line(&mut input, &mut buf, 5).unwrap(), Line::TooLong);
        assert_eq!(buf, b"");
        assert_eq!(read_line(&mut input, &mut buf, 5).unwrap(), Line::Complete);
        assert_eq!(buf, b"bb");
        assert_eq!(read_line(&mut input, &mut buf, 5).unwrap(), Line::End);
    }

    #[test]
    fn serve_answers_each_line_and_parse_errors_with_a_null_id() {
        let mut e = Echo;
        let mut input = req(
            1,
            "tools/call",
            json!({"name": "echo", "arguments": {"a": 1}}),
        )
        .to_string();
        input.push_str("\nnot json\n");
        let mut out = Vec::new();
        serve(&mut e, input.as_bytes(), &mut out).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["result"]["isError"], false);
        assert_eq!(lines[1]["error"]["code"], -32700);
        assert_eq!(lines[1]["id"], Value::Null);
    }
}
