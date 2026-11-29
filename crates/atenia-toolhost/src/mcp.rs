//! The Model Context Protocol as the toolhost speaks it to tool servers
//! (ADR-0006, "Protocol"; threat model C16, C17).
//!
//! The toolhost is a **dual-era client** over stdio. It targets revision
//! `2026-07-28` ("modern"): no handshake, every request carries
//! `_meta["io.modelcontextprotocol/protocolVersion"]` and
//! `_meta["io.modelcontextprotocol/clientCapabilities"]`, and the client
//! probes with `server/discover` first. A server that answers the probe with
//! anything but a `DiscoverResult` or a recognized modern error, or not at
//! all within the probe timeout, is legacy, and the toolhost falls back to
//! the `initialize` handshake of the newest legacy revision the manifest
//! lists (MCP `2026-07-28`, stdio transport, "Backward Compatibility").
//!
//! Only `tools/list` and `tools/call` are used. The client declares no
//! capabilities: elicitation is declined (modern `input_required` results
//! with only elicitation requests are retried with `{"action": "decline"}`,
//! legacy `elicitation/create` requests are answered so), and sampling,
//! roots and tasks are refused.
//!
//! **Validation.** Each line from a server is one JSON-RPC message of at
//! most [`MAX_MESSAGE_BYTES`] (4 MiB), parsed as JSON that may not repeat a
//! member name in one object, and checked against the message shapes of the
//! negotiated revision's schema (`schema.ts` of `2026-07-28` and of
//! `2025-11-25`): the JSON-RPC envelope, the method of every request and
//! notification a server may send in that era, and every field the result
//! of the request requires, with its type. Members the schema leaves open
//! are allowed. A message that fails is a [`Violation`]; the caller kills
//! the server and fails the call.
//!
//! **Arguments.** `tools/call` places the canonical arguments capd returned
//! verbatim as `params.arguments` (C17): the request line is assembled
//! around those bytes, never re-serialized.

use std::collections::HashSet;
use std::time::Duration;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::manifest::{MODERN_REVISION, Manifest, Revision};

/// The largest message the toolhost reads from a server.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// How long the `server/discover` probe and the `initialize` handshake may
/// take.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The most notifications a server may send while one request is open.
pub const MAX_NOTIFICATIONS_PER_REQUEST: usize = 1024;

/// The most `tools/list` pages the toolhost reads.
pub const MAX_LIST_PAGES: usize = 64;

/// The most rounds of declined `input_required` results for one call.
pub const MAX_INPUT_ROUNDS: usize = 3;

/// `UnsupportedProtocolVersionError` (MCP `2026-07-28`).
pub const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
/// `MissingRequiredClientCapabilityError` (MCP `2026-07-28`).
pub const MISSING_REQUIRED_CLIENT_CAPABILITY: i64 = -32021;
/// `HeaderMismatchError` (MCP `2026-07-28`).
pub const HEADER_MISMATCH: i64 = -32020;
/// JSON-RPC "method not found".
pub const METHOD_NOT_FOUND: i64 = -32601;

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";

/// The server broke the protocol; it must be killed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("MCP protocol violation: {0}")]
pub struct Violation(pub String);

fn violation(m: impl Into<String>) -> Violation {
    Violation(m.into())
}

/// JSON that refuses a member name repeated in one object; everything else
/// as `serde_json` reads it.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("a number that is not finite"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            v.push(item);
        }
        Ok(Value::Array(v))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut m = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if m.contains_key(&key) {
                return Err(de::Error::custom("a member name is repeated"));
            }
            let Strict(value) = map.next_value()?;
            m.insert(key, value);
        }
        Ok(Value::Object(m))
    }
}

/// Parses one message line (without its newline) as JSON without repeated
/// member names.
///
/// # Errors
///
/// [`Violation`] for anything that is not one such JSON value.
pub fn parse_json(line: &[u8]) -> Result<Value, Violation> {
    let mut de = serde_json::Deserializer::from_slice(line);
    let Strict(v) =
        Strict::deserialize(&mut de).map_err(|e| violation(format!("not JSON: {e}")))?;
    de.end()
        .map_err(|_| violation("text after the JSON value"))?;
    Ok(v)
}

/// A JSON-RPC request ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Id {
    /// A number.
    Num(i64),
    /// A string.
    Str(String),
}

impl Id {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::String(s) => Some(Self::Str(s.clone())),
            Value::Number(n) => n.as_i64().map(Self::Num),
            _ => None,
        }
    }

    fn to_value(&self) -> Value {
        match self {
            Self::Num(n) => Value::from(*n),
            Self::Str(s) => Value::String(s.clone()),
        }
    }
}

/// A JSON-RPC error object.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    /// The code.
    pub code: i64,
    /// The message.
    pub message: String,
    /// The data, if any.
    pub data: Option<Value>,
}

/// One message from a server.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    /// A response to one of our requests.
    Response {
        /// The ID, absent only on some error responses.
        id: Option<Id>,
        /// The result, or the error.
        outcome: Result<Value, RpcError>,
    },
    /// A request from the server (legacy only).
    Request {
        /// Its ID.
        id: Id,
        /// The method.
        method: String,
    },
    /// A notification.
    Notification {
        /// The method.
        method: String,
    },
}

const MODERN_NOTIFICATIONS: &[&str] = &[
    "notifications/cancelled",
    "notifications/progress",
    "notifications/message",
    "notifications/resources/updated",
    "notifications/resources/list_changed",
    "notifications/tools/list_changed",
    "notifications/prompts/list_changed",
    "notifications/subscriptions/acknowledged",
];

const LEGACY_NOTIFICATIONS: &[&str] = &[
    "notifications/cancelled",
    "notifications/progress",
    "notifications/message",
    "notifications/resources/updated",
    "notifications/resources/list_changed",
    "notifications/tools/list_changed",
    "notifications/prompts/list_changed",
    "notifications/elicitation/complete",
    "notifications/tasks/status",
];

const LEGACY_REQUESTS: &[&str] = &[
    "ping",
    "sampling/createMessage",
    "roots/list",
    "elicitation/create",
    "tasks/get",
    "tasks/result",
    "tasks/list",
    "tasks/cancel",
];

fn only_keys(obj: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<(), Violation> {
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(violation(format!("{what} has an unknown member {k:?}"))),
        None => Ok(()),
    }
}

fn opt_object(obj: &Map<String, Value>, key: &str, what: &str) -> Result<(), Violation> {
    match obj.get(key) {
        None | Some(Value::Object(_)) => Ok(()),
        Some(_) => Err(violation(format!("{what}.{key} is not an object"))),
    }
}

fn opt_string(obj: &Map<String, Value>, key: &str, what: &str) -> Result<(), Violation> {
    match obj.get(key) {
        None | Some(Value::String(_)) => Ok(()),
        Some(_) => Err(violation(format!("{what}.{key} is not a string"))),
    }
}

fn req_string<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<&'a str, Violation> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| violation(format!("{what}.{key} is missing or not a string")))
}

fn as_object<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>, Violation> {
    v.as_object()
        .ok_or_else(|| violation(format!("{what} is not an object")))
}

/// Classifies and checks the JSON-RPC envelope of a message.
///
/// # Errors
///
/// [`Violation`] for a malformed envelope, or a request or notification the
/// server may not send in `era`.
pub fn classify(v: &Value, era: Revision) -> Result<Message, Violation> {
    let obj = as_object(v, "message")?;
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(violation("jsonrpc is not \"2.0\""));
    }
    if let Some(method) = obj.get("method") {
        let method = method
            .as_str()
            .ok_or_else(|| violation("method is not a string"))?
            .to_owned();
        opt_object(obj, "params", "message")?;
        if let Some(id) = obj.get("id") {
            only_keys(obj, &["jsonrpc", "id", "method", "params"], "request")?;
            let id = Id::from_value(id)
                .ok_or_else(|| violation("request id is not a string or integer"))?;
            return match era {
                // "The server MUST NOT write JSON-RPC requests to stdout."
                Revision::Modern => Err(violation(format!(
                    "a modern server sent the request {method:?}"
                ))),
                Revision::Legacy(_) if LEGACY_REQUESTS.contains(&method.as_str()) => {
                    Ok(Message::Request { id, method })
                }
                Revision::Legacy(_) => Err(violation(format!("unknown server request {method:?}"))),
            };
        }
        only_keys(obj, &["jsonrpc", "method", "params"], "notification")?;
        let known = match era {
            Revision::Modern => MODERN_NOTIFICATIONS,
            Revision::Legacy(_) => LEGACY_NOTIFICATIONS,
        };
        if !known.contains(&method.as_str()) {
            return Err(violation(format!("unknown notification {method:?}")));
        }
        return Ok(Message::Notification { method });
    }
    let id = match obj.get("id") {
        None | Some(Value::Null) => None,
        Some(id) => Some(
            Id::from_value(id)
                .ok_or_else(|| violation("response id is not a string or integer"))?,
        ),
    };
    match (obj.get("result"), obj.get("error")) {
        (Some(result), None) => {
            only_keys(obj, &["jsonrpc", "id", "result"], "response")?;
            if id.is_none() {
                return Err(violation("a result response has no id"));
            }
            as_object(result, "result")?;
            Ok(Message::Response {
                id,
                outcome: Ok(result.clone()),
            })
        }
        (None, Some(error)) => {
            only_keys(obj, &["jsonrpc", "id", "error"], "error response")?;
            let e = as_object(error, "error")?;
            let code = e
                .get("code")
                .and_then(Value::as_i64)
                .ok_or_else(|| violation("error.code is not an integer"))?;
            let message = req_string(e, "message", "error")?.to_owned();
            Ok(Message::Response {
                id,
                outcome: Err(RpcError {
                    code,
                    message,
                    data: e.get("data").cloned(),
                }),
            })
        }
        _ => Err(violation(
            "a message is neither a request, a notification nor a response",
        )),
    }
}

fn check_result_type(
    obj: &Map<String, Value>,
    era: Revision,
    allowed: &[&str],
) -> Result<String, Violation> {
    match (era, obj.get("resultType")) {
        (Revision::Modern, Some(Value::String(t))) => {
            if allowed.contains(&t.as_str()) {
                Ok(t.clone())
            } else {
                Err(violation(format!(
                    "resultType {t:?} is not one this request can return"
                )))
            }
        }
        (Revision::Modern, _) => Err(violation("resultType is missing or not a string")),
        // Absent in earlier revisions: treated as "complete".
        (Revision::Legacy(_), None) => Ok("complete".to_owned()),
        (Revision::Legacy(_), Some(_)) => Err(violation("a legacy result carries resultType")),
    }
}

fn check_cacheable(obj: &Map<String, Value>) -> Result<(), Violation> {
    match obj.get("ttlMs").and_then(Value::as_u64) {
        Some(_) => {}
        None => return Err(violation("ttlMs is missing or not a non-negative integer")),
    }
    match obj.get("cacheScope").and_then(Value::as_str) {
        Some("public" | "private") => Ok(()),
        _ => Err(violation("cacheScope is not \"public\" or \"private\"")),
    }
}

fn check_implementation(v: &Value, what: &str) -> Result<(), Violation> {
    let o = as_object(v, what)?;
    req_string(o, "name", what)?;
    req_string(o, "version", what)?;
    Ok(())
}

/// Checks a `DiscoverResult` and returns its `supportedVersions`.
///
/// # Errors
///
/// [`Violation`] when a required field is missing or has the wrong type.
pub fn check_discover(result: &Value) -> Result<Vec<String>, Violation> {
    let o = as_object(result, "DiscoverResult")?;
    check_result_type(o, Revision::Modern, &["complete"])?;
    check_cacheable(o)?;
    let versions = o
        .get("supportedVersions")
        .and_then(Value::as_array)
        .ok_or_else(|| violation("supportedVersions is not an array"))?;
    let versions = versions
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| violation("a supported version is not a string"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    as_object(
        o.get("capabilities")
            .ok_or_else(|| violation("capabilities is missing"))?,
        "capabilities",
    )?;
    opt_string(o, "instructions", "DiscoverResult")?;
    opt_object(o, "_meta", "DiscoverResult")?;
    Ok(versions)
}

/// Whether a server's capabilities offer tools.
fn offers_tools(capabilities: &Value) -> bool {
    capabilities.get("tools").is_some_and(Value::is_object)
}

/// Checks an `InitializeResult` (legacy) and returns its `protocolVersion`.
///
/// # Errors
///
/// [`Violation`] when a required field is missing or has the wrong type.
pub fn check_initialize(result: &Value) -> Result<String, Violation> {
    let o = as_object(result, "InitializeResult")?;
    let version = req_string(o, "protocolVersion", "InitializeResult")?.to_owned();
    as_object(
        o.get("capabilities")
            .ok_or_else(|| violation("capabilities is missing"))?,
        "capabilities",
    )?;
    check_implementation(
        o.get("serverInfo")
            .ok_or_else(|| violation("serverInfo is missing"))?,
        "serverInfo",
    )?;
    opt_string(o, "instructions", "InitializeResult")?;
    Ok(version)
}

/// One tool a server lists.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedTool {
    /// The name.
    pub name: String,
    /// The description, as the server wrote it (untrusted text).
    pub description: Option<String>,
    /// The input schema.
    pub input_schema: Value,
}

fn check_tool(v: &Value) -> Result<ListedTool, Violation> {
    let o = as_object(v, "tool")?;
    let name = req_string(o, "name", "tool")?.to_owned();
    opt_string(o, "title", "tool")?;
    opt_string(o, "description", "tool")?;
    let schema = o
        .get("inputSchema")
        .ok_or_else(|| violation("tool.inputSchema is missing"))?;
    let s = as_object(schema, "tool.inputSchema")?;
    if s.get("type").and_then(Value::as_str) != Some("object") {
        return Err(violation("tool.inputSchema.type is not \"object\""));
    }
    opt_object(o, "outputSchema", "tool")?;
    // Annotations are checked for shape and then ignored: the manifest says
    // what an action does (ADR-0006, threat model C15).
    opt_object(o, "annotations", "tool")?;
    opt_object(o, "_meta", "tool")?;
    if let Some(icons) = o.get("icons")
        && !icons.is_array()
    {
        return Err(violation("tool.icons is not an array"));
    }
    Ok(ListedTool {
        name,
        description: o
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned),
        input_schema: schema.clone(),
    })
}

/// Checks a `ListToolsResult` and returns its tools and `nextCursor`.
///
/// # Errors
///
/// [`Violation`] when a required field is missing or has the wrong type.
pub fn check_tools_list(
    result: &Value,
    era: Revision,
) -> Result<(Vec<ListedTool>, Option<String>), Violation> {
    let o = as_object(result, "ListToolsResult")?;
    check_result_type(o, era, &["complete"])?;
    if era == Revision::Modern {
        check_cacheable(o)?;
    }
    opt_string(o, "nextCursor", "ListToolsResult")?;
    let tools = o
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| violation("tools is not an array"))?
        .iter()
        .map(check_tool)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        tools,
        o.get("nextCursor")
            .and_then(Value::as_str)
            .map(str::to_owned),
    ))
}

fn check_content_block(v: &Value) -> Result<(), Violation> {
    let o = as_object(v, "content block")?;
    match req_string(o, "type", "content block")? {
        "text" => {
            req_string(o, "text", "text content")?;
        }
        "image" | "audio" => {
            req_string(o, "data", "media content")?;
            req_string(o, "mimeType", "media content")?;
        }
        "resource_link" => {
            req_string(o, "uri", "resource link")?;
            req_string(o, "name", "resource link")?;
        }
        "resource" => {
            let r = as_object(
                o.get("resource")
                    .ok_or_else(|| violation("embedded resource has no resource"))?,
                "embedded resource",
            )?;
            req_string(r, "uri", "embedded resource")?;
            if !(r.get("text").is_some_and(Value::is_string)
                || r.get("blob").is_some_and(Value::is_string))
            {
                return Err(violation("embedded resource has neither text nor blob"));
            }
        }
        other => return Err(violation(format!("unknown content type {other:?}"))),
    }
    opt_object(o, "annotations", "content block")?;
    opt_object(o, "_meta", "content block")
}

/// What a `tools/call` returned.
#[derive(Debug, Clone, PartialEq)]
pub enum CallOutcome {
    /// A `CallToolResult`.
    Complete {
        /// The result object.
        result: Value,
        /// `isError`.
        is_error: bool,
    },
    /// An `InputRequiredResult` (modern).
    InputRequired {
        /// The methods of the input requests, by key.
        requests: Vec<(String, String)>,
        /// `requestState`, to pass back.
        state: Option<String>,
    },
}

/// Checks the result of `tools/call`.
///
/// # Errors
///
/// [`Violation`] when a required field is missing or has the wrong type.
pub fn check_call_result(result: &Value, era: Revision) -> Result<CallOutcome, Violation> {
    let o = as_object(result, "CallToolResult")?;
    let rt = check_result_type(o, era, &["complete", "input_required"])?;
    opt_object(o, "_meta", "CallToolResult")?;
    if rt == "input_required" {
        opt_string(o, "requestState", "InputRequiredResult")?;
        let mut requests = Vec::new();
        if let Some(r) = o.get("inputRequests") {
            for (k, req) in as_object(r, "inputRequests")? {
                let ro = as_object(req, "input request")?;
                let method = req_string(ro, "method", "input request")?;
                if !matches!(
                    method,
                    "elicitation/create" | "sampling/createMessage" | "roots/list"
                ) {
                    return Err(violation(format!("unknown input request {method:?}")));
                }
                requests.push((k.clone(), method.to_owned()));
            }
        }
        let state = o
            .get("requestState")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if requests.is_empty() && state.is_none() {
            return Err(violation(
                "InputRequiredResult has neither inputRequests nor requestState",
            ));
        }
        return Ok(CallOutcome::InputRequired { requests, state });
    }
    let content = o
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| violation("content is not an array"))?;
    for block in content {
        check_content_block(block)?;
    }
    let is_error = match o.get("isError") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(violation("isError is not a boolean")),
    };
    Ok(CallOutcome::Complete {
        result: result.clone(),
        is_error,
    })
}

fn meta() -> Value {
    json!({
        META_VERSION: MODERN_REVISION,
        META_CAPABILITIES: {},
        META_CLIENT_INFO: {"name": "atenia-toolhost", "version": env!("CARGO_PKG_VERSION")},
    })
}

/// A request line (with its newline) for `method` with `params`; in the
/// modern era `params._meta` carries the version and capabilities.
#[must_use]
pub fn request_line(
    id: i64,
    method: &str,
    mut params: Map<String, Value>,
    era: Revision,
) -> String {
    if era == Revision::Modern {
        params.insert("_meta".to_owned(), meta());
    }
    let v = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let mut s = v.to_string();
    s.push('\n');
    s
}

/// The `tools/call` line, with `arguments` placed byte for byte as
/// `params.arguments` (threat model C17). `arguments` must be capd's
/// canonical text, which has no raw newline (RFC 8785 escapes every control
/// character), so the line stays one line.
#[must_use]
pub fn call_line(
    id: i64,
    name: &str,
    arguments: &str,
    extra: &Map<String, Value>,
    era: Revision,
) -> String {
    let mut params = extra.clone();
    params.insert("name".to_owned(), Value::String(name.to_owned()));
    if era == Revision::Modern {
        params.insert("_meta".to_owned(), meta());
    }
    // serde_json writes the object members in sorted order, so the closing
    // brace is the last byte and the arguments can be spliced in before it.
    let mut head = Value::Object(params).to_string();
    head.pop();
    let mut s = String::with_capacity(head.len() + arguments.len() + 64);
    s.push_str("{\"jsonrpc\":\"2.0\",\"id\":");
    s.push_str(&id.to_string());
    s.push_str(",\"method\":\"tools/call\",\"params\":");
    s.push_str(&head);
    if head.len() > 1 {
        s.push(',');
    }
    s.push_str("\"arguments\":");
    s.push_str(arguments);
    s.push_str("}}\n");
    s
}

fn response_line(id: &Id, outcome: Result<Value, (i64, &str)>) -> String {
    let v = match outcome {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id.to_value(), "result": result}),
        Err((code, message)) => {
            json!({"jsonrpc": "2.0", "id": id.to_value(), "error": {"code": code, "message": message}})
        }
    };
    let mut s = v.to_string();
    s.push('\n');
    s
}

/// Why a request to a server did not produce a result.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The server broke the protocol.
    #[error(transparent)]
    Violation(#[from] Violation),
    /// The server did not answer in time.
    #[error("the tool server did not answer within {0:?}")]
    Timeout(Duration),
    /// The server closed its output (it exited).
    #[error("the tool server closed its output")]
    Closed,
    /// Reading or writing failed.
    #[error("tool server I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The server answered with a JSON-RPC error.
    #[error("the tool server answered with error {}: {}", .0.code, .0.message)]
    Rpc(RpcError),
    /// The server cannot be used (no common revision, no tools, ...).
    #[error("{0}")]
    Unusable(String),
}

impl ClientError {
    /// Whether the server must be killed: it broke the protocol, hung, or
    /// its stream is no longer in a known state.
    #[must_use]
    pub const fn kills_server(&self) -> bool {
        !matches!(self, Self::Rpc(_) | Self::Unusable(_))
    }
}

/// Reads one line of at most [`MAX_MESSAGE_BYTES`], without its newline.
async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Vec<u8>, ClientError> {
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Err(ClientError::Closed);
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if line.len() + take > MAX_MESSAGE_BYTES + 1 {
            return Err(violation("a message is larger than 4 MiB").into());
        }
        line.extend_from_slice(&buf[..take]);
        r.consume(take);
        if done {
            line.pop();
            if line.last() == Some(&b'\r') {
                return Err(violation("a message line ends with a carriage return").into());
            }
            return Ok(line);
        }
    }
}

/// A connection to one tool server.
#[derive(Debug)]
pub struct Client<R, W> {
    reader: R,
    writer: W,
    era: Revision,
    next_id: i64,
    /// IDs of requests that timed out during the probe; a late answer to one
    /// is dropped.
    stale: HashSet<Id>,
}

impl<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin> Client<R, W> {
    /// A client before the handshake.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            era: Revision::Modern,
            next_id: 1,
            stale: HashSet::new(),
        }
    }

    /// The negotiated revision.
    #[must_use]
    pub const fn era(&self) -> Revision {
        self.era
    }

    async fn send(&mut self, line: &str) -> Result<(), ClientError> {
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Sends `line` (a request with `id`) and waits for its response,
    /// answering server requests and dropping notifications meanwhile.
    async fn exchange(
        &mut self,
        id: i64,
        line: &str,
        timeout: Duration,
    ) -> Result<Result<Value, RpcError>, ClientError> {
        self.send(line).await?;
        let want = Id::Num(id);
        let fut = async {
            let mut notes = 0usize;
            loop {
                let raw = read_line(&mut self.reader).await?;
                let v = parse_json(&raw)?;
                match classify(&v, self.era)? {
                    Message::Response {
                        id: Some(got),
                        outcome,
                    } if got == want => return Ok(outcome),
                    Message::Response { id: Some(got), .. } if self.stale.remove(&got) => {}
                    Message::Response { .. } => {
                        return Err(violation("a response to no open request").into());
                    }
                    Message::Notification { .. } => {
                        notes += 1;
                        if notes > MAX_NOTIFICATIONS_PER_REQUEST {
                            return Err(violation("too many notifications for one request").into());
                        }
                    }
                    Message::Request { id: rid, method } => {
                        let answer = match method.as_str() {
                            "ping" => response_line(&rid, Ok(json!({}))),
                            // Elicitation is declined; nothing else is offered.
                            "elicitation/create" => {
                                response_line(&rid, Ok(json!({"action": "decline"})))
                            }
                            _ => response_line(
                                &rid,
                                Err((METHOD_NOT_FOUND, "not supported by AtenIA")),
                            ),
                        };
                        self.send(&answer).await?;
                    }
                }
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err(ClientError::Timeout(timeout)),
        }
    }

    fn take_id(&mut self) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// The handshake for `manifest`: the `server/discover` probe when the
    /// manifest lists `2026-07-28`, and the `initialize` fallback when it
    /// lists a legacy revision.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; [`ClientError::Unusable`] when no revision is common
    /// or the server offers no tools.
    pub async fn handshake(
        &mut self,
        manifest: &Manifest,
        timeout: Duration,
    ) -> Result<Revision, ClientError> {
        let legacy = manifest.legacy_revisions();
        if manifest.speaks_modern() {
            self.era = Revision::Modern;
            let id = self.take_id();
            let line = request_line(id, "server/discover", Map::new(), Revision::Modern);
            match self.exchange(id, &line, timeout).await {
                Ok(Ok(result)) => {
                    let versions = check_discover(&result)?;
                    if !versions.iter().any(|v| v == MODERN_REVISION) {
                        return Err(ClientError::Unusable(format!(
                            "the server supports none of the manifest's modern revisions ({versions:?})"
                        )));
                    }
                    if !result.get("capabilities").is_some_and(offers_tools) {
                        return Err(ClientError::Unusable(
                            "the server offers no tools".to_owned(),
                        ));
                    }
                    return Ok(Revision::Modern);
                }
                // A recognized modern error: the server is modern but does
                // not speak our version. Do not fall back to initialize.
                Ok(Err(e))
                    if matches!(
                        e.code,
                        UNSUPPORTED_PROTOCOL_VERSION
                            | MISSING_REQUIRED_CLIENT_CAPABILITY
                            | HEADER_MISMATCH
                    ) =>
                {
                    return Err(ClientError::Unusable(format!(
                        "the server is modern but refuses revision {MODERN_REVISION}: {}",
                        e.message
                    )));
                }
                Ok(Err(_)) if !legacy.is_empty() => {}
                Err(ClientError::Timeout(_)) if !legacy.is_empty() => {
                    self.stale.insert(Id::Num(id));
                }
                Ok(Err(e)) => return Err(ClientError::Rpc(e)),
                Err(e) => return Err(e),
            }
        }
        let Some(&preferred) = legacy.first() else {
            return Err(ClientError::Unusable(
                "the manifest lists no revision the server speaks".to_owned(),
            ));
        };
        self.era = Revision::Legacy(preferred);
        let id = self.take_id();
        let mut params = Map::new();
        params.insert(
            "protocolVersion".to_owned(),
            Value::String(preferred.to_owned()),
        );
        params.insert("capabilities".to_owned(), json!({}));
        params.insert(
            "clientInfo".to_owned(),
            json!({"name": "atenia-toolhost", "version": env!("CARGO_PKG_VERSION")}),
        );
        let line = request_line(id, "initialize", params, self.era);
        let result = self
            .exchange(id, &line, timeout)
            .await?
            .map_err(ClientError::Rpc)?;
        let version = check_initialize(&result)?;
        let Some(rev) = legacy.iter().find(|r| **r == version).copied() else {
            return Err(ClientError::Unusable(format!(
                "the server answered with revision {version:?}, which the manifest does not list"
            )));
        };
        if !result.get("capabilities").is_some_and(offers_tools) {
            return Err(ClientError::Unusable(
                "the server offers no tools".to_owned(),
            ));
        }
        self.era = Revision::Legacy(rev);
        self.send("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await?;
        Ok(self.era)
    }

    /// `tools/list`, every page.
    ///
    /// # Errors
    ///
    /// [`ClientError`].
    pub async fn list_tools(&mut self, timeout: Duration) -> Result<Vec<ListedTool>, ClientError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let id = self.take_id();
            let mut params = Map::new();
            if let Some(c) = cursor.take() {
                params.insert("cursor".to_owned(), Value::String(c));
            }
            let line = request_line(id, "tools/list", params, self.era);
            let result = self
                .exchange(id, &line, timeout)
                .await?
                .map_err(ClientError::Rpc)?;
            let (tools, next) = check_tools_list(&result, self.era)?;
            all.extend(tools);
            match next {
                Some(c) => cursor = Some(c),
                None => return Ok(all),
            }
        }
        Err(violation("tools/list has more pages than the toolhost reads").into())
    }

    /// `tools/call` with `arguments` verbatim. Returns the `CallToolResult`
    /// and its `isError`.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; [`ClientError::Unusable`] when the server asks for
    /// input AtenIA does not give (sampling, roots), or keeps asking.
    pub async fn call_tool(
        &mut self,
        name: &str,
        arguments: &str,
        timeout: Duration,
    ) -> Result<(Value, bool), ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut extra = Map::new();
        for _ in 0..=MAX_INPUT_ROUNDS {
            let id = self.take_id();
            let line = call_line(id, name, arguments, &extra, self.era);
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let result = self
                .exchange(id, &line, left)
                .await?
                .map_err(ClientError::Rpc)?;
            match check_call_result(&result, self.era)? {
                CallOutcome::Complete { result, is_error } => return Ok((result, is_error)),
                CallOutcome::InputRequired { requests, state } => {
                    if let Some((_, m)) = requests.iter().find(|(_, m)| m != "elicitation/create") {
                        return Err(ClientError::Unusable(format!(
                            "the tool asked for {m}, which AtenIA does not provide"
                        )));
                    }
                    let mut responses = Map::new();
                    for (k, _) in &requests {
                        responses.insert(k.clone(), json!({"action": "decline"}));
                    }
                    extra = Map::new();
                    if !responses.is_empty() {
                        extra.insert("inputResponses".to_owned(), Value::Object(responses));
                    }
                    if let Some(s) = state {
                        extra.insert("requestState".to_owned(), Value::String(s));
                    }
                }
            }
        }
        Err(ClientError::Unusable(
            "the tool keeps asking for input".to_owned(),
        ))
    }

    /// Closes the server's input, the first step of the stdio shutdown.
    ///
    /// # Errors
    ///
    /// The I/O error of the shutdown.
    pub async fn close(&mut self) -> std::io::Result<()> {
        self.writer.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Map, Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};

    use super::{
        CallOutcome, Client, ClientError, Message, call_line, check_call_result, check_discover,
        check_tools_list, classify, parse_json,
    };
    use crate::manifest::{Revision, parse};

    fn manifest(protocol: &str) -> crate::manifest::Manifest {
        parse(&format!(
            r#"schema = 1
id = "t"
name = "T"
exec = "/usr/bin/t"
protocol = {protocol}
[sandbox]
network = "none"
[[action]]
name = "echo"
effect = "read_only"
"#
        ))
        .unwrap()
    }

    #[test]
    fn repeated_member_names_and_trailing_text_are_refused() {
        assert!(parse_json(br#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json(br#"{"a":{"b":1,"b":1}}"#).is_err());
        assert!(parse_json(br#"[{"x":1},{"x":1}]"#).is_ok());
        assert!(parse_json(br#"{"a":1} x"#).is_err());
        assert!(parse_json(b"{\"a\":\xff}").is_err());
        assert!(parse_json(b"").is_err());
    }

    #[test]
    fn envelopes_are_checked_per_era() {
        let modern = Revision::Modern;
        let legacy = Revision::Legacy("2025-11-25");
        let req = json!({"jsonrpc":"2.0","id":5,"method":"sampling/createMessage","params":{}});
        assert!(
            classify(&req, modern).is_err(),
            "modern servers send no requests"
        );
        assert!(matches!(
            classify(&req, legacy),
            Ok(Message::Request { .. })
        ));
        let bogus = json!({"jsonrpc":"2.0","id":5,"method":"shell/exec"});
        assert!(classify(&bogus, legacy).is_err());
        let note = json!({"jsonrpc":"2.0","method":"notifications/progress","params":{}});
        assert!(classify(&note, modern).is_ok());
        let unknown = json!({"jsonrpc":"2.0","method":"notifications/everything"});
        assert!(classify(&unknown, modern).is_err());
        for bad in [
            json!({"jsonrpc":"1.0","id":1,"result":{}}),
            json!({"id":1,"result":{}}),
            json!({"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}}),
            json!({"jsonrpc":"2.0","id":1}),
            json!({"jsonrpc":"2.0","id":1.5,"result":{}}),
            json!({"jsonrpc":"2.0","id":1,"result":[]}),
            json!({"jsonrpc":"2.0","id":1,"error":{"code":"x","message":"y"}}),
            json!({"jsonrpc":"2.0","id":1,"result":{},"extra":true}),
            json!([1, 2]),
        ] {
            assert!(classify(&bad, modern).is_err(), "{bad}");
        }
    }

    #[test]
    fn results_need_their_required_fields() {
        let ok = json!({"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"});
        assert_eq!(check_discover(&ok).unwrap(), vec!["2026-07-28"]);
        let mut no_ttl = ok.clone();
        no_ttl.as_object_mut().unwrap().remove("ttlMs");
        assert!(check_discover(&no_ttl).is_err());
        let list = json!({"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"echo","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]});
        assert_eq!(
            check_tools_list(&list, Revision::Modern).unwrap().0.len(),
            1
        );
        let bad_schema = json!({"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"echo","inputSchema":{"type":"string"}}]});
        assert!(check_tools_list(&bad_schema, Revision::Modern).is_err());
        let legacy_list = json!({"tools":[{"name":"echo","inputSchema":{"type":"object"}}]});
        assert!(check_tools_list(&legacy_list, Revision::Legacy("2025-06-18")).is_ok());
        assert!(check_tools_list(&legacy_list, Revision::Modern).is_err());
        let call = json!({"resultType":"complete","content":[{"type":"text","text":"hi"}],"isError":false});
        assert!(matches!(
            check_call_result(&call, Revision::Modern),
            Ok(CallOutcome::Complete {
                is_error: false,
                ..
            })
        ));
        for bad in [
            json!({"resultType":"complete","content":[{"type":"text"}]}),
            json!({"resultType":"complete","content":[{"type":"html","html":"<b>"}]}),
            json!({"resultType":"complete","content":"hi"}),
            json!({"resultType":"complete","content":[],"isError":"yes"}),
            json!({"resultType":"weird","content":[]}),
            json!({"content":[]}),
            json!({"resultType":"input_required"}),
        ] {
            assert!(check_call_result(&bad, Revision::Modern).is_err(), "{bad}");
        }
    }

    #[test]
    fn call_lines_carry_the_arguments_byte_for_byte() {
        for args in [
            r#"{"a":1,"b":[true,null],"c":"é "}"#,
            r#"{"n":1e+21,"m":-0,"s":"\u0000"}"#,
            "{}",
        ] {
            let line = call_line(7, "echo", args, &Map::new(), Revision::Modern);
            assert!(line.ends_with("}}\n"));
            assert_eq!(line.matches('\n').count(), 1);
            let expect = format!("\"arguments\":{args}}}}}\n");
            assert!(line.ends_with(&expect), "{line}");
            let v: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(v["params"]["name"], "echo");
            assert_eq!(
                v["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                "2026-07-28"
            );
            assert_eq!(v["method"], "tools/call");
        }
        let legacy = call_line(1, "echo", "{}", &Map::new(), Revision::Legacy("2025-11-25"));
        let v: Value = serde_json::from_str(&legacy).unwrap();
        assert!(v["params"].get("_meta").is_none());
    }

    /// A scripted server on the other end of in-memory pipes: for each
    /// request line it receives it calls `answer`, which returns the lines to
    /// send back.
    async fn scripted<F>(
        manifest_protocol: &str,
        answer: F,
    ) -> Result<(Revision, Vec<Value>), ClientError>
    where
        F: Fn(&Value) -> Vec<String> + Send + 'static,
    {
        let (client_side, server_side) = duplex(1 << 16);
        let (cr, cw) = tokio::io::split(client_side);
        let (sr, mut sw) = tokio::io::split(server_side);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(sr).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                let v: Value = serde_json::from_str(&l).unwrap();
                seen2.lock().unwrap().push(v.clone());
                for out in answer(&v) {
                    if sw.write_all(out.as_bytes()).await.is_err() {
                        return;
                    }
                }
            }
        });
        let mut c = Client::new(BufReader::new(cr), cw);
        let m = manifest(manifest_protocol);
        let era = c.handshake(&m, Duration::from_millis(300)).await?;
        let (res, _) = c
            .call_tool("echo", r#"{"x":1}"#, Duration::from_millis(300))
            .await?;
        let mut out = seen.lock().unwrap().clone();
        out.push(res);
        Ok((era, out))
    }

    #[allow(clippy::needless_pass_by_value, reason = "called with json! literals")]
    fn reply(id: &Value, result: Value) -> String {
        format!("{}\n", json!({"jsonrpc":"2.0","id":id,"result":result}))
    }

    fn modern_server(v: &Value) -> Vec<String> {
        let id = &v["id"];
        match v["method"].as_str() {
            Some("server/discover") => vec![reply(id, json!({"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}))],
            Some("tools/call") => vec![
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":1,\"progress\":1}}\n".to_owned(),
                reply(id, json!({"resultType":"complete","content":[{"type":"text","text":"ok"}]})),
            ],
            _ => vec![],
        }
    }

    #[tokio::test]
    async fn a_modern_server_is_used_without_handshake() {
        let (era, seen) = scripted("[\"2026-07-28\", \"2025-11-25\"]", modern_server)
            .await
            .unwrap();
        assert_eq!(era, Revision::Modern);
        assert_eq!(seen[0]["method"], "server/discover");
        assert_eq!(seen[1]["params"]["arguments"], json!({"x":1}));
        assert_eq!(
            seen[1]["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"],
            json!({})
        );
    }

    #[tokio::test]
    async fn a_legacy_server_gets_the_initialize_fallback() {
        let server = |v: &Value| -> Vec<String> {
            let id = &v["id"];
            match v["method"].as_str() {
                Some("server/discover") => vec![format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method not found"}})
                )],
                Some("initialize") => vec![reply(
                    id,
                    json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"s","version":"1"}}),
                )],
                // A legacy server may ask; elicitation is declined, and the
                // call (id 3) is answered once the answer arrived.
                Some("tools/call") => vec![format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":"q1","method":"elicitation/create","params":{}})
                )],
                None if *id == json!("q1") => vec![reply(
                    &json!(3),
                    json!({"content":[{"type":"text","text":"ok"}],"isError":true}),
                )],
                _ => vec![],
            }
        };
        let (era, seen) = scripted("[\"2026-07-28\", \"2025-11-25\"]", server)
            .await
            .unwrap();
        assert_eq!(era, Revision::Legacy("2025-11-25"));
        let methods: Vec<&str> = seen.iter().filter_map(|v| v["method"].as_str()).collect();
        assert_eq!(
            methods,
            vec![
                "server/discover",
                "initialize",
                "notifications/initialized",
                "tools/call"
            ]
        );
        let decline = seen.iter().find(|v| v["id"] == "q1").unwrap();
        assert_eq!(decline["result"]["action"], "decline");
        assert_eq!(seen.last().unwrap()["isError"], true);
    }

    #[tokio::test]
    async fn a_silent_probe_falls_back_only_when_the_manifest_allows() {
        let server = |v: &Value| -> Vec<String> {
            let id = &v["id"];
            match v["method"].as_str() {
                Some("initialize") => vec![reply(
                    id,
                    json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"s","version":"1"}}),
                )],
                Some("tools/call") => vec![reply(id, json!({"content":[]}))],
                _ => vec![],
            }
        };
        let (era, _) = scripted("[\"2026-07-28\", \"2025-06-18\"]", server)
            .await
            .unwrap();
        assert_eq!(era, Revision::Legacy("2025-06-18"));
        let err = scripted("[\"2026-07-28\"]", server).await.unwrap_err();
        assert!(matches!(err, ClientError::Timeout(_)), "{err:?}");
    }

    #[tokio::test]
    async fn an_unsupported_version_error_never_falls_back() {
        let server = |v: &Value| -> Vec<String> {
            let id = &v["id"];
            vec![format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2027-01-01"],"requested":"2026-07-28"}}})
            )]
        };
        let err = scripted("[\"2026-07-28\", \"2025-11-25\"]", server)
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Unusable(_)), "{err:?}");
    }

    #[tokio::test]
    async fn protocol_violations_end_the_call() {
        let cases: Vec<fn(&Value) -> Vec<String>> = vec![
            |v| {
                let mut r = modern_server(v);
                if v["method"] == "tools/call" {
                    r = vec!["not json\n".to_owned()];
                }
                r
            },
            |v| {
                let mut r = modern_server(v);
                if v["method"] == "tools/call" {
                    r = vec![format!(
                        "{}\n",
                        json!({"jsonrpc":"2.0","id":v["id"],"method":"sampling/createMessage","params":{}})
                    )];
                }
                r
            },
            |v| {
                let mut r = modern_server(v);
                if v["method"] == "tools/call" {
                    r = vec![format!(
                        "{}\n",
                        json!({"jsonrpc":"2.0","id":999,"result":{}})
                    )];
                }
                r
            },
            |v| {
                let mut r = modern_server(v);
                if v["method"] == "tools/call" {
                    r = vec!["{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resultType\":\"complete\",\"content\":[],\"content\":[]}}\n".to_owned()];
                }
                r
            },
            |v| {
                let mut r = modern_server(v);
                if v["method"] == "tools/call" {
                    let big = "x".repeat(super::MAX_MESSAGE_BYTES + 10);
                    r = vec![format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"resultType\":\"complete\",\"content\":[{{\"type\":\"text\",\"text\":\"{big}\"}}]}}}}\n"
                    )];
                }
                r
            },
        ];
        for (i, case) in cases.into_iter().enumerate() {
            let err = scripted("[\"2026-07-28\"]", case).await.unwrap_err();
            assert!(err.kills_server(), "case {i}: {err:?}");
            assert!(
                matches!(err, ClientError::Violation(_)),
                "case {i}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_slow_server_times_out() {
        let server = |v: &Value| -> Vec<String> {
            if v["method"] == "tools/call" {
                vec![]
            } else {
                modern_server(v)
            }
        };
        let err = scripted("[\"2026-07-28\"]", server).await.unwrap_err();
        assert!(matches!(err, ClientError::Timeout(_)));
        assert!(err.kills_server());
    }

    #[tokio::test]
    async fn input_required_is_declined_and_sampling_is_refused() {
        let elicit = |v: &Value| -> Vec<String> {
            let id = &v["id"];
            match v["method"].as_str() {
                Some("tools/call") if v["params"].get("inputResponses").is_none() => vec![reply(
                    id,
                    json!({"resultType":"input_required","inputRequests":{"k":{"method":"elicitation/create","params":{}}},"requestState":"s1"}),
                )],
                Some("tools/call") => {
                    assert_eq!(v["params"]["inputResponses"]["k"]["action"], "decline");
                    assert_eq!(v["params"]["requestState"], "s1");
                    vec![reply(id, json!({"resultType":"complete","content":[]}))]
                }
                _ => modern_server(v),
            }
        };
        assert!(scripted("[\"2026-07-28\"]", elicit).await.is_ok());
        let sample = |v: &Value| -> Vec<String> {
            let id = &v["id"];
            match v["method"].as_str() {
                Some("tools/call") => vec![reply(
                    id,
                    json!({"resultType":"input_required","inputRequests":{"k":{"method":"sampling/createMessage","params":{}}}}),
                )],
                _ => modern_server(v),
            }
        };
        let err = scripted("[\"2026-07-28\"]", sample).await.unwrap_err();
        assert!(matches!(err, ClientError::Unusable(_)));
    }
}
