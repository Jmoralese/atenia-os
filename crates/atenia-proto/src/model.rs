//! Model calls through `org.atenia.Router1` (ADR-0007, T015).
//!
//! * [`ModelRequest`] is `request_json` of `Router1.Complete`
//!   (`atenia.router.request/1`): the class of the call, the messages with
//!   the label taskd computed for each one (ADR-0012), the tools offered to
//!   the model, an optional schema for the answer and the limits.
//! * [`ModelEvent`] is one line of the call's stream (JSON Lines): `routing`,
//!   `delta`, `tool_call`, `usage`, `done` and `error`.
//! * [`ProviderConfig`] is `config_toml` of `Router1.AddProvider` and the
//!   files in the `providers` configuration directory (`atenia.provider/1`).
//!
//! The format is the router's own and neutral: routerd translates it to each
//! provider's wire API. Message content is held as written; this module never
//! logs anything.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::capability::Currency;
use crate::catalog::Code;
use crate::document::Document;
use crate::enums::wire_enum;
use crate::id::{DecisionId, GrantId};
use crate::label::{Confidentiality, Label};
use crate::routing::{CallUsage, PrivacyMode, RoutingDecision};
use crate::task::TaskClass;

/// Longest tool name: 64 characters of `A-Z`, `a-z`, `0-9`, `_` and `-`, the
/// names that both the OpenAI-compatible and the Anthropic APIs accept.
pub const MAX_TOOL_NAME: usize = 64;

/// Longest tool-call ID routerd accepts in a request.
pub const MAX_CALL_ID: usize = 256;

wire_enum! {
    /// Who wrote a message.
    pub enum Role ("message role") {
        /// AtenIA's own instructions.
        System = "system",
        /// The person, and tool results returned to the model.
        User = "user",
        /// The model.
        Assistant = "assistant",
    }
}

/// One block of a message's content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContentBlock {
    /// Text.
    Text {
        /// The text.
        text: String,
    },
    /// A tool call the model made earlier (assistant messages only).
    ToolCall {
        /// The provider's ID of the call, echoed back in the result.
        id: String,
        /// The tool name.
        name: String,
        /// The arguments, a JSON object.
        arguments: Value,
    },
    /// The result of a tool call (user messages only).
    ToolResult {
        /// The ID of the [`ContentBlock::ToolCall`] it answers.
        call_id: String,
        /// The result as text.
        content: String,
        /// Whether the tool failed.
        #[serde(default)]
        is_error: bool,
    },
}

/// One message of a model call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    /// Who wrote it.
    pub role: Role,
    /// Its content, in order.
    pub content: Vec<ContentBlock>,
    /// The label taskd computed for it; `(untrusted, private)` when absent
    /// (ADR-0012, fail closed).
    #[serde(default)]
    pub label: Label,
}

/// A tool offered to the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSchema {
    /// The name, at most [`MAX_TOOL_NAME`] characters of `A-Za-z0-9_-`.
    pub name: String,
    /// What it does.
    #[serde(default)]
    pub description: String,
    /// The JSON Schema of its arguments, an object schema.
    pub input_schema: Value,
}

/// Limits of one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Most tokens the model may generate; at least 1.
    pub max_output_tokens: u32,
}

/// The request of one model call (`atenia.router.request/1`).
///
/// taskd builds it from the agent's request and sets every label itself
/// (ADR-0012); `grant_id`, `privacy_mode` and `escalation_decision` are
/// taskd's own fields and taskd never forwards values the agent supplied
/// for them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequest {
    /// The class of this call.
    pub class: TaskClass,
    /// The messages, oldest first; at least one.
    pub messages: Vec<Message>,
    /// The tools the model may call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolSchema>,
    /// The JSON Schema the answer text must satisfy, for the local
    /// self-check (ADR-0007).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_schema: Option<Value>,
    /// The limits.
    pub limits: Limits,
    /// The task's grant, whose `scope.model` and budget capd checks for the
    /// call. Absent before the grant is issued (planning): the call may then
    /// only go to the local model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<GrantId>,
    /// The task's privacy mode, when the task set one (`Tasks1.Create`
    /// option `privacy_mode`); routerd applies the stricter of it and the
    /// person's mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_mode: Option<PrivacyMode>,
    /// The `escalation` decision in which the person allowed this task's
    /// content to go to a remote provider (ADR-0007, `prefer-local`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_decision: Option<DecisionId>,
}

impl Document for ModelRequest {
    const SCHEMA: &'static str = "atenia.router.request/1";
}

/// Why a [`ModelRequest`] is not valid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid model request: {0}")]
pub struct RequestError(pub String);

impl ModelRequest {
    /// The join of the labels of every message.
    #[must_use]
    pub fn label(&self) -> Label {
        let mut messages = self.messages.iter().map(|m| m.label);
        let first = messages.next().unwrap_or_default();
        messages.fold(first, Label::join)
    }

    /// The confidentiality of the request's content: `private` if any
    /// message is private.
    #[must_use]
    pub fn confidentiality(&self) -> Confidentiality {
        self.label().confidentiality
    }

    /// Checks the rules the types cannot express: at least one message;
    /// system messages hold only text; tool calls only in assistant
    /// messages and tool results only in user messages, with non-empty IDs
    /// of at most [`MAX_CALL_ID`] bytes; tool-call arguments are objects;
    /// tool names are valid and unique and every input schema is an object;
    /// the response schema, if any, is an object; `max_output_tokens` is at
    /// least 1.
    ///
    /// # Errors
    ///
    /// Returns [`RequestError`] naming the first rule broken.
    pub fn validate(&self) -> Result<(), RequestError> {
        let err = |m: String| Err(RequestError(m));
        if self.messages.is_empty() {
            return err("a request has at least one message".into());
        }
        if self.limits.max_output_tokens == 0 {
            return err("limits.max_output_tokens is at least 1".into());
        }
        for (i, message) in self.messages.iter().enumerate() {
            for block in &message.content {
                match (message.role, block) {
                    (_, ContentBlock::Text { .. }) => {}
                    (
                        Role::Assistant,
                        ContentBlock::ToolCall {
                            id,
                            name,
                            arguments,
                        },
                    ) => {
                        check_call_id(i, id)?;
                        if !is_tool_name(name) {
                            return err(format!("messages[{i}]: invalid tool name"));
                        }
                        if !arguments.is_object() {
                            return err(format!(
                                "messages[{i}]: tool call arguments are a JSON object"
                            ));
                        }
                    }
                    (Role::User, ContentBlock::ToolResult { call_id, .. }) => {
                        check_call_id(i, call_id)?;
                    }
                    (role, _) => {
                        return err(format!(
                            "messages[{i}]: a {role} message cannot hold this block"
                        ));
                    }
                }
            }
        }
        let mut names = std::collections::HashSet::new();
        for (i, tool) in self.tools.iter().enumerate() {
            if !is_tool_name(&tool.name) {
                return err(format!(
                    "tools[{i}]: a name is 1 to {MAX_TOOL_NAME} characters of A-Z, a-z, 0-9, _ and -"
                ));
            }
            if !names.insert(tool.name.as_str()) {
                return err(format!("tools[{i}]: duplicate tool name"));
            }
            if !tool.input_schema.is_object() {
                return err(format!("tools[{i}]: input_schema is a JSON object"));
            }
        }
        if self
            .response_schema
            .as_ref()
            .is_some_and(|s| !s.is_object())
        {
            return err("response_schema is a JSON object".into());
        }
        Ok(())
    }
}

fn check_call_id(message: usize, id: &str) -> Result<(), RequestError> {
    if id.is_empty() || id.len() > MAX_CALL_ID || id.chars().any(char::is_control) {
        return Err(RequestError(format!(
            "messages[{message}]: a tool call ID is 1 to {MAX_CALL_ID} bytes without control characters"
        )));
    }
    Ok(())
}

/// Whether `name` is a tool name every adapter can send.
#[must_use]
pub fn is_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_TOOL_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

wire_enum! {
    /// Why the model stopped (`done` event).
    pub enum StopReason ("stop reason") {
        /// The model finished its answer.
        EndTurn = "end_turn",
        /// The model called one or more tools.
        ToolUse = "tool_use",
        /// `max_output_tokens` was reached.
        MaxTokens = "max_tokens",
        /// The model or the provider declined the request.
        Refusal = "refusal",
        /// No model was called: the person must decide an `escalation`
        /// first (ADR-0007).
        NeedsDecision = "needs_decision",
    }
}

/// One event of a model call's stream, one JSON object per line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ModelEvent {
    /// How the call was routed. A call that escalates has a second
    /// `routing` event; the last one equals `Router1.GetRoutingDecision`.
    Routing {
        /// The decision.
        decision: RoutingDecision,
    },
    /// A fragment of the answer text.
    Delta {
        /// The text.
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
    /// Tokens and estimated cost of the call.
    Usage {
        /// The usage.
        usage: CallUsage,
    },
    /// The call ended; the last event.
    Done {
        /// Why.
        stop_reason: StopReason,
    },
    /// The call failed; the last event.
    Error {
        /// The catalog code.
        code: Code,
        /// A message for people, without content or secrets.
        message: String,
    },
}

impl ModelEvent {
    /// The event as one line of the stream, ending in `\n`.
    ///
    /// # Errors
    ///
    /// Only if a value cannot be serialized, which no event built from
    /// valid parts does.
    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let mut line = serde_json::to_string(self)?;
        line.push('\n');
        Ok(line)
    }

    /// Reads one line of the stream.
    ///
    /// # Errors
    ///
    /// When the line is not an event.
    pub fn from_line(line: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(line.trim_end_matches('\n'))
    }

    /// Whether this event ends the stream.
    #[must_use]
    pub const fn is_last(&self) -> bool {
        matches!(self, Self::Done { .. } | Self::Error { .. })
    }
}

wire_enum! {
    /// The wire API of a remote provider (ADR-0007).
    pub enum AdapterKind ("adapter") {
        /// `POST /v1/chat/completions` with tools and streaming.
        OpenAiCompatible = "openai-compatible",
        /// `POST /v1/messages` with tool use and streaming.
        Anthropic = "anthropic",
    }
}

/// The price of one model, in millionths of the table's currency per million
/// tokens (so `3_000_000` is 3.00 per million tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPrice {
    /// The model ID.
    pub model: String,
    /// Price of a million input tokens, in micro-units.
    pub input_micros_per_mtok: u64,
    /// Price of a million output tokens, in micro-units.
    pub output_micros_per_mtok: u64,
}

/// A provider's dated price table, used for the money budget. Costs shown
/// from it are estimates (ADR-0007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceTable {
    /// The day the prices were taken from the provider, `YYYY-MM-DD`.
    pub date: String,
    /// The currency of every price.
    pub currency: Currency,
    /// One entry per model.
    pub models: Vec<ModelPrice>,
}

/// A remote provider's definition (`atenia.provider/1`), written in TOML.
///
/// ```toml
/// schema = "atenia.provider/1"
/// adapter = "anthropic"
/// base_url = "https://api.anthropic.com"
/// models = ["example-model"]
///
/// [prices]
/// date = "2026-11-28"
/// currency = "USD"
/// models = [
///   { model = "example-model", input_micros_per_mtok = 3000000, output_micros_per_mtok = 15000000 },
/// ]
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// Always [`ProviderConfig::SCHEMA`].
    pub schema: String,
    /// The wire API.
    pub adapter: AdapterKind,
    /// The HTTPS base URL; the adapter appends `/v1/chat/completions` or
    /// `/v1/messages`. routerd checks its syntax.
    pub base_url: String,
    /// The models routerd may use, the default first.
    pub models: Vec<String>,
    /// The price of every model.
    pub prices: PriceTable,
}

impl ProviderConfig {
    /// The schema name.
    pub const SCHEMA: &'static str = "atenia.provider/1";

    /// Checks the rules the types cannot express: the schema; at least one
    /// model; model IDs of 1 to 256 visible ASCII characters, unique; a date
    /// `YYYY-MM-DD`; exactly one price per model and none for other models.
    ///
    /// # Errors
    ///
    /// Returns [`RequestError`] naming the first rule broken.
    pub fn validate(&self) -> Result<(), RequestError> {
        let err = |m: &str| Err(RequestError(m.to_owned()));
        if self.schema != Self::SCHEMA {
            return err("schema is \"atenia.provider/1\"");
        }
        if self.models.is_empty() {
            return err("a provider has at least one model");
        }
        let mut seen = std::collections::HashSet::new();
        for model in &self.models {
            let visible = model.bytes().all(|b| b.is_ascii_graphic());
            if model.is_empty() || model.len() > 256 || !visible {
                return err("a model ID is 1 to 256 visible ASCII characters");
            }
            if !seen.insert(model.as_str()) {
                return err("duplicate model");
            }
        }
        if !is_date(&self.prices.date) {
            return err("prices.date is YYYY-MM-DD");
        }
        let mut priced = std::collections::HashSet::new();
        for price in &self.prices.models {
            if !seen.contains(price.model.as_str()) {
                return err("a price names a model the provider does not list");
            }
            if !priced.insert(price.model.as_str()) {
                return err("two prices for one model");
            }
        }
        if priced.len() != seen.len() {
            return err("every model has a price");
        }
        Ok(())
    }

    /// The price of `model`.
    #[must_use]
    pub fn price(&self, model: &str) -> Option<&ModelPrice> {
        self.prices.models.iter().find(|p| p.model == model)
    }
}

/// `YYYY-MM-DD` with a month 1 to 12 and a day 1 to 31.
fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| {
        b[r.clone()]
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| b[r].iter().fold(0_u32, |n, d| n * 10 + u32::from(d - b'0')))
    };
    matches!(
        (digits(0..4), digits(5..7), digits(8..10)),
        (Some(_), Some(1..=12), Some(1..=31))
    )
}

#[cfg(test)]
mod tests {
    use super::{
        ContentBlock, Limits, Message, ModelEvent, ModelRequest, ProviderConfig, Role, StopReason,
        ToolSchema, is_date,
    };
    use crate::document::Document;
    use crate::label::{Confidentiality, Label};
    use crate::task::TaskClass;
    use serde_json::json;

    fn request() -> ModelRequest {
        ModelRequest {
            class: TaskClass::ToolUse,
            messages: vec![
                Message {
                    role: Role::System,
                    content: vec![ContentBlock::Text {
                        text: "Be brief.".into(),
                    }],
                    label: Label::SYSTEM,
                },
                Message {
                    role: Role::User,
                    content: vec![ContentBlock::Text {
                        text: "Weather?".into(),
                    }],
                    label: Label::USER_PUBLIC,
                },
            ],
            tools: vec![ToolSchema {
                name: "get_weather".into(),
                description: String::new(),
                input_schema: json!({"type": "object"}),
            }],
            response_schema: None,
            limits: Limits {
                max_output_tokens: 64,
            },
            grant_id: None,
            privacy_mode: None,
            escalation_decision: None,
        }
    }

    #[test]
    fn requests_round_trip_and_validate() {
        let r = request();
        r.validate().unwrap();
        let text = r.to_json().unwrap();
        assert!(text.starts_with(r#"{"schema":"atenia.router.request/1""#));
        assert_eq!(ModelRequest::from_json(&text).unwrap(), r);
        assert_eq!(r.confidentiality(), Confidentiality::Public);
    }

    #[test]
    fn a_message_without_a_label_makes_the_request_private() {
        let text = r#"{"schema":"atenia.router.request/1","class":"draft",
            "messages":[{"role":"user","content":[{"type":"text","text":"x"}]}],
            "limits":{"max_output_tokens":1}}"#;
        let r = ModelRequest::from_json(text).unwrap();
        assert_eq!(r.confidentiality(), Confidentiality::Private);
        assert_eq!(r.label(), Label::UNTRUSTED_PRIVATE);
    }

    #[test]
    fn invalid_requests_are_refused() {
        let mut cases: Vec<ModelRequest> = Vec::new();
        let mut r = request();
        r.messages.clear();
        cases.push(r);
        let mut r = request();
        r.limits.max_output_tokens = 0;
        cases.push(r);
        let mut r = request();
        r.tools[0].name = "has.dot".into();
        cases.push(r);
        let mut r = request();
        r.tools.push(r.tools[0].clone());
        cases.push(r);
        let mut r = request();
        r.tools[0].input_schema = json!(true);
        cases.push(r);
        let mut r = request();
        r.messages[0].content.push(ContentBlock::ToolResult {
            call_id: "c".into(),
            content: String::new(),
            is_error: false,
        });
        cases.push(r);
        let mut r = request();
        r.messages[1].content.push(ContentBlock::ToolCall {
            id: "c".into(),
            name: "get_weather".into(),
            arguments: json!({}),
        });
        cases.push(r);
        let mut r = request();
        r.messages.push(Message {
            role: Role::Assistant,
            content: vec![ContentBlock::ToolCall {
                id: "c".into(),
                name: "get_weather".into(),
                arguments: json!([1]),
            }],
            label: Label::default(),
        });
        cases.push(r);
        let mut r = request();
        r.response_schema = Some(json!("object"));
        cases.push(r);
        for (i, case) in cases.iter().enumerate() {
            assert!(case.validate().is_err(), "case {i}");
        }
    }

    #[test]
    fn events_are_one_line_each() {
        let events = [
            ModelEvent::Delta {
                text: "a\nb".into(),
            },
            ModelEvent::ToolCall {
                id: "t1".into(),
                name: "get_weather".into(),
                arguments: json!({"city": "x"}),
            },
            ModelEvent::Done {
                stop_reason: StopReason::ToolUse,
            },
            ModelEvent::Error {
                code: crate::catalog::Code::Cancelled,
                message: "cancelled".into(),
            },
        ];
        for e in &events {
            let line = e.to_line().unwrap();
            assert!(line.ends_with('\n'));
            assert_eq!(line.matches('\n').count(), 1);
            assert_eq!(&ModelEvent::from_line(&line).unwrap(), e);
        }
        assert!(events[2].is_last() && events[3].is_last() && !events[0].is_last());
        assert!(ModelEvent::from_line(r#"{"type":"delta","text":"x","extra":1}"#).is_err());
    }

    fn provider() -> ProviderConfig {
        serde_json::from_value(json!({
            "schema": "atenia.provider/1",
            "adapter": "openai-compatible",
            "base_url": "https://api.example.org",
            "models": ["m1", "m2"],
            "prices": {"date": "2026-11-28", "currency": "USD", "models": [
                {"model": "m1", "input_micros_per_mtok": 1, "output_micros_per_mtok": 2},
                {"model": "m2", "input_micros_per_mtok": 3, "output_micros_per_mtok": 4}
            ]}
        }))
        .unwrap()
    }

    #[test]
    fn provider_definitions_validate() {
        provider().validate().unwrap();
        assert_eq!(provider().price("m2").unwrap().input_micros_per_mtok, 3);
        let mut p = provider();
        p.schema = "atenia.provider/2".into();
        assert!(p.validate().is_err());
        let mut p = provider();
        p.prices.models.pop();
        assert!(p.validate().is_err(), "a model without a price");
        let mut p = provider();
        p.models.push("m1".into());
        assert!(p.validate().is_err(), "duplicate model");
        let mut p = provider();
        p.models.push("has space".into());
        assert!(p.validate().is_err());
        let mut p = provider();
        p.prices.date = "2026-13-01".into();
        assert!(p.validate().is_err());
        let mut p = provider();
        p.models.clear();
        p.prices.models.clear();
        assert!(p.validate().is_err());
        assert!(
            serde_json::from_value::<ProviderConfig>(json!({"adapter": "mock"})).is_err(),
            "the mock is not a provider adapter"
        );
    }

    #[test]
    fn dates() {
        for ok in ["2026-11-28", "1999-01-31"] {
            assert!(is_date(ok), "{ok}");
        }
        for bad in [
            "2026-11-2",
            "2026/11/28",
            "2026-00-10",
            "2026-01-32",
            "20261128xx",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }
}
