//! The bounds the agent puts on what it reads and counts, at their exact
//! limits: the stream and context readers of `session.rs`, the budget
//! rounding of `protocol.rs` and `budget.rs`, and the tool list of `Hello`
//! (T014; threat model C30 for the budget, AG-6).
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::time::Duration;

use atenia_agent::budget::Tracker;
use atenia_agent::protocol::{TaskInfo, budget_from_dict, usage_from_dict};
use atenia_agent::session::{
    End, MAX_CONTEXT_BYTES, MAX_LINE_BYTES, MAX_STREAM_BYTES, MAX_TOOL_CALLS, StreamError,
    read_context, read_reply,
};
use atenia_agent::tools::{MAX_TOOLS, Toolbox, parse_offered};
use atenia_proto::capability::{Budget, Currency, Money, Usage};
use atenia_proto::catalog::Code;
use atenia_proto::dbus::Dict;
use atenia_proto::dbus::tasks::budget_to_wire;
use atenia_proto::model::{StopReason, is_tool_name};
use atenia_proto::routing::CallUsage;
use serde_json::json;
use tokio::time::Instant;

fn budget() -> Budget {
    Budget {
        steps: 3,
        input_tokens: 1_000,
        output_tokens: 500,
        money: Money {
            micros: 1_000,
            currency: Currency::parse("EUR").unwrap(),
        },
        wall_seconds: 60,
        memory_max_bytes: 1 << 30,
        cpu_quota_percent: 100,
        tasks_max: 64,
    }
}

const DONE: &str = "{\"type\":\"done\",\"stop_reason\":\"end_turn\"}\n";

/// A delta line of exactly `len` bytes, newline included.
fn delta_line(len: usize) -> String {
    let frame = "{\"type\":\"delta\",\"text\":\"\"}\n".len();
    assert!(len >= frame);
    format!(
        "{{\"type\":\"delta\",\"text\":\"{}\"}}\n",
        "x".repeat(len - frame)
    )
}

/// A context line of exactly `len` bytes, newline included.
fn message_line(len: usize) -> String {
    let frame = "{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"\"}]}\n".len();
    format!(
        "{{\"role\":\"user\",\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}\n",
        "x".repeat(len - frame)
    )
}

// ---------------------------------------------------------------------------
// session.rs: bounded reads.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_line_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
    let at = delta_line(MAX_LINE_BYTES) + DONE;
    let r = read_reply(at.as_bytes()).await.unwrap();
    assert_eq!(r.end, End::Done(StopReason::EndTurn));
    let frame = "{\"type\":\"delta\",\"text\":\"\"}\n".len();
    assert_eq!(r.text.len(), MAX_LINE_BYTES - frame);

    let over = delta_line(MAX_LINE_BYTES + 1) + DONE;
    assert!(matches!(
        read_reply(over.as_bytes()).await,
        Err(StreamError::LineTooLong)
    ));
    // A last line without its newline is bounded the same way.
    let unterminated = delta_line(MAX_LINE_BYTES + 2);
    let unterminated = unterminated.trim_end_matches('\n');
    assert!(matches!(
        read_reply(unterminated.as_bytes()).await,
        Err(StreamError::LineTooLong)
    ));
}

#[tokio::test]
async fn a_stream_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
    let line = 1024 * 1024;
    assert!(line <= MAX_LINE_BYTES);
    let full = MAX_STREAM_BYTES / line;
    let mut at = delta_line(line).repeat(full - 1);
    at.push_str(&delta_line(MAX_STREAM_BYTES - at.len() - DONE.len()));
    at.push_str(DONE);
    assert_eq!(at.len(), MAX_STREAM_BYTES);
    let r = read_reply(at.as_bytes()).await.unwrap();
    assert_eq!(r.end, End::Done(StopReason::EndTurn));

    let mut over = delta_line(line).repeat(full - 1);
    over.push_str(&delta_line(MAX_STREAM_BYTES - over.len() - DONE.len() + 1));
    over.push_str(DONE);
    assert_eq!(over.len(), MAX_STREAM_BYTES + 1);
    assert!(matches!(
        read_reply(over.as_bytes()).await,
        Err(StreamError::TooLong(n)) if n == MAX_STREAM_BYTES
    ));
}

#[tokio::test]
async fn exactly_the_most_tool_calls_are_read() {
    let call = "{\"type\":\"tool_call\",\"id\":\"c\",\"name\":\"t\",\"arguments\":{}}\n";
    let at = call.repeat(MAX_TOOL_CALLS) + DONE;
    assert_eq!(
        read_reply(at.as_bytes()).await.unwrap().tool_calls.len(),
        MAX_TOOL_CALLS
    );
}

#[tokio::test]
async fn usage_and_routing_events_do_not_end_or_break_a_stream() {
    let s = concat!(
        "{\"type\":\"usage\",\"usage\":{\"input_tokens\":18446744073709551615,\"output_tokens\":1}}\n",
        "{\"type\":\"usage\",\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}\n",
        "{\"type\":\"done\",\"stop_reason\":\"end_turn\"}\n"
    );
    let r = read_reply(s.as_bytes()).await.unwrap();
    assert_eq!(r.usage.input_tokens, u64::MAX, "sums saturate");
    assert_eq!(r.usage.output_tokens, 2);
}

/// Two costs of one call in different currencies cannot be summed; the
/// tracker must still see the foreign one, whatever the order (`budget.rs`
/// counts a foreign cost as the whole money budget, "fail closed").
#[tokio::test]
async fn a_foreign_cost_is_not_lost_when_a_cost_in_the_budget_currency_follows() {
    for (first, second) in [("EUR", "USD"), ("USD", "EUR")] {
        let s = format!(
            "{}\n{}\n{DONE}",
            json!({"type": "usage", "usage": {"input_tokens": 0, "output_tokens": 0,
                "estimated_cost": {"micros": 1, "currency": first}}}),
            json!({"type": "usage", "usage": {"input_tokens": 0, "output_tokens": 0,
                "estimated_cost": {"micros": 1, "currency": second}}}),
        );
        let r = read_reply(s.as_bytes()).await.unwrap();
        let t0 = Instant::now();
        let mut t = Tracker::new(budget(), Usage::default(), t0);
        t.record_model(&r.usage);
        assert_eq!(
            t.exhausted(t0),
            Some(Code::MoneyExhausted),
            "costs in {first} then {second}: {:?}",
            r.usage.estimated_cost
        );
    }
}

#[tokio::test]
async fn the_stored_context_is_bounded() {
    let line = 1024 * 1024;
    let n = MAX_CONTEXT_BYTES / line;
    let at = message_line(line).repeat(n);
    assert_eq!(at.len(), MAX_CONTEXT_BYTES);
    assert_eq!(read_context(at.as_bytes()).await.unwrap().len(), n);
    let over = at + &message_line(64);
    assert!(matches!(
        read_context(over.as_bytes()).await,
        Err(StreamError::TooLong(m)) if m == MAX_CONTEXT_BYTES
    ));
    let long = message_line(MAX_LINE_BYTES + 1);
    assert!(matches!(
        read_context(long.as_bytes()).await,
        Err(StreamError::LineTooLong)
    ));
    // A message with a field the type does not have is refused, and the
    // error names the line, not its content.
    let bad = "{\"role\":\"user\",\"content\":[],\"secret\":\"s3cr3t\"}\n";
    let e = read_context(bad.as_bytes()).await.unwrap_err();
    assert!(matches!(e, StreamError::Line { line: 1, .. }), "{e}");
    assert!(!e.to_string().contains("s3cr3t"), "{e}");
}

#[tokio::test]
async fn stream_errors_do_not_quote_the_stream() {
    let e = read_reply("{\"type\":\"delta\",\"text\":\"s3cr3t\",\"x\":1}\n".as_bytes())
        .await
        .unwrap_err();
    assert!(!e.to_string().contains("s3cr3t"), "{e}");
    let e = read_reply("s3cr3t\n".as_bytes()).await.unwrap_err();
    assert!(!e.to_string().contains("s3cr3t"), "{e}");
}

// ---------------------------------------------------------------------------
// protocol.rs: rounding of the budget and of earlier usage.
// ---------------------------------------------------------------------------

fn with_wall_us(us: u64) -> Dict {
    let mut d = budget_to_wire(Some(&budget())).unwrap();
    d.insert(
        "wall_us".into(),
        atenia_proto::dbus::owned_value(us).unwrap(),
    );
    d
}

fn usage_wall(us: u64) -> u32 {
    let mut d = Dict::new();
    d.insert(
        "wall_us".into(),
        atenia_proto::dbus::owned_value(us).unwrap(),
    );
    usage_from_dict(d, Some(&budget())).unwrap().wall_seconds
}

#[test]
fn the_budget_wall_time_is_rounded_down_and_saturates() {
    let secs = |us| {
        budget_from_dict(with_wall_us(us))
            .unwrap()
            .unwrap()
            .wall_seconds
    };
    assert_eq!(secs(0), 0);
    assert_eq!(secs(999_999), 0);
    assert_eq!(secs(1_000_000), 1);
    assert_eq!(secs(59_999_999), 59);
    assert_eq!(secs(u64::MAX), u32::MAX);
}

#[test]
fn earlier_wall_time_is_rounded_up_and_saturates() {
    assert_eq!(usage_wall(0), 0);
    assert_eq!(usage_wall(1), 1);
    assert_eq!(usage_wall(1_000_000), 1);
    assert_eq!(usage_wall(1_000_001), 2);
    assert_eq!(usage_wall(u64::MAX), u32::MAX);
}

#[test]
fn usage_in_the_budget_currency_or_without_a_budget_is_read() {
    let mut eur = Dict::new();
    eur.insert("currency".into(), atenia_proto::dbus::string_value("EUR"));
    assert!(usage_from_dict(eur, Some(&budget())).is_ok());
    let mut usd = Dict::new();
    usd.insert("currency".into(), atenia_proto::dbus::string_value("USD"));
    assert!(usage_from_dict(usd, None).is_ok());
    let mut bad = Dict::new();
    bad.insert("currency".into(), atenia_proto::dbus::string_value("euro"));
    assert!(usage_from_dict(bad, None).is_err());
    let mut wrong = Dict::new();
    wrong.insert(
        "steps".into(),
        atenia_proto::dbus::owned_value(1_u64).unwrap(),
    );
    assert!(usage_from_dict(wrong, None).is_err(), "steps is u32");
}

/// The two roundings together never give the agent time it did not have:
/// a budget of 59.999 999 s with 0.000 001 s used before is exhausted after
/// 58 s more of this period.
#[test]
fn the_roundings_never_add_time() {
    let b = budget_from_dict(with_wall_us(59_999_999)).unwrap().unwrap();
    let before = Usage {
        wall_seconds: usage_wall(1),
        ..Usage::default()
    };
    let t0 = Instant::now();
    let t = Tracker::new(b, before, t0);
    assert_eq!(t.wall_left(t0), Duration::from_secs(58));
    assert_eq!(t.exhausted(t0 + Duration::from_millis(57_999)), None);
    assert_eq!(
        t.exhausted(t0 + Duration::from_secs(58)),
        Some(Code::WallTimeExceeded)
    );
}

// ---------------------------------------------------------------------------
// budget.rs: the tracker at its edges.
// ---------------------------------------------------------------------------

#[test]
fn earlier_usage_beyond_the_budget_leaves_nothing() {
    let t0 = Instant::now();
    let before = Usage {
        steps: 9,
        input_tokens: 9_000,
        output_tokens: 9_000,
        money_micros: 9_000,
        wall_seconds: 600,
    };
    let t = Tracker::new(budget(), before, t0);
    assert_eq!(t.wall_left(t0), Duration::ZERO);
    assert_eq!(t.exhausted(t0), Some(Code::StepsExhausted));
    // Still at least 1, which the router accepts; the loop stops first.
    assert_eq!(t.max_output_tokens(4096), 1);
    assert_eq!(t.max_output_tokens(0), 1);
}

#[test]
fn counts_saturate_instead_of_wrapping() {
    let t0 = Instant::now();
    let mut b = budget();
    b.steps = u32::MAX;
    b.output_tokens = u64::MAX;
    let before = Usage {
        steps: u32::MAX - 1,
        ..Usage::default()
    };
    let mut t = Tracker::new(b.clone(), before, t0);
    t.record_step();
    t.record_step();
    assert_eq!(t.usage(t0).steps, u32::MAX);
    assert_eq!(t.exhausted(t0), Some(Code::StepsExhausted));

    let mut t = Tracker::new(b, Usage::default(), t0);
    let huge = CallUsage {
        input_tokens: u64::MAX,
        output_tokens: u64::MAX,
        estimated_cost: Some(Money {
            micros: u64::MAX,
            currency: Currency::parse("EUR").unwrap(),
        }),
    };
    t.record_model(&huge);
    t.record_model(&huge);
    let u = t.usage(t0);
    assert_eq!(
        (u.input_tokens, u.output_tokens, u.money_micros),
        (u64::MAX, u64::MAX, u64::MAX)
    );
    assert_eq!(t.exhausted(t0), Some(Code::TokensExhausted));
}

#[test]
fn a_huge_output_budget_asks_for_the_cap() {
    let t0 = Instant::now();
    let mut b = budget();
    b.output_tokens = u64::MAX;
    let t = Tracker::new(b, Usage::default(), t0);
    assert_eq!(t.max_output_tokens(4096), 4096);
}

#[test]
fn a_decision_wait_longer_than_the_period_leaves_the_budget_whole() {
    let t0 = Instant::now();
    let mut t = Tracker::new(budget(), Usage::default(), t0);
    t.exclude(Duration::from_secs(3600));
    assert_eq!(t.usage(t0 + Duration::from_secs(10)).wall_seconds, 0);
    assert_eq!(t.wall_left(t0), Duration::from_secs(60));
}

// ---------------------------------------------------------------------------
// tools.rs and Hello: the tool list.
// ---------------------------------------------------------------------------

fn tools_json(n: usize) -> String {
    let tools: Vec<_> = (0..n)
        .map(|i| {
            json!({"tool": "atenia.test", "name": format!("a{i}"), "description": null,
                "inputSchema": {"type": "object"}})
        })
        .collect();
    serde_json::to_string(&tools).unwrap()
}

fn hello_dict() -> Dict {
    TaskInfo {
        task_id: atenia_proto::id::TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab5e").unwrap(),
        class: atenia_proto::task::TaskClass::ToolUse,
        request: "r".into(),
        plan: None,
        budget: Some(budget()),
        usage: Usage::default(),
        resume_seq: 0,
        tools: Vec::new(),
    }
    .to_dict()
    .unwrap()
}

#[test]
fn hello_offers_at_most_max_tools() {
    let at = parse_offered(&tools_json(MAX_TOOLS)).unwrap();
    assert_eq!(at.len(), MAX_TOOLS);
    let toolbox = Toolbox::new(&at);
    let names: std::collections::HashSet<&str> = toolbox.names().collect();
    assert_eq!(names.len(), MAX_TOOLS, "every name is distinct");
    assert!(names.iter().all(|n| is_tool_name(n)));
    assert!(parse_offered(&tools_json(MAX_TOOLS + 1)).is_err());

    // Hello with too many tools is refused as a whole.
    assert!(TaskInfo::from_dict(hello_dict()).is_ok());
    let mut d = hello_dict();
    d.insert(
        "tools_json".into(),
        atenia_proto::dbus::string_value(&tools_json(MAX_TOOLS + 1)),
    );
    assert!(TaskInfo::from_dict(d).is_err());
}

#[test]
fn hello_is_refused_when_a_required_key_is_missing_or_wrong() {
    for key in ["task_id", "class", "request", "tools_json"] {
        let mut d = hello_dict();
        d.remove(key);
        assert!(TaskInfo::from_dict(d).is_err(), "without {key}");
    }
    for (key, value) in [
        ("task_id", "not-a-ulid"),
        ("class", "no_such_class"),
        ("plan_json", "{"),
        ("tools_json", "{}"),
    ] {
        let mut d = hello_dict();
        d.insert(key.into(), atenia_proto::dbus::string_value(value));
        assert!(TaskInfo::from_dict(d).is_err(), "{key} = {value}");
    }
    let mut d = hello_dict();
    d.insert("resume_seq".into(), atenia_proto::dbus::string_value("7"));
    assert!(TaskInfo::from_dict(d).is_err(), "resume_seq is t");
    let mut d = hello_dict();
    d.insert("extra".into(), atenia_proto::dbus::string_value("x"));
    assert!(TaskInfo::from_dict(d).is_err(), "unknown key");
}
