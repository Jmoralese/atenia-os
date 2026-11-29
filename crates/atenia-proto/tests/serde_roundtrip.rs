//! Acceptance check of T010: "Serialization round-trip tests for every type."
//!
//! Every type that serializes is written to JSON and read back, and the
//! result must equal the original and write the same text again. Versioned
//! documents are also checked for their `"schema"` member, a refused wrong or
//! missing schema and the size limit. The D-Bus wire conversions (`a{sv}`
//! options, tuples) are round-tripped through the same `OwnedVariant` values
//! zbus delivers.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::collections::HashMap;
use std::fmt::Debug;
use std::time::Duration;

use atenia_proto::capability::{
    Access, AccessSet, ActionName, Arguments, Currency, Expiry, Grant, GrantPath, GrantRequest,
    GrantState, HostPattern, NeedsDecisionReason, RemotePolicy, Scheme, Sha256Digest, ToolId,
    Verdict, VerdictKind,
};
use atenia_proto::catalog::Code;
use atenia_proto::dbus::capabilities::{ChargeAmounts, CheckResponse, IssueOptions};
use atenia_proto::dbus::decisions::{DecideOptions, DecisionSummary, summary_from_wire};
use atenia_proto::dbus::memory::{
    EntityKind, ExportOptions, FactMetadata, MemoryStatus, RememberMetadata, SearchOptions,
};
use atenia_proto::dbus::router::CompleteOptions;
use atenia_proto::dbus::tasks::{CreateOptions, UndoOptions};
use atenia_proto::dbus::{Dict, string_value};
use atenia_proto::decision::{DecisionKind, DecisionReason, DecisionState};
use atenia_proto::document::{Document, DocumentError, MAX_DOCUMENT_BYTES};
use atenia_proto::id::{CallId, CheckId, DecisionId, EntityId, FactId, GrantId, TaskId};
use atenia_proto::label::{Confidentiality, Integrity, Label};
use atenia_proto::reversibility::{Effect, Reversibility};
use atenia_proto::routing::{
    EscalationReason, HardwareTier, LocalStatus, PrivacyMode, ProviderId, RoutingDecision,
    RoutingOutcome,
};
use atenia_proto::task::{Plan, Task, TaskClass, TaskState, UndoState};
use atenia_proto::time::Timestamp;
use atenia_proto::tool::ToolOutcome;
use atenia_proto::trace::{
    CheckEvent, DecisionEvent, ModelCallEvent, NoteEvent, PlanEvent, RoutingEvent, StateEvent,
    ToolCallEvent, ToolResultEvent, TraceEvent, TraceKind, TracePayload, TraceSource,
};
use common::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// Writes `value`, reads it back, and checks both the value and the text.
fn round_trip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let text = serde_json::to_string(value).unwrap();
    let back: T = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
    assert_eq!(&back, value, "{text}");
    assert_eq!(serde_json::to_string(&back).unwrap(), text);
}

/// As [`round_trip`], through the document form, plus the schema checks.
fn document_round_trip<T>(value: &T)
where
    T: Document + PartialEq + Debug,
{
    round_trip(value);
    let text = value.to_json().unwrap();
    assert!(
        text.starts_with(&format!("{{\"schema\":\"{}\"", T::SCHEMA)),
        "the schema comes first: {text}"
    );
    assert_eq!(&T::from_json(&text).unwrap(), value);
    assert_eq!(
        T::from_json(&text).unwrap().to_json().unwrap(),
        text,
        "reading and writing again gives the same text"
    );
    let parsed: Value = serde_json::from_str(&text).unwrap();

    let mut wrong = parsed.clone();
    wrong["schema"] = json!("atenia.other/1");
    assert!(matches!(
        from_value::<T>(&wrong),
        Err(DocumentError::WrongSchema { .. })
    ));
    let mut next_major = parsed.clone();
    next_major["schema"] = json!(T::SCHEMA.replace("/1", "/2"));
    assert!(
        matches!(
            from_value::<T>(&next_major),
            Err(DocumentError::WrongSchema { .. })
        ),
        "a new major version is not read as the old one"
    );
    let mut not_a_string = parsed.clone();
    not_a_string["schema"] = json!(1);
    assert!(matches!(
        from_value::<T>(&not_a_string),
        Err(DocumentError::MissingSchema { .. })
    ));
    let mut missing = parsed.clone();
    missing.as_object_mut().unwrap().remove("schema");
    assert!(matches!(
        from_value::<T>(&missing),
        Err(DocumentError::MissingSchema { .. })
    ));
    let mut unknown = parsed;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".into(), json!(1));
    assert!(
        from_value::<T>(&unknown).is_err(),
        "documents refuse unknown fields"
    );
    assert!(matches!(
        T::from_json("[]"),
        Err(DocumentError::NotAnObject)
    ));
    assert!(matches!(
        T::from_json("not json"),
        Err(DocumentError::Json(_))
    ));

    // The same member twice, at the top level, is refused whichever member
    // it is, the schema included, even with the same value both times.
    let body = text.strip_prefix('{').unwrap();
    let schema_twice = format!("{{\"schema\":\"{}\",{body}", T::SCHEMA);
    assert!(
        matches!(T::from_json(&schema_twice), Err(DocumentError::Json(_))),
        "{schema_twice}"
    );
    let members: serde_json::Map<String, Value> = serde_json::from_str(&text).unwrap();
    for (key, member) in members.iter().filter(|(k, _)| *k != "schema") {
        let twice = format!("{{\"{key}\":{member},{body}");
        let err = T::from_json(&twice).unwrap_err();
        assert!(
            matches!(err, DocumentError::Json(_)) && err.to_string().contains(key.as_str()),
            "{key} twice: {err}"
        );
    }
}

/// Reads a document from a value the test built, through its text.
fn from_value<T: Document>(value: &Value) -> Result<T, DocumentError> {
    T::from_json(&serde_json::to_string(value).unwrap())
}

/// Every value of a wire enumeration, through serde and `FromStr`.
fn enum_round_trip<T>(all: &[T])
where
    T: Serialize
        + DeserializeOwned
        + PartialEq
        + Debug
        + Copy
        + std::fmt::Display
        + std::str::FromStr,
    T::Err: Debug,
{
    assert_ne!(all.len(), 0);
    for &v in all {
        round_trip(&v);
        let shown = v.to_string();
        assert_eq!(serde_json::to_string(&v).unwrap(), format!("\"{shown}\""));
        assert_eq!(shown.parse::<T>().unwrap(), v);
    }
    assert!("not-a-value".parse::<T>().is_err());
    assert!(serde_json::from_str::<T>("\"not-a-value\"").is_err());
}

#[test]
fn wire_enumerations() {
    enum_round_trip(TaskState::ALL);
    enum_round_trip(TaskClass::ALL);
    enum_round_trip(UndoState::ALL);
    enum_round_trip(Access::ALL);
    enum_round_trip(Scheme::ALL);
    enum_round_trip(RemotePolicy::ALL);
    enum_round_trip(GrantState::ALL);
    enum_round_trip(NeedsDecisionReason::ALL);
    enum_round_trip(VerdictKind::ALL);
    enum_round_trip(DecisionKind::ALL);
    enum_round_trip(DecisionState::ALL);
    enum_round_trip(DecisionReason::ALL);
    enum_round_trip(Integrity::ALL);
    enum_round_trip(Confidentiality::ALL);
    enum_round_trip(Effect::ALL);
    enum_round_trip(Reversibility::ALL);
    enum_round_trip(PrivacyMode::ALL);
    enum_round_trip(LocalStatus::ALL);
    enum_round_trip(HardwareTier::ALL);
    enum_round_trip(RoutingOutcome::ALL);
    enum_round_trip(EscalationReason::ALL);
    enum_round_trip(ToolOutcome::ALL);
    enum_round_trip(TraceKind::ALL);
    enum_round_trip(TraceSource::ALL);
    enum_round_trip(EntityKind::ALL);
    enum_round_trip(MemoryStatus::ALL);
    enum_round_trip(Code::ALL);
}

#[test]
fn privacy_modes_keep_their_hyphens() {
    assert_eq!(
        serde_json::to_string(&PrivacyMode::LocalOnly).unwrap(),
        "\"local-only\""
    );
}

#[test]
fn identifiers() {
    round_trip(&task_id());
    round_trip(&decision_id());
    round_trip(&grant_id());
    round_trip(&call_id());
    round_trip(&check_id());
    round_trip(&fact_id());
    round_trip(&entity_id());
    assert!(serde_json::from_str::<TaskId>("\"01JDQ3V6M8X9K2C4T7W0YZAB5E\"").is_err());
    assert!(serde_json::from_str::<DecisionId>("\"\"").is_err());
    assert!(serde_json::from_str::<GrantId>("\"x\"").is_err());
    assert!(serde_json::from_str::<CallId>("1").is_err());
    assert!(serde_json::from_str::<CheckId>("\"8zzzzzzzzzzzzzzzzzzzzzzzzz\"").is_err());
    assert!(serde_json::from_str::<FactId>("null").is_err());
    assert!(serde_json::from_str::<EntityId>("\"../a\"").is_err());
}

#[test]
fn validated_strings() {
    round_trip(&tool("fs"));
    round_trip(&action("write"));
    round_trip(&path("/home/person/a b/c"));
    round_trip(&HostPattern::parse("api.example.org").unwrap());
    round_trip(&HostPattern::parse("*.example.org").unwrap());
    round_trip(&Currency::parse("EUR").unwrap());
    round_trip(&digest('0'));
    round_trip(&ProviderId::parse("example-provider").unwrap());
    for bad in ["\"Fs\"", "\"\"", "\"a/b\""] {
        assert!(serde_json::from_str::<ToolId>(bad).is_err(), "{bad}");
    }
    assert!(serde_json::from_str::<ActionName>("\"a b\"").is_err());
    for bad in ["\"relative\"", "\"/a/../b\"", "\"/a//b\"", "\"/a/\""] {
        assert!(serde_json::from_str::<GrantPath>(bad).is_err(), "{bad}");
    }
    assert!(serde_json::from_str::<HostPattern>("\"Example.org\"").is_err());
    assert!(serde_json::from_str::<Currency>("\"eur\"").is_err());
    assert!(serde_json::from_str::<Sha256Digest>(&format!("\"{}\"", "A".repeat(64))).is_err());
    for bad in ["\"../keys\"", "\"a/b\"", "\"\"", "\".hidden\""] {
        assert!(serde_json::from_str::<ProviderId>(bad).is_err(), "{bad}");
    }
}

#[test]
fn time_and_labels() {
    round_trip(&ts(0));
    assert!(serde_json::from_str::<Timestamp>("0").is_err());
    for label in [
        Label::SYSTEM,
        Label::USER_PRIVATE,
        Label::USER_PUBLIC,
        Label::UNTRUSTED_PRIVATE,
        Label::new(Integrity::Untrusted, Confidentiality::Public),
    ] {
        round_trip(&label);
        let (i, c) = label.to_wire();
        assert_eq!(Label::from_wire(&i, &c).unwrap(), label);
    }
    let unlabelled: Label = serde_json::from_str("{}").unwrap();
    assert_eq!(
        unlabelled,
        Label::UNTRUSTED_PRIVATE,
        "missing labels fail closed"
    );
}

#[test]
fn grant_parts() {
    round_trip(&scope());
    round_trip(&budget());
    round_trip(&usage());
    round_trip(&eur(1));
    round_trip(&capability());
    round_trip(&undo());
    round_trip(&AccessSet::new(Access::ALL).unwrap());
    round_trip(&Expiry::TaskEnd);
    round_trip(&Expiry::At(ts(60)));
    for verdict in [
        Verdict::Allow { exact_match: false },
        Verdict::Allow { exact_match: true },
        Verdict::Deny {
            reason: Code::ProtectedPath,
        },
        Verdict::NeedsDecision {
            reasons: vec![
                NeedsDecisionReason::Irreversible,
                NeedsDecisionReason::PrivateEgress,
            ],
        },
    ] {
        round_trip(&verdict);
        let (v, r, rs, exact) = verdict.to_wire();
        assert_eq!(Verdict::from_wire(&v, &r, &rs, exact).unwrap(), verdict);
    }
}

#[test]
fn an_empty_scope_grants_nothing() {
    let scope: atenia_proto::Scope = serde_json::from_str("{}").unwrap();
    assert_eq!(scope, atenia_proto::Scope::default());
    assert!(!scope.allows(&capability()));
    assert_eq!(scope.model.remote, RemotePolicy::Deny);
    assert!(!scope.memory.read && !scope.memory.write);
}

#[test]
fn documents() {
    document_round_trip(&grant_request());
    document_round_trip(&grant());
    document_round_trip(&plan());
    document_round_trip(&routing_decision());
    let minimal = RoutingDecision {
        provider: None,
        model: None,
        escalation: None,
        usage: None,
        outcome: RoutingOutcome::Local,
        ..routing_decision()
    };
    document_round_trip(&minimal);
}

#[test]
fn documents_over_the_size_limit_are_refused() {
    let mut big = plan();
    big.summary = "x".repeat(MAX_DOCUMENT_BYTES);
    assert!(matches!(big.to_json(), Err(DocumentError::TooLarge(_))));
    let text = format!(
        "{{\"schema\":\"{}\",\"pad\":\"{}\"}}",
        Plan::SCHEMA,
        "x".repeat(MAX_DOCUMENT_BYTES)
    );
    assert!(matches!(
        Plan::from_json(&text),
        Err(DocumentError::TooLarge(_))
    ));
}

#[test]
fn tasks_tools_and_decisions() {
    round_trip(&task());
    let minimal = Task {
        parent: None,
        state: TaskState::Created,
        state_reason: None,
        finished_at: None,
        grant_id: None,
        budget: None,
        ..task()
    };
    round_trip(&minimal);
    round_trip(&tool_call());
    for result in tool_results() {
        round_trip(&result);
    }
    for option in [option("approve", false), option("deny", true)] {
        round_trip(&option);
    }
    for binding in bindings() {
        round_trip(&binding);
        let decision = decision(binding);
        decision.validate().unwrap();
        round_trip(&decision);
    }
}

/// Follow-up #44: the state of a decision and its chosen option agree.
#[test]
fn a_decision_state_agrees_with_its_chosen_option() {
    let with = |binding, state, chosen: Option<&str>| {
        let mut d = decision(binding);
        d.state = state;
        d.decided_at = state.is_final().then(|| ts(40));
        d.chosen = chosen.map(Into::into);
        d.validate()
    };
    let bindings = bindings();
    let (undo, others) = bindings.split_last().unwrap();
    assert!(matches!(
        undo,
        atenia_proto::decision::Binding::UndoConflict
    ));
    for b in others {
        assert!(with(b.clone(), DecisionState::Approved, Some("approve")).is_ok());
        assert!(with(b.clone(), DecisionState::Denied, Some("deny")).is_ok());
        assert!(with(b.clone(), DecisionState::Approved, Some("deny")).is_err());
        assert!(with(b.clone(), DecisionState::Denied, Some("approve")).is_err());
        assert!(with(b.clone(), DecisionState::Approved, None).is_err());
        assert!(with(b.clone(), DecisionState::Denied, None).is_err());
        for unanswered in [
            DecisionState::Pending,
            DecisionState::Expired,
            DecisionState::Withdrawn,
        ] {
            assert!(with(b.clone(), unanswered, None).is_ok());
            assert!(with(b.clone(), unanswered, Some("approve")).is_err());
        }
    }
    assert!(with(undo.clone(), DecisionState::Approved, Some("restore")).is_ok());
    assert!(with(undo.clone(), DecisionState::Denied, Some("skip")).is_err());
}

#[test]
fn grants_and_plans_refuse_unknown_fields_inside() {
    let mut value: Value = serde_json::from_str(&grant_request().to_json().unwrap()).unwrap();
    value["scope"]["unexpected"] = json!(true);
    assert!(from_value::<GrantRequest>(&value).is_err());
    let mut value: Value = serde_json::from_str(&grant().to_json().unwrap()).unwrap();
    value["budget"]["unexpected"] = json!(1);
    assert!(from_value::<Grant>(&value).is_err());
}

/// A plan the agent produced with a member repeated inside it: the second
/// `scope` of its grant would win if the text went through a
/// `serde_json::Value`. It is refused instead.
#[test]
fn documents_refuse_a_member_repeated_inside() {
    let text = plan().to_json().unwrap();
    let scope = serde_json::to_string(&scope()).unwrap();
    assert!(text.contains(&format!("\"grant\":{{\"scope\":{scope},")));
    let wider = r#"{"paths":[],"tools":[{"tool":"shell","actions":["run"]}]}"#;
    let repeated = text.replace(
        &format!("\"grant\":{{\"scope\":{scope},"),
        &format!("\"grant\":{{\"scope\":{scope},\"scope\":{wider},"),
    );
    let err = Plan::from_json(&repeated).unwrap_err();
    assert!(
        matches!(err, DocumentError::Json(_))
            && err.to_string().contains("duplicate field `scope`"),
        "{err}"
    );
    let steps_twice = grant_request()
        .to_json()
        .unwrap()
        .replace("\"steps\":40,", "\"steps\":40,\"steps\":4000,");
    assert!(steps_twice.contains("\"steps\":4000"), "{steps_twice}");
    let err = GrantRequest::from_json(&steps_twice).unwrap_err();
    assert!(err.to_string().contains("duplicate field `steps`"), "{err}");
}

/// What capd must parse strictly reaches it as the sender wrote it: the
/// arguments of a preapproved call are kept as text, so a repeated member, an
/// integer beyond 2^53 or beyond u64, or a number with many digits is not
/// merged or rounded before capd sees it (Capabilities1.md, `Issue`).
#[test]
fn preapproved_arguments_are_kept_as_written() {
    let written = r#"{"path":"/home/person/a","path":"/etc/shadow","n":9007199254740993,"big":123456789012345678901234567890,"x":1.000000000000000000001,"deep":[[[[{"a":{"b":null}}]]]]}"#;
    let mut request = grant_request();
    request.preapproved[0].arguments = Arguments::from_json(written).unwrap();
    let text = request.to_json().unwrap();
    assert!(text.contains(written), "{text}");
    let read = GrantRequest::from_json(&text).unwrap();
    assert_eq!(read.preapproved[0].arguments.as_str(), written);
    assert_eq!(read, request);
    // The same through a plan, which embeds the grant request.
    let mut plan = plan();
    plan.grant = request;
    let read = Plan::from_json(&plan.to_json().unwrap()).unwrap();
    assert_eq!(read.grant.preapproved[0].arguments.as_str(), written);
}

#[test]
fn arguments_are_one_json_object() {
    for bad in ["[]", "1", "\"x\"", "null", "", "{", "{} {}"] {
        assert!(Arguments::from_json(bad).is_err(), "{bad:?}");
    }
    let spaced = Arguments::from_json(" { \"a\" : 1 } ").unwrap();
    assert_eq!(
        spaced.as_str(),
        "{ \"a\" : 1 }",
        "only the outer whitespace goes"
    );
    assert!(serde_json::from_str::<Arguments>("[1]").is_err());
    let message = Arguments::from_json("[\"secret\"]")
        .unwrap_err()
        .to_string();
    assert!(!message.contains("secret"), "{message}");
}

fn payloads() -> Vec<TracePayload> {
    vec![
        TracePayload::Plan(PlanEvent { plan: plan() }),
        TracePayload::ModelCall(ModelCallEvent {
            call_id: call_id(),
            class: TaskClass::Summarise,
            label: Label::USER_PRIVATE,
            messages: 4,
        }),
        TracePayload::Routing(RoutingEvent {
            decision: routing_decision(),
        }),
        TracePayload::ToolCall(ToolCallEvent { call: tool_call() }),
        TracePayload::ToolResult(ToolResultEvent {
            check_id: Some(check_id()),
            result: tool_results().remove(0),
        }),
        TracePayload::Check(CheckEvent {
            check_id: check_id(),
            capability: capability(),
            verdict: Verdict::NeedsDecision {
                reasons: vec![NeedsDecisionReason::Irreversible],
            },
            args_digest: digest('d'),
        }),
        TracePayload::Decision(DecisionEvent {
            decision_id: decision_id(),
            kind: DecisionKind::Action,
            state: DecisionState::Approved,
            chosen: Some("approve".into()),
            caller_unit: Some("atenia-shell.service".into()),
            note: Some("fine".into()),
        }),
        TracePayload::State(StateEvent {
            from: TaskState::Running,
            to: TaskState::Failed,
            reason: Some(Code::Oom),
        }),
        TracePayload::Note(NoteEvent {
            text: "plain text".into(),
        }),
    ]
}

#[test]
fn trace_events() {
    let payloads = payloads();
    let mut kinds: Vec<TraceKind> = payloads.iter().map(TracePayload::kind).collect();
    kinds.dedup();
    assert_eq!(kinds, TraceKind::ALL, "one payload of every kind, in order");
    for (seq, payload) in (1..).zip(payloads) {
        let json = payload.to_json().unwrap();
        assert_eq!(
            TracePayload::from_json(payload.kind(), &json).unwrap(),
            payload
        );
        let other = if payload.kind() == TraceKind::Note {
            TraceKind::State
        } else {
            TraceKind::Note
        };
        assert!(
            TracePayload::from_json(other, &json).is_err(),
            "a payload is read only as its own kind"
        );
        let event = TraceEvent {
            seq,
            at: ts(seq),
            source: TraceSource::Taskd,
            payload,
        };
        let wire = event.to_wire().unwrap();
        assert_eq!(TraceEvent::from_wire(&wire).unwrap(), event);
        let mut zero = wire.clone();
        zero.0 = 0;
        assert!(TraceEvent::from_wire(&zero).is_err());
        let mut no_time = wire;
        no_time.2 = 0;
        assert!(TraceEvent::from_wire(&no_time).is_err());
    }
    // The schema of each payload type, as documented.
    assert_eq!(PlanEvent::SCHEMA, "atenia.trace/plan/1");
    assert_eq!(NoteEvent::SCHEMA, "atenia.trace/note/1");
}

/// Sends a dictionary through the D-Bus encoding, as a call would.
fn over_the_wire(dict: &Dict) -> Dict {
    let ctx = zbus::wire::serialized::Context::new(zbus::wire::LE, 0);
    let data = zbus::wire::to_bytes(ctx, dict).unwrap();
    data.deserialize::<Dict>().unwrap().0
}

#[test]
fn method_options_round_trip_over_the_wire() {
    let create = CreateOptions {
        class: Some(TaskClass::Extract),
        parent: Some(parent_id()),
        privacy_mode: Some(PrivacyMode::LocalOnly),
        plan_only: true,
        public_request: true,
    };
    assert_eq!(
        CreateOptions::from_dict(over_the_wire(&create.to_dict().unwrap())).unwrap(),
        create
    );
    let undo = UndoOptions { dry_run: true };
    assert_eq!(
        UndoOptions::from_dict(over_the_wire(&undo.to_dict().unwrap())).unwrap(),
        undo
    );
    let issue = IssueOptions { interactive: true };
    assert_eq!(
        IssueOptions::from_dict(over_the_wire(&issue.to_dict().unwrap())).unwrap(),
        issue
    );
    let complete = CompleteOptions {
        deadline: Some(Duration::from_millis(1_500)),
    };
    assert_eq!(
        CompleteOptions::from_dict(over_the_wire(&complete.to_dict().unwrap())).unwrap(),
        complete
    );
    let decide = DecideOptions {
        note: Some("ok".into()),
    };
    assert_eq!(
        DecideOptions::from_dict(over_the_wire(&decide.to_dict())).unwrap(),
        decide
    );
    let export = ExportOptions {
        include_embeddings: true,
    };
    assert_eq!(
        ExportOptions::from_dict(over_the_wire(&export.to_dict().unwrap())).unwrap(),
        export
    );
    let search = SearchOptions {
        limit: Some(5),
        kinds: vec!["preference".into()],
        entity_id: Some(entity_id()),
        min_score: Some(0.25),
        task_id: Some(task_id()),
    };
    assert_eq!(
        SearchOptions::from_dict(over_the_wire(&search.to_dict().unwrap())).unwrap(),
        search
    );
    let remember = RememberMetadata {
        kind: Some("preference".into()),
        entity_ids: vec![entity_id()],
        source: Some("chat".into()),
        labels: Some(Label::UNTRUSTED_PRIVATE),
        task_id: Some(task_id()),
    };
    assert_eq!(
        RememberMetadata::from_dict(over_the_wire(&remember.to_dict().unwrap())).unwrap(),
        remember
    );
    for task_id in [Some(task_id()), None] {
        let fact = FactMetadata {
            kind: "preference".into(),
            entity_ids: vec![entity_id()],
            source: "chat".into(),
            created_at: ts(5),
            labels: Label::USER_PRIVATE,
            task_id,
        };
        assert_eq!(
            FactMetadata::from_dict(over_the_wire(&fact.to_dict().unwrap())).unwrap(),
            fact
        );
    }
    // Every set of options defaults to empty.
    assert!(CreateOptions::default().to_dict().unwrap().is_empty());
    assert!(SearchOptions::default().to_dict().unwrap().is_empty());
}

#[test]
fn unknown_and_mistyped_options_are_invalid_arguments() {
    let invalid = |r: Result<(), atenia_proto::Error>| {
        assert_eq!(r.unwrap_err().code(), Some(Code::InvalidArgument));
    };
    let unknown: Dict = HashMap::from([("surprise".to_owned(), string_value("x"))]);
    invalid(CreateOptions::from_dict(unknown.clone()).map(drop));
    invalid(UndoOptions::from_dict(unknown.clone()).map(drop));
    invalid(IssueOptions::from_dict(unknown.clone()).map(drop));
    invalid(CompleteOptions::from_dict(unknown.clone()).map(drop));
    invalid(DecideOptions::from_dict(unknown.clone()).map(drop));
    invalid(ExportOptions::from_dict(unknown.clone()).map(drop));
    invalid(SearchOptions::from_dict(unknown.clone()).map(drop));
    invalid(RememberMetadata::from_dict(unknown.clone()).map(drop));
    invalid(FactMetadata::from_dict(unknown.clone()).map(drop));
    invalid(atenia_proto::dbus::memory::EntityMetadata::from_dict(unknown).map(drop));
    let mistyped: Dict = HashMap::from([("plan_only".to_owned(), string_value("yes"))]);
    invalid(CreateOptions::from_dict(mistyped).map(drop));
    let bad_value: Dict = HashMap::from([("privacy_mode".to_owned(), string_value("whatever"))]);
    invalid(CreateOptions::from_dict(bad_value).map(drop));
    let bad_label: Dict = HashMap::from([(
        "labels".to_owned(),
        atenia_proto::dbus::owned_value(("trusted".to_owned(), "public".to_owned())).unwrap(),
    )]);
    invalid(RememberMetadata::from_dict(bad_label).map(drop));
    let unknown_amount = HashMap::from([("bitcoins".to_owned(), 1_u64)]);
    invalid(ChargeAmounts::from_wire(&unknown_amount).map(drop));
}

#[test]
fn a_fact_without_labels_reads_as_untrusted_and_private() {
    let mut dict = FactMetadata {
        kind: "k".into(),
        entity_ids: vec![],
        source: "s".into(),
        created_at: ts(1),
        labels: Label::SYSTEM,
        task_id: None,
    }
    .to_dict()
    .unwrap();
    dict.remove("labels");
    let read = FactMetadata::from_dict(over_the_wire(&dict)).unwrap();
    assert_eq!(read.labels, Label::UNTRUSTED_PRIVATE);
}

#[test]
fn method_tuples_round_trip() {
    let amounts = ChargeAmounts {
        input_tokens: 10,
        output_tokens: 0,
        money_micros: 7,
    };
    let wire = amounts.to_wire();
    assert!(
        !wire.contains_key("output_tokens"),
        "zero amounts are left out"
    );
    assert_eq!(ChargeAmounts::from_wire(&wire).unwrap(), amounts);

    let allow = CheckResponse {
        verdict: Verdict::Allow { exact_match: true },
        check_id: check_id(),
        args_digest: digest('e'),
        canonical_arguments: r#"{"path":"/home/person/a"}"#.into(),
        paths: vec![(path("/home/person/a"), Access::Write)],
        journal_paths: vec![path("/home/person/a")],
    };
    assert_eq!(CheckResponse::from_wire(&allow.to_wire()).unwrap(), allow);
    let deny = CheckResponse {
        verdict: Verdict::Deny {
            reason: Code::OutOfScope,
        },
        paths: vec![],
        journal_paths: vec![],
        ..allow.clone()
    };
    assert_eq!(CheckResponse::from_wire(&deny.to_wire()).unwrap(), deny);
    let inconsistent = CheckResponse {
        journal_paths: vec![],
        ..deny.clone()
    };
    let mut wire = inconsistent.to_wire();
    wire.7 = vec![("/home/person/a".into(), "write".into())];
    assert!(
        CheckResponse::from_wire(&wire).is_err(),
        "a deny carries no paths"
    );
    let mut wire = deny.to_wire();
    wire.3 = true;
    assert!(
        CheckResponse::from_wire(&wire).is_err(),
        "only an allow consumes an exact match"
    );

    let summary = DecisionSummary {
        id: decision_id(),
        task_id: task_id(),
        kind: DecisionKind::Grant,
        state: DecisionState::Pending,
        irreversible: false,
    };
    assert_eq!(
        summary_from_wire(&summary.to_wire().unwrap()).unwrap(),
        summary
    );
}

#[test]
fn expiry_resolves_and_caps() {
    let issued = ts(0);
    let at = Expiry::At(ts(60)).resolve(issued, A_MINUTE * 60).unwrap();
    assert_eq!(at, ts(60));
    let capped = Expiry::TaskEnd.resolve(issued, A_MINUTE).unwrap();
    assert_eq!(capped, ts(60));
}
