//! Sample values shared by the integration tests. Every optional field is
//! set and every collection has an element, so a round trip that drops a
//! field fails.

#![allow(
    dead_code,
    reason = "each test binary uses a different subset of the samples"
)]
#![allow(
    clippy::unwrap_used,
    reason = "test helpers report failure by panicking"
)]

use std::time::Duration;

use atenia_proto::capability::{
    Access, AccessSet, ActionName, Arguments, Budget, Capability, Currency, Expiry, Grant,
    GrantPath, GrantRequest, GrantState, HostPattern, HostScope, MemoryScope, ModelScope, Money,
    PathScope, Preapproved, PreapprovedRequest, ProtectedAdditions, PublicDir, RemotePolicy,
    Scheme, Scope, Sha256Digest, Snapshot, ToolId, ToolScope, UndoCoverage, Usage,
};
use atenia_proto::catalog::Code;
use atenia_proto::decision::{
    Binding, Decision, DecisionOption, DecisionReason, DecisionState, Highlight,
};
use atenia_proto::id::{CallId, CheckId, DecisionId, EntityId, FactId, GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::routing::{
    CallUsage, EscalationReason, LocalStatus, PrivacyMode, ProviderId, RoutingDecision,
    RoutingInputs, RoutingOutcome,
};
use atenia_proto::task::{Plan, PlanStep, Task, TaskClass, TaskState, UndoState};
use atenia_proto::time::Timestamp;
use atenia_proto::tool::{ToolCall, ToolResult};
use serde_json::json;

pub fn task_id() -> TaskId {
    TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab5e").unwrap()
}
pub fn parent_id() -> TaskId {
    TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab50").unwrap()
}
pub fn decision_id() -> DecisionId {
    DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab51").unwrap()
}
pub fn grant_id() -> GrantId {
    GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab52").unwrap()
}
pub fn call_id() -> CallId {
    CallId::parse("01jdq3v6m8x9k2c4t7w0yzab53").unwrap()
}
pub fn check_id() -> CheckId {
    CheckId::parse("01jdq3v6m8x9k2c4t7w0yzab54").unwrap()
}
pub fn fact_id() -> FactId {
    FactId::parse("01jdq3v6m8x9k2c4t7w0yzab55").unwrap()
}
pub fn entity_id() -> EntityId {
    EntityId::parse("01jdq3v6m8x9k2c4t7w0yzab56").unwrap()
}

pub fn ts(seconds: u64) -> Timestamp {
    Timestamp::from_micros(1_764_000_000_000_000 + seconds * 1_000_000).unwrap()
}

pub fn digest(c: char) -> Sha256Digest {
    Sha256Digest::parse(&c.to_string().repeat(64)).unwrap()
}

pub fn path(s: &str) -> GrantPath {
    GrantPath::parse(s).unwrap()
}

pub fn tool(s: &str) -> ToolId {
    ToolId::parse(s).unwrap()
}

pub fn action(s: &str) -> ActionName {
    ActionName::parse(s).unwrap()
}

pub fn eur(micros: u64) -> Money {
    Money {
        micros,
        currency: Currency::parse("EUR").unwrap(),
    }
}

pub fn budget() -> Budget {
    Budget {
        steps: 40,
        input_tokens: 200_000,
        output_tokens: 20_000,
        money: eur(500_000),
        wall_seconds: 900,
        memory_max_bytes: 2 << 30,
        cpu_quota_percent: 200,
        tasks_max: 64,
    }
}

pub fn usage() -> Usage {
    Usage {
        steps: 3,
        input_tokens: 1_200,
        output_tokens: 300,
        money_micros: 1_500,
        wall_seconds: 42,
    }
}

pub fn scope() -> Scope {
    Scope {
        paths: vec![PathScope {
            path: path("/home/person/Documents/project"),
            access: AccessSet::new(&[Access::Read, Access::Write, Access::Create]).unwrap(),
            recursive: true,
            dev: 64_769,
            ino: 1_311_234,
            mount_id: 31,
        }],
        public: vec![PublicDir {
            path: path("/home/person/Public"),
            dev: 64_769,
            ino: 1_300_001,
        }],
        hosts: vec![HostScope {
            host: HostPattern::parse("*.example.org").unwrap(),
            port: 8443,
            scheme: Scheme::Https,
            tools: Some(vec![tool("web")]),
        }],
        tools: vec![ToolScope {
            tool: tool("fs"),
            actions: vec![action("read"), action("write")],
        }],
        model: ModelScope {
            remote: RemotePolicy::Allow,
        },
        memory: MemoryScope {
            read: true,
            write: true,
        },
        privileged: vec!["org.atenia.capabilities.grant-privileged".into()],
    }
}

pub fn undo() -> UndoCoverage {
    UndoCoverage {
        snapshots: vec![Snapshot {
            config: "home".into(),
            path: path("/home"),
            excluded: vec![path("/home/person/.cache")],
        }],
        journal: vec![path("/home/person/Documents/project")],
    }
}

pub fn arguments() -> Arguments {
    Arguments::from_json(
        r#"{"path":"/home/person/Documents/project/notes.txt","mode":420,"tags":["a","b"],"nested":{"ok":true,"n":null}}"#,
    )
    .unwrap()
}

pub fn grant_request() -> GrantRequest {
    GrantRequest {
        scope: scope(),
        budget: budget(),
        expiry: Expiry::At(ts(3600)),
        preapproved: vec![PreapprovedRequest {
            tool: tool("fs"),
            action: action("write"),
            arguments: arguments(),
            uses: 2,
        }],
        undo: undo(),
        protected: Some(Box::new(ProtectedAdditions {
            xdg_config_home: Some(path("/home/person/conf")),
            xdg_data_home: Some(path("/home/person/data")),
            xdg_state_home: Some(path("/home/person/state")),
            xdg_cache_home: Some(path("/home/person/cache")),
            paths: vec![path("/home/person/dotfiles/bashrc")],
        })),
    }
}

pub fn grant() -> Grant {
    Grant {
        id: grant_id(),
        task_id: task_id(),
        owner_uid: 1000,
        issued_at: ts(10),
        expires_at: ts(3600),
        state: GrantState::Active,
        scope: scope(),
        budget: budget(),
        usage: usage(),
        preapproved: vec![Preapproved {
            tool: tool("fs"),
            action: action("write"),
            arguments: arguments(),
            uses: 1,
            args_digest: digest('a'),
        }],
        undo: undo(),
    }
}

pub fn plan() -> Plan {
    Plan {
        summary: "Tidy the project notes".into(),
        steps: vec![PlanStep {
            description: "Read the notes".into(),
            tools: vec![tool("fs")],
        }],
        grant: grant_request(),
    }
}

pub fn task() -> Task {
    Task {
        id: task_id(),
        parent: Some(parent_id()),
        title: "Tidy notes".into(),
        request: "Please tidy my project notes".into(),
        class: TaskClass::ToolUse,
        state: TaskState::Failed,
        state_reason: Some(Code::Oom),
        created_at: ts(1),
        updated_at: ts(20),
        finished_at: Some(ts(20)),
        grant_id: Some(grant_id()),
        budget: Some(budget()),
        usage: usage(),
        labels: Label::UNTRUSTED_PRIVATE,
        undo: UndoState::Available,
    }
}

pub fn tool_call() -> ToolCall {
    ToolCall {
        tool: tool("fs"),
        action: action("write"),
        arguments: arguments(),
        label: Label::UNTRUSTED_PRIVATE,
    }
}

pub fn tool_results() -> Vec<ToolResult> {
    vec![
        ToolResult::Ok {
            result: json!({"content": [{"type": "text", "text": "done"}]}),
            label: Label::UNTRUSTED_PRIVATE,
        },
        ToolResult::ToolError {
            result: json!({"isError": true, "content": []}),
            reason: None,
            label: Label::UNTRUSTED_PRIVATE,
        },
        ToolResult::ToolError {
            result: serde_json::Value::Null,
            reason: Some(Code::PathUnresolvable),
            label: Label::USER_PUBLIC,
        },
        ToolResult::Denied {
            reason: Code::OutOfScope,
        },
        ToolResult::NeedsDecision {
            decision_id: decision_id(),
        },
    ]
}

pub fn option(id: &str, recommended: bool) -> DecisionOption {
    DecisionOption {
        id: id.into(),
        label: format!("{id} label"),
        description: format!("{id} description"),
        recommended,
    }
}

pub fn bindings() -> Vec<Binding> {
    vec![
        Binding::Grant {
            grant_request_digest: digest('b'),
        },
        Binding::Action {
            grant_id: grant_id(),
            tool: tool("fs"),
            action: action("delete"),
            args_digest: digest('c'),
            check_id: check_id(),
        },
        Binding::Escalation {
            provider: ProviderId::parse("example-provider").unwrap(),
            model: "big-model".into(),
            call_id: call_id(),
        },
        Binding::UndoConflict,
    ]
}

pub fn decision(binding: Binding) -> Decision {
    let undo = matches!(binding, Binding::UndoConflict);
    let options = if undo {
        vec![
            option("keep_current", true),
            option("restore", false),
            option("skip", false),
        ]
    } else {
        vec![option("approve", false), option("deny", true)]
    };
    Decision {
        id: decision_id(),
        task_id: task_id(),
        state: DecisionState::Approved,
        created_at: ts(30),
        expires_at: ts(30 + 86_400),
        decided_at: Some(ts(40)),
        irreversible: true,
        title: "Delete notes.txt?".into(),
        explanation: "This action follows content from example.org".into(),
        reasons: vec![
            DecisionReason::Irreversible,
            DecisionReason::UntrustedOrigin,
        ],
        recommendation: if undo { "keep_current" } else { "deny" }.into(),
        options,
        binding,
        arguments: r#"{"path":"/home/person/notes.txt"}"#.into(),
        highlights: vec![Highlight {
            json_pointer: "/path".into(),
            origin: "example.org".into(),
        }],
        chosen: Some(if undo { "skip" } else { "approve" }.into()),
    }
}

pub fn routing_decision() -> RoutingDecision {
    RoutingDecision {
        call_id: call_id(),
        task_id: task_id(),
        mode: PrivacyMode::PreferLocal,
        rule: "prefer_local.self_check_failed.escalate".into(),
        inputs: RoutingInputs {
            class: TaskClass::Draft,
            confidentiality: atenia_proto::label::Confidentiality::Public,
            remote: RemotePolicy::Allow,
            local_status: LocalStatus::Ready,
        },
        outcome: RoutingOutcome::Remote,
        provider: Some(ProviderId::parse("example-provider").unwrap()),
        model: Some("big-model".into()),
        escalation: Some(EscalationReason::SelfCheckFailed),
        escalation_decision: None,
        usage: Some(CallUsage {
            input_tokens: 900,
            output_tokens: 120,
            estimated_cost: Some(eur(2_100)),
        }),
    }
}

pub fn capability() -> Capability {
    Capability {
        tool: tool("fs"),
        action: action("write"),
    }
}

pub const A_MINUTE: Duration = Duration::from_mins(1);
