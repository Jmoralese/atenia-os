//! The zbus servers and proxies of the five services against the
//! introspection XML in `data/dbus/`.
//!
//! Each server runs over a peer-to-peer connection on a socket pair, with a
//! mock service behind it. The test then
//!
//! * introspects every object and compares each interface, member by member,
//!   with its XML file (names, argument names, types and directions, property
//!   access and annotations): the Rust code and the XML cannot drift apart;
//! * calls every method and reads every property through the proxies, and
//!   checks what the service received and what the client got back;
//! * checks that malformed arguments and unknown option keys come back as
//!   `org.atenia.Error.InvalidArgument`, and service errors as their own
//!   `org.atenia.Error.*` names.
//!
//! The XML files are checked against the D-Bus introspection DTD by
//! `tests/dbus/run.sh`.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::too_many_lines,
    reason = "each test walks one interface member by member"
)]
#![allow(
    clippy::unused_async_trait_impl,
    reason = "the mock services answer at once; the traits are async for the real ones"
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use atenia_proto::capability::{
    Access, Arguments, CheckEscalationReason, Grant, GrantRequest, GrantState, Sha256Digest,
    Verdict,
};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::capabilities::{
    Capabilities1Proxy, Capabilities1Server, Capabilities1Service, ChargeAmounts, CheckRequest,
    CheckResponse, GrantSummary, IssueOptions,
};
use atenia_proto::dbus::decisions::{
    DecideOptions, Decision1Proxy, Decision1Server, Decision1Service, DecisionSummary,
    Decisions1Proxy, Decisions1Server, Decisions1Service, decision_path, summary_from_wire,
};
use atenia_proto::dbus::memory::{
    EntityKind, EntityMetadata, EntitySummary, ExportOptions, FactMetadata, Memory1Proxy,
    Memory1Server, Memory1Service, MemoryStatus, RememberMetadata, SearchOptions, SearchResult,
};
use atenia_proto::dbus::router::{
    CompleteOptions, ProviderInfo, Router1Proxy, Router1Server, Router1Service,
};
use atenia_proto::dbus::tasks::{
    CreateOptions, Task1Proxy, Task1Server, Task1Service, TaskSummary, TaskUnits, Tasks1Proxy,
    Tasks1Server, Tasks1Service, TracePage, UndoOptions, task_path,
};
use atenia_proto::dbus::{Caller, Dict, Page, owned_value, string_value};
use atenia_proto::decision::{Decision, DecisionKind, DecisionState};
use atenia_proto::document::Document;
use atenia_proto::id::{CallId, CheckId, DecisionId, EntityId, FactId, GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::routing::{HardwareTier, LocalStatus, PrivacyMode, ProviderId, RoutingDecision};
use atenia_proto::task::{Plan, Task, TaskState};
use atenia_proto::trace::{NoteEvent, TraceEvent, TracePayload, TraceSource, WireTraceEvent};
use common::*;
use futures_util::StreamExt;
use zbus::connection::Builder;
use zbus::object_server::SignalEmitter;
use zbus::proxy::CacheProperties;
use zbus::{Connection, Guid, OwnedObjectPath};
use zbus_xml::{ArgDirection, Node};

// ---------------------------------------------------------------------------
// Harness

/// What the mock services received, in order.
#[derive(Debug, Default)]
struct Log(Mutex<Vec<String>>);

impl Log {
    fn push(&self, entry: impl Into<String>) {
        self.0.lock().unwrap().push(entry.into());
    }

    fn contains(&self, entry: &str) -> bool {
        self.0.lock().unwrap().iter().any(|e| e == entry)
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// A server and a client connected peer to peer.
async fn connect(
    serve: impl FnOnce(Builder<'static>) -> Builder<'static>,
) -> (Connection, Connection) {
    let (a, b) = UnixStream::pair().unwrap();
    let server = serve(Builder::unix_stream(a).server(Guid::generate()).p2p());
    let client = Builder::unix_stream(b).p2p();
    tokio::try_join!(server.build(), client.build()).unwrap()
}

/// The code of a failed call.
fn code<T: std::fmt::Debug>(result: Result<T, Error>) -> Code {
    result.unwrap_err().code().unwrap()
}

/// Asserts that a call failed with `org.freedesktop.DBus.Error.Failed`: a
/// value the service cannot send is the service's failure, not the caller's
/// invalid argument (issue #43).
fn assert_server_failure<T: std::fmt::Debug>(result: Result<T, Error>) {
    match result.unwrap_err() {
        // zbus maps the standard error name back to its fdo variant.
        Error::ZBus(zbus::Error::FDO(e)) if matches!(*e, zbus::fdo::Error::Failed(_)) => {}
        other => panic!("expected org.freedesktop.DBus.Error.Failed, got {other:?}"),
    }
}

/// A dictionary with one unknown key.
fn unknown_option() -> Dict {
    HashMap::from([("surprise".to_owned(), string_value("x"))])
}

/// A socket pair to pass one end of as a file descriptor.
fn fd_pair() -> (UnixStream, OwnedFd) {
    let (mine, theirs) = UnixStream::pair().unwrap();
    (mine, OwnedFd::from(theirs))
}

fn write_line(fd: OwnedFd, line: &str) {
    let mut stream = UnixStream::from(fd);
    stream.write_all(line.as_bytes()).unwrap();
}

fn read_exact(stream: &mut UnixStream, len: usize) -> String {
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

// ---------------------------------------------------------------------------
// Introspection against data/dbus/

type Annotations = Vec<(String, String)>;
type Args = Vec<(Option<String>, String, &'static str)>;

/// An interface reduced to what both sides must agree on. Members are keyed
/// by name, so their order does not matter; argument order does.
#[derive(Debug, PartialEq, Eq)]
struct Shape {
    methods: BTreeMap<String, (Args, Annotations)>,
    signals: BTreeMap<String, (Args, Annotations)>,
    properties: BTreeMap<String, (String, String, Annotations)>,
    annotations: Annotations,
}

fn annotations<'a>(list: impl IntoIterator<Item = &'a zbus_xml::Annotation<'a>>) -> Annotations {
    let mut v: Annotations = list
        .into_iter()
        .map(|a| (a.name().to_owned(), a.value().to_owned()))
        .collect();
    v.sort();
    v
}

/// The arguments; a signal argument without a direction is `out`, as the
/// D-Bus specification defines.
fn args(list: &[zbus_xml::Arg<'_>], signal: bool) -> Args {
    list.iter()
        .map(|a| {
            let direction = match a.direction() {
                Some(ArgDirection::Out) => "out",
                None if signal => "out",
                Some(ArgDirection::In) | None => "in",
            };
            (a.name().map(str::to_owned), a.ty().to_string(), direction)
        })
        .collect()
}

fn shape(node: &Node<'_>, name: &str) -> Shape {
    let iface = node
        .interfaces()
        .iter()
        .find(|i| i.name().as_str() == name)
        .unwrap_or_else(|| panic!("{name} is not on the object"));
    Shape {
        methods: iface
            .methods()
            .map(|m| {
                (
                    m.name().to_string(),
                    (args(m.args(), false), annotations(m.annotations())),
                )
            })
            .collect(),
        signals: iface
            .signals()
            .map(|s| {
                (
                    s.name().to_string(),
                    (args(s.args(), true), annotations(s.annotations())),
                )
            })
            .collect(),
        properties: iface
            .properties()
            .map(|p| {
                (
                    p.name().to_string(),
                    (
                        p.ty().to_string(),
                        format!("{:?}", p.access()),
                        annotations(p.annotations()),
                    ),
                )
            })
            .collect(),
        annotations: annotations(iface.annotations()),
    }
}

/// Introspects `path` and compares interface `name` with its XML file.
async fn assert_matches_xml(client: &Connection, path: &str, name: &str) {
    let file = format!("{}/../../data/dbus/{name}.xml", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&file).unwrap();
    let expected = Node::try_from(text.as_str()).unwrap();
    assert_eq!(expected.interfaces().len(), 1, "{file} holds one interface");
    assert!(expected.nodes().is_empty(), "{file} holds no child nodes");

    let introspectable = zbus::fdo::IntrospectableProxy::builder(client)
        .destination("org.atenia.Test")
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let served = introspectable.introspect().await.unwrap();
    let actual = Node::try_from(served.as_str()).unwrap();

    let (expected, actual) = (shape(&expected, name), shape(&actual, name));
    assert!(!expected.methods.is_empty() || !expected.properties.is_empty());
    assert_eq!(
        actual, expected,
        "{name}: served interface differs from {file}"
    );
}

// ---------------------------------------------------------------------------
// Tasks1 and Task1

struct TasksMock(Arc<Log>);

impl Tasks1Service for TasksMock {
    async fn create(
        &self,
        _: Caller,
        request: String,
        options: CreateOptions,
    ) -> Result<TaskId, Error> {
        self.0.push(format!("create {request} {options:?}"));
        if request == "unavailable" {
            return Err(Error::Unavailable("taskd is stopping".into()));
        }
        Ok(task_id())
    }

    async fn list(
        &self,
        _: Caller,
        states: Vec<TaskState>,
        cursor: String,
        limit: u32,
    ) -> Result<Page<TaskSummary>, Error> {
        self.0.push(format!("list {states:?} {cursor:?} {limit}"));
        Ok(Page {
            items: vec![TaskSummary {
                id: task_id(),
                state: TaskState::Running,
                title: "Tidy notes".into(),
                created_at: ts(1),
                updated_at: ts(2),
            }],
            next_cursor: Some("cursor-2".into()),
        })
    }

    async fn get(&self, _: Caller, id: TaskId) -> Result<(), Error> {
        if id == task_id() {
            Ok(())
        } else {
            Err(Error::NotFound(id.into()))
        }
    }

    fn version(&self) -> u32 {
        1
    }

    async fn running_count(&self) -> Result<u32, Error> {
        Ok(2)
    }

    async fn waiting_count(&self) -> Result<u32, Error> {
        Ok(1)
    }
}

/// A task object; with `true`, its `Plan` property is a plan over the
/// document limit, which no service should hold (issue #43).
struct TaskMock(Arc<Log>, bool);

impl Task1Service for TaskMock {
    async fn task(&self) -> Result<Task, Error> {
        Ok(task())
    }

    async fn plan(&self) -> Result<Option<Plan>, Error> {
        if self.1 {
            return Ok(Some(Plan {
                summary: "x".repeat(atenia_proto::document::MAX_DOCUMENT_BYTES + 1),
                ..plan()
            }));
        }
        Ok(Some(plan()))
    }

    async fn pending_decisions(&self) -> Result<Vec<DecisionId>, Error> {
        Ok(vec![decision_id()])
    }

    async fn units(&self) -> Result<TaskUnits, Error> {
        Ok(TaskUnits {
            slice: Some("atenia-task-01jdq3v6m8x9k2c4t7w0yzab5e.slice".into()),
            agent: Some("atenia-agent@01jdq3v6m8x9k2c4t7w0yzab5e.service".into()),
            tools: None,
        })
    }

    async fn cancel(&self, _: Caller) -> Result<(), Error> {
        self.0.push("cancel");
        Ok(())
    }

    async fn resume(&self, _: Caller) -> Result<(), Error> {
        self.0.push("resume");
        Err(Error::IllegalTransition(
            "the task is not interrupted".into(),
        ))
    }

    async fn undo(&self, _: Caller, options: UndoOptions) -> Result<(), Error> {
        self.0.push(format!("undo {options:?}"));
        Ok(())
    }

    async fn get_trace(&self, _: Caller, after_seq: u64, limit: u32) -> Result<TracePage, Error> {
        self.0.push(format!("get_trace {after_seq} {limit}"));
        let mut event = trace_event();
        if after_seq == OVERSIZED_AFTER {
            // A payload over the document limit, which no service should
            // hold (issue #43).
            event.payload = TracePayload::Note(NoteEvent {
                text: "x".repeat(atenia_proto::document::MAX_DOCUMENT_BYTES + 1),
            });
        }
        Ok(TracePage {
            events: vec![event],
            next_seq: None,
        })
    }

    async fn export_trace(&self, _: Caller, fd: OwnedFd) -> Result<(), Error> {
        write_line(fd, "{\"seq\":1}\n");
        Ok(())
    }

    async fn get_result(&self, _: Caller) -> Result<String, Error> {
        Ok(r#"{"schema":"atenia.surface/1"}"#.into())
    }

    async fn delete(&self, _: Caller) -> Result<(), Error> {
        self.0.push("delete");
        Ok(())
    }
}

/// The `after_seq` for which [`TaskMock`] returns an oversized event.
const OVERSIZED_AFTER: u64 = 99;

fn trace_event() -> TraceEvent {
    TraceEvent {
        seq: 1,
        at: ts(3),
        source: TraceSource::Agent,
        payload: TracePayload::Note(NoteEvent {
            text: "started".into(),
        }),
    }
}

#[tokio::test]
async fn tasks1_and_task1() {
    let log = Arc::new(Log::default());
    let task_object = task_path(&task_id()).unwrap();
    let oversized_plan_object = task_path(&parent_id()).unwrap();
    let (server, client) = connect(|b| {
        b.serve_at(
            atenia_proto::dbus::tasks::ROOT_PATH,
            Tasks1Server::new(TasksMock(log.clone())),
        )
        .serve_at(
            task_object.clone(),
            Task1Server::new(TaskMock(log.clone(), false)),
        )
        .serve_at(
            oversized_plan_object.clone(),
            Task1Server::new(TaskMock(log.clone(), true)),
        )
    })
    .await;
    assert_matches_xml(
        &client,
        atenia_proto::dbus::tasks::ROOT_PATH,
        "org.atenia.Tasks1",
    )
    .await;
    assert_matches_xml(&client, task_object.as_str(), "org.atenia.Task1").await;

    let tasks = Tasks1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();

    let options = CreateOptions {
        plan_only: true,
        privacy_mode: Some(PrivacyMode::LocalOnly),
        ..CreateOptions::default()
    };
    let (path, id) = tasks
        .create("Tidy my notes", &options.to_dict().unwrap())
        .await
        .unwrap();
    assert_eq!(
        (path, id.as_str()),
        (task_object.clone(), task_id().as_str())
    );
    assert_eq!(log.take(), [format!("create Tidy my notes {options:?}")]);
    assert_eq!(
        code(tasks.create("unavailable", &Dict::new()).await),
        Code::Unavailable
    );
    assert_eq!(
        code(tasks.create("x", &unknown_option()).await),
        Code::InvalidArgument
    );
    log.take();

    let (items, next) = tasks.list(&["running", "done"], "", 0).await.unwrap();
    assert_eq!(next, "cursor-2");
    assert_eq!(
        items,
        [(
            task_id().to_string(),
            task_object.clone(),
            "running".to_owned(),
            "Tidy notes".to_owned(),
            ts(1).as_micros(),
            ts(2).as_micros(),
        )]
    );
    assert_eq!(log.take(), ["list [Running, Done] \"\" 0"]);
    assert_eq!(
        code(tasks.list(&["sleeping"], "", 0).await),
        Code::InvalidArgument
    );

    assert_eq!(tasks.get(task_id().as_str()).await.unwrap(), task_object);
    assert_eq!(code(tasks.get(parent_id().as_str()).await), Code::NotFound);
    assert_eq!(code(tasks.get("../../etc").await), Code::InvalidArgument);

    assert_eq!(tasks.version().await.unwrap(), 1);
    assert_eq!(tasks.running_count().await.unwrap(), 2);
    assert_eq!(tasks.waiting_count().await.unwrap(), 1);

    // TaskStateChanged reaches a subscribed client.
    let mut changes = tasks.receive_task_state_changed().await.unwrap();
    let emitter = SignalEmitter::new(&server, atenia_proto::dbus::tasks::ROOT_PATH).unwrap();
    Tasks1Server::<TasksMock>::task_state_changed(
        &emitter,
        task_id().as_str(),
        "planning",
        "awaiting_approval",
    )
    .await
    .unwrap();
    let signal = changes.next().await.unwrap();
    let args = signal.args().unwrap();
    assert_eq!(
        (args.task_id, args.old_state, args.new_state),
        (task_id().as_str(), "planning", "awaiting_approval")
    );

    // One task object.
    let task = Task1Proxy::builder(&client)
        .path(task_object.clone())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let sample = common::task();
    assert_eq!(task.id().await.unwrap(), sample.id.as_str());
    assert_eq!(task.title().await.unwrap(), sample.title);
    assert_eq!(task.request().await.unwrap(), sample.request);
    assert_eq!(task.class().await.unwrap(), "tool_use");
    assert_eq!(task.state().await.unwrap(), "failed");
    assert_eq!(task.state_reason().await.unwrap(), "oom");
    assert_eq!(task.created_at().await.unwrap(), ts(1).as_micros());
    assert_eq!(task.updated_at().await.unwrap(), ts(20).as_micros());
    assert_eq!(task.finished_at().await.unwrap(), ts(20).as_micros());
    assert_eq!(
        Plan::from_json(&task.plan().await.unwrap()).unwrap(),
        plan()
    );
    let oversized = Task1Proxy::builder(&client)
        .path(oversized_plan_object.clone())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    // A property the service cannot send is its failure, too (issue #43).
    match oversized.plan().await.unwrap_err() {
        zbus::Error::FDO(e) if matches!(*e, zbus::fdo::Error::Failed(_)) => {}
        other => panic!("expected org.freedesktop.DBus.Error.Failed, got {other:?}"),
    }
    assert_eq!(task.grant_id().await.unwrap(), grant_id().as_str());
    let budget = task.budget().await.unwrap();
    assert_eq!(
        u32::try_from(budget["steps"].try_clone().unwrap()).unwrap(),
        40
    );
    assert_eq!(
        u64::try_from(budget["wall_us"].try_clone().unwrap()).unwrap(),
        900_000_000
    );
    assert_eq!(
        String::try_from(budget["currency"].try_clone().unwrap()).unwrap(),
        "EUR"
    );
    assert_eq!(budget.len(), 9);
    let usage = task.usage().await.unwrap();
    assert_eq!(
        u64::try_from(usage["input_tokens"].try_clone().unwrap()).unwrap(),
        1_200
    );
    assert_eq!(usage.len(), 6);
    assert_eq!(
        task.labels().await.unwrap(),
        ("untrusted".to_owned(), "private".to_owned())
    );
    assert_eq!(
        task.pending_decisions().await.unwrap(),
        [decision_path(&decision_id()).unwrap()]
    );
    assert_eq!(task.undo_state().await.unwrap(), "available");
    let units = task.units().await.unwrap();
    assert_eq!(units.len(), 2, "absent units are left out");
    assert!(units["slice"].starts_with("atenia-task-"));

    task.cancel().await.unwrap();
    assert_eq!(code(task.resume().await), Code::IllegalTransition);
    task.undo(&UndoOptions { dry_run: true }.to_dict().unwrap())
        .await
        .unwrap();
    assert_eq!(
        code(task.undo(&unknown_option()).await),
        Code::InvalidArgument
    );
    let (events, next_seq): (Vec<WireTraceEvent>, u64) = task.get_trace(0, 50).await.unwrap();
    assert_eq!(next_seq, 0, "0 is the end of the trace");
    assert_eq!(TraceEvent::from_wire(&events[0]).unwrap(), trace_event());
    assert_server_failure(task.get_trace(OVERSIZED_AFTER, 50).await);
    let (mut mine, theirs) = fd_pair();
    task.export_trace(zbus::Fd::from(theirs)).await.unwrap();
    assert_eq!(read_exact(&mut mine, 10), "{\"seq\":1}\n");
    assert!(
        task.get_result()
            .await
            .unwrap()
            .contains("atenia.surface/1")
    );
    task.delete().await.unwrap();
    assert_eq!(
        log.take(),
        [
            "cancel",
            "resume",
            "undo UndoOptions { dry_run: true }",
            "get_trace 0 50",
            "get_trace 99 50",
            "delete"
        ]
    );
    drop(server);
}

// ---------------------------------------------------------------------------
// Decisions1 and Decision1

struct DecisionsMock(Arc<Log>);

impl Decisions1Service for DecisionsMock {
    async fn list(
        &self,
        _: Caller,
        states: Vec<DecisionState>,
        cursor: String,
        limit: u32,
    ) -> Result<Page<DecisionSummary>, Error> {
        self.0.push(format!("list {states:?} {cursor:?} {limit}"));
        Ok(Page {
            items: vec![summary()],
            next_cursor: None,
        })
    }

    fn version(&self) -> u32 {
        1
    }

    async fn pending_count(&self) -> Result<u32, Error> {
        Ok(1)
    }
}

fn summary() -> DecisionSummary {
    DecisionSummary {
        id: decision_id(),
        task_id: task_id(),
        kind: DecisionKind::Action,
        state: DecisionState::Pending,
        irreversible: true,
    }
}

struct DecisionMock(Arc<Log>, Decision);

impl Decision1Service for DecisionMock {
    async fn decision(&self) -> Result<Decision, Error> {
        Ok(self.1.clone())
    }

    async fn decide(
        &self,
        _: Caller,
        option_id: String,
        binding_digest: Sha256Digest,
        options: DecideOptions,
    ) -> Result<(), Error> {
        self.0.push(format!("decide {option_id} {options:?}"));
        let arguments_digest = digest('f');
        if &binding_digest == self.1.binding.digest(&arguments_digest) {
            Ok(())
        } else {
            Err(Error::BindingMismatch("the digest does not match".into()))
        }
    }
}

#[tokio::test]
async fn decisions1_and_decision1() {
    let log = Arc::new(Log::default());
    let action = decision(bindings().remove(1));
    let object = decision_path(&decision_id()).unwrap();
    let (server, client) = connect(|b| {
        b.serve_at(
            atenia_proto::dbus::decisions::ROOT_PATH,
            Decisions1Server::new(DecisionsMock(log.clone())),
        )
        .serve_at(
            object.clone(),
            Decision1Server::new(DecisionMock(log.clone(), action.clone())),
        )
    })
    .await;
    assert_matches_xml(
        &client,
        atenia_proto::dbus::decisions::ROOT_PATH,
        "org.atenia.Decisions1",
    )
    .await;
    assert_matches_xml(&client, object.as_str(), "org.atenia.Decision1").await;

    let decisions = Decisions1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let (items, next) = decisions.list(&["pending"], "c", 10).await.unwrap();
    assert_eq!(next, "");
    assert_eq!(items[0].0, object);
    assert_eq!(summary_from_wire(&items[0]).unwrap(), summary());
    assert_eq!(
        code(decisions.list(&["maybe"], "", 0).await),
        Code::InvalidArgument
    );
    assert_eq!(decisions.version().await.unwrap(), 1);
    assert_eq!(decisions.pending_count().await.unwrap(), 1);

    let one = Decision1Proxy::builder(&client)
        .path(object.clone())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(one.id().await.unwrap(), decision_id().as_str());
    assert_eq!(one.task_id().await.unwrap(), task_id().as_str());
    assert_eq!(one.kind().await.unwrap(), "action");
    assert_eq!(one.state().await.unwrap(), "approved");
    assert_eq!(one.created_at().await.unwrap(), ts(30).as_micros());
    assert_eq!(one.expires_at().await.unwrap(), ts(30 + 86_400).as_micros());
    assert_eq!(one.decided_at().await.unwrap(), ts(40).as_micros());
    assert!(one.irreversible().await.unwrap());
    assert_eq!(one.title().await.unwrap(), action.title);
    assert_eq!(one.explanation().await.unwrap(), action.explanation);
    assert_eq!(
        one.reasons().await.unwrap(),
        ["irreversible", "untrusted_origin"]
    );
    let options = one.options().await.unwrap();
    assert_eq!(options.len(), 2);
    assert_eq!(
        options[1],
        (
            "deny".into(),
            "deny label".into(),
            "deny description".into(),
            true
        )
    );
    assert_eq!(one.recommendation().await.unwrap(), "deny");
    let binding = one.binding().await.unwrap();
    assert_eq!(binding.len(), 5);
    assert_eq!(
        String::try_from(binding["args_digest"].try_clone().unwrap()).unwrap(),
        digest('c').as_str()
    );
    assert_eq!(one.arguments().await.unwrap(), action.arguments);
    assert_eq!(
        one.highlights().await.unwrap(),
        [("/path".to_owned(), "example.org".to_owned())]
    );

    let note = DecideOptions {
        note: Some("checked".into()),
    }
    .to_dict();
    one.decide("approve", digest('c').as_str(), &note)
        .await
        .unwrap();
    assert_eq!(
        code(one.decide("approve", digest('a').as_str(), &note).await),
        Code::BindingMismatch
    );
    assert_eq!(
        code(one.decide("approve", "not-a-digest", &note).await),
        Code::BindingMismatch,
        "a malformed digest is a mismatch, not a malformed call"
    );
    assert_eq!(
        code(
            one.decide("approve", digest('c').as_str(), &unknown_option())
                .await
        ),
        Code::InvalidArgument
    );
    assert_eq!(
        log.take(),
        [
            "list [Pending] \"c\" 10".to_owned(),
            format!(
                "decide approve {:?}",
                DecideOptions {
                    note: Some("checked".into())
                }
            ),
            format!(
                "decide approve {:?}",
                DecideOptions {
                    note: Some("checked".into())
                }
            ),
        ]
    );
    drop(server);
}

// ---------------------------------------------------------------------------
// Capabilities1

struct CapsMock(Arc<Log>);

/// The grant for which [`CapsMock`] returns a grant over the document limit.
fn oversized_grant_id() -> GrantId {
    GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab5z").unwrap()
}

fn allow_response() -> CheckResponse {
    CheckResponse {
        verdict: Verdict::Allow { exact_match: false },
        check_id: check_id(),
        args_digest: digest('a'),
        canonical_arguments: r#"{"path":"/home/person/Documents/project/a"}"#.into(),
        paths: vec![(path("/home/person/Documents/project/a"), Access::Write)],
        journal_paths: vec![path("/home/person/Documents/project/a")],
    }
}

impl Capabilities1Service for CapsMock {
    async fn issue(
        &self,
        _: Caller,
        task: TaskId,
        request: GrantRequest,
        options: IssueOptions,
    ) -> Result<GrantId, Error> {
        let mut expected = grant_request();
        expected.preapproved.clone_from(&request.preapproved);
        assert_eq!(request, expected);
        self.0.push(format!("issue {task} {options:?}"));
        for call in &request.preapproved {
            self.0.push(format!(
                "preapproved {}.{} {}",
                call.tool,
                call.action,
                call.arguments.as_str()
            ));
        }
        Ok(grant_id())
    }

    async fn check(&self, _: Caller, request: CheckRequest) -> Result<CheckResponse, Error> {
        self.0.push(format!(
            "check {} {}.{} {} {:?}",
            request.grant_id,
            request.capability.tool,
            request.capability.action,
            request.arguments_json,
            request.labels
        ));
        // A second call with the bytes the person approved consumes the
        // recorded approval (ADR-0005 rule 6): an exact match.
        if request.arguments_json == r#"{"path":"approved"}"# {
            return Ok(CheckResponse {
                verdict: Verdict::Allow { exact_match: true },
                ..allow_response()
            });
        }
        Ok(allow_response())
    }

    async fn charge(&self, _: Caller, grant: GrantId, amounts: ChargeAmounts) -> Result<(), Error> {
        self.0.push(format!("charge {grant} {amounts:?}"));
        Err(Error::BudgetExhausted("tokens".into()))
    }

    async fn record_approval(
        &self,
        _: Caller,
        grant: GrantId,
        check: CheckId,
        decision: DecisionId,
    ) -> Result<(), Error> {
        self.0
            .push(format!("record_approval {grant} {check} {decision}"));
        Ok(())
    }

    async fn escalate(
        &self,
        _: Caller,
        grant: GrantId,
        check: CheckId,
        reason: CheckEscalationReason,
    ) -> Result<(), Error> {
        let entry = format!("escalate {grant} {check} {reason}");
        // Once per check_id (Capabilities1.md, `Escalate`).
        if self.0.contains(&entry) {
            return Err(Error::InvalidArgument("already escalated".into()));
        }
        self.0.push(entry);
        Ok(())
    }

    async fn revoke(&self, _: Caller, grant: GrantId, reason: String) -> Result<(), Error> {
        self.0.push(format!("revoke {grant} {reason}"));
        Ok(())
    }

    async fn get(&self, _: Caller, grant: GrantId) -> Result<Grant, Error> {
        if grant == grant_id() {
            Ok(common::grant())
        } else if grant == oversized_grant_id() {
            // A grant whose document is over the limit, which no service
            // should hold (issue #43): each preapproved call is more than
            // 100 bytes of JSON.
            let mut grant = common::grant();
            let call = grant.preapproved[0].clone();
            grant.preapproved = vec![call; atenia_proto::document::MAX_DOCUMENT_BYTES / 100];
            Ok(grant)
        } else {
            Err(Error::AccessDenied("not the owner".into()))
        }
    }

    async fn list(
        &self,
        _: Caller,
        cursor: String,
        limit: u32,
    ) -> Result<Page<GrantSummary>, Error> {
        self.0.push(format!("list {cursor:?} {limit}"));
        Ok(Page {
            items: vec![GrantSummary {
                grant_id: grant_id(),
                task_id: task_id(),
                state: GrantState::Active,
                issued_at: ts(10),
                expires_at: ts(3600),
            }],
            next_cursor: None,
        })
    }

    fn version(&self) -> u32 {
        1
    }

    fn max_grant_duration(&self) -> u64 {
        86_400_000_000
    }
}

#[tokio::test]
async fn capabilities1() {
    let log = Arc::new(Log::default());
    let (server, client) = connect(|b| {
        b.serve_at(
            atenia_proto::dbus::capabilities::PATH,
            Capabilities1Server::new(CapsMock(log.clone())),
        )
    })
    .await;
    assert_matches_xml(
        &client,
        atenia_proto::dbus::capabilities::PATH,
        "org.atenia.Capabilities1",
    )
    .await;

    let caps = Capabilities1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let request = grant_request().to_json().unwrap();
    let interactive = IssueOptions { interactive: true }.to_dict().unwrap();
    assert_eq!(
        caps.issue(task_id().as_str(), &request, &interactive)
            .await
            .unwrap(),
        grant_id().as_str()
    );
    // Preapproved arguments reach capd as the bytes inside the request, with
    // a repeated member and integers that a JSON value would round, so capd's
    // strict parser can refuse them (Capabilities1.md, `Issue`).
    let written = r#"{"path":"/home/person/a","path":"/etc/shadow","n":9007199254740993,"big":123456789012345678901234567890}"#;
    let mut odd = grant_request();
    odd.preapproved[0].arguments = Arguments::from_json(written).unwrap();
    assert_eq!(
        caps.issue(task_id().as_str(), &odd.to_json().unwrap(), &Dict::new())
            .await
            .unwrap(),
        grant_id().as_str()
    );
    // A member repeated in the grant request itself is refused before capd,
    // even when both copies are valid budgets.
    let mut wider = budget();
    wider.steps = 100_000;
    let budget_twice = request.replacen(
        "\"budget\":",
        &format!(
            "\"budget\":{},\"budget\":",
            serde_json::to_string(&wider).unwrap()
        ),
        1,
    );
    assert_ne!(budget_twice, request);
    assert_eq!(
        code(
            caps.issue(task_id().as_str(), &budget_twice, &Dict::new())
                .await
        ),
        Code::InvalidArgument
    );
    assert_eq!(
        code(caps.issue(task_id().as_str(), "{}", &Dict::new()).await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(
            caps.issue(task_id().as_str(), &request, &unknown_option())
                .await
        ),
        Code::InvalidArgument
    );

    let labels = Label::UNTRUSTED_PRIVATE.to_wire();
    let wire = caps
        .check(
            grant_id().as_str(),
            "fs",
            "write",
            r#"{"path":"a"}"#,
            &labels,
        )
        .await
        .unwrap();
    assert_eq!(CheckResponse::from_wire(&wire).unwrap(), allow_response());
    assert!(!wire.3, "a scope allow consumed no exact match");
    let approved = caps
        .check(
            grant_id().as_str(),
            "fs",
            "write",
            r#"{"path":"approved"}"#,
            &labels,
        )
        .await
        .unwrap();
    assert!(approved.3, "exact_match is the fourth out argument");
    assert_eq!(
        CheckResponse::from_wire(&approved).unwrap().verdict,
        Verdict::Allow { exact_match: true }
    );
    assert_eq!(
        code(
            caps.check(grant_id().as_str(), "FS", "write", "{}", &labels)
                .await
        ),
        Code::InvalidArgument
    );
    assert_eq!(
        code(
            caps.check(
                grant_id().as_str(),
                "fs",
                "write",
                "{}",
                &("trusted".into(), "private".into())
            )
            .await
        ),
        Code::InvalidArgument
    );

    let amounts = ChargeAmounts {
        input_tokens: 5,
        ..ChargeAmounts::default()
    };
    assert_eq!(
        code(caps.charge(grant_id().as_str(), &amounts.to_wire()).await),
        Code::BudgetExhausted
    );
    assert_eq!(
        code(
            caps.charge(
                grant_id().as_str(),
                &HashMap::from([("gold".to_owned(), 1)])
            )
            .await
        ),
        Code::InvalidArgument
    );
    caps.record_approval(
        grant_id().as_str(),
        check_id().as_str(),
        decision_id().as_str(),
    )
    .await
    .unwrap();
    caps.escalate(
        grant_id().as_str(),
        check_id().as_str(),
        "repository_in_subtree",
    )
    .await
    .unwrap();
    assert_eq!(
        code(
            caps.escalate(
                grant_id().as_str(),
                check_id().as_str(),
                "repository_in_subtree",
            )
            .await
        ),
        Code::InvalidArgument,
        "a second Escalate for the same check_id"
    );
    assert_eq!(
        code(
            caps.escalate(grant_id().as_str(), check_id().as_str(), "because")
                .await
        ),
        Code::InvalidArgument,
        "an unknown reason is refused before capd"
    );
    caps.revoke(grant_id().as_str(), "task_end").await.unwrap();
    assert_eq!(
        Grant::from_json(&caps.get(grant_id().as_str()).await.unwrap()).unwrap(),
        grant()
    );
    assert_eq!(code(caps.get(task_id().as_str()).await), Code::AccessDenied);
    assert_server_failure(caps.get(oversized_grant_id().as_str()).await);
    let (grants, next) = caps.list("", 0).await.unwrap();
    assert_eq!(next, "");
    assert_eq!(
        grants,
        [(
            grant_id().to_string(),
            task_id().to_string(),
            "active".to_owned(),
            ts(10).as_micros(),
            ts(3600).as_micros()
        )]
    );
    assert_eq!(caps.version().await.unwrap(), 1);
    assert_eq!(caps.max_grant_duration().await.unwrap(), 86_400_000_000);

    let mut changes = caps.receive_grant_state_changed().await.unwrap();
    let emitter = SignalEmitter::new(&server, atenia_proto::dbus::capabilities::PATH).unwrap();
    Capabilities1Server::<CapsMock>::grant_state_changed(
        &emitter,
        grant_id().as_str(),
        "revoked",
        "task_end",
    )
    .await
    .unwrap();
    let signal = changes.next().await.unwrap();
    assert_eq!(signal.args().unwrap().state, "revoked");

    assert_eq!(
        log.take(),
        [
            format!("issue {} IssueOptions {{ interactive: true }}", task_id()),
            format!("preapproved fs.write {}", arguments().as_str()),
            format!("issue {} IssueOptions {{ interactive: false }}", task_id()),
            format!("preapproved fs.write {written}"),
            format!(
                "check {} fs.write {{\"path\":\"a\"}} {:?}",
                grant_id(),
                Label::UNTRUSTED_PRIVATE
            ),
            format!(
                "check {} fs.write {{\"path\":\"approved\"}} {:?}",
                grant_id(),
                Label::UNTRUSTED_PRIVATE
            ),
            format!("charge {} {amounts:?}", grant_id()),
            format!(
                "record_approval {} {} {}",
                grant_id(),
                check_id(),
                decision_id()
            ),
            format!(
                "escalate {} {} repository_in_subtree",
                grant_id(),
                check_id()
            ),
            format!("revoke {} task_end", grant_id()),
            "list \"\" 0".to_owned(),
        ]
    );
}

// ---------------------------------------------------------------------------
// Router1

struct RouterMock(Arc<Log>);

/// The call for which [`RouterMock`] returns a routing decision over the
/// document limit.
fn oversized_call_id() -> CallId {
    CallId::parse("01jdq3v6m8x9k2c4t7w0yzab5z").unwrap()
}

impl Router1Service for RouterMock {
    async fn complete(
        &self,
        _: Caller,
        task: TaskId,
        request_json: String,
        stream: OwnedFd,
        options: CompleteOptions,
    ) -> Result<CallId, Error> {
        self.0
            .push(format!("complete {task} {request_json} {options:?}"));
        write_line(stream, "event\n");
        Ok(call_id())
    }

    async fn cancel(&self, _: Caller, call: CallId) -> Result<(), Error> {
        self.0.push(format!("cancel {call}"));
        Ok(())
    }

    async fn get_routing_decision(
        &self,
        _: Caller,
        call: CallId,
    ) -> Result<RoutingDecision, Error> {
        if call == oversized_call_id() {
            // A decision over the document limit, which no service should
            // hold (issue #43).
            return Ok(RoutingDecision {
                rule: "x".repeat(atenia_proto::document::MAX_DOCUMENT_BYTES + 1),
                ..routing_decision()
            });
        }
        Ok(routing_decision())
    }

    async fn list_providers(&self, _: Caller) -> Result<Vec<ProviderInfo>, Error> {
        Ok(vec![ProviderInfo {
            id: ProviderId::parse("example-provider").unwrap(),
            adapter: "openai-compatible".into(),
            base_url: "https://api.example.org/v1".into(),
            has_credential: true,
        }])
    }

    async fn add_provider(
        &self,
        _: Caller,
        id: ProviderId,
        config_toml: String,
        key_fd: OwnedFd,
    ) -> Result<(), Error> {
        let mut key = String::new();
        UnixStream::from(key_fd).read_to_string(&mut key).unwrap();
        // The key is logged by length only, as the service must.
        self.0.push(format!(
            "add_provider {id} {config_toml} key of {} bytes",
            key.len()
        ));
        Ok(())
    }

    async fn remove_provider(&self, _: Caller, id: ProviderId) -> Result<(), Error> {
        self.0.push(format!("remove_provider {id}"));
        Err(Error::NotFound(id.into()))
    }

    async fn test_provider(&self, _: Caller, id: ProviderId) -> Result<(bool, String), Error> {
        Ok((true, format!("{id} answered")))
    }

    async fn set_privacy_mode(&self, _: Caller, mode: PrivacyMode) -> Result<(), Error> {
        self.0.push(format!("set_privacy_mode {mode}"));
        Ok(())
    }

    fn version(&self) -> u32 {
        1
    }

    async fn privacy_mode(&self) -> Result<PrivacyMode, Error> {
        Ok(PrivacyMode::PreferLocal)
    }

    async fn local_status(&self) -> Result<LocalStatus, Error> {
        Ok(LocalStatus::Ready)
    }

    async fn local_model(&self) -> Result<Option<String>, Error> {
        Ok(None)
    }

    async fn hardware_tier(&self) -> Result<HardwareTier, Error> {
        Ok(HardwareTier::ALL[0])
    }
}

#[tokio::test]
async fn router1() {
    let log = Arc::new(Log::default());
    let (server, client) = connect(|b| {
        b.serve_at(
            atenia_proto::dbus::router::PATH,
            Router1Server::new(RouterMock(log.clone())),
        )
    })
    .await;
    assert_matches_xml(
        &client,
        atenia_proto::dbus::router::PATH,
        "org.atenia.Router1",
    )
    .await;

    let router = Router1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let options = CompleteOptions {
        deadline: Some(A_MINUTE),
    };
    let (mut mine, theirs) = fd_pair();
    let call = router
        .complete(
            task_id().as_str(),
            "{}",
            zbus::Fd::from(theirs),
            &options.to_dict().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(call, call_id().as_str());
    assert_eq!(read_exact(&mut mine, 6), "event\n");
    let (_mine, theirs) = fd_pair();
    assert_eq!(
        code(
            router
                .complete(
                    task_id().as_str(),
                    "{}",
                    zbus::Fd::from(theirs),
                    &unknown_option()
                )
                .await
        ),
        Code::InvalidArgument
    );
    router.cancel(call_id().as_str()).await.unwrap();
    assert_eq!(
        RoutingDecision::from_json(
            &router
                .get_routing_decision(call_id().as_str())
                .await
                .unwrap()
        )
        .unwrap(),
        routing_decision()
    );
    assert_server_failure(
        router
            .get_routing_decision(oversized_call_id().as_str())
            .await,
    );
    assert_eq!(
        router.list_providers().await.unwrap(),
        [(
            "example-provider".to_owned(),
            "openai-compatible".to_owned(),
            "https://api.example.org/v1".to_owned(),
            true
        )]
    );

    let (mut mine, theirs) = fd_pair();
    mine.write_all(b"not-a-real-key").unwrap();
    drop(mine);
    router
        .add_provider(
            "example-provider",
            "adapter = \"x\"",
            zbus::Fd::from(theirs),
        )
        .await
        .unwrap();
    let (_mine, theirs) = fd_pair();
    assert_eq!(
        code(
            router
                .add_provider("../../etc/passwd", "", zbus::Fd::from(theirs))
                .await
        ),
        Code::InvalidArgument,
        "a provider ID cannot name a path"
    );
    assert_eq!(
        code(router.remove_provider("example-provider").await),
        Code::NotFound
    );
    assert_eq!(
        router.test_provider("example-provider").await.unwrap(),
        (true, "example-provider answered".to_owned())
    );
    router.set_privacy_mode("local-only").await.unwrap();
    assert_eq!(
        code(router.set_privacy_mode("local_only").await),
        Code::InvalidArgument
    );

    assert_eq!(router.version().await.unwrap(), 1);
    assert_eq!(router.privacy_mode().await.unwrap(), "prefer-local");
    assert_eq!(
        router.local_status().await.unwrap(),
        LocalStatus::Ready.as_str()
    );
    assert_eq!(router.local_model().await.unwrap(), "");
    assert_eq!(
        router.hardware_tier().await.unwrap(),
        HardwareTier::ALL[0].as_str()
    );

    assert_eq!(
        log.take(),
        [
            format!("complete {} {{}} {options:?}", task_id()),
            format!("cancel {}", call_id()),
            "add_provider example-provider adapter = \"x\" key of 14 bytes".to_owned(),
            "remove_provider example-provider".to_owned(),
            "set_privacy_mode local-only".to_owned(),
        ]
    );
    drop(server);
}

// ---------------------------------------------------------------------------
// Memory1

struct MemoryMock(Arc<Log>);

fn fact() -> FactMetadata {
    FactMetadata {
        kind: "preference".into(),
        entity_ids: vec![entity_id()],
        source: "chat".into(),
        created_at: ts(5),
        labels: Label::USER_PRIVATE,
        task_id: Some(task_id()),
    }
}

impl Memory1Service for MemoryMock {
    async fn search(
        &self,
        _: Caller,
        query: String,
        options: SearchOptions,
    ) -> Result<Vec<SearchResult>, Error> {
        self.0.push(format!("search {query} {options:?}"));
        Ok(vec![SearchResult {
            fact_id: fact_id(),
            score: 0.75,
            text: "Prefers short answers".into(),
            metadata: fact(),
        }])
    }

    async fn remember(
        &self,
        _: Caller,
        text: String,
        metadata: RememberMetadata,
    ) -> Result<FactId, Error> {
        self.0.push(format!("remember {text} {metadata:?}"));
        Ok(fact_id())
    }

    async fn get_fact(&self, _: Caller, id: FactId) -> Result<(String, FactMetadata), Error> {
        if id == fact_id() {
            Ok(("Prefers short answers".into(), fact()))
        } else {
            Err(Error::NotFound(id.into()))
        }
    }

    async fn list_entities(
        &self,
        _: Caller,
        kind: EntityKind,
        cursor: String,
        limit: u32,
    ) -> Result<Page<EntitySummary>, Error> {
        self.0
            .push(format!("list_entities {kind} {cursor:?} {limit}"));
        Ok(Page {
            items: vec![EntitySummary {
                id: entity_id(),
                kind,
                name: "AtenIA".into(),
            }],
            next_cursor: Some("more".into()),
        })
    }

    async fn create_entity(
        &self,
        _: Caller,
        kind: EntityKind,
        name: String,
        _: EntityMetadata,
    ) -> Result<EntityId, Error> {
        self.0.push(format!("create_entity {kind} {name}"));
        Ok(entity_id())
    }

    async fn forget(&self, _: Caller, ids: Vec<FactId>) -> Result<(), Error> {
        self.0.push(format!("forget {}", ids.len()));
        // The mock stands for a memd whose checkpoint stays blocked when it
        // forgets more than one fact at once (ADR-0015 section 8).
        if ids.len() > 1 {
            return Err(Error::ScrubPending("deleted, not yet scrubbed".into()));
        }
        Ok(())
    }

    async fn forget_entity(&self, _: Caller, id: EntityId, with_facts: bool) -> Result<(), Error> {
        self.0.push(format!("forget_entity {id} {with_facts}"));
        Ok(())
    }

    async fn export(&self, _: Caller, fd: OwnedFd, options: ExportOptions) -> Result<(), Error> {
        self.0.push(format!("export {options:?}"));
        write_line(fd, "{}\n");
        Ok(())
    }

    fn version(&self) -> u32 {
        1
    }

    async fn fact_count(&self) -> Result<u64, Error> {
        Ok(12)
    }

    async fn embedding_model(&self) -> Result<Option<String>, Error> {
        Ok(Some("small-embedder".into()))
    }

    async fn status(&self) -> Result<MemoryStatus, Error> {
        Ok(MemoryStatus::Degraded)
    }
}

#[tokio::test]
async fn memory1() {
    let log = Arc::new(Log::default());
    let (server, client) = connect(|b| {
        b.serve_at(
            atenia_proto::dbus::memory::PATH,
            Memory1Server::new(MemoryMock(log.clone())),
        )
    })
    .await;
    assert_matches_xml(
        &client,
        atenia_proto::dbus::memory::PATH,
        "org.atenia.Memory1",
    )
    .await;

    let memory = Memory1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let search = SearchOptions {
        limit: Some(3),
        ..SearchOptions::default()
    };
    let results = memory
        .search("answers", &search.to_dict().unwrap())
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    let (id, score, text, metadata) = results.into_iter().next().unwrap();
    assert_eq!(
        (id.as_str(), score, text.as_str()),
        (fact_id().as_str(), 0.75, "Prefers short answers")
    );
    assert_eq!(FactMetadata::from_dict(metadata).unwrap(), fact());
    assert_eq!(
        code(memory.search("q", &unknown_option()).await),
        Code::InvalidArgument
    );

    let remember = RememberMetadata {
        labels: Some(Label::UNTRUSTED_PRIVATE),
        entity_ids: vec![entity_id()],
        ..RememberMetadata::default()
    };
    assert_eq!(
        memory
            .remember("Likes tea", &remember.to_dict().unwrap())
            .await
            .unwrap(),
        fact_id().as_str()
    );
    let bad_ids: Dict = HashMap::from([(
        "entity_ids".to_owned(),
        owned_value(vec!["nope".to_owned()]).unwrap(),
    )]);
    assert_eq!(
        code(memory.remember("x", &bad_ids).await),
        Code::InvalidArgument
    );

    let (text, metadata) = memory.get_fact(fact_id().as_str()).await.unwrap();
    assert_eq!(text, "Prefers short answers");
    assert_eq!(FactMetadata::from_dict(metadata).unwrap(), fact());
    assert_eq!(
        code(memory.get_fact(entity_id().as_str()).await),
        Code::NotFound
    );

    let (entities, next) = memory.list_entities("project", "", 5).await.unwrap();
    assert_eq!(next, "more");
    assert_eq!(
        entities,
        [(
            entity_id().to_string(),
            "project".to_owned(),
            "AtenIA".to_owned()
        )]
    );
    assert_eq!(
        code(memory.list_entities("planet", "", 5).await),
        Code::InvalidArgument
    );
    assert_eq!(
        memory
            .create_entity("person", "Ada", &Dict::new())
            .await
            .unwrap(),
        entity_id().as_str()
    );
    assert_eq!(
        code(
            memory
                .create_entity("person", "Ada", &unknown_option())
                .await
        ),
        Code::InvalidArgument,
        "revision 1 defines no entity metadata"
    );
    memory.forget(&[fact_id().as_str()]).await.unwrap();
    assert_eq!(code(memory.forget(&["x"]).await), Code::InvalidArgument);
    // "Deleted, not yet scrubbed" reaches the client as its own error, so it
    // is not read as "nothing was forgotten" (Memory1.md, `Forget`).
    let pending = memory
        .forget(&[fact_id().as_str(), "01jdq3v6m8x9k2c4t7w0yzab57"])
        .await;
    assert!(
        matches!(pending, Err(Error::ScrubPending(_))),
        "{pending:?}"
    );
    memory
        .forget_entity(entity_id().as_str(), true)
        .await
        .unwrap();
    let (mut mine, theirs) = fd_pair();
    memory
        .export(
            zbus::Fd::from(theirs),
            &ExportOptions {
                include_embeddings: true,
            }
            .to_dict()
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_exact(&mut mine, 3), "{}\n");

    assert_eq!(memory.version().await.unwrap(), 1);
    assert_eq!(memory.fact_count().await.unwrap(), 12);
    assert_eq!(memory.embedding_model().await.unwrap(), "small-embedder");
    assert_eq!(memory.status().await.unwrap(), "degraded");

    assert_eq!(
        log.take(),
        [
            format!("search answers {search:?}"),
            format!("remember Likes tea {remember:?}"),
            "list_entities project \"\" 5".to_owned(),
            "create_entity person Ada".to_owned(),
            "forget 1".to_owned(),
            "forget 2".to_owned(),
            format!("forget_entity {} true", entity_id()),
            "export ExportOptions { include_embeddings: true }".to_owned(),
        ]
    );
    drop(server);
}

/// Paths are built from validated IDs only.
#[test]
fn object_paths() {
    let path: OwnedObjectPath = task_path(&task_id()).unwrap();
    assert_eq!(
        path.as_str(),
        "/org/atenia/Tasks1/task/01jdq3v6m8x9k2c4t7w0yzab5e"
    );
    assert_eq!(
        decision_path(&decision_id()).unwrap().as_str(),
        "/org/atenia/Decisions1/decision/01jdq3v6m8x9k2c4t7w0yzab51"
    );
}
