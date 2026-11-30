//! A test double for taskd's side of `TaskRuntime1`, connected to the agent
//! over a real peer-to-peer D-Bus connection on a socket pair, as ADR-0004
//! connects them.
//!
//! * **Model calls** go through routerd's router with its mock local model
//!   (ADR-0007, the `mock` provider), as taskd forwards them to
//!   `Router1.Complete`; a test can instead script the raw stream, to send
//!   what a remote provider's answer may hold but the local self-check
//!   would stop (unknown tools, broken lines).
//! * **Tool calls** stand in for capd's `Check` and the toolhost's `Call`
//!   (T019 and T020 provide the real ones): each answer is scripted, and
//!   every call is recorded with the exact argument bytes.
//! * **The trace** records what taskd would: `model_call`, `routing`,
//!   `tool_call`, `tool_result` from taskd, and the agent's notes.
//!
//! Not every test file uses every helper.
#![allow(dead_code, reason = "each test file uses part of the helpers")]
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::unused_async_trait_impl,
    reason = "the double answers some methods at once; async fn keeps it shaped like the service"
)]

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atenia_agent::protocol::{
    FinishOutcome, PATH, PROTOCOL, TaskInfo, TaskRuntime1Server, TaskRuntime1Service, ToolReply,
};
use atenia_agent::tools::OfferedTool;
use atenia_common::config::ConfigLayers;
use atenia_proto::capability::{
    ActionName, Arguments, Budget, Currency, Money, RemotePolicy, ToolId, Usage, Verdict,
};
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::capabilities::ChargeAmounts;
use atenia_proto::decision::DecisionState;
use atenia_proto::id::{CallId, DecisionId, GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::model::{Message, ModelRequest, Role};
use atenia_proto::task::TaskClass;
use atenia_proto::tool::ToolCall;
use atenia_proto::trace::{
    ModelCallEvent, RoutingEvent, ToolCallEvent, ToolResultEvent, TracePayload, TraceSource,
};
use atenia_routerd::capd::Capd;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::http::{InboundResponse, OutboundRequest, Transport, TransportError};
use atenia_routerd::keys::MemoryKeyStore;
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::{MockProvider, MockReply};
use atenia_routerd::router::{Router, RouterParts};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::unix::pipe;
use zbus::Guid;
use zbus::connection::Builder;

pub fn task_id() -> TaskId {
    TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab5e").unwrap()
}

pub fn decision_id() -> DecisionId {
    DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab51").unwrap()
}

/// A generous budget in euros.
pub fn budget() -> Budget {
    Budget {
        steps: 10,
        input_tokens: 100_000,
        output_tokens: 10_000,
        money: Money {
            micros: 1_000_000,
            currency: Currency::parse("EUR").unwrap(),
        },
        wall_seconds: 60,
        memory_max_bytes: 1 << 30,
        cpu_quota_percent: 100,
        tasks_max: 64,
    }
}

/// One action of the test tool `atenia.test`.
pub fn tool(name: &str) -> OfferedTool {
    serde_json::from_value(json!({
        "tool": "atenia.test",
        "name": name,
        "description": "A test action.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}
    }))
    .unwrap()
}

/// The model's name for `atenia.test`'s `name`.
pub fn model_name(name: &str) -> String {
    format!("atenia_test__{name}")
}

/// A task with the `read` and `delete` actions of `atenia.test`.
pub fn task_info() -> TaskInfo {
    TaskInfo {
        task_id: task_id(),
        class: TaskClass::ToolUse,
        request: "Read the notes and summarise them.".to_owned(),
        plan: None,
        budget: Some(budget()),
        usage: Usage::default(),
        resume_seq: 0,
        tools: vec![tool("read"), tool("delete")],
    }
}

/// An MCP `CallToolResult` with one text item.
pub fn mcp_text(text: &str) -> Value {
    json!({"content": [{"type": "text", "text": text}]})
}

/// What the double answers to one model call.
#[derive(Debug, Clone)]
pub enum ModelStep {
    /// Through the router, whose mock local model answers this.
    Mock(MockReply),
    /// These lines, written to the stream as they are.
    Raw(String),
    /// `ModelCall` itself fails with this error.
    Fail(Code),
    /// `ModelCall` succeeds, but the stream's write end is held open and
    /// nothing is written: a stream that never ends.
    Hang,
}

/// A mock reply that calls `name` of `atenia.test` with `arguments`.
pub fn mock_call(id: &str, name: &str, arguments: &Value, output_tokens: u64) -> MockReply {
    serde_json::from_value(json!({"events": [
        {"type": "tool_call", "id": id, "name": model_name(name), "arguments": arguments},
        {"type": "usage", "input_tokens": 20, "output_tokens": output_tokens},
        {"type": "stop", "reason": "tool_use"},
    ]}))
    .unwrap()
}

/// A mock reply with the final text.
pub fn mock_text(text: &str) -> MockReply {
    MockReply::text(text, 20, 5)
}

/// A raw stream line by line, each a JSON value, ending in `\n`.
pub fn raw(lines: &[Value]) -> String {
    let mut out = String::new();
    for l in lines {
        out.push_str(&l.to_string());
        out.push('\n');
    }
    out
}

/// One trace event the double recorded.
#[derive(Debug, Clone)]
pub struct Recorded {
    pub source: TraceSource,
    pub payload: TracePayload,
}

/// One tool call that reached the double, with the exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenCall {
    /// The model's ID of the call.
    pub call_id: String,
    pub tool: String,
    pub action: String,
    pub arguments: String,
}

#[derive(Debug, Default)]
struct State {
    model: VecDeque<ModelStep>,
    tools: VecDeque<Result<ToolReply, Code>>,
    decisions: VecDeque<DecisionState>,
    requests: Vec<ModelRequest>,
    received: Vec<ModelRequest>,
    calls: Vec<SeenCall>,
    waited: Vec<(DecisionId, Duration)>,
    trace: Vec<Recorded>,
    finished: Option<(FinishOutcome, String)>,
    hellos: u32,
}

/// The double. Clones share everything.
#[derive(Debug, Clone)]
pub struct FakeTaskd {
    info: Arc<Mutex<TaskInfo>>,
    context: Arc<Vec<Message>>,
    protocol: u32,
    model_delay: Duration,
    fail_notes: bool,
    router: Router,
    mock: MockProvider,
    state: Arc<Mutex<State>>,
    /// The router's configuration layers (no provider is configured).
    _dir: Arc<tempfile::TempDir>,
}

/// No remote provider is configured, so the router never sends anything;
/// a request reaching this is a test failure.
#[derive(Debug)]
struct NoTransport;

impl Transport for NoTransport {
    fn send(
        &self,
        _request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        Box::pin(async { Err(TransportError::Connect("no network in tests".into())) })
    }
}

/// capd for the router: never asked, because the requests carry no grant
/// (taskd's fields are not the agent's to set), which routes them to the
/// local model.
#[derive(Debug)]
struct NoCapd;

impl Capd for NoCapd {
    fn grant_remote(&self, _grant: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>> {
        Box::pin(async { Ok(RemotePolicy::Deny) })
    }

    fn check_model(
        &self,
        _grant: &GrantId,
        _provider: &str,
        _model: &str,
        _remote: bool,
        _label: Label,
    ) -> BoxFuture<'static, Result<Verdict, Error>> {
        Box::pin(async { Ok(Verdict::Allow { exact_match: false }) })
    }

    fn charge(
        &self,
        _grant: &GrantId,
        _amounts: ChargeAmounts,
    ) -> BoxFuture<'static, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }
}

/// routerd's router with only its mock local model, as taskd would forward
/// model calls to `Router1.Complete`; `dir` holds its configuration layers
/// (no provider is configured).
pub fn mock_router() -> (Router, MockProvider, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mock = MockProvider::default();
    let router = Router::new(RouterParts {
        config: RouterConfig::default(),
        layers: ConfigLayers::with_dirs(dir.path().join("vendor"), dir.path().join("admin"), None),
        user_config_dir: None,
        mode_file: None,
        keys: Arc::new(MemoryKeyStore::default()),
        local: Arc::new(MockLocal::new(mock.clone())),
        capd: Arc::new(NoCapd),
        transport: Arc::new(NoTransport),
    })
    .unwrap();
    (router, mock, dir)
}

impl FakeTaskd {
    pub fn new(info: TaskInfo) -> Self {
        let (router, mock, dir) = mock_router();
        Self {
            info: Arc::new(Mutex::new(info)),
            context: Arc::new(Vec::new()),
            protocol: PROTOCOL,
            model_delay: Duration::ZERO,
            fail_notes: false,
            router,
            mock,
            state: Arc::default(),
            _dir: Arc::new(dir),
        }
    }

    /// Answers `Hello` only for this protocol revision.
    #[must_use]
    pub const fn with_protocol(mut self, protocol: u32) -> Self {
        self.protocol = protocol;
        self
    }

    /// Waits this long before answering each model call.
    #[must_use]
    pub const fn with_model_delay(mut self, delay: Duration) -> Self {
        self.model_delay = delay;
        self
    }

    /// Refuses every `Note`, as a taskd whose trace store fails would.
    #[must_use]
    pub const fn with_failing_notes(mut self) -> Self {
        self.fail_notes = true;
        self
    }

    /// The stored context `GetContext` writes.
    #[must_use]
    pub fn with_context(mut self, context: Vec<Message>) -> Self {
        self.context = Arc::new(context);
        self
    }

    pub fn model(&self, step: ModelStep) -> &Self {
        self.state.lock().unwrap().model.push_back(step);
        self
    }

    pub fn tool_reply(&self, reply: ToolReply) -> &Self {
        self.state.lock().unwrap().tools.push_back(Ok(reply));
        self
    }

    pub fn tool_error(&self, code: Code) -> &Self {
        self.state.lock().unwrap().tools.push_back(Err(code));
        self
    }

    pub fn decision(&self, state: DecisionState) -> &Self {
        self.state.lock().unwrap().decisions.push_back(state);
        self
    }

    pub fn requests(&self) -> Vec<ModelRequest> {
        self.state.lock().unwrap().requests.clone()
    }

    /// The requests as the service received them from the server, before
    /// the double relabels them.
    pub fn received(&self) -> Vec<ModelRequest> {
        self.state.lock().unwrap().received.clone()
    }

    /// The requests as the mock model received them, after the router.
    pub fn model_saw(&self) -> Vec<ModelRequest> {
        self.mock.calls().into_iter().map(|c| c.request).collect()
    }

    pub fn calls(&self) -> Vec<SeenCall> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn waited(&self) -> Vec<(DecisionId, Duration)> {
        self.state.lock().unwrap().waited.clone()
    }

    pub fn trace(&self) -> Vec<Recorded> {
        self.state.lock().unwrap().trace.clone()
    }

    pub fn finished(&self) -> Option<(FinishOutcome, String)> {
        self.state.lock().unwrap().finished.clone()
    }

    pub fn hellos(&self) -> u32 {
        self.state.lock().unwrap().hellos
    }

    /// The text of every agent note, in order.
    pub fn notes(&self) -> Vec<String> {
        self.trace()
            .into_iter()
            .filter_map(|r| match (r.source, r.payload) {
                (TraceSource::Agent, TracePayload::Note(n)) => Some(n.text),
                _ => None,
            })
            .collect()
    }

    fn record(&self, source: TraceSource, payload: TracePayload) {
        self.state
            .lock()
            .unwrap()
            .trace
            .push(Recorded { source, payload });
    }

    /// Serves the double on `stream` (taskd's end of the socket pair).
    pub async fn serve(&self, stream: UnixStream) -> zbus::Connection {
        stream.set_nonblocking(true).unwrap();
        Builder::unix_stream(stream)
            .server(Guid::generate())
            .p2p()
            .serve_at(PATH, TaskRuntime1Server::new(self.clone()))
            .build()
            .await
            .unwrap()
    }
}

/// taskd's labels for what the agent sent (ADR-0012): the first message is
/// AtenIA's own, the request is the person's, the rest is untrusted. The
/// agent's own labels are ignored.
fn relabel(mut request: ModelRequest) -> ModelRequest {
    for (i, m) in request.messages.iter_mut().enumerate() {
        m.label = match (i, m.role) {
            (0, Role::System) => Label::SYSTEM,
            (1, Role::User) => Label::USER_PRIVATE,
            _ => Label::UNTRUSTED_PRIVATE,
        };
    }
    request
}

impl TaskRuntime1Service for FakeTaskd {
    async fn hello(&self, protocol: u32) -> Result<TaskInfo, Error> {
        self.state.lock().unwrap().hellos += 1;
        if protocol != self.protocol {
            return Err(Error::InvalidArgument(format!(
                "protocol_mismatch: taskd speaks {}, the agent {protocol}",
                self.protocol
            )));
        }
        Ok(self.info.lock().unwrap().clone())
    }

    async fn get_context(&self, fd: OwnedFd) -> Result<(), Error> {
        let mut out = pipe::Sender::from_owned_fd(fd).unwrap();
        for m in self.context.iter() {
            let line = format!("{}\n", serde_json::to_string(m).unwrap());
            out.write_all(line.as_bytes()).await.unwrap();
        }
        Ok(())
    }

    async fn model_call(&self, request: ModelRequest, stream: OwnedFd) -> Result<CallId, Error> {
        self.state.lock().unwrap().received.push(request.clone());
        let request = relabel(request);
        let step = {
            let mut s = self.state.lock().unwrap();
            s.requests.push(request.clone());
            s.model.pop_front()
        };
        if !self.model_delay.is_zero() {
            tokio::time::sleep(self.model_delay).await;
        }
        let call_id = CallId::parse("01jdq3v6m8x9k2c4t7w0yzab53").unwrap();
        self.record(
            TraceSource::Taskd,
            TracePayload::ModelCall(ModelCallEvent {
                call_id: call_id.clone(),
                class: request.class,
                label: request.label(),
                messages: u32::try_from(request.messages.len()).unwrap(),
            }),
        );
        let out = pipe::Sender::from_owned_fd(stream).unwrap();
        match step {
            Some(ModelStep::Mock(reply)) => {
                self.mock.push(reply);
                let id = self
                    .router
                    .complete(task_id(), request, Box::new(out), None)
                    .await?;
                if let Ok(decision) = self.router.routing_decision(&id) {
                    self.record(
                        TraceSource::Taskd,
                        TracePayload::Routing(RoutingEvent { decision }),
                    );
                }
                Ok(id)
            }
            Some(ModelStep::Raw(lines)) => {
                let mut out = out;
                tokio::spawn(async move {
                    let _ = out.write_all(lines.as_bytes()).await;
                });
                Ok(call_id)
            }
            Some(ModelStep::Fail(code)) => Err(Error::from_code(code, "scripted failure").unwrap()),
            Some(ModelStep::Hang) => {
                tokio::spawn(async move {
                    let _held = out;
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                });
                Ok(call_id)
            }
            None => panic!("the agent made a model call the test did not script"),
        }
    }

    async fn tool_call(
        &self,
        call_id: String,
        tool: ToolId,
        action: ActionName,
        arguments: Arguments,
    ) -> Result<ToolReply, Error> {
        let label = Label::UNTRUSTED_PRIVATE;
        let reply = {
            let mut s = self.state.lock().unwrap();
            s.calls.push(SeenCall {
                call_id,
                tool: tool.to_string(),
                action: action.to_string(),
                arguments: arguments.as_str().to_owned(),
            });
            s.tools.pop_front()
        };
        self.record(
            TraceSource::Taskd,
            TracePayload::ToolCall(ToolCallEvent {
                call: ToolCall {
                    tool,
                    action,
                    arguments,
                    label,
                },
            }),
        );
        let reply = match reply {
            Some(Ok(r)) => r,
            Some(Err(code)) => return Err(Error::from_code(code, "scripted failure").unwrap()),
            None => ToolReply::Ok(mcp_text("ok")),
        };
        let result = match &reply {
            ToolReply::Ok(v) => atenia_proto::tool::ToolResult::Ok {
                result: v.clone(),
                label,
            },
            ToolReply::ToolError(v) => atenia_proto::tool::ToolResult::ToolError {
                result: v.clone(),
                reason: None,
                label,
            },
            ToolReply::Denied(reason) => atenia_proto::tool::ToolResult::Denied { reason: *reason },
            ToolReply::NeedsDecision(id) => atenia_proto::tool::ToolResult::NeedsDecision {
                decision_id: id.clone(),
            },
        };
        self.record(
            TraceSource::Taskd,
            TracePayload::ToolResult(ToolResultEvent {
                check_id: None,
                result,
            }),
        );
        Ok(reply)
    }

    async fn wait_decision(
        &self,
        decision: DecisionId,
        timeout: Duration,
    ) -> Result<DecisionState, Error> {
        let mut s = self.state.lock().unwrap();
        s.waited.push((decision, timeout));
        Ok(s.decisions.pop_front().unwrap_or(DecisionState::Pending))
    }

    async fn note(&self, payload: TracePayload) -> Result<(), Error> {
        if self.fail_notes {
            return Err(Error::Unavailable("the trace store is full".into()));
        }
        self.record(TraceSource::Agent, payload);
        Ok(())
    }

    async fn finish(&self, outcome: FinishOutcome, surface: String) -> Result<(), Error> {
        let mut s = self.state.lock().unwrap();
        if s.finished.is_some() {
            return Err(Error::IllegalTransition("Finish was already called".into()));
        }
        s.finished = Some((outcome, surface));
        Ok(())
    }
}

/// Runs the agent loop against `fake` over a real peer-to-peer connection.
pub async fn run_agent(fake: &FakeTaskd) -> atenia_agent::agent::Ending {
    run_agent_with(fake, atenia_agent::agent::Limits::default()).await
}

/// The same with the loop's own `limits`.
pub async fn run_agent_with(
    fake: &FakeTaskd,
    limits: atenia_agent::agent::Limits,
) -> atenia_agent::agent::Ending {
    let (taskd_end, agent_end) = UnixStream::pair().unwrap();
    let (server, session) = tokio::join!(
        fake.serve(taskd_end),
        atenia_agent::session::Session::connect(agent_end)
    );
    let session = session.unwrap();
    let ending = atenia_agent::agent::run(&session, limits).await;
    drop(server);
    ending
}

/// The text of the result surface `Finish` carried.
pub fn surface_text(surface: &str) -> String {
    let v: Value = serde_json::from_str(surface).unwrap();
    assert_eq!(v["schema"], "atenia.surface/1");
    v["blocks"][0]["text"].as_str().unwrap().to_owned()
}
