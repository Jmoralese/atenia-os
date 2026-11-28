//! Fakes and builders shared by the integration tests. Not every test file
//! uses every helper.
#![allow(dead_code, reason = "each test file uses part of the helpers")]
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atenia_common::config::ConfigLayers;
use atenia_proto::capability::{RemotePolicy, Verdict};
use atenia_proto::catalog::Error;
use atenia_proto::dbus::capabilities::ChargeAmounts;
use atenia_proto::id::{DecisionId, GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::model::{ContentBlock, Limits, Message, ModelEvent, ModelRequest, Role};
use atenia_proto::routing::{PrivacyMode, ProviderId};
use atenia_proto::task::TaskClass;
use atenia_routerd::capd::Capd;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::http::{InboundResponse, Method, OutboundRequest, Transport, TransportError};
use atenia_routerd::keys::{KeyStore, MemoryKeyStore};
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::{MockProvider, MockReply};
use atenia_routerd::router::{Router, RouterParts};
use futures_util::future::BoxFuture;
use futures_util::stream::{self, StreamExt};
use tokio::io::AsyncReadExt;

/// The placeholder key of every test: no provider issues keys of this form.
pub const KEY: &str = "atenia-test-key-not-a-real-key";

/// The fixture `name` (`openai/text.sse`, ...).
pub fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// One request a [`FakeTransport`] received, with secret headers exposed.
#[derive(Debug, Clone)]
pub struct Sent {
    pub method: Method,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers: Vec<(String, String, bool)>,
    pub body: Vec<u8>,
}

impl Sent {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, v, _)| v.as_str())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

/// A scripted response: status and body.
type Reply = (u16, Vec<u8>);

/// A transport that records requests and answers from a queue of
/// `(status, body)`, the body cut into chunks of `chunk` bytes. Its `Debug`
/// shows nothing it recorded, so a test can check the `Debug` of a router
/// that holds it.
#[derive(Clone)]
pub struct FakeTransport {
    replies: Arc<Mutex<VecDeque<Reply>>>,
    sent: Arc<Mutex<Vec<Sent>>>,
    chunk: usize,
}

impl std::fmt::Debug for FakeTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeTransport").finish_non_exhaustive()
    }
}

impl FakeTransport {
    pub fn new(chunk: usize) -> Self {
        Self {
            replies: Arc::default(),
            sent: Arc::default(),
            chunk: chunk.max(1),
        }
    }

    pub fn reply(&self, status: u16, body: Vec<u8>) {
        self.replies.lock().unwrap().push_back((status, body));
    }

    pub fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }
}

impl Transport for FakeTransport {
    fn send(
        &self,
        request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        self.sent.lock().unwrap().push(Sent {
            method: request.method,
            host: request.endpoint.host.clone(),
            port: request.endpoint.port,
            path: request.endpoint.path.clone(),
            headers: request
                .headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), v.expose().to_owned(), v.is_secret()))
                .collect(),
            body: request.body.clone(),
        });
        let reply = self.replies.lock().unwrap().pop_front();
        let chunk = self.chunk;
        Box::pin(async move {
            let (status, body) =
                reply.ok_or_else(|| TransportError::Connect("no scripted reply".into()))?;
            let chunks: Vec<Result<Vec<u8>, TransportError>> =
                body.chunks(chunk).map(|c| Ok(c.to_vec())).collect();
            Ok(InboundResponse {
                status,
                body: stream::iter(chunks).boxed(),
            })
        })
    }
}

/// What a [`FakeCapd`] was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapdCall {
    Check {
        provider: String,
        model: String,
        remote: bool,
    },
    Charge(ChargeAmounts),
}

/// capd with a fixed `scope.model.remote` and verdict.
#[derive(Debug, Clone)]
pub struct FakeCapd {
    pub remote: RemotePolicy,
    pub verdict: Verdict,
    calls: Arc<Mutex<Vec<CapdCall>>>,
}

impl FakeCapd {
    pub fn new(remote: RemotePolicy) -> Self {
        Self {
            remote,
            verdict: Verdict::Allow { exact_match: false },
            calls: Arc::default(),
        }
    }

    pub fn calls(&self) -> Vec<CapdCall> {
        self.calls.lock().unwrap().clone()
    }

    pub fn charges(&self) -> Vec<ChargeAmounts> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                CapdCall::Charge(a) => Some(a),
                CapdCall::Check { .. } => None,
            })
            .collect()
    }
}

impl Capd for FakeCapd {
    fn grant_remote(&self, _grant: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>> {
        let remote = self.remote;
        Box::pin(async move { Ok(remote) })
    }

    fn check_model(
        &self,
        _grant: &GrantId,
        provider: &str,
        model: &str,
        remote: bool,
        _label: Label,
    ) -> BoxFuture<'static, Result<Verdict, Error>> {
        self.calls.lock().unwrap().push(CapdCall::Check {
            provider: provider.into(),
            model: model.into(),
            remote,
        });
        let verdict = self.verdict.clone();
        Box::pin(async move { Ok(verdict) })
    }

    fn charge(
        &self,
        _grant: &GrantId,
        amounts: ChargeAmounts,
    ) -> BoxFuture<'static, Result<(), Error>> {
        self.calls.lock().unwrap().push(CapdCall::Charge(amounts));
        Box::pin(async { Ok(()) })
    }
}

pub fn task_id() -> TaskId {
    TaskId::parse("01jdq3v6m8x9k2c4t7w0yzab5e").unwrap()
}

pub fn grant_id() -> GrantId {
    GrantId::parse("01jdq3v6m8x9k2c4t7w0yzab52").unwrap()
}

pub fn decision_id() -> DecisionId {
    DecisionId::parse("01jdq3v6m8x9k2c4t7w0yzab51").unwrap()
}

/// A one-message request with content of `label`, under a grant.
pub fn request(class: TaskClass, label: Label, text: &str) -> ModelRequest {
    ModelRequest {
        class,
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text { text: text.into() }],
            label,
        }],
        tools: Vec::new(),
        response_schema: None,
        limits: Limits {
            max_output_tokens: 256,
        },
        grant_id: Some(grant_id()),
        privacy_mode: None,
        escalation_decision: None,
    }
}

pub const ANTHROPIC_PROVIDER: &str = r#"schema = "atenia.provider/1"
adapter = "anthropic"
base_url = "https://api.anthropic.example"
models = ["fixture-model"]

[prices]
date = "2026-11-28"
currency = "USD"
models = [{ model = "fixture-model", input_micros_per_mtok = 3000000, output_micros_per_mtok = 15000000 }]
"#;

pub const OPENAI_PROVIDER: &str = r#"schema = "atenia.provider/1"
adapter = "openai-compatible"
base_url = "https://api.openai.example/"
models = ["fixture-model"]

[prices]
date = "2026-11-28"
currency = "USD"
models = [{ model = "fixture-model", input_micros_per_mtok = 2000000, output_micros_per_mtok = 8000000 }]
"#;

/// A router over fakes, with its temporary layers.
pub struct TestRouter {
    pub router: Router,
    pub local: MockLocal,
    pub transport: FakeTransport,
    pub capd: FakeCapd,
    pub keys: MemoryKeyStore,
    pub dir: tempfile::TempDir,
}

impl TestRouter {
    pub fn vendor_dir(&self) -> PathBuf {
        self.dir.path().join("vendor")
    }

    pub fn user_dir(&self) -> PathBuf {
        self.dir.path().join("user")
    }
}

/// A router in `mode` with the Anthropic provider (and its key, if
/// `with_key`) in the vendor layer, a ready mock local model and `remote`
/// as the grant's `scope.model.remote`.
pub async fn test_router(mode: PrivacyMode, remote: RemotePolicy, with_key: bool) -> TestRouter {
    let dir = tempfile::tempdir().unwrap();
    let providers = dir.path().join("vendor/providers");
    std::fs::create_dir_all(&providers).unwrap();
    std::fs::write(providers.join("anthropic-test.toml"), ANTHROPIC_PROVIDER).unwrap();
    let keys = MemoryKeyStore::default();
    if with_key {
        keys.store(
            &ProviderId::parse("anthropic-test").unwrap(),
            KEY.to_owned().into(),
        )
        .await
        .unwrap();
    }
    let local = MockLocal::new(MockProvider::default());
    let transport = FakeTransport::new(7);
    let capd = FakeCapd::new(remote);
    let config = RouterConfig {
        privacy_mode: mode,
        ..RouterConfig::default()
    };
    let router = Router::new(RouterParts {
        config,
        layers: ConfigLayers::with_dirs(
            dir.path().join("vendor"),
            dir.path().join("admin"),
            Some(dir.path().join("user")),
        ),
        user_config_dir: Some(dir.path().join("user")),
        mode_file: None,
        keys: Arc::new(keys.clone()),
        local: Arc::new(local.clone()),
        capd: Arc::new(capd.clone()),
        transport: Arc::new(transport.clone()),
    })
    .unwrap();
    TestRouter {
        router,
        local,
        transport,
        capd,
        keys,
        dir,
    }
}

/// A local reply that passes the self-check.
pub fn good_local() -> MockReply {
    MockReply::text("local answer", 10, 3)
}

/// A local reply that fails it (an empty answer).
pub fn bad_local() -> MockReply {
    MockReply::text("", 10, 0)
}

/// Runs one call to the end: its ID's result and every event written.
pub async fn run(router: &Router, request: ModelRequest) -> Result<Vec<ModelEvent>, Error> {
    let (writer, mut reader) = tokio::io::duplex(1 << 20);
    router
        .complete(task_id(), request, Box::new(writer), None)
        .await?;
    let mut text = String::new();
    reader.read_to_string(&mut text).await.unwrap();
    Ok(text
        .lines()
        .map(|l| ModelEvent::from_line(l).unwrap())
        .collect())
}
