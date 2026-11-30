//! The files atenia-routerd-testkit ships, checked on the host: the mock
//! script and the two requests of `tests/vm/scenarios/routerd.toml` give,
//! through routerd's own router, the events that scenario expects; the
//! drop-in starts the test build with the script at the paths the package
//! installs; and the program refuses a wrong command line or a broken script
//! before it reaches the bus.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use atenia_common::config::ConfigLayers;
use atenia_proto::capability::{RemotePolicy, Verdict};
use atenia_proto::catalog::Error;
use atenia_proto::dbus::capabilities::ChargeAmounts;
use atenia_proto::document::Document;
use atenia_proto::id::{GrantId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::model::{ModelEvent, ModelRequest, StopReason};
use atenia_proto::routing::RoutingOutcome;
use atenia_routerd::capd::Capd;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::http::{InboundResponse, OutboundRequest, Transport, TransportError};
use atenia_routerd::keys::MemoryKeyStore;
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::MockProvider;
use atenia_routerd::router::{Router, RouterParts};
use futures_util::future::BoxFuture;
use tokio::io::AsyncReadExt;

/// The task ID the VM scenario passes.
const TASK: &str = "01jdq3v6m8x9k2c4t7w0yzab50";

fn scenario_file(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios")
        .join(name)
}

fn read(name: &str) -> String {
    let path = scenario_file(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// capd that must never be asked: the scenario's requests carry no grant.
#[derive(Debug, Default)]
struct NoCapd(AtomicUsize);

impl NoCapd {
    fn refuse<T: Send + 'static>(&self) -> BoxFuture<'static, Result<T, Error>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(Error::PolicyDenied("no capd in this test".into())) })
    }
}

impl Capd for NoCapd {
    fn grant_remote(&self, _grant: &GrantId) -> BoxFuture<'static, Result<RemotePolicy, Error>> {
        self.refuse()
    }

    fn check_model(
        &self,
        _grant: &GrantId,
        _provider: &str,
        _model: &str,
        _remote: bool,
        _label: Label,
    ) -> BoxFuture<'static, Result<Verdict, Error>> {
        self.refuse()
    }

    fn charge(
        &self,
        _grant: &GrantId,
        _amounts: ChargeAmounts,
    ) -> BoxFuture<'static, Result<(), Error>> {
        self.refuse()
    }
}

/// A network that every remote call would fail on.
#[derive(Debug, Default)]
struct NoNetwork(AtomicUsize);

impl Transport for NoNetwork {
    fn send(
        &self,
        _request: OutboundRequest,
    ) -> BoxFuture<'static, Result<InboundResponse, TransportError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(TransportError::Connect("no network in this test".into())) })
    }
}

async fn call(router: &Router, request: &str) -> Vec<ModelEvent> {
    let request = ModelRequest::from_json(request).unwrap();
    let (writer, mut reader) = tokio::io::duplex(1 << 16);
    router
        .complete(TaskId::parse(TASK).unwrap(), request, Box::new(writer), None)
        .await
        .unwrap();
    let mut text = String::new();
    reader.read_to_string(&mut text).await.unwrap();
    text.lines()
        .map(|l| ModelEvent::from_line(l).unwrap())
        .collect()
}

fn kinds(events: &[ModelEvent]) -> Vec<&'static str> {
    events
        .iter()
        .map(|e| match e {
            ModelEvent::Routing { .. } => "routing",
            ModelEvent::Delta { .. } => "delta",
            ModelEvent::ToolCall { .. } => "tool_call",
            ModelEvent::Usage { .. } => "usage",
            ModelEvent::Done { .. } => "done",
            ModelEvent::Error { .. } => "error",
        })
        .collect()
}

fn text(events: &[ModelEvent]) -> String {
    events
        .iter()
        .filter_map(|e| match e {
            ModelEvent::Delta { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn the_shipped_script_answers_the_shipped_requests_on_the_local_route() {
    let mock = MockProvider::from_script(&read("mock-local.jsonl")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let capd = Arc::new(NoCapd::default());
    let network = Arc::new(NoNetwork::default());
    let router = Router::new(RouterParts {
        config: RouterConfig::default(),
        layers: ConfigLayers::with_dirs(dir.path().join("vendor"), dir.path().join("admin"), None),
        user_config_dir: None,
        mode_file: None,
        keys: Arc::new(MemoryKeyStore::default()),
        local: Arc::new(MockLocal::new(mock.clone())),
        capd: Arc::clone(&capd) as Arc<dyn Capd>,
        transport: Arc::clone(&network) as Arc<dyn Transport>,
    })
    .unwrap();

    // The first request: private content under prefer-local stays local,
    // and the first reply of the script is the answer.
    let events = call(&router, &read("request.json")).await;
    assert_eq!(kinds(&events), ["routing", "delta", "usage", "done"]);
    let ModelEvent::Routing { decision } = &events[0] else {
        unreachable!()
    };
    assert_eq!(decision.outcome, RoutingOutcome::Local);
    assert_eq!(decision.model.as_deref(), Some("mock-local"));
    assert_eq!(decision.task_id.as_str(), TASK);
    assert_eq!(text(&events), "Answered by the mock provider on the local route.");
    assert_eq!(
        events.last(),
        Some(&ModelEvent::Done {
            stop_reason: StopReason::EndTurn
        })
    );
    assert_eq!(decision.rule, "prefer_local.local");
    // The stored decision is the routing event plus the call's usage.
    let stored = router.routing_decision(&decision.call_id).unwrap();
    assert_eq!((stored.outcome, &stored.rule), (decision.outcome, &decision.rule));
    let usage = stored.usage.unwrap();
    assert_eq!((usage.input_tokens, usage.output_tokens), (14, 9));

    // The second: the self-check refuses the second reply (not the JSON the
    // schema asks for), routerd retries once on the local model, and the
    // third reply passes. Nothing of the refused answer is written.
    let events = call(&router, &read("request-schema.json")).await;
    assert_eq!(kinds(&events), ["routing", "delta", "usage", "done"]);
    assert_eq!(text(&events), r#"{"answer":"mock"}"#);

    assert_eq!(mock.calls().len(), 3, "every reply of the script was used");
    assert!(mock.calls().iter().all(|c| !c.had_key), "the mock got a key");
    assert_eq!(capd.0.load(Ordering::SeqCst), 0, "capd was asked");
    assert_eq!(network.0.load(Ordering::SeqCst), 0, "the network was used");
}

#[test]
fn the_drop_in_starts_the_test_build_with_the_installed_script() {
    let text = read("50-mock.conf");
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "[Service]",
            "ExecStart=",
            "ExecStart=/usr/lib/atenia/test/atenia-test-routerd /usr/share/atenia/test/routerd/mock-local.jsonl",
        ]
    );
}

/// Runs the test build with `args` and the person's directories in `dir`,
/// with no bus: it must stop before it needs one.
fn run_program(dir: &Path, args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_atenia-test-routerd"))
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_RUNTIME_DIR", dir.join("runtime"))
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", dir.join("no-bus").display()),
        )
        .output()
        .unwrap()
}

#[test]
fn the_program_needs_exactly_one_script() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&[][..], &["a".as_ref(), "b".as_ref()][..]] {
        let out = run_program(dir.path(), args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("usage: atenia-test-routerd <mock script>"));
    }
}

#[test]
fn the_program_refuses_a_missing_or_broken_script_before_the_bus() {
    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().join("broken.jsonl");
    std::fs::write(&broken, "{\"events\": 3}\n").unwrap();
    let missing = dir.path().join("missing.jsonl");
    for (script, says) in [(&broken, "mock script line 1"), (&missing, "cannot read")] {
        let out = run_program(dir.path(), &[script.as_os_str()]);
        assert_eq!(out.status.code(), Some(1), "{}", script.display());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(says), "{}: {stderr}", script.display());
        assert!(!stderr.contains("cannot serve"), "it reached for the bus: {stderr}");
    }
}
