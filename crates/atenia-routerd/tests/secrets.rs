//! Provider keys never appear in logs, traces, events, records, `Debug`
//! output or process arguments, and reach only their provider's host, in
//! one header (threat model C48, C50; T015 acceptance).
//!
//! One test, on a current-thread runtime, so that the subscriber that
//! captures every log line at `TRACE` sees every task of the router.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::too_many_lines,
    reason = "one scenario, so one subscriber sees every task"
)]

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use atenia_common::config::ConfigLayers;
use atenia_proto::capability::RemotePolicy;
use atenia_proto::document::Document;
use atenia_proto::label::Label;
use atenia_proto::model::ModelEvent;
use atenia_proto::routing::{PrivacyMode, ProviderId};
use atenia_proto::task::TaskClass;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::keys::{self, KeyStore, SystemdCredsStore};
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::MockProvider;
use atenia_routerd::router::{Router, RouterParts};
use common::{ANTHROPIC_PROVIDER, FakeCapd, FakeTransport, KEY, fixture, request, run};

/// Text the prompts carry, which must not be logged either.
const PROMPT: &str = "prompt-marker-do-not-log";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A stand-in for `systemd-creds`: records its arguments, and "encrypts"
/// by copying stdin to the output file (decrypt copies it back).
const FAKE_CREDS: &str = r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$(dirname "$0")/argv.log"
case "$2" in
  encrypt) cat > "$5" ;;
  decrypt) cat "$4" ;;
  *) exit 2 ;;
esac
"#;

#[tokio::test(flavor = "current_thread")]
async fn keys_never_reach_logs_traces_or_other_hosts() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("systemd-creds");
    std::fs::write(&program, FAKE_CREDS).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let store = SystemdCredsStore::new(dir.path().join("user/credentials"), &program);
    let transport = FakeTransport::new(9);
    let capd = FakeCapd::new(RemotePolicy::Allow);
    let local = MockLocal::new(MockProvider::default());
    let router = Router::new(RouterParts {
        config: RouterConfig {
            privacy_mode: PrivacyMode::PreferRemote,
            ..RouterConfig::default()
        },
        layers: ConfigLayers::with_dirs(
            dir.path().join("vendor"),
            dir.path().join("admin"),
            Some(dir.path().join("user")),
        ),
        user_config_dir: Some(dir.path().join("user")),
        mode_file: None,
        keys: Arc::new(store.clone()),
        local: Arc::new(local),
        capd: Arc::new(capd),
        transport: Arc::new(transport.clone()),
    })
    .unwrap();

    // AddProvider: the key arrives through a pipe.
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(format!("{KEY}\n").as_bytes()).unwrap();
    drop(writer);
    let key = keys::read_key(reader.into()).await.unwrap();
    assert!(!format!("{key:?}").contains(KEY));
    let id = ProviderId::parse("anthropic-test").unwrap();
    router
        .add_provider(id.clone(), ANTHROPIC_PROVIDER, key)
        .await
        .unwrap();
    let cred = store.path(&id);
    assert_eq!(
        std::fs::metadata(&cred).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(store.has(&id));

    // A remote call, a call the provider refuses with a body that echoes
    // the key, a provider test, and a call whose stream breaks.
    let mut events = Vec::new();
    transport.reply(200, fixture("anthropic/text.sse"));
    events.extend(
        run(
            &router,
            request(TaskClass::Plan, Label::USER_PRIVATE, PROMPT),
        )
        .await
        .unwrap(),
    );
    transport.reply(
        401,
        format!("{{\"error\":\"invalid x-api-key {KEY}\"}}").into_bytes(),
    );
    events.extend(
        run(
            &router,
            request(TaskClass::Plan, Label::USER_PRIVATE, PROMPT),
        )
        .await
        .unwrap(),
    );
    transport.reply(200, fixture("anthropic/error.sse"));
    events.extend(
        run(
            &router,
            request(TaskClass::Draft, Label::USER_PRIVATE, PROMPT),
        )
        .await
        .unwrap(),
    );
    transport.reply(401, KEY.as_bytes().to_vec());
    let (ok, message) = router.test_provider(&id).await.unwrap();
    assert!(!ok);
    assert!(!message.contains(KEY));
    assert!(matches!(events.last(), Some(ModelEvent::Error { .. })));

    // Nothing the router writes, records or prints holds the key.
    let mut written = String::new();
    for event in &events {
        written.push_str(&event.to_line().unwrap());
        if let ModelEvent::Routing { decision } = event {
            let stored = router.routing_decision(&decision.call_id).unwrap();
            written.push_str(&stored.to_json().unwrap());
        }
    }
    assert!(written.contains("Hello"), "the stream was captured");
    assert!(!written.contains(KEY));
    let debug = format!("{router:?} {:?} {store:?}", router.list_providers());
    assert!(!debug.contains(KEY), "{debug}");

    // The logs at TRACE: neither the key nor the prompt.
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("routing decision"),
        "the logs were captured: {logs}"
    );
    assert!(!logs.contains(KEY), "{logs}");
    assert!(!logs.contains(PROMPT), "{logs}");

    // systemd-creds never got the key as an argument.
    let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
    assert!(
        argv.contains("--user encrypt --name=anthropic-test -"),
        "{argv}"
    );
    assert!(
        argv.contains("--user decrypt --name=anthropic-test"),
        "{argv}"
    );
    assert!(!argv.contains(KEY));

    // The key went only to the provider's host, only in its header, marked
    // sensitive, and never in a body.
    let sent = transport.sent();
    assert_eq!(sent.len(), 4);
    for s in &sent {
        assert_eq!(s.host, "api.anthropic.example");
        assert!(!String::from_utf8_lossy(&s.body).contains(KEY));
        for (name, value, secret) in &s.headers {
            if value.contains(KEY) {
                assert_eq!(name, "x-api-key");
                assert!(*secret);
            }
        }
        assert_eq!(s.header("x-api-key"), Some(KEY));
    }
}

#[tokio::test]
async fn keys_are_read_only_from_pipes_and_must_be_plain() {
    for (bytes, ok) in [
        (format!("{KEY}\n").into_bytes(), true),
        (format!("{KEY}\r\n").into_bytes(), true),
        (KEY.as_bytes().to_vec(), true),
        (b"\n".to_vec(), false),
        (b"two words".to_vec(), false),
        (b"line\nbreak".to_vec(), false),
        (vec![0xff, 0xfe], false),
        (vec![b'a'; keys::MAX_KEY_BYTES + 1], false),
    ] {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let feed = std::thread::spawn(move || {
            let _ = writer.write_all(&bytes);
        });
        let result = keys::read_key(reader.into()).await;
        feed.join().unwrap();
        assert_eq!(result.is_ok(), ok);
        if let Err(e) = result {
            assert!(!e.to_string().contains(KEY));
        }
    }
    // A regular file is refused.
    let file = tempfile::tempfile().unwrap();
    assert!(keys::read_key(file.into()).await.is_err());
}
