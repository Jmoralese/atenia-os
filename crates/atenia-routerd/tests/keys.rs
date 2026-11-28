//! Provider keys at rest and on their way in (threat model C48): read from
//! a pipe or a socket, stored only through `systemd-creds`, never printed,
//! and never left behind or leaked when `systemd-creds` fails.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use atenia_proto::label::Label;
use atenia_proto::model::ModelEvent;
use atenia_proto::routing::{PrivacyMode, ProviderId};
use atenia_proto::task::TaskClass;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::keys::{self, KeyStore, SystemdCredsStore};
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::MockProvider;
use common::{ANTHROPIC_PROVIDER, FakeCapd, FakeTransport, KEY, request, run};

/// Text the prompts carry.
const PROMPT: &str = "prompt-marker-do-not-log";

#[tokio::test]
async fn keys_are_read_from_a_unix_socket_too() {
    use std::os::unix::net::UnixStream;
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.write_all(format!("{KEY}\n").as_bytes()).unwrap();
    writer.shutdown(std::net::Shutdown::Write).unwrap();
    let key = keys::read_key(reader.into()).await.unwrap();
    assert_eq!(key.expose(), KEY.as_bytes());
    assert!(!format!("{key:?}").contains(KEY));
}

/// The key as `Debug` prints a byte slice: `97, 116, ...`.
fn key_bytes_debug(key: &str) -> String {
    let full = format!("{:?}", key.as_bytes());
    full.trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned()
}

#[tokio::test]
async fn key_stores_never_print_their_keys() {
    use atenia_routerd::keys::MemoryKeyStore;
    let id = ProviderId::parse("anthropic-test").unwrap();
    let memory = MemoryKeyStore::default();
    memory.store(&id, KEY.to_owned().into()).await.unwrap();
    let loaded = memory.load(&id).await.unwrap();
    for debug in [format!("{memory:?}"), format!("{loaded:?}")] {
        assert!(!debug.contains(KEY), "{debug}");
        assert!(!debug.contains(&key_bytes_debug(KEY)), "{debug}");
    }
}

/// A `systemd-creds` that fails after reading the key, and whose decrypt
/// prints part of the key before it fails.
const FAILING_CREDS: &str = r#"#!/bin/sh
set -eu
case "$2" in
  encrypt) cat > "$5"; exit 1 ;;
  decrypt) head -c 10 "$4"; exit 1 ;;
  *) exit 2 ;;
esac
"#;

#[tokio::test]
async fn a_failing_systemd_creds_leaves_no_file_and_no_key_anywhere() {
    use atenia_proto::capability::RemotePolicy;
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("systemd-creds");
    std::fs::write(&program, FAILING_CREDS).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let creds = dir.path().join("user/credentials");
    let store = SystemdCredsStore::new(&creds, &program);
    let id = ProviderId::parse("anthropic-test").unwrap();

    // Encrypt fails: no credential and no temporary file is left.
    let err = store.store(&id, KEY.to_owned().into()).await.unwrap_err();
    assert!(!err.to_string().contains(KEY));
    assert!(!format!("{err:?}").contains(KEY));
    assert!(!store.has(&id));
    let left: Vec<_> = std::fs::read_dir(&creds)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(left.is_empty(), "{left:?}");

    // AddProvider through the router fails the same way and writes no
    // definition.
    let transport = FakeTransport::new(9);
    let router = common::router_in(
        dir.path(),
        RouterConfig {
            privacy_mode: PrivacyMode::PreferRemote,
            ..RouterConfig::default()
        },
        Arc::new(store.clone()),
        Arc::new(MockLocal::new(MockProvider::default())),
        Arc::new(FakeCapd::new(RemotePolicy::Allow)),
        Arc::new(transport.clone()),
    );
    let err = router
        .add_provider(id.clone(), ANTHROPIC_PROVIDER, KEY.to_owned().into())
        .await
        .unwrap_err();
    assert!(!err.to_string().contains(KEY));
    assert!(
        !dir.path()
            .join("user/providers/anthropic-test.toml")
            .exists()
    );

    // Decrypt fails after printing part of the key: the call fails without
    // the key reaching the provider, the stream or the error.
    common::vendor_provider(dir.path(), "anthropic-test", ANTHROPIC_PROVIDER);
    std::fs::write(store.path(&id), KEY).unwrap();
    let router = common::router_in(
        dir.path(),
        RouterConfig {
            privacy_mode: PrivacyMode::PreferRemote,
            ..RouterConfig::default()
        },
        Arc::new(store.clone()),
        Arc::new(MockLocal::new(MockProvider::default())),
        Arc::new(FakeCapd::new(RemotePolicy::Allow)),
        Arc::new(transport.clone()),
    );
    let err = store.load(&id).await.unwrap_err();
    assert!(!format!("{err} {err:?}").contains(&KEY[..10]));
    let events = run(
        &router,
        request(TaskClass::Plan, Label::USER_PUBLIC, PROMPT),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            events.last(),
            Some(ModelEvent::Error {
                code: atenia_proto::catalog::Code::ProviderError,
                ..
            })
        ),
        "{events:?}"
    );
    let written: String = events.iter().map(|e| e.to_line().unwrap()).collect();
    assert!(!written.contains(&KEY[..10]));
    let (ok, message) = router.test_provider(&id).await.unwrap();
    assert!(!ok);
    assert!(!message.contains(&KEY[..10]));
    assert!(transport.sent().is_empty());
}
