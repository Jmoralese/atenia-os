//! With two providers configured, each key reaches only its own provider's
//! host, in its one sensitive header, and neither reaches the local model,
//! the stream, `Debug` output or the logs at `TRACE` (threat model C48,
//! C50; T015 acceptance).
//!
//! One test in its own binary, on a current-thread runtime, so the
//! subscriber that captures the logs sees every task of the router and no
//! other test races with it for tracing's callsite cache.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::too_many_lines,
    reason = "one scenario, so one subscriber sees every task"
)]

mod common;

use std::sync::Arc;

use atenia_proto::label::Label;
use atenia_proto::routing::{PrivacyMode, ProviderId};
use atenia_proto::task::TaskClass;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::keys::KeyStore;
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::MockProvider;
use common::{ANTHROPIC_PROVIDER, FakeCapd, FakeTransport, fixture, request, run};

/// Two placeholder keys, neither a part of the other.
const KEY_ANTHROPIC: &str = "atenia-test-anthropic-not-a-real-key";
const KEY_OPENAI: &str = "atenia-test-openai-not-a-real-key";

#[tokio::test(flavor = "current_thread")]
async fn each_key_reaches_only_its_own_provider() {
    use atenia_proto::capability::RemotePolicy;
    use atenia_routerd::config::RemoteConfig;
    use atenia_routerd::keys::MemoryKeyStore;
    use common::{OPENAI_PROVIDER, capture_logs, router_in, vendor_provider};

    let (_guard, logs) = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    vendor_provider(dir.path(), "anthropic-test", ANTHROPIC_PROVIDER);
    vendor_provider(dir.path(), "openai-test", OPENAI_PROVIDER);
    let keys = MemoryKeyStore::default();
    let anthropic = ProviderId::parse("anthropic-test").unwrap();
    let openai = ProviderId::parse("openai-test").unwrap();
    keys.store(&anthropic, KEY_ANTHROPIC.to_owned().into())
        .await
        .unwrap();
    keys.store(&openai, KEY_OPENAI.to_owned().into())
        .await
        .unwrap();
    let local = MockLocal::new(MockProvider::default());
    let transport = FakeTransport::new(13);
    let router = router_in(
        dir.path(),
        RouterConfig {
            privacy_mode: PrivacyMode::PreferLocal,
            remote: RemoteConfig {
                provider: Some(openai.clone()),
                model: None,
            },
            ..RouterConfig::default()
        },
        Arc::new(keys),
        Arc::new(local.clone()),
        Arc::new(FakeCapd::new(RemotePolicy::Allow)),
        Arc::new(transport.clone()),
    );

    // A local answer that fails twice, then the escalation to openai-test;
    // a call refused with a body that echoes the key; and a test of each
    // provider.
    let mut events = Vec::new();
    local.mock().push(common::bad_local());
    local.mock().push(common::bad_local());
    transport.reply(200, fixture("openai/text.sse"));
    events.extend(
        run(&router, request(TaskClass::Draft, Label::USER_PUBLIC, "hi"))
            .await
            .unwrap(),
    );
    local.set_status(atenia_proto::routing::LocalStatus::Absent);
    transport.reply(401, format!("bad key {KEY_OPENAI}").into_bytes());
    events.extend(
        run(&router, request(TaskClass::Draft, Label::USER_PUBLIC, "hi"))
            .await
            .unwrap(),
    );
    transport.reply(200, fixture("anthropic/text.sse"));
    assert!(router.test_provider(&anthropic).await.unwrap().0);
    transport.reply(200, fixture("openai/text.sse"));
    assert!(router.test_provider(&openai).await.unwrap().0);

    let sent = transport.sent();
    assert_eq!(sent.len(), 4);
    for s in &sent {
        let (own, other, header, value) = match s.host.as_str() {
            "api.anthropic.example" => (
                KEY_ANTHROPIC,
                KEY_OPENAI,
                "x-api-key",
                KEY_ANTHROPIC.to_owned(),
            ),
            "api.openai.example" => (
                KEY_OPENAI,
                KEY_ANTHROPIC,
                "authorization",
                format!("Bearer {KEY_OPENAI}"),
            ),
            host => panic!("a request to {host}"),
        };
        assert_eq!(s.header(header), Some(value.as_str()));
        for (name, v, secret) in &s.headers {
            assert!(!v.contains(other), "{} got the other key", s.host);
            if v.contains(own) {
                assert_eq!(name, header);
                assert!(*secret, "{name} is not marked sensitive");
            }
        }
        let body = String::from_utf8_lossy(&s.body);
        assert!(!body.contains(own) && !body.contains(other));
    }
    assert_eq!(
        sent.iter()
            .filter(|s| s.host == "api.openai.example")
            .count(),
        3
    );
    // The local model never gets a key.
    assert_eq!(local.mock().calls().len(), 2);
    assert!(local.mock().calls().iter().all(|c| !c.had_key));

    let mut written = String::new();
    for e in &events {
        written.push_str(&e.to_line().unwrap());
    }
    assert!(written.contains("Hello"));
    let logs = logs.text();
    assert!(logs.contains("routing decision"));
    for key in [KEY_ANTHROPIC, KEY_OPENAI] {
        assert!(!written.contains(key));
        assert!(!logs.contains(key), "{logs}");
        assert!(!format!("{router:?}").contains(key));
    }
}
