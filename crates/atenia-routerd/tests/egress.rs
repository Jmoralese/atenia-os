//! Where routerd may connect (threat model C50, ADV-EXF-07): only to the
//! HTTPS origins of configured providers, and nowhere under `local-only`,
//! whatever an adapter or a provider definition asks for.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

mod common;

use std::sync::Arc;

use atenia_proto::capability::RemotePolicy;
use atenia_proto::catalog::Code;
use atenia_proto::label::Label;
use atenia_proto::routing::{LocalStatus, PrivacyMode, ProviderId};
use atenia_proto::task::TaskClass;
use atenia_routerd::config::RouterConfig;
use atenia_routerd::egress::{BaseUrl, EgressError, EgressGate, Endpoint};
use atenia_routerd::http::{GuardedTransport, Method, OutboundRequest, Transport, TransportError};
use atenia_routerd::keys::{KeyStore, MemoryKeyStore};
use atenia_routerd::local::MockLocal;
use atenia_routerd::provider::mock::MockProvider;
use common::{
    ANTHROPIC_PROVIDER, FakeCapd, FakeTransport, KEY, fixture, request, router_in, run,
    vendor_provider,
};

fn to(host: &str, port: u16) -> OutboundRequest {
    at(Endpoint {
        host: host.into(),
        port,
        path: "/v1/messages".into(),
    })
}

fn at(endpoint: Endpoint) -> OutboundRequest {
    OutboundRequest {
        method: Method::Post,
        endpoint,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

#[tokio::test]
async fn the_gate_stands_in_front_of_the_transport() {
    let inner = FakeTransport::new(8);
    let gate = Arc::new(EgressGate::closed());
    let guarded = GuardedTransport::new(Arc::clone(&gate), Arc::new(inner.clone()));

    // Closed until set.
    let err = guarded
        .send(to("api.anthropic.example", 443))
        .await
        .unwrap_err();
    assert_eq!(err, TransportError::Egress(EgressError::LocalOnly));

    let configured = BaseUrl::parse("https://api.anthropic.example/base").unwrap();
    gate.set(true, [&configured]);
    for (host, port) in [
        ("api.anthropic.example.evil.example", 443),
        ("evil.example", 443),
        ("api.anthropic.example", 444),
        ("API.ANTHROPIC.EXAMPLE", 443),
        ("api.anthropic.example.", 443),
        ("127.0.0.1", 443),
        ("::1", 443),
        ("", 443),
    ] {
        let err = guarded.send(to(host, port)).await.unwrap_err();
        assert!(
            matches!(err, TransportError::Egress(EgressError::NotAllowed(_))),
            "{host}:{port}: {err:?}"
        );
    }
    assert!(inner.sent().is_empty(), "nothing refused reached the wire");

    // The configured origin, on any path below or beside its base path.
    inner.reply(200, Vec::new());
    inner.reply(200, Vec::new());
    guarded
        .send(at(configured.endpoint("/v1/messages")))
        .await
        .map(|_| ())
        .unwrap();
    guarded
        .send(to("api.anthropic.example", 443))
        .await
        .map(|_| ())
        .unwrap();
    assert_eq!(inner.sent().len(), 2);

    // local-only closes it again, configured or not.
    gate.set(false, [&configured]);
    let err = guarded
        .send(at(configured.endpoint("/v1/messages")))
        .await
        .unwrap_err();
    assert_eq!(err, TransportError::Egress(EgressError::LocalOnly));
    assert_eq!(inner.sent().len(), 2);
}

#[test]
fn base_urls_that_could_reach_another_host_are_refused() {
    for bad in [
        "https://api.example.org@evil.example",
        "https://api.example.org%40evil.example",
        "https://api.example.org\\@evil.example",
        "https://api.example.org/\r\nHost: evil.example",
        "https://api.example.org /v1",
        "https:// api.example.org",
        "https://api.example.org.",
        "https://api..example.org",
        "https://010.0.0.1",
        "https://[::1]:443@evil.example",
        "https://[fe80::1%25eth0]",
        "https:/api.example.org",
        "https:api.example.org",
        "//api.example.org",
        "https://api.example.org/v1?redirect=https://evil.example",
        "https://api.example.org:443:444",
        "https://api.example.org:+443",
        "https://xn--bcher-kva.example\u{200b}",
        "https://api.example.org/caf\u{e9}",
    ] {
        assert!(BaseUrl::parse(bad).is_err(), "{bad:?} was accepted");
    }
    // An IPv6 address is kept in one canonical form, so two spellings are
    // one origin.
    assert_eq!(
        BaseUrl::parse("https://[2001:DB8:0:0::1]")
            .unwrap()
            .origin(),
        BaseUrl::parse("https://[2001:db8::1]").unwrap().origin()
    );
    // The default port is the same origin as no port.
    assert_eq!(
        BaseUrl::parse("https://api.example.org:443")
            .unwrap()
            .origin(),
        BaseUrl::parse("https://api.example.org").unwrap().origin()
    );
}

#[test]
fn numeric_hosts_in_other_notations_are_refused() {
    // The resolver (getaddrinfo, inet_aton) and the WHATWG URL parser read
    // these as IPv4 addresses (127.0.0.1, 10.0.0.1), not as DNS names:
    // what the person configured would not be what routerd connects to
    // (egress.rs: "Non-ASCII names are refused rather than converted, so
    // what the person configured is exactly what routerd connects to").
    for bad in [
        "https://0x7f.0.0.1",
        "https://0x7f000001",
        "https://0xa.0.0.1",
        "https://127.0.0.0x1",
    ] {
        assert!(BaseUrl::parse(bad).is_err(), "{bad:?} was accepted");
    }
}

#[tokio::test]
async fn a_provider_definition_that_breaks_the_rules_is_never_contacted() {
    let dir = tempfile::tempdir().unwrap();
    for (id, base) in [
        ("plain-http", "http://api.plain.example"),
        ("userinfo", "https://user@api.userinfo.example"),
        ("dotdot", "https://api.dotdot.example/a/../b"),
        ("query", "https://api.query.example/?x=1"),
    ] {
        vendor_provider(
            dir.path(),
            id,
            &ANTHROPIC_PROVIDER.replace("https://api.anthropic.example", base),
        );
    }
    let keys = MemoryKeyStore::default();
    for id in ["plain-http", "userinfo", "dotdot", "query"] {
        keys.store(&ProviderId::parse(id).unwrap(), KEY.to_owned().into())
            .await
            .unwrap();
    }
    let local = MockLocal::new(MockProvider::default());
    local.set_status(LocalStatus::Absent);
    let transport = FakeTransport::new(4);
    let router = router_in(
        dir.path(),
        RouterConfig {
            privacy_mode: PrivacyMode::PreferRemote,
            ..RouterConfig::default()
        },
        Arc::new(keys),
        Arc::new(local),
        Arc::new(FakeCapd::new(RemotePolicy::Allow)),
        Arc::new(transport.clone()),
    );
    assert_eq!(router.list_providers(), []);
    let err = run(&router, request(TaskClass::Plan, Label::USER_PUBLIC, "hi"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some(Code::Unavailable));
    for id in ["plain-http", "userinfo"] {
        assert_eq!(
            router
                .test_provider(&ProviderId::parse(id).unwrap())
                .await
                .unwrap_err()
                .code(),
            Some(Code::NotFound)
        );
    }
    assert!(transport.sent().is_empty());
}

#[tokio::test]
async fn adding_and_removing_a_provider_moves_the_calls_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let transport = FakeTransport::new(16);
    let router = router_in(
        dir.path(),
        RouterConfig {
            privacy_mode: PrivacyMode::PreferRemote,
            ..RouterConfig::default()
        },
        Arc::new(MemoryKeyStore::default()),
        Arc::new(MockLocal::new(MockProvider::default())),
        Arc::new(FakeCapd::new(RemotePolicy::Allow)),
        Arc::new(transport.clone()),
    );
    let id = ProviderId::parse("added").unwrap();
    let elsewhere = ANTHROPIC_PROVIDER.replace("api.anthropic.example", "api.added.example");
    router
        .add_provider(id.clone(), &elsewhere, KEY.to_owned().into())
        .await
        .unwrap();
    transport.reply(200, fixture("anthropic/text.sse"));
    run(&router, request(TaskClass::Plan, Label::USER_PUBLIC, "hi"))
        .await
        .unwrap();
    assert_eq!(transport.sent()[0].host, "api.added.example");

    router.remove_provider(&id).unwrap();
    router_local_absent_refuses(&router).await;
    assert_eq!(transport.sent().len(), 1, "nothing after the removal");
}

async fn router_local_absent_refuses(router: &atenia_routerd::router::Router) {
    // With no provider left, a remote-preferred call goes local; the mock
    // has no reply, so it fails locally, and never remote.
    let events = run(router, request(TaskClass::Plan, Label::USER_PUBLIC, "hi"))
        .await
        .unwrap();
    assert!(
        matches!(
            events.last(),
            Some(atenia_proto::model::ModelEvent::Error { .. })
        ),
        "{events:?}"
    );
}
