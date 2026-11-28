//! `org.atenia.Router1` served by routerd's service over a peer-to-peer
//! D-Bus connection, called through the proxy of atenia-proto.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]
#![allow(
    clippy::too_many_lines,
    reason = "the test walks the interface member by member"
)]

mod common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use atenia_proto::capability::RemotePolicy;
use atenia_proto::catalog::{Code, Error};
use atenia_proto::dbus::router::{PATH, Router1Proxy, Router1Server};
use atenia_proto::document::Document;
use atenia_proto::label::Label;
use atenia_proto::model::{ModelEvent, StopReason};
use atenia_proto::routing::{PrivacyMode, RoutingDecision, RoutingOutcome};
use atenia_proto::task::TaskClass;
use atenia_routerd::service::RouterService;
use common::{KEY, OPENAI_PROVIDER, good_local, request, task_id, test_router};
use zbus::connection::Builder;
use zbus::proxy::CacheProperties;
use zbus::{Connection, Guid};

fn code<T: std::fmt::Debug>(result: Result<T, Error>) -> Code {
    result.unwrap_err().code().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn router1_over_dbus() {
    let t = test_router(PrivacyMode::PreferLocal, RemotePolicy::Allow, true).await;
    let (a, b) = UnixStream::pair().unwrap();
    let server = Builder::unix_stream(a)
        .server(Guid::generate())
        .p2p()
        .serve_at(
            PATH,
            Router1Server::new(RouterService::new(t.router.clone())),
        )
        .build();
    let client = Builder::unix_stream(b).p2p().build();
    let (_server, client): (Connection, Connection) = tokio::try_join!(server, client).unwrap();
    let router = Router1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();

    assert_eq!(router.version().await.unwrap(), 1);
    assert_eq!(router.privacy_mode().await.unwrap(), "prefer-local");
    assert_eq!(router.local_status().await.unwrap(), "ready");
    assert_eq!(router.local_model().await.unwrap(), "mock-local");
    assert!(router.hardware_tier().await.is_err());

    // A local call: the stream carries routing, delta, usage, done.
    t.local.mock().push(good_local());
    let (mut mine, theirs) = UnixStream::pair().unwrap();
    let json = request(TaskClass::Classify, Label::USER_PRIVATE, "hi")
        .to_json()
        .unwrap();
    let call = router
        .complete(
            task_id().as_str(),
            &json,
            zbus::Fd::from(OwnedFd::from(theirs)),
            &HashMap::new(),
        )
        .await
        .unwrap();
    let mut text = String::new();
    mine.read_to_string(&mut text).unwrap();
    let events: Vec<ModelEvent> = text
        .lines()
        .map(|l| ModelEvent::from_line(l).unwrap())
        .collect();
    assert!(
        matches!(&events[0], ModelEvent::Routing { decision } if decision.outcome == RoutingOutcome::Local)
    );
    assert_eq!(
        events[1],
        ModelEvent::Delta {
            text: "local answer".into()
        }
    );
    assert!(matches!(
        events.last(),
        Some(ModelEvent::Done {
            stop_reason: StopReason::EndTurn
        })
    ));
    let decision =
        RoutingDecision::from_json(&router.get_routing_decision(&call).await.unwrap()).unwrap();
    assert_eq!(decision.call_id.as_str(), call);
    assert_eq!(decision.rule, "prefer_local.local");

    // Bad requests.
    let (_mine, theirs) = UnixStream::pair().unwrap();
    assert_eq!(
        code(
            router
                .complete(
                    task_id().as_str(),
                    "{}",
                    zbus::Fd::from(OwnedFd::from(theirs)),
                    &HashMap::new()
                )
                .await
        ),
        Code::InvalidArgument
    );
    let file = tempfile::tempfile().unwrap();
    assert_eq!(
        code(
            router
                .complete(
                    task_id().as_str(),
                    &json,
                    zbus::Fd::from(OwnedFd::from(file)),
                    &HashMap::new()
                )
                .await
        ),
        Code::InvalidArgument
    );

    // Providers: add from a pipe, list without keys, mask a vendor one.
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(KEY.as_bytes()).unwrap();
    drop(writer);
    router
        .add_provider(
            "openai-test",
            OPENAI_PROVIDER,
            zbus::Fd::from(OwnedFd::from(reader)),
        )
        .await
        .unwrap();
    let mut listed = router.list_providers().await.unwrap();
    listed.sort();
    assert_eq!(
        listed,
        [
            (
                "anthropic-test".to_owned(),
                "anthropic".to_owned(),
                "https://api.anthropic.example".to_owned(),
                true
            ),
            (
                "openai-test".to_owned(),
                "openai-compatible".to_owned(),
                "https://api.openai.example".to_owned(),
                true
            ),
        ]
    );
    let written = t.user_dir().join("providers/openai-test.toml");
    assert_eq!(std::fs::read_to_string(&written).unwrap(), OPENAI_PROVIDER);
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(KEY.as_bytes()).unwrap();
    drop(writer);
    assert_eq!(
        code(
            router
                .add_provider(
                    "plain-http",
                    &OPENAI_PROVIDER.replace("https://", "http://"),
                    zbus::Fd::from(OwnedFd::from(reader))
                )
                .await
        ),
        Code::InvalidArgument
    );
    router.remove_provider("openai-test").await.unwrap();
    assert!(!written.exists());
    router.remove_provider("anthropic-test").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(t.user_dir().join("providers/anthropic-test.toml")).unwrap(),
        "",
        "a vendor provider is masked in the user layer"
    );
    assert_eq!(router.list_providers().await.unwrap().len(), 0);
    assert_eq!(
        code(router.remove_provider("anthropic-test").await),
        Code::NotFound
    );

    // The privacy mode.
    router.set_privacy_mode("local-only").await.unwrap();
    assert_eq!(router.privacy_mode().await.unwrap(), "local-only");
    assert_eq!(
        code(router.set_privacy_mode("sometimes").await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(router.test_provider("anthropic-test").await),
        Code::PolicyDenied
    );
    assert!(t.transport.sent().is_empty());
}
