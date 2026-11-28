//! `Task1.Delete` scrubs the store (ADR-0016, issue #39): after it, the
//! deleted task's text is in none of the database, its write-ahead log or
//! its shared-memory index.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::too_many_lines,
    reason = "each test walks one scenario step by step"
)]
#![allow(
    clippy::similar_names,
    reason = "proxies and their paths are named after the same object"
)]

mod common;

use atenia_proto::dbus::Dict;
use atenia_proto::dbus::tasks::{Task1Proxy, Tasks1Proxy};
use common::{Bus, Home, Taskd};
use zbus::proxy::CacheProperties;

const MARKER: &[u8] = b"SCRUB-MARKER-41c9";

/// The store's files that contain `MARKER`.
fn files_with_marker(home: &Home) -> Vec<String> {
    let store = home.store();
    let mut found = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let path = format!("{}{suffix}", store.display());
        if let Ok(bytes) = std::fs::read(&path)
            && bytes.windows(MARKER.len()).any(|w| w == MARKER)
        {
            found.push(path);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_leaves_no_trace_of_the_task_in_the_store_files() {
    let bus = Bus::start();
    let home = Home::new();
    let taskd = Taskd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let tasks = Tasks1Proxy::builder(&conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let marker = std::str::from_utf8(MARKER).unwrap();
    // A title, and a request large enough to need overflow pages.
    let request = format!("{marker} title\n{}", format!("{marker} body ").repeat(2000));
    let (path, _) = tasks.create(&request, &Dict::new()).await.unwrap();
    // A task that stays, so the database is not simply empty afterwards.
    tasks.create("keep me", &Dict::new()).await.unwrap();

    // Control: the text is in the store before Delete.
    assert!(
        !files_with_marker(&home).is_empty(),
        "the control found no marker, so the test would prove nothing"
    );

    let task = Task1Proxy::builder(&conn)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    task.cancel().await.unwrap();
    task.delete().await.unwrap();
    assert_eq!(files_with_marker(&home), Vec::<String>::new());
    let wal = std::fs::metadata(format!("{}-wal", home.store().display())).map_or(0, |m| m.len());
    assert_eq!(wal, 0, "the write-ahead log was not truncated");

    // Still none after a clean stop.
    assert!(taskd.stop().success());
    assert_eq!(files_with_marker(&home), Vec::<String>::new());
}
