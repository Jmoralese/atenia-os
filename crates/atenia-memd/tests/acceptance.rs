//! Tests added by the tester for T026, against the acceptance checks
//! ("forget removes all traces (rows and vectors); export round-trips";
//! "provenance present on every stored fact") and the threat model (C56,
//! C57, issues #33, #38, #40, #41, #48): the exact limits of every
//! argument, races between Forget and the indexer, exports and other
//! clients, a crash with a scrub pending, exports that cross batches, and
//! logs of refused calls.
//!
//! Each runs the real `atenia-memd` binary on a private bus with the
//! stand-in embedding server, as `dbus_service.rs` does.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test fails by panicking"
)]
#![allow(
    clippy::too_many_lines,
    reason = "each test walks one scenario step by step"
)]

mod common;

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use atenia_memd_testkit::{
    Counter, DIMS, Mode, Settings, embed, embedding_bytes, scan, store_files,
};
use atenia_proto::Code;
use atenia_proto::dbus::memory::{ExportOptions, FactMetadata, Memory1Proxy, RememberMetadata};
use atenia_proto::dbus::{Dict, owned_value, string_value};
use atenia_proto::id::TaskId;
use atenia_proto::label::{Confidentiality, Integrity, Label};
use common::{Bus, ForeignReader, Home, Memd, code, memory, wait_status};

fn task() -> TaskId {
    TaskId::parse(&format!("01{}", "1".repeat(24))).unwrap()
}

fn dict(pairs: &[(&str, zbus::OwnedVariant)]) -> Dict {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.try_clone().unwrap()))
        .collect()
}

fn opts(pairs: &[(&str, zbus::OwnedVariant)]) -> Dict {
    dict(pairs)
}

/// The store files that hold `marker` or the stand-in embedding of `text`.
fn traces(home: &Home, marker: &str, text: &str) -> Vec<atenia_memd_testkit::Hit> {
    let bytes = embedding_bytes(&embed(text, DIMS));
    scan(&store_files(&home.store()), marker.as_bytes(), &bytes).unwrap()
}

fn wal_bytes(home: &Home) -> u64 {
    std::fs::metadata(format!("{}-wal", home.store().display())).map_or(0, |m| m.len())
}

/// Asserts that `f` finishes within `limit`: a call that waits on a stalled
/// export, the indexer or a reader would not.
async fn within<T>(limit: Duration, what: &str, f: impl Future<Output = T>) -> T {
    tokio::time::timeout(limit, f)
        .await
        .unwrap_or_else(|_| panic!("{what} took longer than {limit:?}"))
}

// ---------------------------------------------------------------- limits

/// Every documented limit of Memory1, at the limit and one past it, and the
/// raw-dictionary forms of the refusals that `RememberMetadata::to_dict`
/// cannot produce. A refused call stores nothing.
#[tokio::test(flavor = "multi_thread")]
async fn every_argument_limit_is_exact_and_a_refused_call_stores_nothing() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;

    // Text: 16 KiB exactly is stored; one byte more (a two-byte character
    // at the end) is refused.
    let max_text = "x".repeat(16 * 1024);
    memory.remember(&max_text, &Dict::new()).await.unwrap();
    let over = format!("{}\u{e9}", "x".repeat(16 * 1024 - 1));
    assert_eq!(over.len(), 16 * 1024 + 1);
    assert_eq!(
        code(memory.remember(&over, &Dict::new()).await),
        Code::InvalidArgument
    );
    // Kind: 64 bytes of the allowed set, then 65.
    let kind = |k: String| opts(&[("kind", string_value(&k))]);
    memory
        .remember("kind at its limit", &kind("a.b_c-9".repeat(9) + "z"))
        .await
        .unwrap();
    assert_eq!(("a.b_c-9".repeat(9) + "z").len(), 64);
    for bad in [
        "k".repeat(65),
        String::new(),
        "K".to_owned(),
        "a b".to_owned(),
        "caf\u{e9}".to_owned(),
        "a/b".to_owned(),
    ] {
        assert_eq!(
            code(memory.remember("x", &kind(bad.clone())).await),
            Code::InvalidArgument,
            "kind {bad:?}"
        );
    }
    // Source: 2048 bytes, then 2049.
    let source = |s: String| opts(&[("source", string_value(&s))]);
    memory
        .remember("source at its limit", &source("s".repeat(2048)))
        .await
        .unwrap();
    assert_eq!(
        code(memory.remember("x", &source("s".repeat(2049))).await),
        Code::InvalidArgument
    );
    // Entity name: 1024 bytes, then 1025.
    memory
        .create_entity("person", &"n".repeat(1024), &Dict::new())
        .await
        .unwrap();
    assert_eq!(
        code(
            memory
                .create_entity("person", &"n".repeat(1025), &Dict::new())
                .await
        ),
        Code::InvalidArgument
    );
    // Entities per fact: 64, then 65.
    let mut entities = Vec::new();
    for i in 0..65 {
        entities.push(
            memory
                .create_entity("project", &format!("limit project {i}"), &Dict::new())
                .await
                .unwrap(),
        );
    }
    let about = |ids: &[String]| opts(&[("entity_ids", owned_value(ids.to_vec()).unwrap())]);
    let sixty_four = memory
        .remember("about 64 entities", &about(&entities[..64]))
        .await
        .unwrap();
    let (_, m) = memory.get_fact(&sixty_four).await.unwrap();
    assert_eq!(FactMetadata::from_dict(m).unwrap().entity_ids.len(), 64);
    assert_eq!(
        code(memory.remember("x", &about(&entities)).await),
        Code::InvalidArgument
    );
    assert_eq!(memory.fact_count().await.unwrap(), 4);

    // Labels and task IDs in forms a well-behaved client never sends.
    let wire_label = |i: &str, c: &str| owned_value((i.to_owned(), c.to_owned())).unwrap();
    for (what, metadata) in [
        // A task's write with no labels at all (issue #48), sent raw.
        (
            "task_id without labels",
            opts(&[("task_id", string_value(task().as_str()))]),
        ),
        // An empty task ID is not "no task": it would launder the label too.
        ("empty task_id", opts(&[("task_id", string_value(""))])),
        (
            "empty task_id with labels",
            opts(&[
                ("task_id", string_value("")),
                ("labels", wire_label("untrusted", "public")),
            ]),
        ),
        (
            "malformed task_id",
            opts(&[
                ("task_id", string_value("not-a-task")),
                ("labels", wire_label("untrusted", "public")),
            ]),
        ),
        (
            "unknown integrity",
            opts(&[("labels", wire_label("root", "private"))]),
        ),
        (
            "unknown confidentiality",
            opts(&[("labels", wire_label("user", "secret"))]),
        ),
        (
            "labels as a string",
            opts(&[("labels", string_value("user"))]),
        ),
        (
            "kind as a number",
            opts(&[("kind", owned_value(7_u32).unwrap())]),
        ),
        (
            "entity_ids as a string",
            opts(&[("entity_ids", string_value(&entities[0]))]),
        ),
        (
            "malformed entity ID",
            opts(&[("entity_ids", owned_value(vec!["nope".to_owned()]).unwrap())]),
        ),
    ] {
        assert_eq!(
            code(memory.remember("refused", &metadata).await),
            Code::InvalidArgument,
            "{what}"
        );
    }
    assert_eq!(
        memory.fact_count().await.unwrap(),
        4,
        "a refused call stored a fact"
    );

    // Search: a 16 KiB query is answered, one byte more is refused; 32
    // kinds, then 33; a limit above 100 is capped at 100.
    memory
        .search(&"q".repeat(16 * 1024), &Dict::new())
        .await
        .unwrap();
    assert_eq!(
        code(
            memory
                .search(&"q".repeat(16 * 1024 + 1), &Dict::new())
                .await
        ),
        Code::InvalidArgument
    );
    let kinds = |n: usize| {
        opts(&[(
            "kinds",
            owned_value((0..n).map(|i| format!("k{i}")).collect::<Vec<_>>()).unwrap(),
        )])
    };
    memory.search("q", &kinds(32)).await.unwrap();
    assert_eq!(
        code(memory.search("q", &kinds(33)).await),
        Code::InvalidArgument
    );
    for bad in [
        opts(&[("min_score", owned_value(f64::INFINITY).unwrap())]),
        opts(&[("limit", string_value("10"))]),
        opts(&[("entity_id", string_value("nope"))]),
        opts(&[("surprise", owned_value(true).unwrap())]),
    ] {
        assert_eq!(
            code(memory.search("q", &bad).await),
            Code::InvalidArgument,
            "{bad:?}"
        );
    }
    for i in 0..101 {
        memory
            .remember(&format!("capword fact {i}"), &Dict::new())
            .await
            .unwrap();
    }
    let all = memory
        .search(
            "capword",
            &opts(&[("limit", owned_value(1000_u32).unwrap())]),
        )
        .await
        .unwrap();
    assert_eq!(all.len(), 100, "limit is not capped at 100");
    let default = memory.search("capword", &Dict::new()).await.unwrap();
    assert_eq!(default.len(), 10, "the default limit is not 10");

    // Forget: 1025 IDs are refused before anything is deleted; 1024 are
    // accepted.
    let real = memory
        .remember("FORGET-LIMIT-REAL", &Dict::new())
        .await
        .unwrap();
    let count = memory.fact_count().await.unwrap();
    let ghosts: Vec<String> = (0..1024)
        .map(|i| format!("01{:0>24}", format!("{i:x}")))
        .collect();
    let mut too_many: Vec<&str> = ghosts.iter().map(String::as_str).collect();
    too_many.push(real.as_str());
    assert_eq!(too_many.len(), 1025);
    assert_eq!(code(memory.forget(&too_many).await), Code::InvalidArgument);
    assert_eq!(memory.fact_count().await.unwrap(), count);
    assert_eq!(memory.get_fact(&real).await.unwrap().0, "FORGET-LIMIT-REAL");
    too_many.remove(0);
    assert_eq!(too_many.len(), 1024);
    memory.forget(&too_many).await.unwrap();
    assert_eq!(memory.fact_count().await.unwrap(), count - 1);
    assert_eq!(code(memory.get_fact(&real).await), Code::NotFound);

    // ListEntities caps its page at 100 and walks every entity once.
    let mut seen = HashSet::new();
    let mut cursor = String::new();
    loop {
        let (page, next) = memory
            .list_entities("project", &cursor, 1000)
            .await
            .unwrap();
        assert!(page.len() <= 100);
        for (id, ..) in page {
            assert!(seen.insert(id), "an entity was listed twice");
        }
        if next.is_empty() {
            break;
        }
        cursor = next;
    }
    assert_eq!(seen.len(), 65);
    // ForgetEntity with a malformed ID.
    assert_eq!(
        code(memory.forget_entity("nope", true).await),
        Code::InvalidArgument
    );
}

// ------------------------------------------------- Forget and the indexer

/// A gate in front of the stand-in embedding server: while it is closed,
/// every connection it accepts is held until it opens.
struct Gate {
    open: tokio::sync::watch::Sender<bool>,
    held: Arc<AtomicUsize>,
    done: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
    _inner: tokio::task::JoinHandle<()>,
}

impl Gate {
    fn start(home: &Home) -> Self {
        let inner = home.path().join("inner-llm.sock");
        let listener = tokio::net::UnixListener::bind(&inner).unwrap();
        let inner_task = tokio::spawn(async move {
            let _ =
                atenia_memd_testkit::serve(listener, Settings::default(), Counter::default()).await;
        });
        let _ = std::fs::remove_file(home.embedder_socket());
        let outer = tokio::net::UnixListener::bind(home.embedder_socket()).unwrap();
        let (open, rx) = tokio::sync::watch::channel(true);
        let held = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicUsize::new(0));
        let (h, d) = (Arc::clone(&held), Arc::clone(&done));
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = outer.accept().await else {
                    return;
                };
                let mut rx = rx.clone();
                let (h, d, inner) = (Arc::clone(&h), Arc::clone(&d), inner.clone());
                tokio::spawn(async move {
                    if !*rx.borrow() {
                        h.fetch_add(1, Ordering::SeqCst);
                        let _ = rx.wait_for(|o| *o).await;
                        h.fetch_sub(1, Ordering::SeqCst);
                    }
                    if let Ok(mut server) = tokio::net::UnixStream::connect(&inner).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                    d.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            open,
            held,
            done,
            _task: task,
            _inner: inner_task,
        }
    }

    fn set(&self, open: bool) {
        self.open.send_replace(open);
    }
}

async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Forget while the indexer waits for the fact's embedding: Forget does not
/// wait for the indexer, and the vector that arrives afterwards is not
/// stored, so no row and no vector of the fact is left.
#[tokio::test(flavor = "multi_thread")]
async fn a_fact_forgotten_while_its_embedding_is_in_flight_gets_no_vector() {
    let bus = Bus::start();
    let home = Home::new();
    let gate = Gate::start(&home);
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    wait_status(&memory, "ready").await;

    gate.set(false);
    let text = "INFLIGHT-MARKER-3e71 a fact embedded late";
    let id = memory.remember(text, &Dict::new()).await.unwrap();
    until("the indexer's request", || {
        gate.held.load(Ordering::SeqCst) == 1
    })
    .await;
    within(Duration::from_secs(3), "Forget during indexing", async {
        memory.forget(&[id.as_str()]).await.unwrap();
    })
    .await;
    assert_eq!(traces(&home, "INFLIGHT-MARKER-3e71", text), Vec::new());
    assert_eq!(wal_bytes(&home), 0);

    let done = gate.done.load(Ordering::SeqCst);
    gate.set(true);
    until("the held request to finish", || {
        gate.done.load(Ordering::SeqCst) > done
    })
    .await;
    // The indexer works in order: once a later fact is indexed, the late
    // vector of the forgotten one has been handled.
    memory.remember("a later fact", &Dict::new()).await.unwrap();
    wait_status(&memory, "ready").await;
    assert_eq!(memory.fact_count().await.unwrap(), 1);
    let hits = traces(&home, "INFLIGHT-MARKER-3e71", text);
    assert_eq!(hits, Vec::new(), "the late vector was stored");
    let results = memory.search(text, &Dict::new()).await.unwrap();
    assert!(results.iter().all(|r| r.0 != id), "{results:?}");
}

// ------------------------------------------------- Forget and the exports

fn pipe_bytes(read: &std::io::PipeReader) -> u64 {
    rustix::io::ioctl_fionread(read).unwrap()
}

/// Five exports into pipes nobody reads: at most four run, and none of them
/// keeps memd from answering, nor Forget from scrubbing (an export holds no
/// read transaction while it waits for its reader). Each export is complete
/// once read; the one that starts after the Forget does not hold the fact.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_exports_block_neither_forget_nor_other_calls() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let mut ids = Vec::new();
    for i in 0..12 {
        let text = format!("STALL-{i:02}-9c4a {}", "bulk ".repeat(3000));
        ids.push(memory.remember(&text, &Dict::new()).await.unwrap());
    }
    wait_status(&memory, "ready").await;

    let mut readers = Vec::new();
    for _ in 0..5 {
        let (read, write) = std::io::pipe().unwrap();
        memory
            .export(
                zbus::Fd::from(OwnedFd::from(write)),
                &ExportOptions {
                    include_embeddings: true,
                }
                .to_dict()
                .unwrap(),
            )
            .await
            .unwrap();
        readers.push(read);
    }
    // Four pipes fill up (64 KiB each); the fifth export waits its turn.
    until("four full pipes", || {
        readers.iter().filter(|r| pipe_bytes(r) >= 60_000).count() == 4
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        readers.iter().filter(|r| pipe_bytes(r) == 0).count(),
        1,
        "more than four exports ran at once"
    );

    let forgotten = ids[5].clone();
    let limit = Duration::from_secs(3);
    within(limit, "Forget during stalled exports", async {
        memory.forget(&[forgotten.as_str()]).await.unwrap();
    })
    .await;
    assert_eq!(memory.status().await.unwrap(), "ready");
    assert_eq!(wal_bytes(&home), 0);
    let added = within(limit, "Remember during stalled exports", async {
        memory
            .remember("added during the exports", &Dict::new())
            .await
            .unwrap()
    })
    .await;
    within(limit, "GetFact during stalled exports", async {
        memory.get_fact(&ids[0]).await.unwrap()
    })
    .await;
    within(limit, "Search during stalled exports", async {
        memory.search("bulk", &Dict::new()).await.unwrap()
    })
    .await;

    // Read every export to the end, once the added fact has its vector (so
    // every fact of every export has one).
    wait_status(&memory, "ready").await;
    let texts: Vec<(bool, String)> = futures_join(readers).await;
    let mut late = 0;
    for (started_late, text) in texts {
        let parsed = atenia_memd::export::parse(&text).unwrap();
        let facts: Vec<String> = parsed.facts.iter().map(|f| f.fact.id.to_string()).collect();
        assert!(parsed.facts.iter().all(|f| f.embedding.is_some()));
        if started_late {
            late += 1;
            assert!(
                !facts.contains(&forgotten),
                "a later export holds a forgotten fact"
            );
            let mut expected: Vec<String> =
                ids.iter().filter(|i| **i != forgotten).cloned().collect();
            expected.push(added.clone());
            assert_eq!(facts, expected, "the later export is incomplete");
        } else {
            // Read before the Forget: a copy outside the store (R32). An
            // export holds what memd stored when it began, so the fact
            // added while it waited is not in it.
            assert_eq!(facts, ids, "a stalled export does not hold its start");
        }
    }
    assert_eq!(late, 1);
}

/// An export is read a batch at a time while other calls go on. A fact
/// stored during an export, about an entity created after the export wrote
/// its entities, must not leave the export naming an entity it does not
/// hold: such an export would not read back (into an Import, or into any
/// tool that resolves `entity_ids`) as what memd stored.
#[tokio::test(flavor = "multi_thread")]
async fn an_export_taken_during_writes_names_only_entities_it_contains() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let mut before = Vec::new();
    for i in 0..12 {
        let text = format!("SNAP-{i:02} {}", "bulk ".repeat(3000));
        before.push(memory.remember(&text, &Dict::new()).await.unwrap());
    }
    wait_status(&memory, "ready").await;
    let (read, write) = std::io::pipe().unwrap();
    memory
        .export(zbus::Fd::from(OwnedFd::from(write)), &Dict::new())
        .await
        .unwrap();
    // The export has written its (no) entities and waits inside the facts.
    until("a full pipe", || pipe_bytes(&read) >= 60_000).await;
    let entity = memory
        .create_entity("person", "created during the export", &Dict::new())
        .await
        .unwrap();
    let during = memory
        .remember(
            "about the new entity",
            &opts(&[("entity_ids", owned_value(vec![entity.clone()]).unwrap())]),
        )
        .await
        .unwrap();
    let (_, text) = futures_join(vec![read]).await.remove(0);
    let parsed = atenia_memd::export::parse(&text).unwrap();
    // The export holds what memd stored when it began: the fact and the
    // entity stored during it wait for the next export.
    let facts: Vec<String> = parsed.facts.iter().map(|f| f.fact.id.to_string()).collect();
    assert_eq!(
        facts, before,
        "the export does not hold what memd held at its start"
    );
    assert!(!facts.contains(&during));
    assert_eq!(parsed.entities, Vec::new());
    let held: HashSet<String> = parsed.entities.iter().map(|e| e.id.to_string()).collect();
    for f in &parsed.facts {
        for e in &f.fact.metadata.entity_ids {
            assert!(
                held.contains(e.as_str()),
                "fact {} names entity {e}, which the export does not hold",
                f.fact.id
            );
        }
    }
}

/// Reads each pipe to its end on a blocking thread; says whether it was
/// empty when reading began (the export that had not started).
async fn futures_join(readers: Vec<std::io::PipeReader>) -> Vec<(bool, String)> {
    let mut handles = Vec::new();
    for mut r in readers {
        let empty = pipe_bytes(&r) == 0;
        handles.push(tokio::task::spawn_blocking(move || {
            let mut s = String::new();
            r.read_to_string(&mut s).unwrap();
            (empty, s)
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}

// ----------------------------------------------- a crash, scrub pending

/// memd is killed while a scrub is pending, and starts again while the
/// reader that blocked it is still there: it reports `scrub_pending` from
/// the start, and completes the scrub once the reader is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_scrub_pending_at_a_crash_is_reported_and_completed_after_restart() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let mut memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let marker = "CRASH-PENDING-b17d";
    let text = format!("{marker} the fact");
    let id = memory.remember(&text, &Dict::new()).await.unwrap();
    wait_status(&memory, "ready").await;

    // In another process, so that reading the store files below does not
    // drop its locks (ForeignReader).
    let reader = ForeignReader::hold(&home.store());
    assert_eq!(
        code(memory.forget(&[id.as_str()]).await),
        Code::ScrubPending
    );
    memd.child.kill().unwrap();
    memd.child.wait().unwrap();
    drop(memd);

    let memd = Memd::start(&home, &bus, "info").await;
    assert_eq!(memory.status().await.unwrap(), "scrub_pending");
    assert!(
        !traces(&home, marker, &text).is_empty(),
        "control: nothing was left to scrub"
    );
    // Status tries the scrub again: the reader still blocks it after the
    // scan read the store files.
    assert_eq!(memory.status().await.unwrap(), "scrub_pending");
    assert_eq!(code(memory.get_fact(&id).await), Code::NotFound);
    assert_eq!(memory.fact_count().await.unwrap(), 0);

    reader.release();
    wait_status(&memory, "ready").await;
    assert_eq!(traces(&home, marker, &text), Vec::new());
    assert_eq!(wal_bytes(&home), 0);
    assert!(memd.stop().success());
}

/// memd started again on a store in WAL mode keeps its locks on it: a
/// program of the person's that opens the store, reads and closes it while
/// memd runs does not take memd for gone, so it neither checkpoints and
/// removes the log memd writes to nor resets its index, and what memd
/// stores afterwards survives a crash. memd lost those locks when it closed
/// its own descriptors of the store files (fcntl(2)).
#[tokio::test(flavor = "multi_thread")]
async fn another_program_closing_the_store_leaves_memd_its_log() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let before = "LOCKS-BEFORE-3a91 the fact";
    let before_id = memory.remember(before, &Dict::new()).await.unwrap();
    wait_status(&memory, "ready").await;
    assert!(memd.stop().success());

    // The store is in WAL mode: memd opens the log as it starts.
    let mut memd = Memd::start(&home, &bus, "info").await;
    wait_status(&memory, "ready").await;
    ForeignReader::hold(&home.store()).release();
    assert!(
        std::path::Path::new(&format!("{}-wal", home.store().display())).exists(),
        "the other program's close removed memd's log"
    );
    let after = "LOCKS-AFTER-3a91 the fact";
    let after_id = memory.remember(after, &Dict::new()).await.unwrap();
    memd.child.kill().unwrap();
    memd.child.wait().unwrap();
    drop(memd);

    let memd = Memd::start(&home, &bus, "info").await;
    assert_eq!(memory.get_fact(&after_id).await.unwrap().0, after);
    assert_eq!(memory.get_fact(&before_id).await.unwrap().0, before);
    assert_eq!(memory.fact_count().await.unwrap(), 2);
    assert!(memd.stop().success());
}

// ------------------------------------------------------- concurrent use

/// Four clients remember and forget at the same time: the final state is
/// the one their calls describe, whatever the interleaving, and no
/// forgotten fact is left in the store files.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_clients_remember_and_forget_consistently() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let mut tasks = Vec::new();
    for client in 0..4 {
        let conn = bus.connect().await;
        tasks.push(tokio::spawn(async move {
            let memory = memory(&conn).await;
            let mut mine = Vec::new();
            for i in 0..20 {
                let text = format!("CONC-{client}-{i:02}-x8 note");
                mine.push((memory.remember(&text, &Dict::new()).await.unwrap(), text));
            }
            let odd: Vec<&str> = mine
                .iter()
                .enumerate()
                .filter(|(i, _)| i % 2 == 1)
                .map(|(_, (id, _))| id.as_str())
                .collect();
            memory.forget(&odd).await.unwrap();
            let _ = memory.search("note", &Dict::new()).await.unwrap();
            mine
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    wait_status(&memory, "ready").await;
    assert_eq!(memory.fact_count().await.unwrap(), 40);
    for (i, (id, text)) in all.iter().enumerate() {
        let marker = text.split(' ').next().unwrap();
        let hits = traces(&home, marker, text);
        if i % 2 == 1 {
            assert_eq!(hits, Vec::new(), "{marker} survived");
            assert_eq!(code(memory.get_fact(id).await), Code::NotFound);
        } else {
            assert!(hits.iter().any(|h| h.text), "control: {marker} not found");
            assert_eq!(&memory.get_fact(id).await.unwrap().0, text);
        }
    }
}

// --------------------------------------------------------------- export

async fn export_text(memory: &Memory1Proxy<'_>, embeddings: bool) -> String {
    let (mut read, write) = std::io::pipe().unwrap();
    memory
        .export(
            zbus::Fd::from(OwnedFd::from(write)),
            &ExportOptions {
                include_embeddings: embeddings,
            }
            .to_dict()
            .unwrap(),
        )
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let mut s = String::new();
        read.read_to_string(&mut s).unwrap();
        s
    })
    .await
    .unwrap()
}

/// An export larger than one batch keeps the order facts and entities were
/// stored in; facts without a vector carry none even when vectors are asked
/// for; a regular file works as well as a pipe; after Forget and
/// `ForgetEntity`, the next export has none of what was forgotten, and what
/// stays (with its provenance) is unchanged, also after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn export_round_trips_across_batches_and_after_forget_and_restart() {
    let bus = Bus::start();
    let home = Home::new();
    // No embeddings: llama-server without --embeddings.
    let _embedder = home.serve_embeddings(Settings {
        mode: Mode::NotSupported,
        ..Settings::default()
    });
    let memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;

    let mut entities = Vec::new();
    for i in 0..70 {
        let kind = ["person", "project", "document", "decision"][i % 4];
        entities.push(
            memory
                .create_entity(kind, &format!("export entity {i}"), &Dict::new())
                .await
                .unwrap(),
        );
    }
    let web = Label::new(Integrity::Untrusted, Confidentiality::Public);
    let mut facts = Vec::new();
    for i in 0..150 {
        let m = if i % 3 == 0 {
            RememberMetadata {
                kind: Some("web".into()),
                entity_ids: vec![entities[i % 70].parse().unwrap()],
                source: Some(format!("https://example.org/{i}")),
                labels: Some(web),
                task_id: Some(task()),
            }
        } else {
            RememberMetadata {
                entity_ids: vec![entities[i % 70].parse().unwrap()],
                ..RememberMetadata::default()
            }
        };
        facts.push(
            memory
                .remember(&format!("export fact {i}"), &m.to_dict().unwrap())
                .await
                .unwrap(),
        );
    }
    wait_status(&memory, "degraded").await;

    let text = export_text(&memory, true).await;
    let parsed = atenia_memd::export::parse(&text).unwrap();
    assert_eq!(parsed.index, None);
    assert_eq!(
        parsed
            .entities
            .iter()
            .map(|e| e.id.to_string())
            .collect::<Vec<_>>(),
        entities,
        "entities are not all there, in the order they were stored"
    );
    assert_eq!(
        parsed
            .facts
            .iter()
            .map(|f| f.fact.id.to_string())
            .collect::<Vec<_>>(),
        facts,
        "facts are not all there, in the order they were stored"
    );
    assert!(parsed.facts.iter().all(|f| f.embedding.is_none()));
    // Provenance on every exported fact, equal to GetFact's.
    for (i, record) in parsed.facts.iter().enumerate() {
        let (text, metadata) = memory.get_fact(&facts[i]).await.unwrap();
        let m = FactMetadata::from_dict(metadata).unwrap();
        assert_eq!(record.fact.text, text);
        assert_eq!(record.fact.metadata, m);
        assert!(m.created_at.as_micros() > 0 && !m.source.is_empty());
        if i % 3 == 0 {
            assert_eq!((m.labels, m.task_id.clone()), (web, Some(task())));
        } else {
            assert_eq!((m.labels, m.task_id.clone()), (Label::USER_PRIVATE, None));
            assert_eq!(m.source, "person");
        }
    }

    // A regular file gets the same content (but its own header time). It
    // is read through a description of its own, so the test never moves
    // memd's file offset.
    let path = home.path().join("export.jsonl");
    let file = std::fs::File::create(&path).unwrap();
    memory
        .export(zbus::Fd::from(OwnedFd::from(file)), &Dict::new())
        .await
        .unwrap();
    let from_file = until_export_complete(&path, 150).await;
    let parsed_file = atenia_memd::export::parse(&from_file).unwrap();
    assert_eq!(parsed_file.entities, parsed.entities);
    assert_eq!(
        parsed_file
            .facts
            .iter()
            .map(|f| &f.fact)
            .collect::<Vec<_>>(),
        parsed.facts.iter().map(|f| &f.fact).collect::<Vec<_>>()
    );

    // Forget some facts; forget one entity with its facts and one without.
    let gone: Vec<&str> = facts.iter().step_by(7).map(String::as_str).collect();
    memory.forget(&gone).await.unwrap();
    memory.forget_entity(&entities[1], true).await.unwrap();
    memory.forget_entity(&entities[2], false).await.unwrap();
    let after = atenia_memd::export::parse(&export_text(&memory, true).await).unwrap();
    let kept_entities: Vec<_> = parsed
        .entities
        .iter()
        .filter(|e| e.id.as_str() != entities[1] && e.id.as_str() != entities[2])
        .cloned()
        .collect();
    assert_eq!(after.entities, kept_entities);
    let expected: Vec<FactMetadataAndText> = parsed
        .facts
        .iter()
        .filter(|f| !gone.contains(&f.fact.id.as_str()))
        .filter(|f| {
            !f.fact
                .metadata
                .entity_ids
                .iter()
                .any(|e| e.as_str() == entities[1])
        })
        .map(|f| {
            let mut fact = f.fact.clone();
            fact.metadata
                .entity_ids
                .retain(|e| e.as_str() != entities[2]);
            (fact.id.to_string(), fact.text, fact.metadata)
        })
        .collect();
    let got: Vec<FactMetadataAndText> = after
        .facts
        .iter()
        .map(|f| {
            (
                f.fact.id.to_string(),
                f.fact.text.clone(),
                f.fact.metadata.clone(),
            )
        })
        .collect();
    assert_eq!(got, expected);
    assert!(!expected.is_empty() && expected.len() < 150);
    assert_eq!(
        memory.fact_count().await.unwrap(),
        u64::try_from(expected.len()).unwrap()
    );

    // A restart changes nothing of it.
    assert!(memd.stop().success());
    let _memd = Memd::start(&home, &bus, "info").await;
    let restarted = atenia_memd::export::parse(&export_text(&memory, true).await).unwrap();
    assert_eq!(restarted.entities, after.entities);
    assert_eq!(restarted.facts, after.facts);
}

type FactMetadataAndText = (String, String, FactMetadata);

/// Reads the export memd writes to a regular file until it holds `facts`
/// fact lines (memd writes it in the background).
async fn until_export_complete(path: &std::path::Path, facts: usize) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let out = std::fs::read_to_string(path).unwrap();
        if atenia_memd::export::parse(&out).is_ok_and(|p| p.facts.len() == facts) {
            return out;
        }
        assert!(
            Instant::now() < deadline,
            "the file export did not complete"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ------------------------------------------------------------------ logs

/// Refused calls, a blocked scrub and a model that serves no embeddings
/// are logged too: none of those lines, at trace level, holds the content
/// of the call (issue #41). Nor does any error message memd sends back.
#[tokio::test(flavor = "multi_thread")]
async fn refused_calls_and_failures_log_no_content_even_at_trace_level() {
    const MARKER: &str = "REFUSEDLOG-MARKER-c0de";
    let bus = Bus::start();
    let home = Home::new();
    let (refusing, _) = home.serve_embeddings(Settings {
        mode: Mode::NotSupported,
        ..Settings::default()
    });
    let memd = Memd::start(&home, &bus, "trace").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let marked = |s: &str| format!("{MARKER} {s}");
    let mut errors = Vec::new();
    let mut refuse = |r: Result<String, atenia_proto::Error>| {
        let e = r.unwrap_err();
        errors.push(e.to_string());
    };
    refuse(
        memory
            .remember(&marked(&"x".repeat(17_000)), &Dict::new())
            .await,
    );
    refuse(
        memory
            .remember("x", &opts(&[("kind", string_value(&marked("Kind")))]))
            .await,
    );
    refuse(
        memory
            .remember(
                "x",
                &opts(&[("source", string_value(&marked(&"s".repeat(3000))))]),
            )
            .await,
    );
    refuse(
        memory
            .remember(
                &marked("a task's write without labels"),
                &opts(&[("task_id", string_value(task().as_str()))]),
            )
            .await,
    );
    refuse(
        memory
            .create_entity("person", &marked(&"n".repeat(1100)), &Dict::new())
            .await,
    );
    for options in [
        opts(&[("kinds", owned_value(vec![marked("Bad")]).unwrap())]),
        opts(&[("min_score", owned_value(f64::NAN).unwrap())]),
    ] {
        let e = memory.search(&marked("query"), &options).await.unwrap_err();
        errors.push(e.to_string());
    }
    let e = memory
        .search(&marked(&"q".repeat(17_000)), &Dict::new())
        .await
        .unwrap_err();
    errors.push(e.to_string());
    for e in &errors {
        assert!(!e.contains(MARKER), "an error message holds content: {e}");
    }

    // Stored and searched while the model refuses embeddings, then a
    // blocked scrub.
    let entity = memory
        .create_entity("person", &marked("name"), &Dict::new())
        .await
        .unwrap();
    let id = memory
        .remember(
            &marked("text"),
            &opts(&[
                ("source", string_value(&marked("source"))),
                ("entity_ids", owned_value(vec![entity.clone()]).unwrap()),
            ]),
        )
        .await
        .unwrap();
    wait_status(&memory, "degraded").await;
    let _ = memory.search(&marked("query"), &Dict::new()).await.unwrap();
    let reader = rusqlite::Connection::open(home.store()).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM facts", [], |r| r.get(0))
        .unwrap();
    let e = memory.forget(&[id.as_str()]).await.unwrap_err();
    assert!(!e.to_string().contains(MARKER), "{e}");
    let e = memory.forget_entity(&entity, true).await.unwrap_err();
    assert!(!e.to_string().contains(MARKER), "{e}");
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    // `degraded` again: the scrub completed.
    wait_status(&memory, "degraded").await;
    drop(refusing);
    assert!(memd.stop().success());

    let log = all_logs(&home);
    assert!(
        log.contains("Forget did not complete"),
        "the log was not captured:\n{log}"
    );
    assert!(!log.contains(MARKER), "the log holds content:\n{log}");
}

fn all_logs(home: &Home) -> String {
    let mut logs: Vec<_> = std::fs::read_dir(home.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("memd-"))
        })
        .collect();
    logs.sort();
    logs.iter()
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect()
}

// The tests above build dictionaries by hand; this keeps the helper honest.
#[test]
fn dict_helper_keeps_every_pair() {
    let d = dict(&[("a", string_value("x")), ("b", owned_value(1_u32).unwrap())]);
    assert_eq!(d.len(), 2);
    let _: HashMap<String, zbus::OwnedVariant> = d;
}
