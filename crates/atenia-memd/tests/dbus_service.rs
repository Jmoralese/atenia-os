//! `org.atenia.Memory1` end to end: the real `atenia-memd` binary on a
//! private bus, with the stand-in embedding server in place of the local
//! model.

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

use std::collections::HashMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atenia_memd_testkit::{DIMS, MODEL, Mode, Settings, embed, embedding_bytes, scan, store_files};
use atenia_proto::Code;
use atenia_proto::dbus::memory::{BUS_NAME, FactMetadata, PATH, RememberMetadata, SearchOptions};
use atenia_proto::dbus::{Dict, owned_value, string_value};
use atenia_proto::id::{EntityId, FactId, TaskId};
use atenia_proto::label::{Confidentiality, Integrity, Label};
use common::{Bus, Home, Memd, code, memory, wait_status};
use futures_util::StreamExt;
use zbus::fdo::{PropertiesChangedStream, PropertiesProxy};

fn task() -> TaskId {
    TaskId::parse(&format!("01{}", "0".repeat(24))).unwrap()
}

fn search_all() -> Dict {
    SearchOptions {
        limit: Some(100),
        ..SearchOptions::default()
    }
    .to_dict()
    .unwrap()
}

fn dot(a: &[f32], b: &[f32]) -> f64 {
    a.iter()
        .zip(b)
        .map(|(x, y)| f64::from(*x) * f64::from(*y))
        .sum()
}

/// The store files that hold `marker` or the embedding of `text`.
fn traces(home: &Home, marker: &str, text: &str) -> Vec<atenia_memd_testkit::Hit> {
    let bytes = embedding_bytes(&embed(text, DIMS));
    scan(&store_files(&home.store()), marker.as_bytes(), &bytes).unwrap()
}

fn wal_bytes(home: &Home) -> u64 {
    std::fs::metadata(format!("{}-wal", home.store().display())).map_or(0, |m| m.len())
}

#[tokio::test(flavor = "multi_thread")]
async fn facts_carry_their_provenance_and_labels() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    assert_eq!(memory.version().await.unwrap(), 1);

    let person: EntityId = memory
        .create_entity("person", "Test Person A", &Dict::new())
        .await
        .unwrap()
        .parse()
        .unwrap();
    let project: EntityId = memory
        .create_entity("project", "Test Project", &Dict::new())
        .await
        .unwrap()
        .parse()
        .unwrap();

    // The person's own fact: (user, private), source "person".
    let own = RememberMetadata {
        entity_ids: vec![person.clone()],
        ..RememberMetadata::default()
    };
    let own_id = memory
        .remember("Prefers short answers", &own.to_dict().unwrap())
        .await
        .unwrap();
    // A task's fact keeps the label taskd gave it.
    let web = Label::new(Integrity::Untrusted, Confidentiality::Public);
    let from_task = RememberMetadata {
        kind: Some("web".into()),
        entity_ids: vec![project.clone(), person.clone()],
        source: Some("https://example.org/page".into()),
        labels: Some(web),
        task_id: Some(task()),
    };
    let task_fact = memory
        .remember(
            "The project page lists a March deadline",
            &from_task.to_dict().unwrap(),
        )
        .await
        .unwrap();

    let (text, metadata) = memory.get_fact(&own_id).await.unwrap();
    assert_eq!(text, "Prefers short answers");
    let m = FactMetadata::from_dict(metadata).unwrap();
    assert_eq!(m.labels, Label::USER_PRIVATE);
    assert_eq!((m.source.as_str(), m.kind.as_str()), ("person", "fact"));
    assert_eq!(m.task_id, None);
    assert_eq!(m.entity_ids, vec![person.clone()]);
    let (_, metadata) = memory.get_fact(&task_fact).await.unwrap();
    let m = FactMetadata::from_dict(metadata).unwrap();
    assert_eq!(m.labels, web);
    assert_eq!(m.source, "https://example.org/page");
    assert_eq!(m.task_id, Some(task()));
    assert_eq!(m.entity_ids, vec![project.clone(), person.clone()]);

    // Search returns the labels with the facts. The keyword match scores 1
    // and comes first; vector similarity may add the other fact below it.
    let results = memory.search("deadline", &search_all()).await.unwrap();
    assert_eq!(
        (results[0].0.as_str(), results[0].1),
        (task_fact.as_str(), 1.0)
    );
    assert!(results[1..].iter().all(|r| r.1 < 1.0));
    assert_eq!(
        FactMetadata::from_dict(results[0].3.clone())
            .unwrap()
            .labels,
        web
    );

    // Provenance is on every stored fact: each key, on the wire, every time.
    for (id, ..) in memory
        .search("the answers deadline", &search_all())
        .await
        .unwrap()
    {
        let (_, metadata) = memory.get_fact(&id).await.unwrap();
        for key in [
            "source",
            "created_at",
            "labels",
            "task_id",
            "kind",
            "entity_ids",
        ] {
            assert!(metadata.contains_key(key), "{id} has no {key}");
        }
        let m = FactMetadata::from_dict(metadata).unwrap();
        assert_ne!(m.source, "");
        assert!(m.created_at.as_micros() > 0);
    }

    // A task's write without labels would be stored as the person's: refused
    // (issue #48).
    let unlabelled = RememberMetadata {
        labels: None,
        ..from_task.clone()
    };
    assert_eq!(
        code(memory.remember("x", &unlabelled.to_dict().unwrap()).await),
        Code::InvalidArgument
    );
    // Other refusals.
    let ghost = EntityId::parse(&format!("01{}", "z".repeat(24))).unwrap();
    let with = |m: RememberMetadata| m.to_dict().unwrap();
    for (text, metadata) in [
        (String::new(), Dict::new()),
        ("x".repeat(16 * 1024 + 1), Dict::new()),
        (
            "x".to_owned(),
            with(RememberMetadata {
                kind: Some("Not A Kind".into()),
                ..Default::default()
            }),
        ),
        (
            "x".to_owned(),
            with(RememberMetadata {
                entity_ids: vec![person.clone(), person.clone()],
                ..Default::default()
            }),
        ),
        (
            "x".to_owned(),
            with(RememberMetadata {
                entity_ids: vec![ghost],
                ..Default::default()
            }),
        ),
        (
            "x".to_owned(),
            with(RememberMetadata {
                source: Some(String::new()),
                ..Default::default()
            }),
        ),
        (
            "x".to_owned(),
            HashMap::from([("surprise".to_owned(), string_value("x"))]),
        ),
    ] {
        assert_eq!(
            code(memory.remember(&text, &metadata).await),
            Code::InvalidArgument,
            "{metadata:?}"
        );
    }
    assert_eq!(memory.fact_count().await.unwrap(), 2);
    let unknown = FactId::parse(&format!("01{}", "y".repeat(24))).unwrap();
    assert_eq!(
        code(memory.get_fact(unknown.as_str()).await),
        Code::NotFound
    );
    assert_eq!(code(memory.get_fact("nope").await), Code::InvalidArgument);

    // Entities page in creation order.
    let (page, next) = memory.list_entities("person", "", 0).await.unwrap();
    assert_eq!(
        page,
        [(
            person.to_string(),
            "person".to_owned(),
            "Test Person A".to_owned()
        )]
    );
    assert_eq!(next, "");
    let second = memory
        .create_entity("person", "Test Person B", &Dict::new())
        .await
        .unwrap();
    let (page, next) = memory.list_entities("person", "", 1).await.unwrap();
    assert_eq!(page[0].0, person.to_string());
    assert_eq!(next, person.to_string());
    let (page, next) = memory.list_entities("person", &next, 1).await.unwrap();
    assert_eq!((page[0].0.as_str(), next.as_str()), (second.as_str(), ""));
    assert_eq!(
        code(memory.list_entities("planet", "", 5).await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(memory.list_entities("person", "x", 5).await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(memory.create_entity("person", "", &Dict::new()).await),
        Code::InvalidArgument
    );
    assert_eq!(
        code(
            memory
                .create_entity(
                    "person",
                    "n",
                    &HashMap::from([("k".to_owned(), string_value("v"))])
                )
                .await
        ),
        Code::InvalidArgument
    );
    // Search refusals.
    for options in [
        HashMap::from([("min_score".to_owned(), owned_value(f64::NAN).unwrap())]),
        HashMap::from([(
            "kinds".to_owned(),
            owned_value(vec!["Bad Kind".to_owned()]).unwrap(),
        )]),
    ] {
        assert_eq!(
            code(memory.search("q", &options).await),
            Code::InvalidArgument
        );
    }
    assert_eq!(
        code(memory.search("", &Dict::new()).await),
        Code::InvalidArgument
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn search_is_semantic_with_the_local_model_and_by_keyword_without() {
    let bus = Bus::start();
    let home = Home::new();
    // llama-server without --embeddings.
    let (refusing, _) = home.serve_embeddings(Settings {
        mode: Mode::NotSupported,
        ..Settings::default()
    });
    let memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let fact = "alpha beta";
    let id = memory.remember(fact, &Dict::new()).await.unwrap();
    wait_status(&memory, "degraded").await;
    assert_eq!(memory.embedding_model().await.unwrap(), "");

    // A query with no word of the fact whose stand-in embedding is close to
    // the fact's: only a semantic search finds it.
    let target = embed(fact, DIMS);
    let query = [
        "gamma delta",
        "epsilon zeta",
        "eta theta",
        "iota kappa",
        "lambda mu",
        "nu xi",
        "omicron pi",
        "rho sigma",
    ]
    .into_iter()
    .find(|q| dot(&embed(q, DIMS), &target) > 0.15)
    .expect("one candidate query is close to the fact");
    let similarity = dot(&embed(query, DIMS), &target);
    assert_eq!(
        memory.search(query, &search_all()).await.unwrap(),
        Vec::new()
    );
    let keyword = memory.search("beta", &search_all()).await.unwrap();
    assert_eq!((keyword[0].0.as_str(), keyword[0].1), (id.as_str(), 1.0));

    // The local model now serves embeddings: the next write wakes the
    // indexer, which embeds both facts.
    refusing.abort();
    let (_serving, requests) = home.serve_embeddings(Settings::default());
    memory
        .remember("unrelated words here", &Dict::new())
        .await
        .unwrap();
    wait_status(&memory, "ready").await;
    assert_eq!(memory.embedding_model().await.unwrap(), MODEL);
    let results = memory.search(query, &search_all()).await.unwrap();
    assert_eq!(results[0].0, id, "{results:?}");
    assert!(
        (results[0].1 - similarity).abs() < 1e-4,
        "score {} is not the cosine similarity {similarity}",
        results[0].1
    );
    assert!(requests.get() >= 3);
    // min_score and limit.
    let strict = SearchOptions {
        min_score: Some(0.99),
        ..SearchOptions::default()
    };
    assert_eq!(
        memory
            .search(query, &strict.to_dict().unwrap())
            .await
            .unwrap(),
        Vec::new()
    );
    let one = SearchOptions {
        limit: Some(1),
        ..SearchOptions::default()
    };
    assert_eq!(
        memory
            .search("words beta", &one.to_dict().unwrap())
            .await
            .unwrap()
            .len(),
        1
    );
    // The facts survive a restart.
    assert!(memd.stop().success());
    let _memd = Memd::start(&home, &bus, "info").await;
    assert_eq!(memory.fact_count().await.unwrap(), 2);
    wait_status(&memory, "ready").await;
}

/// A query without a word of `fact` whose stand-in embedding of `dims`
/// dimensions is close to the fact's, and that similarity.
fn close_query(fact: &str, dims: usize) -> (&'static str, f64) {
    let target = embed(fact, dims);
    [
        "gamma delta",
        "epsilon zeta",
        "eta theta",
        "iota kappa",
        "lambda mu",
        "nu xi",
        "omicron pi",
        "rho sigma",
        "tau upsilon",
        "phi chi",
        "psi omega",
    ]
    .into_iter()
    .map(|q| (q, dot(&embed(q, dims), &target)))
    .find(|(_, s)| *s > 0.15)
    .expect("one candidate query is close to the fact")
}

/// The `Status` values memd publishes, in order, up to and including the
/// first `ready`.
async fn statuses_until_ready(changes: &mut PropertiesChangedStream) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut seen = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(Some(signal)) = tokio::time::timeout(left, changes.next()).await else {
            panic!("no `ready` published; Status went {seen:?}");
        };
        let args = signal.args().unwrap();
        assert_eq!(args.interface_name().as_str(), "org.atenia.Memory1");
        if let Some(value) = args.changed_properties().get("Status") {
            let status = <&str>::try_from(value).unwrap().to_owned();
            let ready = status == "ready";
            seen.push(status);
            if ready {
                return seen;
            }
        }
    }
}

/// The search by meaning finds `id` with exactly `similarity`.
async fn found_by_meaning(
    memory: &atenia_proto::dbus::memory::Memory1Proxy<'_>,
    query: &str,
    id: &str,
    similarity: f64,
) {
    let results = memory.search(query, &search_all()).await.unwrap();
    let hit = results
        .iter()
        .find(|r| r.0 == id)
        .unwrap_or_else(|| panic!("the fact is not found by meaning: {results:?}"));
    assert!(
        (hit.1 - similarity).abs() < 1e-4,
        "score {} is not the cosine similarity {similarity}",
        hit.1
    );
}

/// The local model changes while every fact has its vector, and no fact is
/// added: memd rebuilds the index for the new model, `Status` goes through
/// `indexing` back to `ready`, and a query that shares no word with a fact
/// finds it by meaning again. First another model name, noticed at the
/// next search; then other dimensions, noticed by the indexer's probe with
/// no call at all (within the 30-second indexer interval).
#[tokio::test(flavor = "multi_thread")]
async fn a_changed_local_model_reindexes_every_fact_without_a_new_fact() {
    let bus = Bus::start();
    let home = Home::new();
    let (first, _) = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let fact = "alpha beta";
    let id = memory.remember(fact, &Dict::new()).await.unwrap();
    // More facts than the indexer embeds in one batch (16), so `indexing`
    // is published between two batches however fast the stand-in answers.
    for i in 0..24 {
        memory
            .remember(&format!("filler number {i}"), &Dict::new())
            .await
            .unwrap();
    }
    wait_status(&memory, "ready").await;
    assert_eq!(memory.embedding_model().await.unwrap(), MODEL);
    let (query, similarity) = close_query(fact, DIMS);
    found_by_meaning(&memory, query, id.as_str(), similarity).await;

    let props = PropertiesProxy::builder(&conn)
        .destination(BUS_NAME)
        .path(PATH)
        .build()
        .await
        .unwrap();
    let mut changes = props.receive_properties_changed().await.unwrap();

    // Another model, the same dimensions: the next search notices it.
    first.abort();
    let renamed = "atenia-test-embedder-b";
    let (second, _) = home.serve_embeddings(Settings {
        model: renamed.to_owned(),
        ..Settings::default()
    });
    memory.search(query, &search_all()).await.unwrap();
    let went = statuses_until_ready(&mut changes).await;
    assert!(went.iter().any(|s| s == "indexing"), "{went:?}");
    assert_eq!(memory.status().await.unwrap(), "ready");
    assert_eq!(memory.embedding_model().await.unwrap(), renamed);
    found_by_meaning(&memory, query, id.as_str(), similarity).await;

    // The same model name with other dimensions, and no call: the
    // indexer's probe notices it.
    second.abort();
    let dims = 48;
    let _third = home.serve_embeddings(Settings {
        model: renamed.to_owned(),
        dims,
        ..Settings::default()
    });
    let went = statuses_until_ready(&mut changes).await;
    assert!(went.iter().any(|s| s == "indexing"), "{went:?}");
    assert_eq!(memory.fact_count().await.unwrap(), 25);
    assert_eq!(memory.embedding_model().await.unwrap(), renamed);
    let (query, similarity) = close_query(fact, dims);
    found_by_meaning(&memory, query, id.as_str(), similarity).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forget_over_the_bus_leaves_no_trace_in_the_store_files() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let entity = memory
        .create_entity("document", "ENTITY-MARKER-62c0 report", &Dict::new())
        .await
        .unwrap();
    let marker = "FORGET-BUS-MARKER-62c0";
    let text = format!("{marker} the fact to forget");
    let about = RememberMetadata {
        entity_ids: vec![entity.parse().unwrap()],
        ..RememberMetadata::default()
    };
    let id = memory
        .remember(&text, &about.to_dict().unwrap())
        .await
        .unwrap();
    let second = format!("SECOND-MARKER-62c0 {}", "long ".repeat(2000));
    let id2 = memory.remember(&second, &Dict::new()).await.unwrap();
    let kept = memory
        .remember("a fact that stays", &Dict::new())
        .await
        .unwrap();
    wait_status(&memory, "ready").await;
    let before = traces(&home, marker, &text);
    assert!(
        before.iter().any(|h| h.text) && before.iter().any(|h| h.embedding),
        "control: {before:?}"
    );

    let unknown = format!("01{}", "y".repeat(24));
    memory
        .forget(&[id.as_str(), id2.as_str(), unknown.as_str()])
        .await
        .unwrap();
    assert_eq!(traces(&home, marker, &text), Vec::new());
    assert_eq!(traces(&home, "SECOND-MARKER-62c0", &second), Vec::new());
    assert_eq!(wal_bytes(&home), 0);
    assert_eq!(memory.fact_count().await.unwrap(), 1);
    assert_eq!(code(memory.get_fact(&id).await), Code::NotFound);
    assert_eq!(
        memory.search(marker, &search_all()).await.unwrap(),
        Vec::new()
    );
    assert_eq!(memory.get_fact(&kept).await.unwrap().0, "a fact that stays");
    assert_eq!(code(memory.forget(&["nope"]).await), Code::InvalidArgument);

    // ForgetEntity scrubs the entity's name the same way (issue #38).
    assert!(
        traces(&home, "ENTITY-MARKER-62c0", "ENTITY-MARKER-62c0 report")
            .iter()
            .any(|h| h.text)
    );
    memory.forget_entity(&entity, true).await.unwrap();
    assert_eq!(
        traces(&home, "ENTITY-MARKER-62c0", "ENTITY-MARKER-62c0 report"),
        Vec::new()
    );
    assert_eq!(wal_bytes(&home), 0);
    assert_eq!(
        memory.list_entities("document", "", 0).await.unwrap().0,
        Vec::new()
    );

    // Still clean after a stop.
    assert!(memd.stop().success());
    assert_eq!(traces(&home, marker, &text), Vec::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_scrub_is_reported_and_completes_later() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let marker = "BLOCKED-BUS-MARKER-0d4e";
    let id = memory.remember(marker, &Dict::new()).await.unwrap();
    wait_status(&memory, "ready").await;

    // A program of the person's holds a read transaction on the store.
    let reader = rusqlite::Connection::open(home.store()).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM facts", [], |r| r.get(0))
        .unwrap();
    let started = Instant::now();
    assert_eq!(
        code(memory.forget(&[id.as_str()]).await),
        Code::ScrubPending
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(memory.status().await.unwrap(), "scrub_pending");
    // The fact is deleted, and other calls are answered.
    assert_eq!(code(memory.get_fact(&id).await), Code::NotFound);
    memory
        .remember("written while the scrub waits", &Dict::new())
        .await
        .unwrap();
    assert_eq!(memory.fact_count().await.unwrap(), 1);

    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    // The next call, or the periodic retry, completes the scrub.
    wait_status(&memory, "ready").await;
    assert_eq!(traces(&home, marker, marker), Vec::new());
    assert_eq!(wal_bytes(&home), 0);
}

/// Reads everything memd writes to the write end of a pipe.
async fn export(memory: &atenia_proto::dbus::memory::Memory1Proxy<'_>, embeddings: bool) -> String {
    let (mut read, write) = std::io::pipe().unwrap();
    let write = OwnedFd::from(write);
    let options = atenia_proto::dbus::memory::ExportOptions {
        include_embeddings: embeddings,
    };
    memory
        .export(zbus::Fd::from(write), &options.to_dict().unwrap())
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

#[tokio::test(flavor = "multi_thread")]
async fn export_round_trips_every_entity_fact_and_vector() {
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let _memd = Memd::start(&home, &bus, "info").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let mut entities = Vec::new();
    for (kind, name) in [
        ("person", "Test Person"),
        ("project", "Projekt \u{e9}t\u{e9} \"quoted\""),
        ("decision", "Use btrfs"),
    ] {
        entities.push(
            memory
                .create_entity(kind, name, &Dict::new())
                .await
                .unwrap(),
        );
    }
    let mut facts = Vec::new();
    for (i, text) in [
        "plain fact",
        "multi\nline \u{1f600} fact",
        "tab\tand \\ backslash",
    ]
    .iter()
    .enumerate()
    {
        let m = RememberMetadata {
            kind: Some(format!("kind-{i}")),
            entity_ids: entities[..i].iter().map(|e| e.parse().unwrap()).collect(),
            source: (i == 2).then(|| "tool:files".to_owned()),
            labels: (i == 2).then_some(Label::UNTRUSTED_PRIVATE),
            task_id: (i == 2).then(task),
        };
        facts.push(memory.remember(text, &m.to_dict().unwrap()).await.unwrap());
    }
    wait_status(&memory, "ready").await;

    let text = export(&memory, true).await;
    let parsed = atenia_memd::export::parse(&text).unwrap();
    assert_eq!(parsed.index, Some((MODEL.to_owned(), DIMS)));
    // Every entity, as ListEntities shows it, with its time.
    assert_eq!(parsed.entities.len(), 3);
    for (record, id) in parsed.entities.iter().zip(&entities) {
        assert_eq!(record.id.as_str(), id);
        let (listed, _) = memory
            .list_entities(record.kind.as_str(), "", 0)
            .await
            .unwrap();
        assert!(listed.contains(&(
            id.clone(),
            record.kind.as_str().to_owned(),
            record.name.clone()
        )));
    }
    // Every fact, exactly as GetFact gives it, and its exact vector.
    assert_eq!(parsed.facts.len(), 3);
    for (record, id) in parsed.facts.iter().zip(&facts) {
        let (text, metadata) = memory.get_fact(id).await.unwrap();
        assert_eq!(record.fact.id.as_str(), id);
        assert_eq!(record.fact.text, text);
        assert_eq!(
            record.fact.metadata,
            FactMetadata::from_dict(metadata).unwrap()
        );
        assert_eq!(
            record.embedding.as_deref(),
            Some(embedding_bytes(&embed(&text, DIMS)).as_slice())
        );
    }
    // Writing what was read gives the same lines again.
    let rewritten: String = text
        .lines()
        .map(|l| {
            let line: atenia_memd::export::Line = serde_json::from_str(l).unwrap();
            String::from_utf8(line.to_json_line().unwrap()).unwrap()
        })
        .collect();
    assert_eq!(rewritten, text);

    // Without embeddings: the same, and no vector.
    let plain = atenia_memd::export::parse(&export(&memory, false).await).unwrap();
    assert_eq!(plain.entities, parsed.entities);
    assert!(plain.facts.iter().all(|f| f.embedding.is_none()));
    assert_eq!(
        plain.facts.iter().map(|f| &f.fact).collect::<Vec<_>>(),
        parsed.facts.iter().map(|f| &f.fact).collect::<Vec<_>>()
    );

    // A descriptor that could block a thread is refused.
    let null = std::fs::File::options()
        .write(true)
        .open("/dev/null")
        .unwrap();
    assert_eq!(
        code(
            memory
                .export(zbus::Fd::from(OwnedFd::from(null)), &Dict::new())
                .await
        ),
        Code::InvalidArgument
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_carry_no_content_even_at_trace_level() {
    const MARKER: &str = "LOGGED-MARKER-e81f";
    let bus = Bus::start();
    let home = Home::new();
    let _embedder = home.serve_embeddings(Settings::default());
    let memd = Memd::start(&home, &bus, "trace").await;
    let conn = bus.connect().await;
    let memory = memory(&conn).await;
    let entity = memory
        .create_entity("person", &format!("{MARKER} name"), &Dict::new())
        .await
        .unwrap();
    let m = RememberMetadata {
        kind: Some("marker-kind".into()),
        source: Some(format!("{MARKER} source")),
        entity_ids: vec![entity.parse().unwrap()],
        labels: Some(Label::UNTRUSTED_PRIVATE),
        task_id: Some(task()),
    };
    let id = memory
        .remember(&format!("{MARKER} text"), &m.to_dict().unwrap())
        .await
        .unwrap();
    wait_status(&memory, "ready").await;
    let _ = memory
        .search(&format!("{MARKER} query"), &search_all())
        .await
        .unwrap();
    let _ = memory.get_fact(&id).await.unwrap();
    let _ = export(&memory, true).await;
    let _ = code(
        memory
            .remember(&format!("{MARKER} {}", "x".repeat(20_000)), &Dict::new())
            .await,
    );
    memory.forget(&[id.as_str()]).await.unwrap();
    memory.forget_entity(&entity, false).await.unwrap();
    assert!(memd.stop().success());
    let log = memd_log_after_stop(&home);
    assert!(
        log.contains("fact remembered"),
        "the log was not captured:\n{log}"
    );
    assert!(!log.contains(MARKER), "the log holds content:\n{log}");
    assert!(!log.contains("marker-kind"), "the log holds a kind:\n{log}");
}

/// The log of the last memd started in `home`.
fn memd_log_after_stop(home: &Home) -> String {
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
