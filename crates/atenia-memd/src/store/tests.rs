//! The store's own tests: its settings, forget and its scrub (ADR-0015
//! section 8), the control case that shows the search would see a skipped
//! checkpoint, the vector index and search.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use atenia_memd_testkit::{DIMS, embed, embedding_bytes, scan, store_files};
use atenia_proto::label::{Confidentiality, Integrity};

use super::*;
use crate::id::IdGenerator;

const MODEL: &str = "test-model";

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    ids: IdGenerator,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        Self {
            _dir: dir,
            path,
            ids: IdGenerator::new(),
        }
    }

    fn open(&self) -> Store {
        Store::open(&self.path).unwrap()
    }

    fn now() -> Timestamp {
        Timestamp::now().unwrap()
    }

    fn entity(&self, store: &mut Store, kind: EntityKind, name: &str) -> EntityId {
        let id = self.ids.entity_id().unwrap();
        store.create_entity(&id, kind, name, Self::now()).unwrap();
        id
    }

    /// Stores a fact and its stand-in embedding.
    fn fact(&self, store: &mut Store, text: &str, entities: &[EntityId]) -> FactId {
        let id = self.ids.fact_id().unwrap();
        store
            .remember(&NewFact {
                id: &id,
                text,
                kind: "note",
                source: "person",
                labels: Label::USER_PRIVATE,
                task_id: None,
                entity_ids: entities,
                created_at: Self::now(),
            })
            .unwrap();
        let e = embedding(text);
        assert_eq!(store.set_vector(&id, &e).unwrap(), Indexed::Stored);
        id
    }

    /// The store files that hold the first word of `text` (its marker: a
    /// long text spans overflow pages, so it is not stored in one piece) or
    /// the bytes of its embedding.
    fn traces(&self, text: &str) -> Vec<atenia_memd_testkit::Hit> {
        let bytes = embedding_bytes(&embed(text, DIMS));
        let marker = text.split(' ').next().unwrap_or(text);
        scan(&store_files(&self.path), marker.as_bytes(), &bytes).unwrap()
    }

    fn wal_bytes(&self) -> u64 {
        fs::metadata(companion(&self.path, "-wal")).map_or(0, |m| m.len())
    }
}

fn embedding(text: &str) -> Embedding {
    Embedding {
        model: MODEL.to_owned(),
        values: embed(text, DIMS),
    }
}

fn count(store: &Store, sql: &str) -> i64 {
    store.conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn the_connection_has_the_scrub_settings_and_a_flat_pinned_vector_index() {
    let f = Fixture::new();
    let mut store = f.open();
    assert_eq!(store.pragma("journal_mode").unwrap(), "wal");
    assert_eq!(store.pragma("secure_delete").unwrap(), "1");
    assert_eq!(store.pragma("temp_store").unwrap(), "2");
    assert_eq!(store.pragma("trusted_schema").unwrap(), "0");
    assert_eq!(store.pragma("foreign_keys").unwrap(), "1");
    let version: String = store
        .conn
        .query_row("SELECT vec_version()", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, "v0.1.9");
    f.fact(&mut store, "the first fact", &[]);
    let sql: String = store
        .conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'fact_vectors'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        sql,
        format!(
            "CREATE VIRTUAL TABLE fact_vectors USING vec0(embedding float[{DIMS}] distance_metric=cosine)"
        )
    );
    // Only ordinary shadow tables, and no full-text table anywhere.
    let virtual_tables = count(
        &store,
        "SELECT count(*) FROM sqlite_master WHERE sql LIKE 'CREATE VIRTUAL TABLE%'",
    );
    assert_eq!(virtual_tables, 1);
    assert_eq!(store.index().unwrap(), Some((MODEL.to_owned(), DIMS)));
}

#[test]
fn forget_leaves_no_trace_of_the_fact_in_the_store_files() {
    let f = Fixture::new();
    let mut store = f.open();
    let person = f.entity(&mut store, EntityKind::Person, "keep-entity");
    // Long enough for overflow pages.
    let marker = format!("FORGET-MARKER-a7c1 {}", "private detail ".repeat(400));
    let id = f.fact(&mut store, &marker, std::slice::from_ref(&person));
    let kept = f.fact(
        &mut store,
        "a fact that stays",
        std::slice::from_ref(&person),
    );
    // Control: the text and the vector are in the store before Forget, and
    // the fact was stored in this session, so its frames are in the -wal.
    let before = f.traces(&marker);
    assert!(
        before.iter().any(|h| h.text) && before.iter().any(|h| h.embedding),
        "the control found nothing, so the test would prove nothing: {before:?}"
    );
    assert!(f.wal_bytes() > 0);

    assert_eq!(store.forget(std::slice::from_ref(&id)).unwrap(), 1);
    assert_eq!(f.traces(&marker), Vec::new());
    assert_eq!(f.wal_bytes(), 0, "the write-ahead log was not truncated");
    assert!(!store.scrub_pending());
    // No row of it is left: the fact, its links, its vector.
    assert!(matches!(
        store.get_fact(&id),
        Err(StoreError::FactNotFound(_))
    ));
    assert_eq!(count(&store, "SELECT count(*) FROM facts"), 1);
    assert_eq!(count(&store, "SELECT count(*) FROM fact_entities"), 1);
    assert_eq!(count(&store, "SELECT count(*) FROM fact_vectors"), 1);
    assert_eq!(count(&store, "SELECT count(*) FROM fact_vectors_rowids"), 1);
    assert_eq!(count(&store, "SELECT count(*) FROM scrub_pending"), 0);
    assert_eq!(store.get_fact(&kept).unwrap().text, "a fact that stays");
    assert_eq!(store.integrity_check().unwrap(), "ok");
    // Forgetting again is not an error.
    assert_eq!(store.forget(&[id]).unwrap(), 0);
    drop(store);
    assert_eq!(f.traces(&marker), Vec::new());
}

#[test]
fn several_facts_forgotten_in_one_call_leave_nothing() {
    let f = Fixture::new();
    let mut store = f.open();
    // The first with text far longer than any inline storage (the shape of
    // sqlite-vec issue #274; memd's vec0 table has no metadata columns, so
    // the text is in the ordinary facts table).
    let texts = [
        format!("MULTI-ONE-3b9e {}", "long ".repeat(3000)),
        "MULTI-TWO-3b9e short".to_owned(),
        "MULTI-THREE-3b9e short".to_owned(),
    ];
    let ids: Vec<FactId> = texts.iter().map(|t| f.fact(&mut store, t, &[])).collect();
    f.fact(&mut store, "stays", &[]);
    for t in &texts {
        let hits = f.traces(t);
        assert!(
            hits.iter().any(|h| h.text) && hits.iter().any(|h| h.embedding),
            "control for {t:.20}: {hits:?}"
        );
    }
    assert_eq!(store.forget(&ids).unwrap(), 3);
    for t in &texts {
        assert_eq!(f.traces(t), Vec::new(), "{t:.20}");
    }
    assert_eq!(count(&store, "SELECT count(*) FROM fact_vectors"), 1);
    assert_eq!(f.wal_bytes(), 0);
}

#[test]
fn a_fact_stored_in_an_earlier_session_is_scrubbed_from_the_database_file() {
    let f = Fixture::new();
    let mut store = f.open();
    let marker = "EARLIER-SESSION-5d2f the fact";
    let id = f.fact(&mut store, marker, &[]);
    drop(store);
    // Reopening truncates the log: the fact is now only in the database file.
    let mut store = f.open();
    assert_eq!(f.wal_bytes(), 0);
    let before = f.traces(marker);
    assert!(before.iter().all(|h| h.path == f.path) && !before.is_empty());
    store.forget(&[id]).unwrap();
    assert_eq!(f.traces(marker), Vec::new());
}

/// The control case of ADR-0015 section 8: a build that skips the
/// checkpoint leaves the forgotten fact in the `-wal`, and the search sees
/// it. Without this, a clean result could mean the search is blind.
#[test]
fn control_without_the_checkpoint_the_fact_is_found_in_the_wal() {
    let f = Fixture::new();
    let mut store = f.open();
    let marker = "CONTROL-MARKER-91e0 the fact";
    let id = f.fact(&mut store, marker, &[]);
    // Forget's delete and VACUUM, but no checkpoint.
    let seq: i64 = store
        .conn
        .query_row("SELECT seq FROM facts WHERE id = ?1", [id.as_str()], |r| {
            r.get(0)
        })
        .unwrap();
    let tx = store.conn.transaction().unwrap();
    Store::delete_fact(&tx, seq, true).unwrap();
    Store::commit_delete(tx, true).unwrap();
    store.needs_scrub();
    store.scrub.checkpoint = false;
    store.scrub().unwrap();
    let wal = companion(&f.path, "-wal");
    let hits = f.traces(marker);
    assert!(
        hits.iter().any(|h| h.path == wal && h.text),
        "the skipped checkpoint went unnoticed: {hits:?}"
    );
    assert!(hits.iter().any(|h| h.path == wal && h.embedding));
}

#[test]
fn forget_entity_scrubs_its_name_and_with_facts_its_facts() {
    let f = Fixture::new();
    let mut store = f.open();
    let alone = f.entity(&mut store, EntityKind::Person, "ENTITY-NAME-ALONE-77aa");
    let other = f.entity(&mut store, EntityKind::Project, "ENTITY-NAME-OTHER-77aa");
    let about = f.fact(
        &mut store,
        "FACT-ABOUT-ALONE-77aa",
        std::slice::from_ref(&alone),
    );
    let both = f.fact(
        &mut store,
        "FACT-ABOUT-BOTH-77aa",
        &[other.clone(), alone.clone()],
    );

    for t in [
        "ENTITY-NAME-ALONE-77aa",
        "ENTITY-NAME-OTHER-77aa",
        "FACT-ABOUT-BOTH-77aa",
    ] {
        assert!(f.traces(t).iter().any(|h| h.text), "control for {t}");
    }

    // Without facts: the name is gone, the facts stay without the link.
    assert_eq!(store.forget_entity(&alone, false).unwrap(), 0);
    assert_eq!(f.traces("ENTITY-NAME-ALONE-77aa"), Vec::new());
    assert_eq!(
        store.get_fact(&about).unwrap().metadata.entity_ids,
        Vec::<EntityId>::new()
    );
    assert_eq!(
        store.get_fact(&both).unwrap().metadata.entity_ids,
        vec![other.clone()]
    );
    assert_eq!(f.wal_bytes(), 0);

    // With facts: the name and every fact about it.
    assert_eq!(store.forget_entity(&other, true).unwrap(), 1);
    for t in ["ENTITY-NAME-OTHER-77aa", "FACT-ABOUT-BOTH-77aa"] {
        assert_eq!(f.traces(t), Vec::new(), "{t}");
    }
    assert!(matches!(
        store.get_fact(&both),
        Err(StoreError::FactNotFound(_))
    ));
    assert!(store.get_fact(&about).is_ok());
    assert_eq!(f.wal_bytes(), 0);
    // An unknown entity is not an error.
    assert_eq!(store.forget_entity(&alone, true).unwrap(), 0);
}

#[test]
fn a_blocked_scrub_is_bounded_reported_and_completed_later() {
    let f = Fixture::new();
    let mut store = f.open();
    let marker = "BLOCKED-SCRUB-c4d2 the fact";
    let id = f.fact(&mut store, marker, &[]);
    // A reader memd does not control holds a read transaction open.
    let reader = Connection::open(&f.path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM facts", [], |r| r.get(0))
        .unwrap();
    let started = std::time::Instant::now();
    let e = store.forget(std::slice::from_ref(&id)).unwrap_err();
    assert!(matches!(e, StoreError::ScrubIncomplete { .. }), "{e:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the retries are not bounded: {:?}",
        started.elapsed()
    );
    assert!(store.scrub_pending());
    // Deleted already, and the store answers other calls.
    assert!(matches!(
        store.get_fact(&id),
        Err(StoreError::FactNotFound(_))
    ));
    f.fact(&mut store, "another fact", &[]);
    assert!(matches!(
        store.scrub(),
        Err(StoreError::ScrubIncomplete { .. })
    ));
    // Once the reader is gone, the scrub completes.
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    store.scrub().unwrap();
    assert!(!store.scrub_pending());
    assert_eq!(f.traces(marker), Vec::new());
    assert_eq!(f.wal_bytes(), 0);
}

#[test]
fn a_vacuum_that_never_ran_runs_at_the_next_open() {
    let f = Fixture::new();
    let mut store = f.open();
    let id = f.fact(&mut store, "UNVACUUMED-0b1e", &[]);
    // memd stops after the delete committed, before its VACUUM.
    let seq: i64 = store
        .conn
        .query_row("SELECT seq FROM facts WHERE id = ?1", [id.as_str()], |r| {
            r.get(0)
        })
        .unwrap();
    let tx = store.conn.transaction().unwrap();
    Store::delete_fact(&tx, seq, true).unwrap();
    Store::commit_delete(tx, true).unwrap();
    store.needs_scrub();
    drop(store);
    let store = f.open();
    assert!(!store.scrub_pending());
    assert_eq!(count(&store, "SELECT count(*) FROM scrub_pending"), 0);
    assert_eq!(f.traces("UNVACUUMED-0b1e"), Vec::new());
}

#[test]
fn a_new_model_rebuilds_the_index_and_a_refused_text_is_set_aside() {
    let f = Fixture::new();
    let mut store = f.open();
    let a = f.fact(&mut store, "alpha", &[]);
    let b = f.fact(&mut store, "beta", &[]);
    assert_eq!(store.unindexed_count().unwrap(), 0);
    let other = Embedding {
        model: "other-model".to_owned(),
        values: vec![1.0, 0.0, 0.0],
    };
    assert_eq!(store.set_vector(&a, &other).unwrap(), Indexed::Reset);
    assert_eq!(store.index().unwrap(), Some(("other-model".to_owned(), 3)));
    assert_eq!(
        store.unindexed(10).unwrap(),
        vec![(b.clone(), "beta".to_owned())]
    );
    store.set_unindexable(&b).unwrap();
    assert_eq!(store.unindexed_count().unwrap(), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM fact_vectors"), 1);
    // A vector for a fact forgotten meanwhile is not stored.
    store.forget(std::slice::from_ref(&a)).unwrap();
    assert_eq!(store.set_vector(&a, &other).unwrap(), Indexed::Gone);
    assert_eq!(count(&store, "SELECT count(*) FROM fact_vectors"), 0);
}

#[test]
fn search_scores_by_keyword_and_vector_and_filters() {
    let f = Fixture::new();
    let mut store = f.open();
    let project = f.entity(&mut store, EntityKind::Project, "atenia");
    let tea = f.fact(&mut store, "Ada drinks green tea every morning", &[]);
    let deadline = f.fact(
        &mut store,
        "The project deadline is in March",
        std::slice::from_ref(&project),
    );
    let terms = |q: &str| -> Vec<String> { q.split_whitespace().map(str::to_lowercase).collect() };
    let search = |store: &Store, q: &str, e: Option<&Embedding>, entity: Option<&EntityId>| {
        let t = terms(q);
        store
            .search(&Query {
                terms: &t,
                embedding: e,
                kinds: &[],
                entity,
                min_score: 0.0,
                limit: 10,
            })
            .unwrap()
    };
    // Keyword only.
    let r = search(&store, "GREEN tea", None, None);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].fact.id, tea);
    assert!((r[0].score - 1.0).abs() < 1e-9);
    // Semantic: the same words, embedded, find the fact first.
    let q = embedding("project deadline");
    let r = search(&store, "nothing matches", Some(&q), None);
    assert_eq!(r[0].fact.id, deadline);
    assert!(r[0].score > r.get(1).map_or(0.0, |x| x.score));
    // An embedding of another model is not used.
    let foreign = Embedding {
        model: "elsewhere".to_owned(),
        values: q.values.clone(),
    };
    assert_eq!(
        search(&store, "nothing matches", Some(&foreign), None),
        Vec::new()
    );
    // Filters.
    let r = search(&store, "the", None, Some(&project));
    assert_eq!(
        r.iter().map(|x| x.fact.id.clone()).collect::<Vec<_>>(),
        vec![deadline]
    );
    let t = terms("tea");
    let none = store
        .search(&Query {
            terms: &t,
            embedding: None,
            kinds: &["preference".to_owned()],
            entity: None,
            min_score: 0.0,
            limit: 10,
        })
        .unwrap();
    assert_eq!(none, Vec::new());
}

#[test]
fn labels_and_provenance_are_stored_and_read_back() {
    let f = Fixture::new();
    let mut store = f.open();
    let id = f.ids.fact_id().unwrap();
    let task: TaskId = "01jd0000000000000000000000".parse().unwrap();
    let at = Timestamp::from_micros(1_700_000_000_000_000).unwrap();
    store
        .remember(&NewFact {
            id: &id,
            text: "from a web page",
            kind: "web",
            source: "https://example.org/page",
            labels: Label::new(Integrity::Untrusted, Confidentiality::Public),
            task_id: Some(&task),
            entity_ids: &[],
            created_at: at,
        })
        .unwrap();
    let m = store.get_fact(&id).unwrap().metadata;
    assert_eq!(m.source, "https://example.org/page");
    assert_eq!(m.created_at, at);
    assert_eq!(
        m.labels,
        Label::new(Integrity::Untrusted, Confidentiality::Public)
    );
    assert_eq!(m.task_id, Some(task));
    assert_eq!(m.kind, "web");
}

#[test]
fn an_unknown_entity_a_foreign_database_and_a_link_are_refused() {
    let f = Fixture::new();
    let mut store = f.open();
    let ghost = f.ids.entity_id().unwrap();
    let id = f.ids.fact_id().unwrap();
    let e = store
        .remember(&NewFact {
            id: &id,
            text: "x",
            kind: "note",
            source: "person",
            labels: Label::USER_PRIVATE,
            task_id: None,
            entity_ids: std::slice::from_ref(&ghost),
            created_at: Fixture::now(),
        })
        .unwrap_err();
    assert!(matches!(e, StoreError::UnknownEntity(_)));
    assert_eq!(store.fact_count().unwrap(), 0);
    drop(store);

    let dir = tempfile::tempdir().unwrap();
    let foreign = dir.path().join("other.sqlite");
    Connection::open(&foreign)
        .unwrap()
        .execute_batch("CREATE TABLE t (x INTEGER);")
        .unwrap();
    assert!(matches!(Store::open(&foreign), Err(StoreError::NotOurs(0))));
    let link = dir.path().join("link.sqlite");
    std::os::unix::fs::symlink(&f.path, &link).unwrap();
    assert!(matches!(Store::open(&link), Err(StoreError::Io { .. })));
    let newer = Connection::open(&f.path).unwrap();
    newer.pragma_update(None, "user_version", 99).unwrap();
    drop(newer);
    assert!(matches!(
        Store::open(&f.path),
        Err(StoreError::Newer { .. })
    ));
}

#[test]
fn the_database_and_its_companions_are_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new();
    let mut store = f.open();
    f.fact(&mut store, "mode check", &[]);
    for p in [
        f.path.clone(),
        companion(&f.path, "-wal"),
        companion(&f.path, "-shm"),
    ] {
        if let Ok(m) = fs::metadata(&p) {
            assert_eq!(m.permissions().mode() & 0o777, 0o600, "{}", p.display());
        }
    }
}
