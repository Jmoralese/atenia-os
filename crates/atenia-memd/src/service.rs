//! The memory service behind `org.atenia.Memory1`: validation, the store on
//! blocking threads, the indexer that asks the local model for embeddings,
//! the scrub that a blocked `Forget` leaves pending, and exports.
//!
//! **Logs carry no content** (issue #41): memd logs fact and entity IDs,
//! task IDs, counts and sizes at every level, never a fact's text, an
//! entity's name, a source, a kind or a query, so the journal holds no copy
//! of what `Forget` removes.

use std::collections::HashSet;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use atenia_proto::Error;
use atenia_proto::dbus::memory::{
    EntityKind, EntityMetadata, EntitySummary, ExportOptions, FactMetadata, Memory1Server,
    Memory1Service, MemoryStatus, PATH, RememberMetadata, SearchOptions, SearchResult,
};
use atenia_proto::dbus::{Caller, Page, page_limit};
use atenia_proto::id::{EntityId, FactId};
use atenia_proto::label::Label;
use atenia_proto::time::Timestamp;
use tokio::sync::{Notify, Semaphore};

use crate::descriptor::DescriptorWriter;
use crate::embed::{EmbedError, Embedding, LocalEmbedder};
use crate::export::Line;
use crate::id::IdGenerator;
use crate::store::{IndexChange, Indexed, NewFact, Query, Store, StoreError};

/// `Version` of the interface implementation.
pub const VERSION: u32 = 1;

/// Longest fact text and query, in bytes.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

/// Longest entity name, in bytes.
pub const MAX_NAME_BYTES: usize = 1024;

/// Longest source, in bytes.
pub const MAX_SOURCE_BYTES: usize = 2048;

/// Longest fact kind, in bytes.
pub const MAX_KIND_BYTES: usize = 64;

/// Most entities one fact names.
pub const MAX_ENTITY_IDS: usize = 64;

/// Most kinds one search names.
pub const MAX_SEARCH_KINDS: usize = 32;

/// Most facts one `Forget` names.
pub const MAX_FORGET_IDS: usize = 1024;

/// `Search` results without a `limit`.
pub const DEFAULT_RESULTS: u32 = 10;

/// Most `Search` results.
pub const MAX_RESULTS: u32 = 100;

/// The kind of a fact whose writer names none.
pub const DEFAULT_KIND: &str = "fact";

/// The source of a fact the person entered without naming one.
pub const PERSON_SOURCE: &str = "person";

/// The source of a fact a task wrote without naming one.
pub const TASK_SOURCE: &str = "task";

/// Facts the indexer embeds between two looks at the store.
const INDEX_BATCH: u32 = 16;

/// How often the indexer looks for work and, when it has none, asks the
/// local model which model it serves (or whether it serves any).
pub const INDEX_INTERVAL: Duration = Duration::from_secs(30);

/// How often a pending scrub is retried when no call comes.
pub const SCRUB_RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// Facts or entities read for one export write: each batch is one store
/// call, so a stalled export holds no read transaction.
const EXPORT_BATCH: u32 = 64;

/// Exports written at the same time.
const CONCURRENT_EXPORTS: usize = 4;

/// How long an export waits for its reader to make room.
pub const EXPORT_STALL: Duration = Duration::from_secs(30);

/// Text sent to the local model to learn whether it serves embeddings: no
/// personal data.
const PROBE_TEXT: &str = "atenia-memd embedding probe";

/// What memd knows about the local model.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Local {
    /// Not asked yet.
    Unknown,
    /// It answered with embeddings of this model.
    Available(String),
    /// Its last answer was a failure.
    Unavailable,
}

/// The property values last published with `PropertiesChanged`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Published {
    fact_count: u64,
    status: MemoryStatus,
    embedding_model: Option<String>,
}

/// The memory service.
#[derive(Debug)]
pub struct Memd {
    store: Arc<Mutex<Store>>,
    embedder: LocalEmbedder,
    ids: IdGenerator,
    local: Mutex<Local>,
    wake: Notify,
    exports: Arc<Semaphore>,
    published: tokio::sync::Mutex<Option<Published>>,
    connection: OnceLock<zbus::Connection>,
}

/// The handle the D-Bus server holds: a shared [`Memd`].
#[derive(Debug, Clone)]
pub struct Memory(pub Arc<Memd>);

impl Memd {
    /// The service over `store`, with embeddings from `embedder`.
    #[must_use]
    pub fn new(store: Store, embedder: LocalEmbedder) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::new(Mutex::new(store)),
            embedder,
            ids: IdGenerator::new(),
            local: Mutex::new(Local::Unknown),
            wake: Notify::new(),
            exports: Arc::new(Semaphore::new(CONCURRENT_EXPORTS)),
            published: tokio::sync::Mutex::new(None),
            connection: OnceLock::new(),
        })
    }

    /// Gives the service its bus connection, for `PropertiesChanged`. Only
    /// the first call has an effect.
    pub fn set_connection(&self, connection: zbus::Connection) {
        let _ = self.connection.set(connection);
    }

    /// Runs `f` on the store on a blocking thread. A scrub left pending is
    /// tried once first, so it is repeated before every call (ADR-0015
    /// section 8); if it stays blocked, the call goes on (issue #40).
    ///
    /// # Errors
    ///
    /// The error of `f`, as a D-Bus error.
    pub async fn with_store<T, F>(&self, f: F) -> Result<T, Error>
    where
        T: Send + 'static,
        F: FnOnce(&mut Store) -> Result<T, StoreError> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            let mut s = store.lock().unwrap_or_else(PoisonError::into_inner);
            if s.scrub_pending() {
                match s.scrub() {
                    Ok(()) => tracing::info!("the pending scrub of the memory store completed"),
                    Err(e) => {
                        tracing::debug!(error = %e, "the memory store's scrub is still pending");
                    }
                }
            }
            f(&mut s)
        })
        .await
        .map_err(|e| zbus::fdo::Error::Failed(format!("store task failed: {e}")))?
        .map_err(Error::from)
    }

    fn local(&self) -> Local {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_local(&self, state: Local) {
        let mut local = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if *local != state {
            match &state {
                Local::Available(model) => {
                    tracing::info!(model = %model, "the local model serves embeddings");
                }
                Local::Unavailable => tracing::warn!(
                    "the local model serves no embeddings; memory search is by keyword only"
                ),
                Local::Unknown => {}
            }
        }
        *local = state;
    }

    /// Asks the local model for an embedding and records whether it
    /// answered.
    async fn embed(&self, text: &str) -> Result<Embedding, EmbedError> {
        let result = self.embedder.embed(text).await;
        match &result {
            Ok(e) => self.set_local(Local::Available(e.model.clone())),
            Err(e) => {
                tracing::debug!(error = %e, "no embedding from the local model");
                self.set_local(Local::Unavailable);
            }
        }
        result
    }

    /// Makes the store's vector index follow the model that made
    /// `embedding` ([`Store::follow_model`]). Returns whether facts may now
    /// wait for a vector, so the caller publishes `indexing` and has the
    /// indexer embed them.
    async fn follow(&self, embedding: &Embedding) -> bool {
        let model = embedding.model.clone();
        let dims = embedding.values.len();
        match self.with_store(move |s| s.follow_model(&model, dims)).await {
            Ok(IndexChange::Same) => false,
            Ok(IndexChange::Created) => true,
            Ok(IndexChange::Rebuilt) => {
                tracing::info!(
                    model = %embedding.model,
                    dims,
                    "the embedding model changed; every fact is indexed again"
                );
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "the vector index cannot follow the local model");
                false
            }
        }
    }

    /// Embeds and stores the vector of one fact. Returns `false` when the
    /// local model is unavailable, so the indexer stops until later. A text
    /// the model refuses while it answers the probe is set aside, so one
    /// fact cannot hold up the others; if the probe shows that the model
    /// changed, the index is rebuilt instead and the fact is tried again
    /// with the new one.
    async fn index_one(&self, id: FactId, text: &str) -> bool {
        if let Ok(embedding) = self.embed(text).await {
            let fact = id.clone();
            match self
                .with_store(move |s| s.set_vector(&fact, &embedding))
                .await
            {
                Ok(Indexed::Reset) => tracing::info!(
                    memory_fact = %id,
                    "the embedding model changed; every fact is indexed again"
                ),
                Ok(Indexed::Stored | Indexed::Gone) => {}
                Err(e) => {
                    tracing::warn!(memory_fact = %id, error = %e, "storing a vector failed");
                }
            }
            true
        } else {
            let Ok(probe) = self.embed(PROBE_TEXT).await else {
                return false;
            };
            if self.follow(&probe).await {
                return true;
            }
            let fact = id.clone();
            match self.with_store(move |s| s.set_unindexable(&fact)).await {
                Ok(()) => tracing::warn!(
                    memory_fact = %id,
                    "the local model gives no embedding for this fact; it is found by keyword only"
                ),
                Err(e) => {
                    tracing::warn!(memory_fact = %id, error = %e, "setting a fact aside failed");
                }
            }
            true
        }
    }

    /// Embeds every fact that has no vector yet, while the local model
    /// answers. When there is nothing to embed and the model has not
    /// answered in this run, it is probed, and the index follows the model
    /// the probe names: a model changed while every fact had its vector is
    /// noticed here, the index is rebuilt and every fact embedded again.
    async fn index_pending(&self) {
        let mut answered = false;
        loop {
            let batch = match self.with_store(|s| s.unindexed(INDEX_BATCH)).await {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(error = %e, "the indexer cannot read the store");
                    return;
                }
            };
            if batch.is_empty() {
                if answered {
                    return;
                }
                let Ok(probe) = self.embed(PROBE_TEXT).await else {
                    return;
                };
                answered = true;
                if !self.follow(&probe).await {
                    return;
                }
                // `indexing` is published before the first new vector.
                self.publish().await;
                continue;
            }
            for (id, text) in batch {
                if !self.index_one(id, &text).await {
                    return;
                }
            }
            answered = true;
            self.publish().await;
        }
    }

    /// The indexer: runs at start, when a fact is stored, and every
    /// [`INDEX_INTERVAL`]. Never returns.
    pub async fn run_indexer(self: Arc<Self>) {
        loop {
            self.index_pending().await;
            self.publish().await;
            tokio::select! {
                () = self.wake.notified() => {}
                () = tokio::time::sleep(INDEX_INTERVAL) => {}
            }
        }
    }

    /// Retries a pending scrub every [`SCRUB_RETRY_INTERVAL`] and publishes
    /// the status when it completes. Never returns.
    pub async fn run_scrub_retries(self: Arc<Self>) {
        loop {
            tokio::time::sleep(SCRUB_RETRY_INTERVAL).await;
            // with_store tries the pending scrub before the (empty) call.
            if self.with_store(|_| Ok(())).await.is_ok() {
                self.publish().await;
            }
        }
    }

    /// Current property values.
    async fn snapshot(&self) -> Result<Published, Error> {
        let (fact_count, scrub_pending, unindexed) = self
            .with_store(|s| Ok((s.fact_count()?, s.scrub_pending(), s.unindexed_count()?)))
            .await?;
        let local = self.local();
        let status = if scrub_pending {
            MemoryStatus::ScrubPending
        } else {
            match &local {
                Local::Available(_) if unindexed > 0 => MemoryStatus::Indexing,
                Local::Available(_) => MemoryStatus::Ready,
                Local::Unknown | Local::Unavailable => MemoryStatus::Degraded,
            }
        };
        let embedding_model = match local {
            Local::Available(model) => Some(model),
            Local::Unknown | Local::Unavailable => None,
        };
        Ok(Published {
            fact_count,
            status,
            embedding_model,
        })
    }

    /// Emits `PropertiesChanged` for the properties whose value changed
    /// since the last call. Memory content is never in a signal.
    pub async fn publish(&self) {
        let Some(connection) = self.connection.get() else {
            return;
        };
        let Ok(now) = self.snapshot().await else {
            return;
        };
        let mut last = self.published.lock().await;
        if last.as_ref() == Some(&now) {
            return;
        }
        let Ok(iface) = connection
            .object_server()
            .interface::<_, Memory1Server<Memory>>(PATH)
            .await
        else {
            return;
        };
        let server = iface.get().await;
        let emitter = iface.signal_emitter();
        let before = last.take();
        let changed = |f: &dyn Fn(&Published) -> bool| before.as_ref().is_none_or(f);
        let mut result = Ok(());
        if changed(&|b| b.fact_count != now.fact_count) {
            result = result.and(server.fact_count_changed(emitter).await);
        }
        if changed(&|b| b.status != now.status) {
            result = result.and(server.status_changed(emitter).await);
        }
        if changed(&|b| b.embedding_model != now.embedding_model) {
            result = result.and(server.embedding_model_changed(emitter).await);
        }
        if let Err(e) = result {
            tracing::debug!(error = %e, "PropertiesChanged not sent");
        }
        *last = Some(now);
    }

    /// Writes one export: what the store held when it began (its
    /// [`ExportScope`](crate::store::ExportScope)), less what is forgotten
    /// before the export reaches it. Rows stored while it is written are
    /// left for the next export.
    ///
    /// The store is read a batch at a time, each in its own call, never in
    /// one read transaction, so an export whose reader stalls does not
    /// block the `Forget` checkpoint. It still names only entities it
    /// holds: a fact in scope was stored before the export began, and so
    /// was every entity it names; no call adds a link to a stored fact, and
    /// an entity is deleted only together with its links, so an entity a
    /// fact names when the fact is read was stored throughout the entity
    /// phase, which wrote it. Vectors are written only while they are of
    /// the header's model and dimensions ([`Store::facts_after`]).
    async fn export_to(
        &self,
        mut writer: DescriptorWriter,
        options: ExportOptions,
    ) -> Result<(usize, usize), String> {
        let now = Timestamp::now().ok_or("the system clock is before 1970")?;
        let scope = self
            .with_store(|s| s.export_scope())
            .await
            .map_err(|e| e.to_string())?;
        let header = Line::header(now, scope.index.clone())
            .to_json_line()
            .map_err(|e| e.to_string())?;
        writer
            .write(header, EXPORT_STALL)
            .await
            .map_err(|e| e.to_string())?;
        let mut after = 0;
        let mut entities = 0;
        let through = scope.last_entity;
        loop {
            let batch = self
                .with_store(move |s| s.entities_after(after, through, EXPORT_BATCH))
                .await
                .map_err(|e| e.to_string())?;
            let Some((last, _)) = batch.last() else {
                break;
            };
            after = *last;
            entities += batch.len();
            let mut chunk = Vec::new();
            for (_, e) in batch {
                chunk.extend(Line::entity(e).to_json_line().map_err(|e| e.to_string())?);
            }
            writer
                .write(chunk, EXPORT_STALL)
                .await
                .map_err(|e| e.to_string())?;
        }
        let mut after = 0;
        let mut facts = 0;
        let through = scope.last_fact;
        let vectors_of = if options.include_embeddings {
            scope.index
        } else {
            None
        };
        loop {
            let wanted = vectors_of.clone();
            let batch = self
                .with_store(move |s| s.facts_after(after, through, EXPORT_BATCH, wanted.as_ref()))
                .await
                .map_err(|e| e.to_string())?;
            let Some((last, _)) = batch.last() else {
                break;
            };
            after = *last;
            facts += batch.len();
            let mut chunk = Vec::new();
            for (_, f) in batch {
                chunk.extend(Line::fact(f).to_json_line().map_err(|e| e.to_string())?);
            }
            writer
                .write(chunk, EXPORT_STALL)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok((entities, facts))
    }
}

/// Refuses an empty `value` or one longer than `max` bytes. The message
/// names the argument, never its value.
fn check_text(name: &str, value: &str, max: usize) -> Result<(), Error> {
    if value.is_empty() {
        return Err(Error::invalid(format!("{name} is empty")));
    }
    if value.len() > max {
        return Err(Error::invalid(format!("{name} is longer than {max} bytes")));
    }
    Ok(())
}

/// A fact kind: 1 to [`MAX_KIND_BYTES`] of `a-z`, `0-9`, `.`, `_`, `-`.
fn check_kind(kind: &str) -> Result<(), Error> {
    let ok = !kind.is_empty()
        && kind.len() <= MAX_KIND_BYTES
        && kind.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "a kind is 1 to {MAX_KIND_BYTES} of a-z, 0-9, '.', '_' and '-'"
        )))
    }
}

/// The words of a query, in lower case, each once, in order.
fn query_terms(query: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .filter(|w| seen.insert(w.clone()))
        .collect()
}

impl Memory1Service for Memory {
    async fn search(
        &self,
        _caller: Caller,
        query: String,
        options: SearchOptions,
    ) -> Result<Vec<SearchResult>, Error> {
        check_text("the query", &query, MAX_TEXT_BYTES)?;
        if options.kinds.len() > MAX_SEARCH_KINDS {
            return Err(Error::invalid(format!(
                "a search names at most {MAX_SEARCH_KINDS} kinds"
            )));
        }
        for k in &options.kinds {
            check_kind(k)?;
        }
        let min_score = options.min_score.unwrap_or(0.0);
        if !min_score.is_finite() {
            return Err(Error::invalid("min_score is not a finite number"));
        }
        let limit = match options.limit {
            None | Some(0) => DEFAULT_RESULTS,
            Some(n) => n.min(MAX_RESULTS),
        };
        let memd = &self.0;
        let embedding = if matches!(memd.local(), Local::Unavailable) {
            None
        } else {
            memd.embed(&query).await.ok()
        };
        // The query's embedding names the model served now. If the index is
        // of another, it is rebuilt for this one and every fact is embedded
        // again in the background; until then this search, like any other,
        // compares the query only with the vectors already of this model.
        if let Some(e) = &embedding
            && memd.follow(e).await
        {
            memd.publish().await;
            memd.wake.notify_one();
        }
        let semantic = embedding.is_some();
        let terms = query_terms(&query);
        drop(query);
        let kinds = options.kinds;
        let entity = options.entity_id;
        let results = memd
            .with_store(move |s| {
                s.search(&Query {
                    terms: &terms,
                    embedding: embedding.as_ref(),
                    kinds: &kinds,
                    entity: entity.as_ref(),
                    min_score,
                    limit: limit as usize,
                })
            })
            .await?;
        tracing::info!(
            atenia_task = options.task_id.as_ref().map(tracing::field::display),
            results = results.len(),
            semantic,
            "memory searched"
        );
        Ok(results
            .into_iter()
            .map(|r| SearchResult {
                fact_id: r.fact.id,
                score: r.score,
                text: r.fact.text,
                metadata: r.fact.metadata,
            })
            .collect())
    }

    async fn remember(
        &self,
        _caller: Caller,
        text: String,
        metadata: RememberMetadata,
    ) -> Result<FactId, Error> {
        check_text("the text", &text, MAX_TEXT_BYTES)?;
        let kind = metadata.kind.unwrap_or_else(|| DEFAULT_KIND.to_owned());
        check_kind(&kind)?;
        let source = metadata.source.unwrap_or_else(|| {
            if metadata.task_id.is_some() {
                TASK_SOURCE
            } else {
                PERSON_SOURCE
            }
            .to_owned()
        });
        check_text("the source", &source, MAX_SOURCE_BYTES)?;
        // A fact a task wrote carries the label taskd gives it; only the
        // person's own facts default to (user, private) (issue #48).
        let labels = match (metadata.labels, &metadata.task_id) {
            (Some(l), _) => l,
            (None, None) => Label::USER_PRIVATE,
            (None, Some(_)) => {
                return Err(Error::invalid("a fact written for a task needs its labels"));
            }
        };
        let entity_ids = metadata.entity_ids;
        if entity_ids.len() > MAX_ENTITY_IDS {
            return Err(Error::invalid(format!(
                "a fact names at most {MAX_ENTITY_IDS} entities"
            )));
        }
        let mut seen = HashSet::new();
        if !entity_ids.iter().all(|e| seen.insert(e)) {
            return Err(Error::invalid("an entity is named twice"));
        }
        let memd = &self.0;
        let id = memd
            .ids
            .fact_id()
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let created_at =
            Timestamp::now().ok_or_else(|| zbus::fdo::Error::Failed("clock before 1970".into()))?;
        let bytes = text.len();
        let task_id = metadata.task_id;
        let (fact, task) = (id.clone(), task_id.clone());
        memd.with_store(move |s| {
            s.remember(&NewFact {
                id: &fact,
                text: &text,
                kind: &kind,
                source: &source,
                labels,
                task_id: task.as_ref(),
                entity_ids: &entity_ids,
                created_at,
            })
        })
        .await?;
        tracing::info!(
            memory_fact = %id,
            atenia_task = task_id.as_ref().map(tracing::field::display),
            bytes,
            "fact remembered"
        );
        memd.wake.notify_one();
        memd.publish().await;
        Ok(id)
    }

    async fn get_fact(
        &self,
        _caller: Caller,
        fact_id: FactId,
    ) -> Result<(String, FactMetadata), Error> {
        let fact = self.0.with_store(move |s| s.get_fact(&fact_id)).await?;
        Ok((fact.text, fact.metadata))
    }

    async fn list_entities(
        &self,
        _caller: Caller,
        kind: EntityKind,
        cursor: String,
        limit: u32,
    ) -> Result<Page<EntitySummary>, Error> {
        let after = if cursor.is_empty() {
            None
        } else {
            Some(
                cursor
                    .parse::<EntityId>()
                    .map_err(|_| Error::invalid("the cursor is not one this service gave"))?,
            )
        };
        let limit = page_limit(limit);
        let (items, more) = self
            .0
            .with_store(move |s| s.list_entities(kind, after.as_ref(), limit))
            .await?;
        let next_cursor = if more {
            items.last().map(|e| e.id.to_string())
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    async fn create_entity(
        &self,
        _caller: Caller,
        kind: EntityKind,
        name: String,
        _metadata: EntityMetadata,
    ) -> Result<EntityId, Error> {
        check_text("the name", &name, MAX_NAME_BYTES)?;
        let memd = &self.0;
        let id = memd
            .ids
            .entity_id()
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        let created_at =
            Timestamp::now().ok_or_else(|| zbus::fdo::Error::Failed("clock before 1970".into()))?;
        let entity = id.clone();
        memd.with_store(move |s| s.create_entity(&entity, kind, &name, created_at))
            .await?;
        tracing::info!(memory_entity = %id, kind = %kind, "entity created");
        Ok(id)
    }

    async fn forget(&self, _caller: Caller, fact_ids: Vec<FactId>) -> Result<(), Error> {
        if fact_ids.len() > MAX_FORGET_IDS {
            return Err(Error::invalid(format!(
                "Forget names at most {MAX_FORGET_IDS} facts"
            )));
        }
        let requested = fact_ids.len();
        let memd = &self.0;
        let result = memd.with_store(move |s| s.forget(&fact_ids)).await;
        match &result {
            Ok(deleted) => {
                tracing::info!(requested, deleted, "facts forgotten and the store scrubbed");
            }
            Err(e) => tracing::warn!(requested, error = %e, "Forget did not complete"),
        }
        memd.publish().await;
        result.map(drop)
    }

    async fn forget_entity(
        &self,
        _caller: Caller,
        entity_id: EntityId,
        with_facts: bool,
    ) -> Result<(), Error> {
        let memd = &self.0;
        let entity = entity_id.clone();
        let result = memd
            .with_store(move |s| s.forget_entity(&entity, with_facts))
            .await;
        match &result {
            Ok(deleted) => tracing::info!(
                memory_entity = %entity_id,
                with_facts,
                deleted,
                "entity forgotten and the store scrubbed"
            ),
            Err(e) => {
                tracing::warn!(memory_entity = %entity_id, error = %e, "ForgetEntity did not complete");
            }
        }
        memd.publish().await;
        result.map(drop)
    }

    #[allow(
        clippy::unused_async_trait_impl,
        reason = "the export runs in a task of its own; the call only takes the descriptor"
    )]
    async fn export(
        &self,
        _caller: Caller,
        fd: OwnedFd,
        options: ExportOptions,
    ) -> Result<(), Error> {
        let writer = DescriptorWriter::open(fd)
            .map_err(|e| Error::invalid(format!("cannot export to this descriptor: {e}")))?;
        let memd = Arc::clone(&self.0);
        let exports = Arc::clone(&memd.exports);
        tokio::spawn(async move {
            let Ok(_permit) = exports.acquire_owned().await else {
                return;
            };
            match memd.export_to(writer, options).await {
                Ok((entities, facts)) => tracing::info!(
                    entities,
                    facts,
                    embeddings = options.include_embeddings,
                    "memory exported"
                ),
                Err(e) => tracing::warn!(error = %e, "memory export stopped"),
            }
        });
        Ok(())
    }

    fn version(&self) -> u32 {
        VERSION
    }

    async fn fact_count(&self) -> Result<u64, Error> {
        self.0.with_store(|s| s.fact_count()).await
    }

    async fn embedding_model(&self) -> Result<Option<String>, Error> {
        Ok(self.0.snapshot().await?.embedding_model)
    }

    async fn status(&self) -> Result<MemoryStatus, Error> {
        Ok(self.0.snapshot().await?.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_terms_are_lower_case_unique_words() {
        assert_eq!(
            query_terms("Green tea, green TEA and   coffee!"),
            vec!["green", "tea", "and", "coffee"]
        );
        assert_eq!(query_terms("  ,;  "), Vec::<String>::new());
    }

    #[test]
    fn kinds_and_texts_are_checked_without_echoing_them() {
        check_kind("preference").unwrap();
        for bad in ["", "Upper", "with space", &"k".repeat(65)] {
            let e = check_kind(bad).unwrap_err().to_string();
            assert!(bad.is_empty() || !e.contains(bad), "{e}");
        }
        assert!(
            check_text("the text", "SECRET-x", 4)
                .unwrap_err()
                .to_string()
                .contains("4 bytes")
        );
        assert!(
            !check_text("the text", "SECRET-x", 4)
                .unwrap_err()
                .to_string()
                .contains("SECRET")
        );
        assert!(check_text("the text", "", 4).is_err());
    }
}
