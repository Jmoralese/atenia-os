//! `org.atenia.Memory1` (`data/dbus/org.atenia.Memory1.xml`), served by
//! atenia-memd on the session bus.
//!
//! Every fact carries the label of the content it came from (ADR-0012); a
//! fact without one is `(untrusted, private)` when read back, never lower.

use std::future::Future;
use std::os::fd::OwnedFd;

use zbus::message::Header;
use zbus::{interface, proxy};

use super::{
    Caller, Dict, Page, dict_label, dict_value, label_value, owned_value, parse_arg, parse_list,
    string_value, unknown_key,
};
use crate::catalog::Error;
use crate::enums::wire_enum;
use crate::id::{EntityId, FactId, TaskId};
use crate::label::Label;
use crate::time::Timestamp;

/// Bus name of the memory service.
pub const BUS_NAME: &str = "org.atenia.Memory1";
/// Object of the memory service.
pub const PATH: &str = "/org/atenia/Memory1";
/// Interface of the memory service.
pub const INTERFACE: &str = "org.atenia.Memory1";

wire_enum! {
    /// The kind of a memory entity: the entities of T026.
    pub enum EntityKind ("entity kind") {
        /// A person.
        Person = "person",
        /// A project.
        Project = "project",
        /// A document.
        Document = "document",
        /// A decision the person made.
        Decision = "decision",
    }
}

wire_enum! {
    /// The state of the memory service (`Memory1.Status`).
    pub enum MemoryStatus ("memory status") {
        /// Search works with embeddings.
        Ready = "ready",
        /// Facts are being indexed.
        Indexing = "indexing",
        /// No embedding model; keyword search only.
        Degraded = "degraded",
        /// A `Forget` or `ForgetEntity` deleted facts but could not yet
        /// scrub the store; memd retries (ADR-0015 section 8, issue #40).
        /// It takes precedence over the other states.
        ScrubPending = "scrub_pending",
    }
}

/// The options of `Search`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SearchOptions {
    /// `limit`: number of results (the service defaults to 10, caps at 100).
    pub limit: Option<u32>,
    /// `kinds`: fact kinds to search.
    pub kinds: Vec<String>,
    /// `entity_id`: only facts about this entity.
    pub entity_id: Option<EntityId>,
    /// `min_score`: lowest score returned.
    pub min_score: Option<f64>,
    /// `task_id`: the task searching, set by taskd for audit.
    pub task_id: Option<TaskId>,
}

impl SearchOptions {
    /// Reads the options, refusing unknown keys and wrong types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut o = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "limit" => o.limit = Some(dict_value(&key, value)?),
                "kinds" => o.kinds = dict_value(&key, value)?,
                "entity_id" => {
                    o.entity_id = Some(parse_arg(&key, &dict_value::<String>(&key, value)?)?);
                }
                "min_score" => o.min_score = Some(dict_value(&key, value)?),
                "task_id" => {
                    o.task_id = Some(parse_arg(&key, &dict_value::<String>(&key, value)?)?);
                }
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(o)
    }

    /// The options as `Search` takes them.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(&self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        if let Some(l) = self.limit {
            d.insert("limit".into(), owned_value(l)?);
        }
        if !self.kinds.is_empty() {
            d.insert("kinds".into(), owned_value(self.kinds.clone())?);
        }
        if let Some(e) = &self.entity_id {
            d.insert("entity_id".into(), string_value(e.as_str()));
        }
        if let Some(s) = self.min_score {
            d.insert("min_score".into(), owned_value(s)?);
        }
        if let Some(t) = &self.task_id {
            d.insert("task_id".into(), string_value(t.as_str()));
        }
        Ok(d)
    }
}

/// The metadata of `Remember`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RememberMetadata {
    /// `kind`: fact kind.
    pub kind: Option<String>,
    /// `entity_ids`: entities the fact is about.
    pub entity_ids: Vec<EntityId>,
    /// `source`: where it came from.
    pub source: Option<String>,
    /// `labels`: the label taskd gives it; absent only for a fact the
    /// person enters, which is `(user, private)`. A write with `task_id`
    /// must carry it ([`RememberMetadata::from_dict`]).
    pub labels: Option<Label>,
    /// `task_id`: the task that wrote it.
    pub task_id: Option<TaskId>,
}

impl RememberMetadata {
    /// Reads the metadata, refusing unknown keys and wrong types, and a
    /// `task_id` without `labels`: only the person's own writes, which have
    /// no task, take the `(user, private)` default, so a task's fact can
    /// never be stored as the person's (issue #48, ADR-0012).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let m = Self::read_dict(dict)?;
        if m.task_id.is_some() && m.labels.is_none() {
            return Err(Error::invalid(
                "metadata with task_id must carry labels (only the person's facts default to (user, private))",
            ));
        }
        Ok(m)
    }

    fn read_dict(dict: Dict) -> Result<Self, Error> {
        let mut m = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "kind" => m.kind = Some(dict_value(&key, value)?),
                "entity_ids" => {
                    m.entity_ids = parse_list(&key, &dict_value::<Vec<String>>(&key, value)?)?;
                }
                "source" => m.source = Some(dict_value(&key, value)?),
                "labels" => m.labels = Some(dict_label(&key, value)?),
                "task_id" => {
                    m.task_id = Some(parse_arg(&key, &dict_value::<String>(&key, value)?)?);
                }
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(m)
    }

    /// The metadata as `Remember` takes it.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(&self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        if let Some(k) = &self.kind {
            d.insert("kind".into(), string_value(k));
        }
        if !self.entity_ids.is_empty() {
            let ids: Vec<String> = self.entity_ids.iter().map(ToString::to_string).collect();
            d.insert("entity_ids".into(), owned_value(ids)?);
        }
        if let Some(s) = &self.source {
            d.insert("source".into(), string_value(s));
        }
        if let Some(l) = self.labels {
            d.insert("labels".into(), label_value(l)?);
        }
        if let Some(t) = &self.task_id {
            d.insert("task_id".into(), string_value(t.as_str()));
        }
        Ok(d)
    }
}

/// The metadata of a stored fact (`Search` results and `GetFact`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactMetadata {
    /// `kind`.
    pub kind: String,
    /// `entity_ids`.
    pub entity_ids: Vec<EntityId>,
    /// `source`.
    pub source: String,
    /// `created_at`.
    pub created_at: Timestamp,
    /// `labels`.
    pub labels: Label,
    /// `task_id`; `None` (empty on the wire) if the person added it.
    pub task_id: Option<TaskId>,
}

impl FactMetadata {
    /// The metadata as `a{sv}`, with every key.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(&self) -> Result<Dict, Error> {
        let ids: Vec<String> = self.entity_ids.iter().map(ToString::to_string).collect();
        let mut d = Dict::new();
        d.insert("kind".into(), string_value(&self.kind));
        d.insert("entity_ids".into(), owned_value(ids)?);
        d.insert("source".into(), string_value(&self.source));
        d.insert(
            "created_at".into(),
            owned_value(self.created_at.as_micros())?,
        );
        d.insert("labels".into(), label_value(self.labels)?);
        d.insert(
            "task_id".into(),
            string_value(self.task_id.as_ref().map_or("", TaskId::as_str)),
        );
        Ok(d)
    }

    /// Reads the metadata of a fact, for clients. A missing `labels` is
    /// `(untrusted, private)`: unlabelled data never reads as trusted or
    /// public (ADR-0012).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for wrong types, malformed values,
    /// a missing `created_at` or an unknown key.
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut kind = String::new();
        let mut entity_ids = Vec::new();
        let mut source = String::new();
        let mut created_at = None;
        let mut labels = Label::default();
        let mut task_id = None;
        for (key, value) in dict {
            match key.as_str() {
                "kind" => kind = dict_value(&key, value)?,
                "entity_ids" => {
                    entity_ids = parse_list(&key, &dict_value::<Vec<String>>(&key, value)?)?;
                }
                "source" => source = dict_value(&key, value)?,
                "created_at" => created_at = Timestamp::from_wire(dict_value(&key, value)?),
                "labels" => labels = dict_label(&key, value)?,
                "task_id" => {
                    let s: String = dict_value(&key, value)?;
                    task_id = if s.is_empty() {
                        None
                    } else {
                        Some(parse_arg(&key, &s)?)
                    };
                }
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(Self {
            kind,
            entity_ids,
            source,
            created_at: created_at.ok_or_else(|| Error::invalid("fact has no created_at"))?,
            labels,
            task_id,
        })
    }
}

/// One result of `Search`.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchResult {
    /// The fact.
    pub fact_id: FactId,
    /// Its score.
    pub score: f64,
    /// Its text.
    pub text: String,
    /// Its metadata.
    pub metadata: FactMetadata,
}

/// One result of `Search` on the wire: `(fact_id, score, text, metadata)`.
pub type WireSearchResult = (String, f64, String, Dict);

/// One item of `ListEntities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntitySummary {
    /// Entity ID.
    pub id: EntityId,
    /// Its kind.
    pub kind: EntityKind,
    /// Its name.
    pub name: String,
}

/// One item of `ListEntities` on the wire: `(entity_id, kind, name)`.
pub type WireEntitySummary = (String, String, String);

/// The metadata of `CreateEntity`. Revision 1 defines no keys, so any key is
/// refused; the argument exists for compatible additions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntityMetadata;

impl EntityMetadata {
    /// Reads the metadata: it must be empty.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for any key.
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        match dict.into_keys().next() {
            Some(key) => Err(unknown_key(&key)),
            None => Ok(Self),
        }
    }
}

/// The options of `Export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExportOptions {
    /// `include_embeddings`.
    pub include_embeddings: bool,
}

impl ExportOptions {
    /// Reads the options, refusing unknown keys and wrong types.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`].
    pub fn from_dict(dict: Dict) -> Result<Self, Error> {
        let mut o = Self::default();
        for (key, value) in dict {
            match key.as_str() {
                "include_embeddings" => o.include_embeddings = dict_value(&key, value)?,
                _ => return Err(unknown_key(&key)),
            }
        }
        Ok(o)
    }

    /// The options as `Export` takes them.
    ///
    /// # Errors
    ///
    /// As [`owned_value`].
    pub fn to_dict(self) -> Result<Dict, Error> {
        let mut d = Dict::new();
        if self.include_embeddings {
            d.insert("include_embeddings".into(), owned_value(true)?);
        }
        Ok(d)
    }
}

/// The service behind `org.atenia.Memory1`, implemented by atenia-memd.
pub trait Memory1Service: Send + Sync + 'static {
    /// `Search`.
    fn search(
        &self,
        caller: Caller,
        query: String,
        options: SearchOptions,
    ) -> impl Future<Output = Result<Vec<SearchResult>, Error>> + Send;

    /// `Remember`.
    fn remember(
        &self,
        caller: Caller,
        text: String,
        metadata: RememberMetadata,
    ) -> impl Future<Output = Result<FactId, Error>> + Send;

    /// `GetFact`.
    fn get_fact(
        &self,
        caller: Caller,
        fact_id: FactId,
    ) -> impl Future<Output = Result<(String, FactMetadata), Error>> + Send;

    /// `ListEntities`.
    fn list_entities(
        &self,
        caller: Caller,
        kind: EntityKind,
        cursor: String,
        limit: u32,
    ) -> impl Future<Output = Result<Page<EntitySummary>, Error>> + Send;

    /// `CreateEntity`.
    fn create_entity(
        &self,
        caller: Caller,
        kind: EntityKind,
        name: String,
        metadata: EntityMetadata,
    ) -> impl Future<Output = Result<EntityId, Error>> + Send;

    /// `Forget`: hard delete, returns when the deletion is committed and
    /// memd's store is scrubbed. [`Error::ScrubPending`] when the facts are
    /// deleted but the scrub could not complete (ADR-0015 section 8).
    fn forget(
        &self,
        caller: Caller,
        fact_ids: Vec<FactId>,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `ForgetEntity`.
    fn forget_entity(
        &self,
        caller: Caller,
        entity_id: EntityId,
        with_facts: bool,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Export`: JSON Lines to `fd`.
    fn export(
        &self,
        caller: Caller,
        fd: OwnedFd,
        options: ExportOptions,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// `Version` property.
    fn version(&self) -> u32;

    /// `FactCount` property.
    fn fact_count(&self) -> impl Future<Output = Result<u64, Error>> + Send;

    /// `EmbeddingModel` property; `None` if none is available.
    fn embedding_model(&self) -> impl Future<Output = Result<Option<String>, Error>> + Send;

    /// `Status` property.
    fn status(&self) -> impl Future<Output = Result<MemoryStatus, Error>> + Send;
}

/// The zbus server of `org.atenia.Memory1` for a [`Memory1Service`], to
/// register at [`PATH`].
#[derive(Debug)]
pub struct Memory1Server<S> {
    service: S,
}

impl<S> Memory1Server<S> {
    /// A server for `service`.
    pub const fn new(service: S) -> Self {
        Self { service }
    }

    /// The service.
    pub const fn service(&self) -> &S {
        &self.service
    }
}

#[interface(name = "org.atenia.Memory1", introspection_docs = false)]
impl<S: Memory1Service> Memory1Server<S> {
    #[zbus(out_args("results"))]
    async fn search(
        &self,
        query: String,
        options: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Vec<WireSearchResult>, Error> {
        let options = SearchOptions::from_dict(options)?;
        self.service
            .search(Caller::from_header(&header), query, options)
            .await?
            .into_iter()
            .map(|r| Ok((r.fact_id.into(), r.score, r.text, r.metadata.to_dict()?)))
            .collect()
    }

    #[zbus(out_args("fact_id"))]
    async fn remember(
        &self,
        text: String,
        metadata: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        let metadata = RememberMetadata::from_dict(metadata)?;
        let id = self
            .service
            .remember(Caller::from_header(&header), text, metadata)
            .await?;
        Ok(id.into())
    }

    #[zbus(out_args("text", "metadata"))]
    async fn get_fact(
        &self,
        fact_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(String, Dict), Error> {
        let fact_id = parse_arg("fact_id", &fact_id)?;
        let (text, metadata) = self
            .service
            .get_fact(Caller::from_header(&header), fact_id)
            .await?;
        Ok((text, metadata.to_dict()?))
    }

    #[zbus(out_args("entities", "next_cursor"))]
    async fn list_entities(
        &self,
        kind: String,
        cursor: String,
        limit: u32,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<WireEntitySummary>, String), Error> {
        let kind = parse_arg("kind", &kind)?;
        let page = self
            .service
            .list_entities(Caller::from_header(&header), kind, cursor, limit)
            .await?;
        let next = page.wire_cursor();
        let items = page
            .items
            .into_iter()
            .map(|e| (e.id.into(), e.kind.as_str().to_owned(), e.name))
            .collect();
        Ok((items, next))
    }

    #[zbus(out_args("entity_id"))]
    async fn create_entity(
        &self,
        kind: String,
        name: String,
        metadata: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, Error> {
        let kind = parse_arg("kind", &kind)?;
        let metadata = EntityMetadata::from_dict(metadata)?;
        let id = self
            .service
            .create_entity(Caller::from_header(&header), kind, name, metadata)
            .await?;
        Ok(id.into())
    }

    async fn forget(
        &self,
        fact_ids: Vec<String>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let fact_ids = parse_list("fact_ids", &fact_ids)?;
        self.service
            .forget(Caller::from_header(&header), fact_ids)
            .await
    }

    async fn forget_entity(
        &self,
        entity_id: String,
        with_facts: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let entity_id = parse_arg("entity_id", &entity_id)?;
        self.service
            .forget_entity(Caller::from_header(&header), entity_id, with_facts)
            .await
    }

    async fn export(
        &self,
        fd: zbus::OwnedFd,
        options: Dict,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        let options = ExportOptions::from_dict(options)?;
        self.service
            .export(Caller::from_header(&header), fd.into(), options)
            .await
    }

    #[zbus(property(emits_changed_signal = "const"))]
    fn version(&self) -> u32 {
        self.service.version()
    }

    #[zbus(property)]
    async fn fact_count(&self) -> Result<u64, Error> {
        self.service.fact_count().await
    }

    #[zbus(property)]
    async fn embedding_model(&self) -> Result<String, Error> {
        Ok(self.service.embedding_model().await?.unwrap_or_default())
    }

    #[zbus(property)]
    async fn status(&self) -> Result<String, Error> {
        Ok(self.service.status().await?.as_str().to_owned())
    }
}

/// Client of `org.atenia.Memory1`.
#[proxy(
    interface = "org.atenia.Memory1",
    default_service = "org.atenia.Memory1",
    default_path = "/org/atenia/Memory1"
)]
pub trait Memory1 {
    /// `Search(in s query, in a{sv} options, out a(sdsa{sv}) results)`.
    fn search(&self, query: &str, options: &Dict) -> Result<Vec<WireSearchResult>, Error>;

    /// `Remember(in s text, in a{sv} metadata, out s fact_id)`.
    fn remember(&self, text: &str, metadata: &Dict) -> Result<String, Error>;

    /// `GetFact(in s fact_id, out s text, out a{sv} metadata)`.
    fn get_fact(&self, fact_id: &str) -> Result<(String, Dict), Error>;

    /// `ListEntities(in s kind, in s cursor, in u limit, out a(sss) entities, out s next_cursor)`.
    fn list_entities(
        &self,
        kind: &str,
        cursor: &str,
        limit: u32,
    ) -> Result<(Vec<WireEntitySummary>, String), Error>;

    /// `CreateEntity(in s kind, in s name, in a{sv} metadata, out s entity_id)`.
    fn create_entity(&self, kind: &str, name: &str, metadata: &Dict) -> Result<String, Error>;

    /// `Forget(in as fact_ids)`.
    fn forget(&self, fact_ids: &[&str]) -> Result<(), Error>;

    /// `ForgetEntity(in s entity_id, in b with_facts)`.
    fn forget_entity(&self, entity_id: &str, with_facts: bool) -> Result<(), Error>;

    /// `Export(in h fd, in a{sv} options)`.
    fn export(&self, fd: zbus::Fd<'_>, options: &Dict) -> Result<(), Error>;

    /// `Version` property.
    #[zbus(property)]
    fn version(&self) -> zbus::Result<u32>;
    /// `FactCount` property.
    #[zbus(property)]
    fn fact_count(&self) -> zbus::Result<u64>;
    /// `EmbeddingModel` property.
    #[zbus(property)]
    fn embedding_model(&self) -> zbus::Result<String>;
    /// `Status` property.
    #[zbus(property)]
    fn status(&self) -> zbus::Result<String>;
}
