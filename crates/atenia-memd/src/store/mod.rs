//! memd's store: entities, facts with provenance and their vectors in one
//! SQLite database, `$XDG_DATA_HOME/atenia/memory/memory.sqlite`.
//!
//! The rules of ADR-0015 section 8 (threat model C57) are enforced here:
//!
//! * **Ordinary tables.** `secure_delete = ON` on the connection before any
//!   write, so SQLite overwrites deleted content with zeros, and
//!   `temp_store = MEMORY`, so sorts, statement journals and `VACUUM`'s
//!   temporary database never reach a file outside the store (issue #33).
//! * **Virtual tables.** The only one is the vector index `fact_vectors`, a
//!   sqlite-vec `vec0` table of the pinned version ([`crate::vector`]) with
//!   one flat vector column and no metadata, partition or auxiliary column:
//!   its delete path zeroes the vector's bytes in its chunk. There is no
//!   full-text table; keyword search reads the facts table.
//! * **Journal.** `journal_mode = WAL`. After a `Forget` or `ForgetEntity`
//!   commits, memd runs `VACUUM` and then `wal_checkpoint(TRUNCATE)`, and
//!   the scrub is complete only when the checkpoint was not blocked and the
//!   `-wal` file is zero bytes ([`Store::scrub`]). A scrub that cannot
//!   complete is retried a bounded number of times, then reported as pending
//!   (issue #40) and retried later and at the next start. The pending mark
//!   is stored with the delete and removed only after the checkpoint, so
//!   the scrub is pending exactly while a delete is not scrubbed.
//!
//! Nothing in this module logs or returns the text of a fact, an entity's
//! name or a source (issue #41): errors name what was read and why it is
//! invalid, never the value.
//!
//! The store is synchronous; the service runs it on blocking threads.

#[cfg(test)]
mod tests;

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atenia_proto::Error;
use atenia_proto::dbus::memory::{EntityKind, EntitySummary, FactMetadata};
use atenia_proto::id::{EntityId, FactId, TaskId};
use atenia_proto::label::Label;
use atenia_proto::time::Timestamp;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};

use crate::embed::Embedding;
use crate::vector;

/// File name of the database in `$XDG_DATA_HOME/atenia/memory`.
pub const FILE_NAME: &str = "memory.sqlite";

/// `PRAGMA application_id` of memd's database: "ATMD".
pub const APPLICATION_ID: i32 = 0x4154_4d44;

/// The migrations, in order: migration `n` (from 1) brings the schema to
/// version `n`.
const MIGRATIONS: &[&str] = &[include_str!("schema-1.sql")];

/// The schema version this memd writes.
pub const SCHEMA_VERSION: usize = MIGRATIONS.len();

/// How many times [`Store::forget`] and [`Store::forget_entity`] try the
/// scrub before they report it pending (issue #40).
pub const SCRUB_ATTEMPTS: u32 = 5;

/// The pause before the first retry of a blocked scrub; it doubles for each
/// later one, so the attempts take about 0.75 s besides the busy timeout.
const SCRUB_BACKOFF: Duration = Duration::from_millis(50);

/// How long a checkpoint waits for readers before it reports itself
/// blocked. Short, because a reader memd does not control may never end.
const BUSY_TIMEOUT: Duration = Duration::from_millis(50);

/// Errors of the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failed.
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// sqlite-vec could not be registered.
    #[error(transparent)]
    Vector(#[from] vector::VectorError),
    /// A file of the store could not be prepared or read.
    #[error("{}: {source}", .path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What failed.
        #[source]
        source: io::Error,
    },
    /// The database was written by a newer memd.
    #[error("the database has schema version {found}; this memd knows versions up to {known}")]
    Newer {
        /// Its version.
        found: i64,
        /// Ours.
        known: usize,
    },
    /// The file is a SQLite database, but not memd's.
    #[error("the database's application_id is {0:#x}, not memd's")]
    NotOurs(i32),
    /// A setting did not take effect.
    #[error("PRAGMA {pragma} answered {found:?}")]
    Pragma {
        /// The pragma.
        pragma: &'static str,
        /// What SQLite answered.
        found: String,
    },
    /// A stored value does not parse. The error names what was read, never
    /// its text, because it may be logged (issue #41).
    #[error("the database holds an invalid {0}")]
    Corrupt(&'static str),
    /// No fact with this ID.
    #[error("no fact {0}")]
    FactNotFound(FactId),
    /// An entity a fact names does not exist.
    #[error("no entity {0}")]
    UnknownEntity(EntityId),
    /// The rows are deleted, but the store is not yet scrubbed: the `VACUUM`
    /// failed or the checkpoint was blocked or left bytes in the `-wal`.
    #[error(
        "deleted, but not yet scrubbed (vacuum pending {vacuum}, checkpoint busy {busy}, {wal_bytes} bytes left in the write-ahead log)"
    )]
    ScrubIncomplete {
        /// Whether the `VACUUM` still has to run.
        vacuum: bool,
        /// The checkpoint's `busy` result.
        busy: i64,
        /// Size of the `-wal` file afterwards.
        wal_bytes: u64,
    },
}

impl From<StoreError> for Error {
    /// The D-Bus error for a store error. Failures that are not the
    /// caller's are `org.freedesktop.DBus.Error.Failed`, with a message that
    /// names no content.
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::FactNotFound(id) => Self::NotFound(format!("no fact {id}")),
            StoreError::UnknownEntity(id) => Self::InvalidArgument(format!("no entity {id}")),
            e @ StoreError::ScrubIncomplete { .. } => Self::ScrubPending(format!(
                "forgotten, not yet scrubbed; memd retries the scrub ({e})"
            )),
            other => zbus::fdo::Error::Failed(other.to_string()).into(),
        }
    }
}

/// A fact to store.
#[derive(Debug, Clone)]
pub struct NewFact<'a> {
    /// Its identifier.
    pub id: &'a FactId,
    /// Its text.
    pub text: &'a str,
    /// Its kind.
    pub kind: &'a str,
    /// Where it came from.
    pub source: &'a str,
    /// The label of the content it came from.
    pub labels: Label,
    /// The task that wrote it, if any.
    pub task_id: Option<&'a TaskId>,
    /// The entities it is about, in order, without repeats.
    pub entity_ids: &'a [EntityId],
    /// When it was stored.
    pub created_at: Timestamp,
}

/// A stored fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFact {
    /// Its identifier.
    pub id: FactId,
    /// Its text.
    pub text: String,
    /// Its provenance and entities.
    pub metadata: FactMetadata,
}

/// One search result.
#[derive(Debug, Clone, PartialEq)]
pub struct Scored {
    /// Its score, in `(0, 1]`.
    pub score: f64,
    /// The fact.
    pub fact: StoredFact,
}

/// A search.
#[derive(Debug, Clone)]
pub struct Query<'a> {
    /// Lower-case words to look for in the text.
    pub terms: &'a [String],
    /// The embedding of the query, if the local model gave one.
    pub embedding: Option<&'a Embedding>,
    /// Only facts of these kinds; empty for every kind.
    pub kinds: &'a [String],
    /// Only facts about this entity.
    pub entity: Option<&'a EntityId>,
    /// The lowest score returned.
    pub min_score: f64,
    /// The most results returned.
    pub limit: usize,
}

/// What storing a vector did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indexed {
    /// The vector is stored.
    Stored,
    /// The vector is stored, after the index was rebuilt for another model
    /// or another number of dimensions: every other fact needs a new vector.
    Reset,
    /// The fact was forgotten in the meantime; nothing is stored.
    Gone,
}

/// What [`Store::follow_model`] did to the vector index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexChange {
    /// The index was already of this model and these dimensions.
    Same,
    /// There was no index; an empty one was created, and facts set aside
    /// wait for a vector again.
    Created,
    /// The index was of another model or other dimensions: it was rebuilt
    /// empty, and every fact waits for a new vector.
    Rebuilt,
}

/// One entity in an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityRecord {
    /// Its identifier.
    pub id: EntityId,
    /// Its kind.
    pub kind: EntityKind,
    /// Its name.
    pub name: String,
    /// When it was created.
    pub created_at: Timestamp,
}

/// One fact in an export.
#[derive(Debug, Clone, PartialEq)]
pub struct FactRecord {
    /// The fact.
    pub fact: StoredFact,
    /// Its vector's bytes (little-endian float32), when asked for and
    /// present.
    pub embedding: Option<Vec<u8>>,
}

/// What an export holds: the entities and facts stored when it began, read
/// in one statement ([`Store::export_scope`]). Sequence numbers are never
/// given again (`AUTOINCREMENT`), so a row stored later is never in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportScope {
    /// The model and dimensions of the stored vectors, if any.
    pub index: Option<(String, usize)>,
    /// The highest entity sequence number; 0 without entities.
    pub last_entity: i64,
    /// The highest fact sequence number; 0 without facts.
    pub last_fact: i64,
}

/// The scrub work left after a delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Scrub {
    /// `VACUUM` has to run.
    vacuum: bool,
    /// The write-ahead log has to be checkpointed and truncated.
    checkpoint: bool,
}

/// The memory store.
#[derive(Debug)]
pub struct Store {
    /// Declared first, so it closes before [`Store::held`].
    conn: Connection,
    path: PathBuf,
    scrub: Scrub,
    /// The descriptors [`Store::open`] opened itself on the database and
    /// its companions, kept open until the connection has closed. Record
    /// locks belong to the process: closing any descriptor of a file drops
    /// every lock the process holds on it (fcntl(2)), and so the lock
    /// SQLite keeps on the database and the ones it keeps in the `-shm` to
    /// tell other programs memd is using the log.
    held: Vec<std::fs::File>,
}

impl Store {
    /// Opens (or creates) the database at `path`, registers sqlite-vec,
    /// applies the settings and the migrations, and completes a scrub that a
    /// crash or a blocked checkpoint left pending.
    ///
    /// The file is created with mode `0600`, and an existing one of memd's
    /// is set to it; the path must not be a symbolic link. A database of
    /// another program or of a newer memd is refused before anything
    /// persistent is changed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the file cannot be opened, is not memd's,
    /// was written by a newer memd, or a setting does not take effect. A
    /// scrub that stays blocked is not an error here: the store opens with
    /// it pending ([`Store::scrub_pending`]).
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let io = |source| StoreError::Io {
            path: path.to_owned(),
            source,
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(path)
            .map_err(io)?;
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let mut store = Self {
            conn,
            path: path.to_owned(),
            scrub: Scrub::default(),
            held: Vec::new(),
        };
        store.configure_connection()?;
        vector::register(&store.conn)?;
        // Reading the version opens the log of a store already in WAL mode,
        // so from here on the connection holds locks on these files and
        // memd's own descriptors stay open (Store::held).
        let applied = store.applied_version()?;
        // Only now is the file known to be memd's (or new).
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(io)?;
        store.held.push(file);
        for companion in [store.wal_path(), store.shm_path()] {
            if let Some(file) = tighten_if_present(&companion)? {
                store.held.push(file);
            }
        }
        store.expect_pragma("journal_mode", "WAL", "wal")?;
        store.migrate(applied)?;
        // A delete whose scrub never completed (memd stopped before its
        // VACUUM or its checkpoint) is scrubbed again now. Without the mark
        // nothing is pending, whoever else has the store open: a reader of
        // another program blocks only a checkpoint memd needs (#40).
        let marked = store.marked()?;
        store.scrub = Scrub {
            vacuum: marked,
            checkpoint: marked,
        };
        match store.scrub() {
            Ok(()) | Err(StoreError::ScrubIncomplete { .. }) => Ok(store),
            Err(e) => Err(e),
        }
    }

    /// The database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path of the write-ahead log.
    #[must_use]
    pub fn wal_path(&self) -> PathBuf {
        companion(&self.path, "-wal")
    }

    /// The path of the write-ahead log's shared-memory index.
    #[must_use]
    pub fn shm_path(&self) -> PathBuf {
        companion(&self.path, "-shm")
    }

    /// The settings of this connection (ADR-0015 section 8). None of them is
    /// stored in the file, so they are applied before the file is known to
    /// be memd's.
    fn configure_connection(&self) -> Result<(), StoreError> {
        // secure_delete before anything is written, so no deleted content
        // is ever left in database pages.
        self.expect_pragma("secure_delete", "ON", "1")?;
        // Sorts, statement journals and VACUUM's temporary database stay in
        // memory, so no content reaches a file outside the store (#33).
        self.expect_pragma("temp_store", "MEMORY", "2")?;
        self.expect_pragma("synchronous", "FULL", "2")?;
        self.expect_pragma("foreign_keys", "ON", "1")?;
        // Before the schema is first read.
        self.expect_pragma("trusted_schema", "OFF", "0")?;
        self.conn.busy_timeout(BUSY_TIMEOUT)?;
        Ok(())
    }

    /// Sets `pragma` to `value` and checks that reading it back gives
    /// `expected`.
    fn expect_pragma(
        &self,
        pragma: &'static str,
        value: &str,
        expected: &str,
    ) -> Result<(), StoreError> {
        self.conn.pragma_update(None, pragma, value)?;
        let found = self.pragma(pragma)?;
        if found == expected {
            Ok(())
        } else {
            Err(StoreError::Pragma { pragma, found })
        }
    }

    /// The value of `pragma` on this connection, in lower case.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if it cannot be read.
    pub fn pragma(&self, pragma: &str) -> Result<String, StoreError> {
        Ok(self
            .conn
            .query_row(&format!("PRAGMA {pragma}"), [], |r| {
                r.get::<_, rusqlite::types::Value>(0)
            })
            .map(|v| match v {
                rusqlite::types::Value::Integer(i) => i.to_string(),
                rusqlite::types::Value::Text(t) => t.to_lowercase(),
                other => format!("{other:?}"),
            })?)
    }

    /// The schema version of a database that is memd's, or 0 for a new one.
    /// Reads only.
    fn applied_version(&self) -> Result<usize, StoreError> {
        let version: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        let id: i32 = self
            .conn
            .pragma_query_value(None, "application_id", |r| r.get(0))?;
        if id != APPLICATION_ID {
            let objects: i64 =
                self.conn
                    .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
            if id != 0 || version != 0 || objects != 0 {
                return Err(StoreError::NotOurs(id));
            }
        }
        let newer = || StoreError::Newer {
            found: version,
            known: SCHEMA_VERSION,
        };
        let applied = usize::try_from(version).map_err(|_| newer())?;
        if applied > SCHEMA_VERSION {
            return Err(newer());
        }
        Ok(applied)
    }

    /// Brings the schema from version `applied` to [`SCHEMA_VERSION`], one
    /// transaction per step.
    fn migrate(&mut self, applied: usize) -> Result<(), StoreError> {
        for (index, sql) in MIGRATIONS.iter().enumerate().skip(applied) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            let version =
                i64::try_from(index + 1).map_err(|_| StoreError::Corrupt("schema version"))?;
            tx.pragma_update(None, "user_version", version)?;
            tx.commit()?;
            tracing::info!(schema_version = index + 1, "migrated the memory store");
        }
        Ok(())
    }

    /// `PRAGMA integrity_check`: `"ok"` for a sound database.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the check cannot run.
    pub fn integrity_check(&self) -> Result<String, StoreError> {
        let mut stmt = self.conn.prepare("PRAGMA integrity_check")?;
        let lines = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(lines.join("\n"))
    }

    // ------------------------------------------------------------ entities

    /// Stores an entity.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if it cannot be written.
    pub fn create_entity(
        &mut self,
        id: &EntityId,
        kind: EntityKind,
        name: &str,
        created_at: Timestamp,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO entities (id, kind, name, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id.as_str(), kind.as_str(), name, sql_time(created_at)?],
        )?;
        Ok(())
    }

    /// Up to `limit` entities of `kind` after `after`, in identifier order,
    /// and whether more follow.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if they cannot be read.
    pub fn list_entities(
        &self,
        kind: EntityKind,
        after: Option<&EntityId>,
        limit: u32,
    ) -> Result<(Vec<EntitySummary>, bool), StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, name FROM entities WHERE kind = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![
            kind.as_str(),
            after.map_or("", EntityId::as_str),
            i64::from(limit) + 1
        ])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(EntitySummary {
                id: parse_stored("entity id", &row.get::<_, String>(0)?)?,
                kind,
                name: row.get(1)?,
            });
        }
        let more = items.len() > limit as usize;
        items.truncate(limit as usize);
        Ok((items, more))
    }

    /// The sequence number of each entity, in order.
    fn entity_seqs(tx: &Transaction<'_>, ids: &[EntityId]) -> Result<Vec<i64>, StoreError> {
        let mut stmt = tx.prepare_cached("SELECT seq FROM entities WHERE id = ?1")?;
        ids.iter()
            .map(|id| {
                stmt.query_row([id.as_str()], |r| r.get(0))
                    .optional()?
                    .ok_or_else(|| StoreError::UnknownEntity(id.clone()))
            })
            .collect()
    }

    // --------------------------------------------------------------- facts

    /// Stores a fact, without its vector.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnknownEntity`] if an entity does not exist,
    /// and [`StoreError::Sqlite`] if the fact cannot be written.
    pub fn remember(&mut self, fact: &NewFact<'_>) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let entities = Self::entity_seqs(&tx, fact.entity_ids)?;
        tx.execute(
            "INSERT INTO facts (id, kind, text, source, created_at, integrity, confidentiality, task_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                fact.id.as_str(),
                fact.kind,
                fact.text,
                fact.source,
                sql_time(fact.created_at)?,
                fact.labels.integrity.as_str(),
                fact.labels.confidentiality.as_str(),
                fact.task_id.map(TaskId::as_str),
            ],
        )?;
        let seq = tx.last_insert_rowid();
        {
            let mut link = tx.prepare_cached(
                "INSERT INTO fact_entities (fact_seq, entity_seq, position) VALUES (?1, ?2, ?3)",
            )?;
            for (position, entity) in entities.iter().enumerate() {
                let position =
                    i64::try_from(position).map_err(|_| StoreError::Corrupt("entity position"))?;
                link.execute(params![seq, entity, position])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The fact with this ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::FactNotFound`] if there is none.
    pub fn get_fact(&self, id: &FactId) -> Result<StoredFact, StoreError> {
        let seq: i64 = self
            .conn
            .query_row("SELECT seq FROM facts WHERE id = ?1", [id.as_str()], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| StoreError::FactNotFound(id.clone()))?;
        self.read_fact(seq)
    }

    /// The fact at `seq`, with its entities.
    fn read_fact(&self, seq: i64) -> Result<StoredFact, StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, kind, text, source, created_at, integrity, confidentiality, task_id \
             FROM facts WHERE seq = ?1",
        )?;
        let (id, kind, text, source, created_at, integrity, confidentiality, task_id) = stmt
            .query_row([seq], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })?;
        let mut links = self.conn.prepare_cached(
            "SELECT e.id FROM fact_entities fe JOIN entities e ON e.seq = fe.entity_seq \
             WHERE fe.fact_seq = ?1 ORDER BY fe.position",
        )?;
        let entity_ids = links
            .query_map([seq], |r| r.get::<_, String>(0))?
            .map(|id| parse_stored("entity id", &id?))
            .collect::<Result<Vec<EntityId>, _>>()?;
        let labels = Label::from_wire(&integrity, &confidentiality)
            .map_err(|_| StoreError::Corrupt("label"))?;
        Ok(StoredFact {
            id: parse_stored("fact id", &id)?,
            text,
            metadata: FactMetadata {
                kind,
                entity_ids,
                source,
                created_at: read_time(created_at)?,
                labels,
                task_id: task_id.map(|t| parse_stored("task id", &t)).transpose()?,
            },
        })
    }

    /// Number of stored facts.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be read.
    pub fn fact_count(&self) -> Result<u64, StoreError> {
        let n: i64 = self
            .conn
            .query_row("SELECT count(*) FROM facts", [], |r| r.get(0))?;
        u64::try_from(n).map_err(|_| StoreError::Corrupt("count"))
    }

    // ------------------------------------------------------------- vectors

    /// The model and dimensions of the stored vectors, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be read.
    pub fn index(&self) -> Result<Option<(String, usize)>, StoreError> {
        let row: Option<(String, i64)> = self
            .conn
            .query_row("SELECT model, dims FROM embedding_index", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        row.map(|(model, dims)| {
            usize::try_from(dims)
                .map(|d| (model, d))
                .map_err(|_| StoreError::Corrupt("dimensions"))
        })
        .transpose()
    }

    /// Up to `limit` facts without a vector in the current index, oldest
    /// first: their IDs and texts, for the indexer.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if they cannot be read.
    pub fn unindexed(&self, limit: u32) -> Result<Vec<(FactId, String)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, text FROM facts WHERE indexed = 0 ORDER BY seq LIMIT ?1")?;
        stmt.query_map([i64::from(limit)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .map(|row| {
            let (id, text) = row?;
            Ok((parse_stored("fact id", &id)?, text))
        })
        .collect()
    }

    /// Number of facts without a vector in the current index.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be read.
    pub fn unindexed_count(&self) -> Result<u64, StoreError> {
        let n: i64 =
            self.conn
                .query_row("SELECT count(*) FROM facts WHERE indexed = 0", [], |r| {
                    r.get(0)
                })?;
        u64::try_from(n).map_err(|_| StoreError::Corrupt("count"))
    }

    /// Sets a fact aside that the local model gives no embedding for, so the
    /// indexer does not ask again until the index is rebuilt.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be written.
    pub fn set_unindexable(&mut self, id: &FactId) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE facts SET indexed = 2 WHERE id = ?1 AND indexed = 0",
            [id.as_str()],
        )?;
        Ok(())
    }

    /// Makes the vector index the one of `model` with `dims` dimensions:
    /// the model the local model serves now. An index of another model or
    /// other dimensions is dropped and created empty for this one, in one
    /// transaction, so every fact waits for a new vector and `Status` is
    /// `indexing` until each has one. Without an index, an empty one is
    /// created and facts set aside are tried again: they were set aside
    /// before memd knew which model refused them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be read or written.
    pub fn follow_model(&mut self, model: &str, dims: usize) -> Result<IndexChange, StoreError> {
        let tx = self.conn.transaction()?;
        let change = Self::target_index(&tx, model, dims)?;
        tx.commit()?;
        Ok(change)
    }

    /// The work of [`Store::follow_model`], inside the caller's transaction.
    fn target_index(
        tx: &Transaction<'_>,
        model: &str,
        dims: usize,
    ) -> Result<IndexChange, StoreError> {
        let dims_sql = i64::try_from(dims).map_err(|_| StoreError::Corrupt("dimensions"))?;
        let current: Option<(String, i64)> = tx
            .query_row("SELECT model, dims FROM embedding_index", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let change = match &current {
            Some((m, d)) if m == model && *d == dims_sql => return Ok(IndexChange::Same),
            Some(_) => {
                tx.execute_batch("DROP TABLE fact_vectors;")?;
                IndexChange::Rebuilt
            }
            None => IndexChange::Created,
        };
        tx.execute("UPDATE facts SET indexed = 0", [])?;
        // One flat float32 column and nothing else (ADR-0015 section 8):
        // no INDEXED BY, no metadata, partition or auxiliary columns.
        tx.execute_batch(&format!(
            "CREATE VIRTUAL TABLE fact_vectors USING vec0(embedding float[{dims}] distance_metric=cosine);"
        ))?;
        tx.execute(
            "INSERT OR REPLACE INTO embedding_index (only, model, dims) VALUES (1, ?1, ?2)",
            params![model, dims_sql],
        )?;
        Ok(change)
    }

    /// Stores the vector of a fact. If the index holds vectors of another
    /// model or another number of dimensions, it is rebuilt empty for this
    /// one first ([`Store::follow_model`]), and every fact needs a new
    /// vector.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be written.
    pub fn set_vector(
        &mut self,
        id: &FactId,
        embedding: &Embedding,
    ) -> Result<Indexed, StoreError> {
        let tx = self.conn.transaction()?;
        let seq: Option<i64> = tx
            .query_row("SELECT seq FROM facts WHERE id = ?1", [id.as_str()], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(seq) = seq else {
            return Ok(Indexed::Gone);
        };
        let change = Self::target_index(&tx, &embedding.model, embedding.values.len())?;
        tx.execute("DELETE FROM fact_vectors WHERE rowid = ?1", [seq])?;
        tx.execute(
            "INSERT INTO fact_vectors (rowid, embedding) VALUES (?1, ?2)",
            params![seq, embedding.to_bytes()],
        )?;
        tx.execute("UPDATE facts SET indexed = 1 WHERE seq = ?1", [seq])?;
        tx.commit()?;
        Ok(if change == IndexChange::Rebuilt {
            Indexed::Reset
        } else {
            Indexed::Stored
        })
    }

    // -------------------------------------------------------------- search

    /// The facts that match `query`, best first.
    ///
    /// A fact's score is the higher of two: the share of the query's words
    /// found in its text (case-insensitive), and, when the query has an
    /// embedding of the index's model and the fact has a vector, the cosine
    /// similarity of the two (negative similarity counts as 0). Facts that
    /// score 0 or less than `min_score` are left out; ties go to the newer
    /// fact.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read.
    pub fn search(&self, query: &Query<'_>) -> Result<Vec<Scored>, StoreError> {
        let vector = match (query.embedding, self.index()?) {
            (Some(e), Some((model, dims))) if e.model == model && e.values.len() == dims => {
                Some(e.to_bytes())
            }
            _ => None,
        };
        let kinds = if query.kinds.is_empty() {
            None
        } else {
            Some(serde_json::to_string(query.kinds).map_err(|_| StoreError::Corrupt("kinds"))?)
        };
        let distance = if vector.is_some() {
            "CASE WHEN f.indexed = 1 THEN \
             (SELECT vec_distance_cosine(v.embedding, ?3) FROM fact_vectors v WHERE v.rowid = f.seq) END"
        } else {
            "CASE WHEN ?3 IS NULL THEN NULL END"
        };
        let sql = format!(
            "SELECT f.seq, f.text, {distance} FROM facts f \
             WHERE (?1 IS NULL OR f.kind IN (SELECT value FROM json_each(?1))) \
             AND (?2 IS NULL OR EXISTS (SELECT 1 FROM fact_entities fe JOIN entities e \
                  ON e.seq = fe.entity_seq WHERE fe.fact_seq = f.seq AND e.id = ?2))"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query(params![kinds, query.entity.map(EntityId::as_str), vector])?;
        let mut scored: Vec<(f64, i64)> = Vec::new();
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let text: String = row.get(1)?;
            let distance: Option<f64> = row.get(2)?;
            let keyword = keyword_score(&text, query.terms);
            let semantic = distance.map_or(0.0, |d| (1.0 - d).clamp(0.0, 1.0));
            let score = keyword.max(semantic);
            if score > 0.0 && score >= query.min_score {
                scored.push((score, seq));
            }
        }
        drop(rows);
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(b.1.cmp(&a.1)));
        scored.truncate(query.limit);
        scored
            .into_iter()
            .map(|(score, seq)| {
                Ok(Scored {
                    score,
                    fact: self.read_fact(seq)?,
                })
            })
            .collect()
    }

    // -------------------------------------------------------------- forget

    /// Deletes the facts with these IDs, their vectors and their links to
    /// entities, and scrubs the store ([`Store::scrub`]). Unknown IDs are
    /// skipped, so forgetting twice is not an error. Returns how many facts
    /// were deleted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ScrubIncomplete`] when the facts are deleted
    /// but the scrub did not complete in [`SCRUB_ATTEMPTS`] attempts; it
    /// stays pending.
    pub fn forget(&mut self, ids: &[FactId]) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        let has_vectors = Self::has_vectors(&tx)?;
        let mut deleted = 0;
        for id in ids {
            let seq: Option<i64> = tx
                .query_row("SELECT seq FROM facts WHERE id = ?1", [id.as_str()], |r| {
                    r.get(0)
                })
                .optional()?;
            if let Some(seq) = seq {
                Self::delete_fact(&tx, seq, has_vectors)?;
                deleted += 1;
            }
        }
        Self::commit_delete(tx, deleted > 0)?;
        if deleted > 0 {
            self.needs_scrub();
        }
        self.scrub_with_retries()?;
        Ok(deleted)
    }

    /// Deletes an entity and, with `with_facts`, every fact about it (with
    /// their vectors); without, its facts stay and only their link to it is
    /// removed. Then scrubs the store as [`Store::forget`] does, because the
    /// entity's name is personal text too (issue #38). An unknown entity is
    /// skipped. Returns how many facts were deleted.
    ///
    /// # Errors
    ///
    /// As [`Store::forget`].
    pub fn forget_entity(&mut self, id: &EntityId, with_facts: bool) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        let seq: Option<i64> = tx
            .query_row(
                "SELECT seq FROM entities WHERE id = ?1",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        let mut deleted = 0;
        if let Some(seq) = seq {
            if with_facts {
                let has_vectors = Self::has_vectors(&tx)?;
                let facts: Vec<i64> = tx
                    .prepare("SELECT fact_seq FROM fact_entities WHERE entity_seq = ?1")?
                    .query_map([seq], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                for fact in facts {
                    Self::delete_fact(&tx, fact, has_vectors)?;
                    deleted += 1;
                }
            }
            // The links of facts that stay go with the entity (ON DELETE
            // CASCADE).
            tx.execute("DELETE FROM entities WHERE seq = ?1", [seq])?;
        }
        Self::commit_delete(tx, seq.is_some())?;
        if seq.is_some() {
            self.needs_scrub();
        }
        self.scrub_with_retries()?;
        Ok(deleted)
    }

    fn has_vectors(tx: &Transaction<'_>) -> Result<bool, StoreError> {
        Ok(tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'fact_vectors')",
            [],
            |r| r.get(0),
        )?)
    }

    /// Deletes one fact: its vector first (sqlite-vec zeroes the vector's
    /// bytes in its chunk), then the row, whose links go with it.
    fn delete_fact(tx: &Transaction<'_>, seq: i64, has_vectors: bool) -> Result<(), StoreError> {
        if has_vectors {
            tx.execute("DELETE FROM fact_vectors WHERE rowid = ?1", [seq])?;
        }
        tx.execute("DELETE FROM facts WHERE seq = ?1", [seq])?;
        Ok(())
    }

    /// Commits a delete. With `deleted`, the same transaction marks the
    /// scrub pending in the database, so that a memd stopped before its
    /// scrub completed runs it again at the next start; the caller then sets
    /// [`Store::scrub`]'s work with [`Store::needs_scrub`].
    fn commit_delete(tx: Transaction<'_>, deleted: bool) -> Result<(), StoreError> {
        if deleted {
            tx.execute("INSERT OR IGNORE INTO scrub_pending (only) VALUES (1)", [])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Records that a delete committed and the whole scrub is to run.
    fn needs_scrub(&mut self) {
        self.scrub = Scrub {
            vacuum: true,
            checkpoint: true,
        };
    }

    /// [`Store::scrub`], tried up to [`SCRUB_ATTEMPTS`] times with a short,
    /// growing pause while it is blocked.
    fn scrub_with_retries(&mut self) -> Result<(), StoreError> {
        let mut pause = SCRUB_BACKOFF;
        let mut attempt = 1;
        loop {
            match self.scrub() {
                Err(StoreError::ScrubIncomplete { .. }) if attempt < SCRUB_ATTEMPTS => {
                    std::thread::sleep(pause);
                    pause *= 2;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    /// Whether a delete still waits for its scrub.
    #[must_use]
    pub const fn scrub_pending(&self) -> bool {
        self.scrub.vacuum || self.scrub.checkpoint
    }

    /// Runs the scrub work that is pending, once: `VACUUM`, which rebuilds
    /// the file without free pages, then `wal_checkpoint(TRUNCATE)`, which
    /// copies every frame into the database and truncates the `-wal` to
    /// zero bytes (ADR-0015 section 8). Only then is the persistent mark
    /// removed; that removal writes to the log, which is checkpointed
    /// again. Nothing pending is success.
    ///
    /// memd has one connection and holds no statement open between calls,
    /// so no read transaction of its own can block the checkpoint; another
    /// process's can.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ScrubIncomplete`] if the `VACUUM` failed, a
    /// checkpoint was blocked or the log is not empty afterwards, or the
    /// mark could not be removed; the rest of the work stays pending.
    pub fn scrub(&mut self) -> Result<(), StoreError> {
        if self.scrub.vacuum {
            match self.conn.execute_batch("VACUUM") {
                Ok(()) => self.scrub.vacuum = false,
                Err(e) => {
                    tracing::warn!(error = %e, "the scrub's VACUUM failed; it stays pending");
                    return Err(StoreError::ScrubIncomplete {
                        vacuum: true,
                        busy: 0,
                        wal_bytes: self.wal_bytes()?,
                    });
                }
            }
        }
        if self.scrub.checkpoint {
            self.checkpoint()?;
            // The log now holds nothing of the delete. Removing the mark
            // writes the scrub_pending page to it (no content: VACUUM rebuilt
            // the file), and that frame is checkpointed too. If this second
            // checkpoint is blocked, the next attempt finds no mark and only
            // checkpoints.
            if self.marked()? {
                if let Err(e) = self.conn.execute("DELETE FROM scrub_pending", []) {
                    tracing::warn!(error = %e, "the scrub's mark was not removed; it stays pending");
                    return Err(StoreError::ScrubIncomplete {
                        vacuum: false,
                        busy: 0,
                        wal_bytes: self.wal_bytes()?,
                    });
                }
                self.checkpoint()?;
            }
            self.scrub.checkpoint = false;
        }
        Ok(())
    }

    /// Whether the persistent scrub mark is set.
    fn marked(&self) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT EXISTS (SELECT 1 FROM scrub_pending)", [], |r| {
                r.get(0)
            })?)
    }

    /// `wal_checkpoint(TRUNCATE)`, which must not be blocked and must leave
    /// the `-wal` empty.
    fn checkpoint(&self) -> Result<(), StoreError> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        let wal_bytes = self.wal_bytes()?;
        if busy != 0 || wal_bytes != 0 {
            return Err(StoreError::ScrubIncomplete {
                vacuum: false,
                busy,
                wal_bytes,
            });
        }
        Ok(())
    }

    /// Size of the `-wal` file; 0 if there is none.
    fn wal_bytes(&self) -> Result<u64, StoreError> {
        let wal = self.wal_path();
        match fs::metadata(&wal) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(source) => Err(StoreError::Io { path: wal, source }),
        }
    }

    // -------------------------------------------------------------- export

    /// What an export that begins now holds, read in one statement (so from
    /// one snapshot): the vector index, and the highest entity and fact
    /// sequence numbers.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if it cannot be read.
    pub fn export_scope(&self) -> Result<ExportScope, StoreError> {
        let (last_entity, last_fact, model, dims): (i64, i64, Option<String>, Option<i64>) =
            self.conn.query_row(
                "SELECT (SELECT coalesce(max(seq), 0) FROM entities), \
                        (SELECT coalesce(max(seq), 0) FROM facts), \
                        (SELECT model FROM embedding_index), \
                        (SELECT dims FROM embedding_index)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let index = match (model, dims) {
            (Some(model), Some(dims)) => Some((
                model,
                usize::try_from(dims).map_err(|_| StoreError::Corrupt("dimensions"))?,
            )),
            (None, None) => None,
            _ => return Err(StoreError::Corrupt("embedding index")),
        };
        Ok(ExportScope {
            index,
            last_entity,
            last_fact,
        })
    }

    /// Up to `limit` entities with a sequence number above `after` and at
    /// most `through`, in order, with their sequence numbers.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if they cannot be read.
    pub fn entities_after(
        &self,
        after: i64,
        through: i64,
        limit: u32,
    ) -> Result<Vec<(i64, EntityRecord)>, StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT seq, id, kind, name, created_at FROM entities \
             WHERE seq > ?1 AND seq <= ?2 ORDER BY seq LIMIT ?3",
        )?;
        stmt.query_map(params![after, through, i64::from(limit)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?
        .map(|row| {
            let (seq, id, kind, name, created_at) = row?;
            Ok((
                seq,
                EntityRecord {
                    id: parse_stored("entity id", &id)?,
                    kind: parse_stored("entity kind", &kind)?,
                    name,
                    created_at: read_time(created_at)?,
                },
            ))
        })
        .collect()
    }

    /// Up to `limit` facts with a sequence number above `after` and at most
    /// `through`, in order, with their sequence numbers. With `vectors_of`,
    /// each fact's vector comes too, but only while the index holds vectors
    /// of that model and those dimensions: after a rebuild for another
    /// model, no vector is returned, so none contradicts an export's header.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if they cannot be read.
    pub fn facts_after(
        &self,
        after: i64,
        through: i64,
        limit: u32,
        vectors_of: Option<&(String, usize)>,
    ) -> Result<Vec<(i64, FactRecord)>, StoreError> {
        let embeddings = match vectors_of {
            Some(wanted) => self.index()?.as_ref() == Some(wanted),
            None => false,
        };
        let seqs: Vec<(i64, bool)> = self
            .conn
            .prepare_cached(
                "SELECT seq, indexed = 1 FROM facts \
                 WHERE seq > ?1 AND seq <= ?2 ORDER BY seq LIMIT ?3",
            )?
            .query_map(params![after, through, i64::from(limit)], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<Result<_, _>>()?;
        seqs.into_iter()
            .map(|(seq, indexed)| {
                let fact = self.read_fact(seq)?;
                let embedding = if embeddings && indexed {
                    self.conn
                        .query_row(
                            "SELECT embedding FROM fact_vectors WHERE rowid = ?1",
                            [seq],
                            |r| r.get::<_, Vec<u8>>(0),
                        )
                        .optional()?
                } else {
                    None
                };
                Ok((seq, FactRecord { fact, embedding }))
            })
            .collect()
    }
}

/// The share of `terms` found in `text`, ignoring case; 0 without terms.
fn keyword_score(text: &str, terms: &[String]) -> f64 {
    if terms.is_empty() {
        return 0.0;
    }
    let text = text.to_lowercase();
    let found = terms.iter().filter(|t| text.contains(t.as_str())).count();
    #[expect(
        clippy::cast_precision_loss,
        reason = "counts of query words are far below 2^52"
    )]
    let share = found as f64 / terms.len() as f64;
    share
}

/// `path` with `suffix` appended to its file name.
fn companion(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Sets the file at `path` to mode `0600` if it exists; a symbolic link
/// there is refused, as for the database itself. Returns the descriptor it
/// opened, which the caller keeps open ([`Store::held`]).
fn tighten_if_present(path: &Path) -> Result<Option<std::fs::File>, StoreError> {
    let failed = |source| StoreError::Io {
        path: path.to_owned(),
        source,
    };
    match OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
    {
        Ok(file) => {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(failed)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failed(e)),
    }
}

/// A timestamp as SQLite stores it.
fn sql_time(t: Timestamp) -> Result<i64, StoreError> {
    i64::try_from(t.as_micros()).map_err(|_| StoreError::Corrupt("timestamp"))
}

/// A stored timestamp.
fn read_time(micros: i64) -> Result<Timestamp, StoreError> {
    u64::try_from(micros)
        .ok()
        .and_then(|m| Timestamp::from_micros(m).ok())
        .ok_or(StoreError::Corrupt("timestamp"))
}

/// Parses a stored enumeration or identifier. The parser's message is left
/// out, because it may quote the stored text.
fn parse_stored<T: std::str::FromStr>(what: &'static str, s: &str) -> Result<T, StoreError> {
    s.parse().map_err(|_| StoreError::Corrupt(what))
}
