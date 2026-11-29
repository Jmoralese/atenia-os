//! taskd's store: tasks, their traces and their decisions in one SQLite
//! database (ADR-0016), `$XDG_STATE_HOME/atenia/tasks.sqlite`.
//!
//! The store is where the task lifecycle is enforced. Every change is one
//! SQLite transaction that checks the state machine of `atenia_proto::task`,
//! writes the new state and appends the matching trace event, so a crash
//! leaves either all of a change or none of it.
//!
//! * **Durability.** Write-ahead log (`journal_mode = WAL`) with
//!   `synchronous = FULL`: a change is on disk when its call returns, and a
//!   `kill -9` at any point leaves a consistent database.
//! * **Crash recovery** ([`Store::recover`]): when taskd starts, tasks whose
//!   units may still have been alive are `interrupted` (ADR-0004).
//! * **Limits** (ADR-0015 section 7): at most the configured bytes of trace
//!   per task; a trace event over the 1 MiB document limit is replaced by a
//!   note from taskd that says so.
//! * **Scrubbing** (ADR-0016): `secure_delete` on every connection, and after
//!   a task is deleted the write-ahead log is checkpointed and truncated, so
//!   the deleted text is in neither the database file nor its `-wal`.
//!
//! The store is synchronous; the service runs it on blocking threads.

mod decisions;
mod tasks;
mod trace;

#[cfg(test)]
mod tests;

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use atenia_proto::Error;
use atenia_proto::id::{DecisionId, TaskId};
use atenia_proto::task::{IllegalTransition, TaskState};
use atenia_proto::trace::TraceKind;
use rusqlite::{Connection, OpenFlags};

pub use decisions::{Answer, DecisionPage, Raised, Settled};
pub use tasks::{Deleted, NewTask, TaskPage, TaskRecord};
pub use trace::{Appended, MAX_TRACE_PAGE_BYTES};

/// File name of the database in `$XDG_STATE_HOME/atenia`.
pub const FILE_NAME: &str = "tasks.sqlite";

/// `PRAGMA application_id` of taskd's database: "ATKD".
pub const APPLICATION_ID: i32 = 0x4154_4b44;

/// The migrations, in order: migration `n` (from 1) brings the schema to
/// version `n`.
const MIGRATIONS: &[&str] = &[include_str!("schema-1.sql")];

/// The schema version this taskd writes.
pub const SCHEMA_VERSION: usize = MIGRATIONS.len();

/// Errors of the store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failed.
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A file next to the database could not be prepared or read.
    #[error("{}: {source}", .path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What failed.
        #[source]
        source: io::Error,
    },
    /// The database was written by a newer taskd.
    #[error("the database has schema version {found}; this taskd knows versions up to {known}")]
    Newer {
        /// Its version.
        found: i64,
        /// Ours.
        known: usize,
    },
    /// The file is a SQLite database, but not taskd's.
    #[error("the database's application_id is {0:#x}, not taskd's")]
    NotOurs(i32),
    /// A setting did not take effect.
    #[error("PRAGMA {pragma} answered {found:?}")]
    Pragma {
        /// The pragma.
        pragma: &'static str,
        /// What SQLite answered.
        found: String,
    },
    /// A stored value does not parse: the database was changed outside
    /// taskd, a bug wrote it, or a later taskd reads stricter than the one
    /// that wrote it. The error holds none of the value's text (only
    /// [`Flaw`]), because it is logged and taskd's logs carry no content
    /// (ADR-0016, issue #41).
    #[error("the database holds an invalid {what} ({flaw})")]
    Corrupt {
        /// What was being read.
        what: &'static str,
        /// Why it is invalid, without its text.
        flaw: Flaw,
    },
    /// No task with this ID.
    #[error("no task {0}")]
    TaskNotFound(TaskId),
    /// No decision with this ID.
    #[error("no decision {0}")]
    DecisionNotFound(DecisionId),
    /// The state machine does not allow it.
    #[error(transparent)]
    IllegalTransition(#[from] IllegalTransition),
    /// The decision is not `pending`, so it cannot be answered or expired.
    #[error("the decision is {0}; only a pending one is answered")]
    DecisionNotPending(atenia_proto::decision::DecisionState),
    /// The operation needs a final task (`Delete`, `Undo`, `GetResult`).
    #[error("the task is {0}, not in a final state")]
    NotFinal(TaskState),
    /// A change the store refuses for what it asks, not for the task's
    /// state (for example a decision that does not validate).
    #[error("{0}")]
    Invalid(String),
    /// The task's trace is at its limit; the task failed with `trace_limit`.
    #[error("the task's trace reached its limit of {limit} bytes")]
    TraceLimit {
        /// The limit.
        limit: u64,
    },
    /// Rows were deleted, but the write-ahead log could not be truncated, so
    /// it may still hold their content (ADR-0016). taskd checkpoints again
    /// at its next start.
    #[error(
        "deleted, but the write-ahead log is not yet scrubbed (checkpoint busy {busy}, {wal_bytes} bytes left)"
    )]
    ScrubIncomplete {
        /// The checkpoint's `busy` result.
        busy: i64,
        /// Size of the `-wal` file afterwards.
        wal_bytes: u64,
    },
}

impl StoreError {
    pub(crate) fn corrupt(what: &'static str, flaw: impl Into<Flaw>) -> Self {
        Self::Corrupt {
            what,
            flaw: flaw.into(),
        }
    }
}

/// What is wrong with a stored value, told without any of its text.
///
/// The messages of `serde_json` and of `atenia_proto` quote what they
/// refuse (a string of the wrong type, an unknown member's name, a schema
/// name), and a stored value is a request, a title, a trace payload or a
/// decision's arguments. A flaw keeps only the kind of error and where it
/// is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flaw {
    /// Text that is not JSON (`syntax`, `eof`), or JSON that does not match
    /// the type (`data`), at a line and column (both from 1; 0 when the
    /// error has no position).
    Json {
        /// `serde_json`'s category of the error.
        category: serde_json::error::Category,
        /// The line.
        line: usize,
        /// The column.
        column: usize,
    },
    /// A document over the document size limit, of this many bytes.
    TooLarge(usize),
    /// A document that is not a JSON object.
    NotAnObject,
    /// A document without the schema it should name, or with another one.
    Schema {
        /// The schema expected.
        expected: &'static str,
    },
    /// A number, timestamp, identifier or enumeration out of its range or
    /// format, or a document that does not validate.
    Value,
}

impl std::fmt::Display for Flaw {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use serde_json::error::Category;
        match self {
            Self::Json {
                category,
                line,
                column,
            } => {
                let category = match category {
                    Category::Io => "i/o",
                    Category::Syntax => "syntax",
                    Category::Data => "data",
                    Category::Eof => "eof",
                };
                write!(f, "JSON {category} error at line {line} column {column}")
            }
            Self::TooLarge(bytes) => write!(f, "a document of {bytes} bytes, over the limit"),
            Self::NotAnObject => f.write_str("a document that is not a JSON object"),
            Self::Schema { expected } => write!(f, "a document without schema {expected:?}"),
            Self::Value => f.write_str("a value out of range or format"),
        }
    }
}

impl From<&serde_json::Error> for Flaw {
    fn from(e: &serde_json::Error) -> Self {
        Self::Json {
            category: e.classify(),
            line: e.line(),
            column: e.column(),
        }
    }
}

impl From<&atenia_proto::document::DocumentError> for Flaw {
    fn from(e: &atenia_proto::document::DocumentError) -> Self {
        use atenia_proto::document::DocumentError;
        match e {
            DocumentError::TooLarge(bytes) => Self::TooLarge(*bytes),
            DocumentError::Json(e) => e.into(),
            DocumentError::NotAnObject => Self::NotAnObject,
            DocumentError::MissingSchema { expected }
            | DocumentError::WrongSchema { expected, .. } => Self::Schema { expected },
        }
    }
}

impl From<StoreError> for Error {
    /// The D-Bus error for a store error. Failures that are not the
    /// caller's are `org.freedesktop.DBus.Error.Failed`, with a message that
    /// names no content.
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::TaskNotFound(id) => Self::NotFound(format!("no task {id}")),
            StoreError::DecisionNotFound(id) => Self::NotFound(format!("no decision {id}")),
            StoreError::IllegalTransition(t) => t.into(),
            e @ (StoreError::NotFinal(_)
            | StoreError::TraceLimit { .. }
            | StoreError::DecisionNotPending(_)) => Self::IllegalTransition(e.to_string()),
            StoreError::Invalid(m) => Self::InvalidArgument(m),
            other => zbus::fdo::Error::Failed(other.to_string()).into(),
        }
    }
}

/// A change to one task, as the service publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    /// The task.
    pub task: TaskId,
    /// The state before.
    pub from: TaskState,
    /// The state after.
    pub to: TaskState,
    /// The decisions withdrawn by it.
    pub withdrawn: Vec<DecisionId>,
    /// The trace events it appended, in order.
    pub events: Vec<(u64, TraceKind)>,
}

/// The task store.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    path: PathBuf,
    trace_limit: u64,
    /// A `Delete` whose scrub did not complete; repeated before the next
    /// operation.
    scrub_pending: bool,
}

impl Store {
    /// Opens (or creates) the database at `path`, applies the settings and
    /// the migrations, and checkpoints the write-ahead log, which finishes a
    /// scrub that a crash interrupted.
    ///
    /// The file is created with mode `0600`, and an existing one of taskd's
    /// is set to it; the path must not be a symbolic link. `trace_limit` is
    /// the most bytes of trace stored per task.
    ///
    /// A database of another program or of a newer taskd is refused before
    /// anything persistent is changed (ADR-0016): neither its permissions
    /// nor its journal mode, which lives in the file's header.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the file cannot be opened, is not taskd's,
    /// was written by a newer taskd, or a setting does not take effect.
    pub fn open(path: &Path, trace_limit: u64) -> Result<Self, StoreError> {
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
            trace_limit,
            scrub_pending: false,
        };
        store.configure_connection()?;
        let applied = store.applied_version()?;
        // Only now is the file known to be taskd's (or new).
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(io)?;
        drop(file);
        // Reading a database in WAL mode made SQLite create its `-wal` and
        // `-shm` with the mode the file had then; files it creates from
        // here on take the tightened one.
        for companion in [store.wal_path(), store.shm_path()] {
            tighten_if_present(&companion)?;
        }
        store.configure_database()?;
        store.migrate(applied)?;
        // A crash between a delete's commit and its checkpoint left the
        // deleted content in the log; this removes it.
        store.checkpoint()?;
        Ok(store)
    }

    /// The database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path of the write-ahead log.
    #[must_use]
    pub fn wal_path(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push("-wal");
        PathBuf::from(name)
    }

    /// The path of the write-ahead log's shared-memory index.
    fn shm_path(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push("-shm");
        PathBuf::from(name)
    }

    /// The per-task trace limit in bytes.
    #[must_use]
    pub const fn trace_limit(&self) -> u64 {
        self.trace_limit
    }

    /// The settings of this connection (ADR-0016). None of them is stored
    /// in the file, so they are applied before the file is known to be
    /// taskd's.
    fn configure_connection(&self) -> Result<(), StoreError> {
        // secure_delete before anything is written, so no deleted content
        // is ever left in database pages.
        self.expect_pragma("secure_delete", "ON", "1")?;
        self.expect_pragma("synchronous", "FULL", "2")?;
        self.expect_pragma("foreign_keys", "ON", "1")?;
        // Sorts and temporary tables stay in memory, so no content reaches
        // a temporary file outside the scrubbed set.
        self.expect_pragma("temp_store", "MEMORY", "2")?;
        // Before the schema is first read, which `applied_version` does.
        self.expect_pragma("trusted_schema", "OFF", "0")?;
        Ok(())
    }

    /// The settings stored in the database file (ADR-0016): only for a
    /// database that is taskd's.
    fn configure_database(&self) -> Result<(), StoreError> {
        self.expect_pragma("journal_mode", "WAL", "wal")?;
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
        let found: String = self
            .conn
            .query_row(&format!("PRAGMA {pragma}"), [], |r| {
                r.get::<_, rusqlite::types::Value>(0)
            })
            .map(|v| match v {
                rusqlite::types::Value::Integer(i) => i.to_string(),
                rusqlite::types::Value::Text(t) => t.to_lowercase(),
                other => format!("{other:?}"),
            })?;
        if found == expected {
            Ok(())
        } else {
            Err(StoreError::Pragma { pragma, found })
        }
    }

    /// The schema version of a database that is taskd's, or 0 for a new
    /// one. Reads only; nothing is written.
    ///
    /// A database is taskd's when its `application_id` is
    /// [`APPLICATION_ID`]. Otherwise it is new when its `application_id`
    /// and `user_version` are 0 and it holds no schema object, and another
    /// program's in every other case.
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
            let version = i64::try_from(index + 1)
                .map_err(|_| StoreError::corrupt("schema version", Flaw::Value))?;
            tx.pragma_update(None, "user_version", version)?;
            tx.commit()?;
            tracing::info!(schema_version = index + 1, "migrated the task store");
        }
        Ok(())
    }

    /// The schema version of the open database.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if it cannot be read.
    pub fn schema_version(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?)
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

    /// Whether a deleted task still waits for its scrub.
    #[must_use]
    pub const fn scrub_pending(&self) -> bool {
        self.scrub_pending
    }

    /// Repeats the scrub of an earlier `Delete` that did not complete.
    ///
    /// # Errors
    ///
    /// As [`Store::checkpoint`]; the scrub stays pending.
    pub fn retry_scrub(&mut self) -> Result<(), StoreError> {
        if self.scrub_pending {
            self.checkpoint()?;
            self.scrub_pending = false;
        }
        Ok(())
    }

    /// Checkpoints the write-ahead log and truncates it to zero bytes
    /// (ADR-0016).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ScrubIncomplete`] if the checkpoint was blocked
    /// or the log is not empty afterwards.
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        let wal = self.wal_path();
        let wal_bytes = match fs::metadata(&wal) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(source) => return Err(StoreError::Io { path: wal, source }),
        };
        if busy == 0 && wal_bytes == 0 {
            Ok(())
        } else {
            Err(StoreError::ScrubIncomplete { busy, wal_bytes })
        }
    }
}

/// Sets the file at `path` to mode `0600` if it exists; a symbolic link
/// there is refused, as for the database itself.
fn tighten_if_present(path: &Path) -> Result<(), StoreError> {
    let failed = |source| StoreError::Io {
        path: path.to_owned(),
        source,
    };
    match OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
    {
        Ok(file) => file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(failed),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(failed(e)),
    }
}

/// A timestamp as SQLite stores it.
pub(crate) fn sql_time(t: atenia_proto::time::Timestamp) -> Result<i64, StoreError> {
    i64::try_from(t.as_micros()).map_err(|_| StoreError::corrupt("timestamp", Flaw::Value))
}

/// A stored timestamp.
pub(crate) fn read_time(micros: i64) -> Result<atenia_proto::time::Timestamp, StoreError> {
    u64::try_from(micros)
        .ok()
        .and_then(|m| atenia_proto::time::Timestamp::from_micros(m).ok())
        .ok_or_else(|| StoreError::corrupt("timestamp", Flaw::Value))
}

/// A stored count.
pub(crate) fn read_count(n: i64, what: &'static str) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| StoreError::corrupt(what, Flaw::Value))
}

/// A count as SQLite stores it.
pub(crate) fn sql_count(n: u64, what: &'static str) -> Result<i64, StoreError> {
    i64::try_from(n).map_err(|_| StoreError::corrupt(what, Flaw::Value))
}

/// A caller's "after this sequence number" as SQLite compares it. Stored
/// sequence numbers are at most `i64::MAX`, so a larger bound is that one:
/// nothing comes after it, which is the right answer, not a failure.
pub(crate) fn sql_after_seq(after_seq: u64) -> i64 {
    i64::try_from(after_seq).unwrap_or(i64::MAX)
}

/// Parses a stored enumeration or identifier. The parser's message is left
/// out, because it may quote the stored text ([`Flaw`]).
pub(crate) fn parse_stored<T>(what: &'static str, s: &str) -> Result<T, StoreError>
where
    T: std::str::FromStr,
{
    s.parse()
        .map_err(|_| StoreError::corrupt(what, Flaw::Value))
}
