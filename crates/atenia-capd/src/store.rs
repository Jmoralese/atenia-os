//! The grant store: `/var/lib/atenia-capd/grants.sqlite` (ADR-0005,
//! "Lifetime").
//!
//! The database holds every user's grants with their paths, hosts,
//! preapproved calls and usage, so only capd may read it: systemd creates the
//! state directory with mode `0700` (`StateDirectoryMode=`), the service runs
//! with `UMask=0077`, and [`Store::open`] sets the file to `0600` as well.
//!
//! Three tables:
//!
//! * `grants`: one row per grant, the grant itself as JSON with the columns
//!   capd searches by;
//! * `checks`: the checks a later call can refer to: a `needs_decision`
//!   (for `RecordApproval`) and an `allow` without an exact match (for
//!   `Escalate`). A `deny` is final and leaves only its audit record;
//! * `approvals`: recorded approvals, each allowing its digest once.
//!
//! When a grant reaches a final state its checks and approvals are deleted:
//! pending approvals end with the grant.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use atenia_proto::capability::{Grant, Sha256Digest};
use atenia_proto::dbus::capabilities::GrantSummary;
use atenia_proto::id::{CheckId, GrantId};
use atenia_proto::time::Timestamp;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::protect::Protected;

/// The file name in the state directory.
pub const FILE_NAME: &str = "grants.sqlite";

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY NOT NULL,
    owner_uid INTEGER NOT NULL,
    state TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    doc TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS grants_owner ON grants (owner_uid, state);
CREATE TABLE IF NOT EXISTS checks (
    id TEXT PRIMARY KEY NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants (id),
    owner_uid INTEGER NOT NULL,
    digest TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('allow', 'pending', 'approved')),
    exact_match INTEGER NOT NULL,
    escalated INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS checks_grant ON checks (grant_id);
CREATE TABLE IF NOT EXISTS approvals (
    check_id TEXT PRIMARY KEY NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants (id),
    owner_uid INTEGER NOT NULL,
    digest TEXT NOT NULL,
    decision_id TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS approvals_digest ON approvals (grant_id, digest);
";

/// A storage failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite failed.
    #[error("grant store: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A stored document does not read back.
    #[error("grant store: a stored grant does not parse: {0}")]
    Json(#[from] serde_json::Error),
    /// The database file's mode could not be set.
    #[error("grant store: {0}")]
    Io(#[from] std::io::Error),
    /// The database was written by an incompatible capd.
    #[error("grant store: schema version {0} is not {SCHEMA_VERSION}")]
    Version(i64),
    /// A stored value is not what capd writes.
    #[error("grant store: corrupt row: {0}")]
    Corrupt(String),
}

/// A grant as capd stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRecord {
    /// The grant (`atenia.grant/1`).
    pub grant: Grant,
    /// Its protected paths, computed at `Issue`.
    pub protected: Protected,
    /// The unique bus name of the taskd connection that issued it, the only
    /// destination of its `GrantStateChanged` signals.
    pub taskd: String,
}

/// What a stored check answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    /// `allow`, which `Escalate` may raise when it consumed no exact match.
    Allow,
    /// `needs_decision` (or an escalated `allow`) waiting for
    /// `RecordApproval`.
    Pending,
    /// A pending check the person approved.
    Approved,
}

impl CheckKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Pending => "pending",
            Self::Approved => "approved",
        }
    }
}

/// A stored check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRecord {
    /// Its ID.
    pub id: CheckId,
    /// Its grant.
    pub grant_id: GrantId,
    /// The grant's owner.
    pub owner_uid: u32,
    /// The digest of the call.
    pub digest: Sha256Digest,
    /// What it answered.
    pub kind: CheckKind,
    /// For an `allow`, whether it consumed an exact match.
    pub exact_match: bool,
    /// Whether `Escalate` raised it.
    pub escalated: bool,
}

/// The grant store.
#[derive(Debug)]
pub struct Store {
    conn: rusqlite::Connection,
}

/// One transaction on the store; dropped without [`Tx::commit`], it rolls
/// back.
#[derive(Debug)]
pub struct Tx<'a>(rusqlite::Transaction<'a>);

fn corrupt(m: impl Into<String>) -> StoreError {
    StoreError::Corrupt(m.into())
}

fn micros(t: Timestamp) -> i64 {
    i64::try_from(t.as_micros()).unwrap_or(i64::MAX)
}

impl Store {
    /// Opens or creates the store at `path` and makes the file `0600`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails or the schema is not capd's.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = rusqlite::Connection::open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Self::init(conn)
    }

    /// A store in memory, for tests.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(rusqlite::Connection::open_in_memory()?)
    }

    fn init(conn: rusqlite::Connection) -> Result<Self, StoreError> {
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "secure_delete", true)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            0 => {
                conn.execute_batch(SCHEMA)?;
                conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            SCHEMA_VERSION => conn.execute_batch(SCHEMA)?,
            other => return Err(StoreError::Version(other)),
        }
        Ok(Self { conn })
    }

    /// Starts a transaction that takes the write lock at once.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn transaction(&mut self) -> Result<Tx<'_>, StoreError> {
        Ok(Tx(self.conn.transaction_with_behavior(
            rusqlite::TransactionBehavior::Immediate,
        )?))
    }
}

impl Tx<'_> {
    /// Commits the transaction.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn commit(self) -> Result<(), StoreError> {
        Ok(self.0.commit()?)
    }

    /// Stores a new grant.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails or the ID exists.
    pub fn insert_grant(&self, record: &GrantRecord) -> Result<(), StoreError> {
        let g = &record.grant;
        self.0.execute(
            "INSERT INTO grants (id, owner_uid, state, expires_at, doc) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                g.id.as_str(),
                g.owner_uid,
                g.state.as_str(),
                micros(g.expires_at),
                serde_json::to_string(record)?
            ],
        )?;
        Ok(())
    }

    /// Replaces a stored grant. When it is final, its checks and approvals
    /// are deleted.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn update_grant(&self, record: &GrantRecord) -> Result<(), StoreError> {
        let g = &record.grant;
        self.0.execute(
            "UPDATE grants SET state = ?2, expires_at = ?3, doc = ?4 WHERE id = ?1",
            params![
                g.id.as_str(),
                g.state.as_str(),
                micros(g.expires_at),
                serde_json::to_string(record)?
            ],
        )?;
        if g.state.is_final() {
            self.0
                .execute("DELETE FROM approvals WHERE grant_id = ?1", [g.id.as_str()])?;
            self.0
                .execute("DELETE FROM checks WHERE grant_id = ?1", [g.id.as_str()])?;
        }
        Ok(())
    }

    /// The grant `id`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails or the row does not parse.
    pub fn grant(&self, id: &GrantId) -> Result<Option<GrantRecord>, StoreError> {
        let doc: Option<String> = self
            .0
            .query_row("SELECT doc FROM grants WHERE id = ?1", [id.as_str()], |r| {
                r.get(0)
            })
            .optional()?;
        doc.map(|d| serde_json::from_str(&d).map_err(StoreError::from))
            .transpose()
    }

    /// The number of active, unexpired grants of `uid`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn active_grants(&self, uid: u32, now: Timestamp) -> Result<u32, StoreError> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM grants WHERE owner_uid = ?1 AND state = 'active' AND expires_at > ?2",
            params![uid, micros(now)],
            |r| r.get(0),
        )?)
    }

    /// The active grants whose expiry has passed.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails or an ID does not parse.
    pub fn expired_active(&self, now: Timestamp) -> Result<Vec<GrantId>, StoreError> {
        let mut stmt = self
            .0
            .prepare("SELECT id FROM grants WHERE state = 'active' AND expires_at <= ?1")?;
        let ids = stmt
            .query_map([micros(now)], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.iter()
            .map(|s| GrantId::parse(s).map_err(|e| corrupt(e.to_string())))
            .collect()
    }

    /// Grants after `after` (by ID), of `uid` or of everyone, at most
    /// `limit`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails or a row does not parse.
    pub fn list(
        &self,
        uid: Option<u32>,
        after: Option<&GrantId>,
        limit: u32,
    ) -> Result<Vec<GrantSummary>, StoreError> {
        let mut stmt = self.0.prepare(
            "SELECT doc FROM grants WHERE (?1 IS NULL OR owner_uid = ?1) AND id > ?2 ORDER BY id LIMIT ?3",
        )?;
        let docs = stmt
            .query_map(params![uid, after.map_or("", |a| a.as_str()), limit], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        docs.iter()
            .map(|d| {
                let r: GrantRecord = serde_json::from_str(d)?;
                Ok(GrantSummary {
                    grant_id: r.grant.id,
                    task_id: r.grant.task_id,
                    state: r.grant.state,
                    issued_at: r.grant.issued_at,
                    expires_at: r.grant.expires_at,
                })
            })
            .collect()
    }

    /// Stores a check.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn insert_check(&self, c: &CheckRecord) -> Result<(), StoreError> {
        self.0.execute(
            "INSERT INTO checks (id, grant_id, owner_uid, digest, kind, exact_match, escalated) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                c.id.as_str(),
                c.grant_id.as_str(),
                c.owner_uid,
                c.digest.as_str(),
                c.kind.as_str(),
                c.exact_match,
                c.escalated
            ],
        )?;
        Ok(())
    }

    /// Changes what a stored check answered.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn update_check(&self, c: &CheckRecord) -> Result<(), StoreError> {
        self.0.execute(
            "UPDATE checks SET kind = ?2, escalated = ?3 WHERE id = ?1",
            params![c.id.as_str(), c.kind.as_str(), c.escalated],
        )?;
        Ok(())
    }

    /// The stored check `id`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails or the row does not parse.
    pub fn check(&self, id: &CheckId) -> Result<Option<CheckRecord>, StoreError> {
        let row = self
            .0
            .query_row(
                "SELECT grant_id, owner_uid, digest, kind, exact_match, escalated FROM checks WHERE id = ?1",
                [id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, u32>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, bool>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((grant_id, owner_uid, digest, kind, exact_match, escalated)) = row else {
            return Ok(None);
        };
        Ok(Some(CheckRecord {
            id: id.clone(),
            grant_id: GrantId::parse(&grant_id).map_err(|e| corrupt(e.to_string()))?,
            owner_uid,
            digest: Sha256Digest::parse(&digest).map_err(|e| corrupt(e.to_string()))?,
            kind: match kind.as_str() {
                "allow" => CheckKind::Allow,
                "pending" => CheckKind::Pending,
                "approved" => CheckKind::Approved,
                other => return Err(corrupt(format!("check kind {other}"))),
            },
            exact_match,
            escalated,
        }))
    }

    /// Records the person's approval of the pending check `c`.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn insert_approval(&self, c: &CheckRecord, decision_id: &str) -> Result<(), StoreError> {
        self.0.execute(
            "INSERT INTO approvals (check_id, grant_id, owner_uid, digest, decision_id) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                c.id.as_str(),
                c.grant_id.as_str(),
                c.owner_uid,
                c.digest.as_str(),
                decision_id
            ],
        )?;
        Ok(())
    }

    /// The oldest recorded approval of `digest` under `grant`, if any.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn approval(
        &self,
        grant: &GrantId,
        digest: &Sha256Digest,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .0
            .query_row(
                "SELECT check_id FROM approvals WHERE grant_id = ?1 AND digest = ?2 ORDER BY check_id LIMIT 1",
                [grant.as_str(), digest.as_str()],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Deletes one recorded approval: it allowed its call once.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn consume_approval(&self, check_id: &str) -> Result<(), StoreError> {
        self.0
            .execute("DELETE FROM approvals WHERE check_id = ?1", [check_id])?;
        Ok(())
    }

    /// The pending approvals of `uid`: checks waiting for `RecordApproval`
    /// and recorded approvals not used yet.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when SQLite fails.
    pub fn pending_approvals(&self, uid: u32) -> Result<u32, StoreError> {
        Ok(self.0.query_row(
            "SELECT (SELECT count(*) FROM checks WHERE owner_uid = ?1 AND kind = 'pending')
                  + (SELECT count(*) FROM approvals WHERE owner_uid = ?1)",
            [uid],
            |r| r.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::{FILE_NAME, Store};

    #[test]
    fn the_database_file_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        drop(Store::open(&path).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Reopening keeps the schema.
        drop(Store::open(&path).unwrap());
    }
}
