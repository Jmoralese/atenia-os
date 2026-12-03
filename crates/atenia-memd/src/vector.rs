//! sqlite-vec on memd's connection: the only `unsafe` code of memd
//! (ADR-0002, "Unsafe code", amended by T026).
//!
//! sqlite-vec is a C extension. The `sqlite-vec` crate compiles its source
//! with `SQLITE_CORE`, so it calls the SQLite that rusqlite bundles
//! directly, and exports its entry point `sqlite3_vec_init`, which must be
//! called with the connection's `sqlite3` handle. rusqlite has no safe API
//! for that, so [`register`] makes the one call itself, on the connection
//! it is given only (not as a process-wide auto-extension).
//!
//! The crate declares the entry point without arguments; it is declared here
//! again with the signature of `sqlite-vec.c` (`int sqlite3_vec_init(sqlite3
//! *db, char **pzErrMsg, const sqlite3_api_routines *pApi)`) so that the call
//! needs no pointer cast. Only `sqlite3_vec_init` is called: the `NumPy` entry
//! point, which reads files, is never registered.

use std::ffi::{c_char, c_int};

use rusqlite::{Connection, ffi};

// Linked for its static library, which defines the symbol declared below.
use sqlite_vec as _;

/// The sqlite-vec release this memd is built and tested with: the version
/// whose delete path T026's scrub tests prove (ADR-0015 section 8).
pub const PINNED_VERSION: &str = "v0.1.9";

unsafe extern "C" {
    /// `sqlite3_vec_init` of `sqlite-vec.c`.
    fn sqlite3_vec_init(
        db: *mut ffi::sqlite3,
        err: *mut *mut c_char,
        api: *const ffi::sqlite3_api_routines,
    ) -> c_int;
}

/// Why sqlite-vec could not be registered.
#[derive(Debug, thiserror::Error)]
pub enum VectorError {
    /// The entry point returned an error code.
    #[error("sqlite-vec did not register (SQLite result code {0})")]
    Init(c_int),
    /// A query on the connection failed.
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The linked sqlite-vec is not the pinned one.
    #[error("sqlite-vec is {found}, memd is tested with {PINNED_VERSION} only")]
    Version {
        /// What `vec_version()` answered.
        found: String,
    },
}

/// Registers sqlite-vec's functions and the `vec0` module on `conn`, and
/// checks that the linked version is [`PINNED_VERSION`].
///
/// # Errors
///
/// Returns [`VectorError`] if the entry point fails or the version differs.
pub fn register(conn: &Connection) -> Result<(), VectorError> {
    let mut message: *mut c_char = std::ptr::null_mut();
    // SAFETY: `conn.handle()` is the open `sqlite3` handle that `conn` owns
    // for as long as `conn` lives, and `conn` is borrowed for the whole call.
    // `sqlite3_vec_init` only registers functions and modules on that handle
    // (sqlite-vec.c, built with SQLITE_CORE, so `api` is not read and may be
    // null). `message` is a valid place for the error text it may allocate
    // with `sqlite3_mprintf`, which is freed below with `sqlite3_free`.
    let rc = unsafe {
        let rc = sqlite3_vec_init(conn.handle(), &raw mut message, std::ptr::null());
        if !message.is_null() {
            ffi::sqlite3_free(message.cast());
        }
        rc
    };
    if rc != ffi::SQLITE_OK {
        return Err(VectorError::Init(rc));
    }
    let found: String = conn.query_row("SELECT vec_version()", [], |r| r.get(0))?;
    if found == PINNED_VERSION {
        Ok(())
    } else {
        Err(VectorError::Version { found })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use super::*;

    #[test]
    fn registers_the_pinned_version_on_one_connection_only() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();
        let version: String = conn
            .query_row("SELECT vec_version()", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, PINNED_VERSION);
        // Not an auto-extension: another connection does not have it.
        let other = Connection::open_in_memory().unwrap();
        assert!(
            other
                .query_row("SELECT vec_version()", [], |_| Ok(()))
                .is_err()
        );
    }

    #[test]
    fn cosine_distance_works_on_float32_blobs() {
        let conn = Connection::open_in_memory().unwrap();
        register(&conn).unwrap();
        let a: Vec<u8> = [1.0_f32, 0.0]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        let b: Vec<u8> = [0.0_f32, 1.0]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        let same: f64 = conn
            .query_row("SELECT vec_distance_cosine(?1, ?1)", [&a], |r| r.get(0))
            .unwrap();
        let orthogonal: f64 = conn
            .query_row("SELECT vec_distance_cosine(?1, ?2)", [&a, &b], |r| r.get(0))
            .unwrap();
        assert!(same.abs() < 1e-6, "{same}");
        assert!((orthogonal - 1.0).abs() < 1e-6, "{orthogonal}");
    }
}
