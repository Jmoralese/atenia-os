//! atenia-memd, the personal memory of AtenIA OS (T026).
//!
//! It keeps **entities** (people, projects, documents, decisions) and
//! **facts** about them, each with its provenance: where it came from, when,
//! the task that wrote it if any, and the `(integrity, confidentiality)`
//! label of its content (ADR-0012). It serves `org.atenia.Memory1` on the
//! person's session bus ([`daemon`], [`service`]); tasks reach it only
//! through taskd's memory tool (T027).
//!
//! * The store is SQLite with a sqlite-vec vector index ([`store`],
//!   [`vector`]) under `$XDG_DATA_HOME/atenia/memory`.
//! * Embeddings come from the local model over its UNIX socket only
//!   ([`embed`]); without them, search is by keyword.
//! * `Forget` and `ForgetEntity` delete for good and scrub the store, its
//!   vector index and its write-ahead log before they return (ADR-0015
//!   section 8).
//! * `Export` writes everything as JSON Lines ([`export`]).

pub mod config;
pub mod daemon;
pub mod descriptor;
pub mod embed;
pub mod export;
pub mod id;
pub mod service;
pub mod snapshots;
pub mod store;
// The one module allowed `unsafe` code: registering sqlite-vec on memd's
// connection needs a call through its C entry point (ADR-0002, "Unsafe
// code", amended by T026).
#[allow(
    unsafe_code,
    reason = "sqlite-vec's C entry point; ADR-0002 as amended by T026"
)]
pub mod vector;
