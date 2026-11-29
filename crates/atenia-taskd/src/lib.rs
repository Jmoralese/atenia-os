//! atenia-taskd, the task service of AtenIA OS (ADR-0003, ADR-0004).
//!
//! It keeps every task, its trace and its decisions in a SQLite store under
//! `$XDG_STATE_HOME/atenia` ([`store`]), moves tasks through the state
//! machine of `atenia-proto` and nothing else ([`service::Taskd`]), marks
//! tasks whose units were alive when taskd stopped `interrupted` when it
//! starts again ([`store::Store::recover`]), and serves `org.atenia.Tasks1`
//! and `org.atenia.Decisions1` on the session bus ([`daemon`]).
//!
//! It runs each task's agent in transient units of the person's user
//! manager ([`exec`], ADR-0004). Answering decisions is T024's; until then
//! `Decide` answers `Unavailable`.

pub mod config;
pub mod daemon;
pub mod exec;
pub mod export;
pub mod id;
pub mod objects;
pub mod service;
pub mod snapshots;
pub mod store;
