//! atenia-taskd, the task service of AtenIA OS (ADR-0003, ADR-0004).
//!
//! It keeps every task, its trace and its decisions in a SQLite store under
//! `$XDG_STATE_HOME/atenia` ([`store`]), moves tasks through the state
//! machine of `atenia-proto` and nothing else ([`service::Taskd`]), marks
//! tasks whose units were alive when taskd stopped `interrupted` when it
//! starts again ([`store::Store::recover`]), and serves `org.atenia.Tasks1`
//! and `org.atenia.Decisions1` on the session bus ([`daemon`]).
//!
//! Task execution (the agent and tools units) is T013's, and answering
//! decisions is T024's; until then the methods that need them answer
//! `Unavailable`.

pub mod config;
pub mod daemon;
pub mod export;
pub mod id;
pub mod objects;
pub mod service;
pub mod snapshots;
pub mod store;
