//! atenia-routerd: the model router (ADR-0007).
//!
//! It serves `org.atenia.Router1` on the person's session bus and decides,
//! for every model call, whether it runs on the local model or goes to a
//! remote provider, from the call's class, the confidentiality of its
//! content, the grant's `scope.model` and the person's privacy mode; it
//! records every decision, charges every call to the task's grant, and
//! keeps provider keys encrypted at rest and out of every log.
//!
//! | Module | What it holds |
//! |---|---|
//! | [`policy`] | The ordered routing table (C51). |
//! | [`router`] | One call from request to stream; records (C30, C52). |
//! | [`selfcheck`] | The local answer's self-check. |
//! | [`provider`] | The provider trait and its adapters. |
//! | [`http`], [`sse`], [`egress`] | HTTPS and UNIX-socket transport, event streams, the egress gate (C50). |
//! | [`keys`] | Provider keys (C48). |
//! | [`process`] | The process is made non-dumpable before anything else (C49). |
//! | [`capd`] | `atenia.model` checks and charges. |
//! | [`local`] | The local runtime. |
//! | [`config`] | `routerd.toml` and provider definitions. |
//! | [`daemon`] | The daemon from start to stop, with the local model as a parameter. |
//! | [`service`] | The D-Bus service. |
//!
//! Pre-alpha: written against the providers' public API documentation and
//! tested against recorded fixtures, not yet against live providers.

pub mod capd;
pub mod config;
pub mod daemon;
pub mod egress;
pub mod http;
pub mod ids;
pub mod keys;
pub mod local;
pub mod policy;
pub mod process;
pub mod provider;
pub mod router;
pub mod selfcheck;
pub mod service;
pub mod sse;
