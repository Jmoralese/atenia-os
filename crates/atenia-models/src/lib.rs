//! The local model of AtenIA OS, `atenia-llm` (ADR-0007): the model catalog,
//! hardware detection and tiers, verified downloads and how llama-server is
//! started.
//!
//! * [`catalog`] reads the root-owned catalog of GGUF models, with source
//!   URL, licence, size and SHA-256, and the hardware each tier needs;
//! * [`hardware`] reads memory, CPU, GPU vendor and GPU memory from `/proc`
//!   and `/sys`, and finds the tier they place the machine in;
//! * [`pull`] downloads a model, verifies it before it is moved into place,
//!   and needs the person to name the licence they accept;
//! * [`launch`] decides the model, options and environment of llama-server;
//! * [`config`] reads `llm.toml`;
//! * [`http`] is the small HTTP client downloads use.
//!
//! The binary `atenia-llm-helper` runs these for the units
//! (`atenia-llm.service`, `atenia-llm-pull@.service`); `atenia-ctl` (T017)
//! calls the library for `model status`, `model pull` and `model tier`.
//! See `docs/reference/llm.md`.

pub mod catalog;
pub mod config;
pub mod hardware;
pub mod http;
pub mod launch;
pub mod pull;

/// The state directory of atenia-llm (`StateDirectory=atenia-llm`).
pub const STATE_DIR: &str = "/var/lib/atenia-llm";
