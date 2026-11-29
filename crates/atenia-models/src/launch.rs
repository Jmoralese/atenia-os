//! How `atenia-llm.service` starts llama-server: which model, which options,
//! which environment (ADR-0007, ADR-0015 section 9, threat model C53, C54).
//!
//! The options are fixed here, not configurable, because they are security
//! properties:
//!
//! * `--host /run/atenia-llm/llm.sock`: only the UNIX socket, no TCP port;
//! * `--no-slots`: no `GET /slots` monitoring endpoint (on by default
//!   upstream); `--metrics`, `--props` (which enables `POST /props`) and
//!   `--slot-save-path` (slot cache files) are never passed, and they are off
//!   by default;
//! * `--tools`, `--agent`, `--ui-mcp-proxy`, `--media-path` and
//!   `--api-key` are never passed; `--no-ui` turns off the built-in chat app;
//! * `--no-cache-prompt`, `--cache-ram 0` and `--slot-prompt-similarity 0`:
//!   by default a request does not reuse the cached prompt of an earlier one,
//!   there is no prompt cache in host memory shared between slots, and slots
//!   are not chosen by similarity to an earlier prompt (follow-up #36). A
//!   client can still ask for reuse in its own request (`cache_prompt`); the
//!   threat model's R18 says what that leaves;
//! * `--sleep-idle-seconds -1`: no idle sleep, so `is_sleeping` in `GET
//!   /props` never changes (R18);
//! * `--offline`: llama-server never tries to download anything (the unit
//!   has no network either).
//!
//! llama-server also reads `/etc/llama.cpp/config.ini`,
//! `$XDG_CONFIG_HOME/llama.cpp/config.ini` and `LLAMA_ARG_*` variables
//! before its arguments. The unit hides the first; the environment built
//! here has no `LLAMA_*` variable and points `XDG_CONFIG_HOME` at a
//! directory under a read-only path that does not exist.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use atenia_proto::routing::HardwareTier;

use crate::catalog::{Catalog, CatalogError, ModelEntry};
use crate::config::LlmConfig;
use crate::pull::Store;

/// The server program, from the `atenia-llama-server` package or a GPU build of it.
pub const LLAMA_SERVER: &str = "/usr/lib/atenia/llama-server";

/// The socket (ADR-0007). llama-server takes a `--host` ending in `.sock`
/// as a UNIX socket path.
pub const SOCKET: &str = "/run/atenia-llm/llm.sock";

/// `XDG_CONFIG_HOME` of the server: a path that cannot exist, because `/`
/// is read-only in the unit and nothing creates it.
pub const NO_CONFIG_HOME: &str = "/nonexistent/atenia-llm";

/// Options that must never reach llama-server: endpoints that show or
/// change server-wide state, files written from the API, the server's own
/// tools and agent mode, network listeners and verbose logging of prompts.
pub const FORBIDDEN_OPTIONS: &[&str] = &[
    "--slots",
    "--metrics",
    "--props",
    "--slot-save-path",
    "--tools",
    "--tools-runtime",
    "--agent",
    "-ag",
    "--ui-agent",
    "--ui-mcp-proxy",
    "--webui-mcp-proxy",
    "--ui-mcp-proxy-allow-private-urls",
    "--media-path",
    "--media-allow-private-urls",
    "--api-key",
    "--api-key-file",
    "--port",
    "--path",
    "--models-dir",
    "--models-preset",
    "--log-prompts-dir",
    "--log-file",
    "--verbose",
    "-v",
    "--log-verbose",
    "--ui",
    "--webui",
    "--cache-prompt",
    "--cache-reuse",
    "--connect",
];

/// Why the server cannot start.
#[derive(Debug, thiserror::Error)]
pub enum LaunchError {
    /// The catalog does not have the model.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    /// No model is configured and the catalog has no default for the tier.
    #[error(
        "no model is selected: set model = \"<id>\" in /etc/atenia/llm.toml (pulled: {pulled}); the catalog names no default for {tier}"
    )]
    NoModel {
        /// The machine's tier, or "a machine below the minimum tier".
        tier: String,
        /// The models pulled, comma-separated, or "none".
        pulled: String,
    },
    /// The model's file is not usable.
    #[error("{}: {reason}; pull it again with atenia-llm-pull@{model}:<licence>.service", path.display())]
    ModelFile {
        /// The model.
        model: String,
        /// Its path.
        path: PathBuf,
        /// What is wrong.
        reason: String,
    },
}

/// The model the service serves: `model` from `llm.toml`, else the
/// catalog's default for `tier`.
///
/// # Errors
///
/// [`LaunchError::Catalog`] for a configured model the catalog does not
/// have, [`LaunchError::NoModel`] when neither names one.
pub fn select_model<'c>(
    catalog: &'c Catalog,
    config: &LlmConfig,
    tier: Option<HardwareTier>,
    store: &Store,
) -> Result<&'c ModelEntry, LaunchError> {
    if let Some(id) = &config.model {
        return Ok(catalog.model(id)?);
    }
    if let Some(entry) = tier.and_then(|t| catalog.default_for(t)) {
        return Ok(entry);
    }
    let pulled: Vec<_> = store
        .installed(catalog)
        .iter()
        .map(|m| m.id.to_string())
        .collect();
    Err(LaunchError::NoModel {
        tier: tier.map_or_else(
            || "a machine below the minimum tier".to_owned(),
            |t| format!("the {t} tier"),
        ),
        pulled: if pulled.is_empty() {
            "none".to_owned()
        } else {
            pulled.join(", ")
        },
    })
}

/// Checks that `entry`'s file in `store` is a regular file (not a symbolic
/// link) of the catalog's size, owned by `uid`. Its SHA-256 was checked
/// when it was pulled, into a directory only `uid` can write.
///
/// # Errors
///
/// [`LaunchError::ModelFile`].
pub fn check_model_file(
    entry: &ModelEntry,
    store: &Store,
    uid: u32,
) -> Result<PathBuf, LaunchError> {
    use std::os::unix::fs::MetadataExt as _;
    let path = store.model_path(entry);
    let fail = |reason: String| LaunchError::ModelFile {
        model: entry.id.to_string(),
        path: path.clone(),
        reason,
    };
    let md = std::fs::symlink_metadata(&path).map_err(|e| fail(e.to_string()))?;
    if !md.is_file() {
        return Err(fail("not a regular file".into()));
    }
    if md.len() != entry.size {
        return Err(fail(format!(
            "{} bytes, the catalog says {}",
            md.len(),
            entry.size
        )));
    }
    if md.uid() != uid {
        return Err(fail(format!("owned by uid {}, not {uid}", md.uid())));
    }
    Ok(path)
}

/// The program, arguments and environment of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCommand {
    /// The program.
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<OsString>,
    /// Its whole environment.
    pub env: Vec<(String, String)>,
}

/// The command that serves `model_path` (the file of `entry`) on `socket`.
#[must_use]
pub fn server_command(
    entry: &ModelEntry,
    model_path: &Path,
    config: &LlmConfig,
    socket: &Path,
    home: &Path,
) -> ServerCommand {
    let mut args: Vec<OsString> = vec![
        "--model".into(),
        model_path.into(),
        "--alias".into(),
        entry.id.as_str().into(),
        "--host".into(),
        socket.into(),
        "--ctx-size".into(),
        (u64::from(config.ctx_size) * u64::from(config.parallel))
            .to_string()
            .into(),
        "--parallel".into(),
        config.parallel.to_string().into(),
        "--no-slots".into(),
        "--no-ui".into(),
        "--no-cache-prompt".into(),
        "--cache-ram".into(),
        "0".into(),
        "--slot-prompt-similarity".into(),
        "0".into(),
        "--sleep-idle-seconds".into(),
        "-1".into(),
        "--jinja".into(),
        "--offline".into(),
    ];
    if config.threads > 0 {
        args.push("--threads".into());
        args.push(config.threads.to_string().into());
    }
    ServerCommand {
        program: PathBuf::from(LLAMA_SERVER),
        args,
        env: vec![
            ("PATH".into(), "/usr/bin".into()),
            ("LANG".into(), "C.UTF-8".into()),
            ("HOME".into(), home.display().to_string()),
            ("XDG_CONFIG_HOME".into(), NO_CONFIG_HOME.into()),
            ("XDG_CACHE_HOME".into(), NO_CONFIG_HOME.into()),
        ],
    }
}
