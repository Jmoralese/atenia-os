//! `llm.toml`: how atenia-llm runs, in the system layers
//! (`/usr/share/atenia/llm.toml`, `/etc/atenia/llm.toml`).
//!
//! ```toml
//! # The catalog ID of the model to serve. Without it, the catalog's
//! # default for the machine's tier, if the catalog names one.
//! model = "smollm2-360m-instruct-q8_0"
//! # Tokens of context of each slot, and the number of slots (requests
//! # served at the same time).
//! ctx_size = 4096
//! parallel = 1
//! # CPU threads for generation; 0 lets llama-server choose.
//! threads = 0
//!
//! [pull]
//! # Download catalog files from <mirror>/<file> instead of their catalog
//! # URL. Integrity still comes from the catalog's SHA-256 and size, which
//! # the mirror cannot change; over http:// the mirror and the network
//! # see which model is downloaded.
//! mirror = "https://models.example.org/atenia"
//! ```

use atenia_common::config::{ConfigError, ConfigLayers};
use serde::Deserialize;

/// Name of the configuration, without `.toml`.
pub const CONFIG_NAME: &str = "llm";

/// Largest `ctx_size`.
pub const MAX_CTX_SIZE: u32 = 1 << 20;

/// Largest `parallel`.
pub const MAX_PARALLEL: u32 = 64;

/// Largest `threads`.
pub const MAX_THREADS: u32 = 1024;

/// The configuration of atenia-llm.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// The model to serve.
    #[serde(default)]
    pub model: Option<String>,
    /// Context of each slot, in tokens.
    #[serde(default = "default_ctx_size")]
    pub ctx_size: u32,
    /// Slots.
    #[serde(default = "default_parallel")]
    pub parallel: u32,
    /// CPU threads; 0 is llama-server's own choice.
    #[serde(default)]
    pub threads: u32,
    /// Downloads.
    #[serde(default)]
    pub pull: PullConfig,
}

/// `[pull]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullConfig {
    /// Base URL of a mirror (`http://` or `https://`).
    #[serde(default)]
    pub mirror: Option<String>,
}

fn default_ctx_size() -> u32 {
    4096
}

fn default_parallel() -> u32 {
    1
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            model: None,
            ctx_size: default_ctx_size(),
            parallel: default_parallel(),
            threads: 0,
            pull: PullConfig::default(),
        }
    }
}

/// Why the configuration cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum LlmConfigError {
    /// A layer could not be read or parsed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A value is out of range.
    #[error("llm.toml: {0}")]
    Invalid(String),
}

impl LlmConfig {
    /// The system's configuration.
    ///
    /// # Errors
    ///
    /// See [`LlmConfig::load_from`].
    pub fn load_system() -> Result<Self, LlmConfigError> {
        Self::load_from(&ConfigLayers::for_system())
    }

    /// The configuration of `layers`.
    ///
    /// # Errors
    ///
    /// [`LlmConfigError::Config`] when a layer cannot be read or parsed,
    /// [`LlmConfigError::Invalid`] when a value is out of range.
    pub fn load_from(layers: &ConfigLayers) -> Result<Self, LlmConfigError> {
        let config: Self = layers.load(CONFIG_NAME)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), LlmConfigError> {
        let invalid = |m: String| Err(LlmConfigError::Invalid(m));
        if !(256..=MAX_CTX_SIZE).contains(&self.ctx_size) {
            return invalid(format!("ctx_size must be between 256 and {MAX_CTX_SIZE}"));
        }
        if !(1..=MAX_PARALLEL).contains(&self.parallel) {
            return invalid(format!("parallel must be between 1 and {MAX_PARALLEL}"));
        }
        if self.threads > MAX_THREADS {
            return invalid(format!("threads must be at most {MAX_THREADS}"));
        }
        if let Some(mirror) = &self.pull.mirror
            && crate::http::Url::parse(mirror).is_err()
        {
            return invalid(format!(
                "[pull] mirror must be an http:// or https:// URL without user information, found '{mirror}'"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> Result<LlmConfig, LlmConfigError> {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("llm.toml"), text).unwrap();
        LlmConfig::load_from(&ConfigLayers::with_dirs(
            dir.path(),
            dir.path().join("none"),
            None,
        ))
    }

    #[test]
    fn defaults_and_values() {
        assert_eq!(load("").unwrap(), LlmConfig::default());
        let c = load("model = \"m\"\nctx_size = 2048\nparallel = 2\n[pull]\nmirror = \"http://10.0.2.100\"\n").unwrap();
        assert_eq!(c.model.as_deref(), Some("m"));
        assert_eq!((c.ctx_size, c.parallel), (2048, 2));
        assert_eq!(c.pull.mirror.as_deref(), Some("http://10.0.2.100"));
    }

    #[test]
    fn out_of_range_values_are_refused() {
        for bad in [
            "ctx_size = 1",
            "parallel = 0",
            "parallel = 65",
            "threads = 5000",
            "[pull]\nmirror = \"ftp://x\"",
            "[pull]\nmirror = \"http://u:p@x\"",
            "unknown = 1",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }
}
