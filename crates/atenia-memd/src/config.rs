//! memd's configuration, `memd.toml` in the three layers of
//! `atenia_common::config` (vendor, administrator, user).
//!
//! Every key is optional; unknown keys are errors.
//!
//! ```toml
//! [embeddings]
//! # The local model's UNIX socket (atenia-llm, ADR-0007). Only a UNIX
//! # socket can be named: memd has no network client, so no fact leaves the
//! # machine through it.
//! socket = "/run/atenia-llm/llm.sock"
//! # The model name sent with each request; empty sends none, and the
//! # server answers with the model it serves.
//! model = ""
//! # How long one embeddings request may take, in milliseconds.
//! timeout_ms = 10000
//! ```

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

/// Name of the configuration (`memd.toml`).
pub const NAME: &str = "memd";

/// Default of [`Embeddings::socket`]: atenia-llm's socket.
pub const DEFAULT_SOCKET: &str = "/run/atenia-llm/llm.sock";

/// Default of [`Embeddings::timeout_ms`]: 10 s.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;

/// Most of [`Embeddings::timeout_ms`]: 10 minutes.
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// The settings of memd.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Where embeddings come from.
    pub embeddings: Embeddings,
}

/// Where embeddings come from (`[embeddings]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Embeddings {
    /// The UNIX socket of the local model.
    pub socket: PathBuf,
    /// The model name sent; empty for none.
    pub model: String,
    /// The time limit of one request, in milliseconds.
    pub timeout_ms: u64,
}

impl Default for Embeddings {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
            model: String::new(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

impl Embeddings {
    /// [`Embeddings::timeout_ms`] as a duration.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }
}

/// A value outside the range memd accepts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("memd.toml: {0}")]
pub struct InvalidConfig(pub String);

impl Config {
    /// Checks the ranges serde cannot express.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidConfig`] naming the key.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        let e = &self.embeddings;
        if !e.socket.is_absolute() {
            return Err(InvalidConfig(
                "key `embeddings.socket`: must be an absolute path".to_owned(),
            ));
        }
        if e.timeout_ms == 0 || e.timeout_ms > MAX_TIMEOUT_MS {
            return Err(InvalidConfig(format!(
                "key `embeddings.timeout_ms`: must be between 1 and {MAX_TIMEOUT_MS}"
            )));
        }
        let model_ok = e.model.len() <= 128
            && e.model.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/')
            });
        if !model_ok {
            return Err(InvalidConfig(
                "key `embeddings.model`: at most 128 of a-z, A-Z, 0-9, '.', '_', '-', ':', '/'"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use super::*;

    #[test]
    fn every_key_has_a_default_and_unknown_keys_fail() {
        let c: Config = toml_from("");
        assert_eq!(c, Config::default());
        assert_eq!(c.embeddings.socket, PathBuf::from(DEFAULT_SOCKET));
        c.validate().unwrap();
        let c: Config = toml_from("[embeddings]\nsocket = \"/run/x.sock\"\ntimeout_ms = 5");
        assert_eq!(c.embeddings.timeout(), Duration::from_millis(5));
        assert!(toml::from_str::<Config>("[embeddings]\nurl = \"http://x\"").is_err());
        assert!(toml::from_str::<Config>("socket = \"/x\"").is_err());
    }

    #[test]
    fn ranges_are_checked() {
        for bad in [
            "[embeddings]\nsocket = \"llm.sock\"",
            "[embeddings]\ntimeout_ms = 0",
            "[embeddings]\ntimeout_ms = 600001",
            "[embeddings]\nmodel = \"a b\"",
        ] {
            let c: Config = toml_from(bad);
            assert!(c.validate().unwrap_err().0.contains("embeddings."), "{bad}");
        }
    }

    fn toml_from(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }
}
