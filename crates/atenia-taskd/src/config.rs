//! taskd's configuration, `taskd.toml` in the three layers of
//! `atenia_common::config` (vendor, administrator, user).
//!
//! Every key is optional; unknown keys are errors.
//!
//! ```toml
//! # Most context and trace taskd stores for one task, in bytes (ADR-0015
//! # section 7). A task that reaches it fails with reason `trace_limit`.
//! trace_limit_bytes = 268435456
//! # How long taskd waits for the reader of an `ExportTrace` descriptor to
//! # make room before it closes the descriptor, in milliseconds.
//! export_stall_timeout_ms = 30000
//! # Most decisions one task may raise (ADR-0015 section 6). Asking for one
//! # more ends the task as `failed` with reason `decision_limit`.
//! decision_limit = 20
//! ```

use std::time::Duration;

use serde::Deserialize;

/// Name of the configuration (`taskd.toml`).
pub const NAME: &str = "taskd";

/// Default of [`Config::trace_limit_bytes`]: 256 MiB (ADR-0015 section 7).
pub const DEFAULT_TRACE_LIMIT_BYTES: u64 = 256 * 1024 * 1024;

/// Smallest accepted [`Config::trace_limit_bytes`]: 64 KiB.
pub const MIN_TRACE_LIMIT_BYTES: u64 = 64 * 1024;

/// Default of [`Config::export_stall_timeout_ms`]: 30 s.
pub const DEFAULT_EXPORT_STALL_TIMEOUT_MS: u64 = 30_000;

/// Default of [`Config::decision_limit`]: 20 (ADR-0015 section 6).
pub const DEFAULT_DECISION_LIMIT: u32 = 20;

/// The settings of taskd.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Most bytes of context and trace stored per task.
    pub trace_limit_bytes: u64,
    /// How long a descriptor's reader may leave it full before taskd closes
    /// it, in milliseconds.
    pub export_stall_timeout_ms: u64,
    /// Most decisions one task may raise.
    pub decision_limit: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            trace_limit_bytes: DEFAULT_TRACE_LIMIT_BYTES,
            export_stall_timeout_ms: DEFAULT_EXPORT_STALL_TIMEOUT_MS,
            decision_limit: DEFAULT_DECISION_LIMIT,
        }
    }
}

/// A value outside the range taskd accepts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("taskd.toml: {0}")]
pub struct InvalidConfig(pub String);

impl Config {
    /// Checks the ranges serde cannot express.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidConfig`] naming the key.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        if self.trace_limit_bytes < MIN_TRACE_LIMIT_BYTES {
            return Err(InvalidConfig(format!(
                "key `trace_limit_bytes`: {} is below the minimum of {MIN_TRACE_LIMIT_BYTES}",
                self.trace_limit_bytes
            )));
        }
        if self.export_stall_timeout_ms == 0 {
            return Err(InvalidConfig(
                "key `export_stall_timeout_ms`: must be at least 1".to_owned(),
            ));
        }
        if self.decision_limit == 0 {
            return Err(InvalidConfig(
                "key `decision_limit`: must be at least 1".to_owned(),
            ));
        }
        Ok(())
    }

    /// [`Config::export_stall_timeout_ms`] as a duration.
    #[must_use]
    pub const fn export_stall_timeout(&self) -> Duration {
        Duration::from_millis(self.export_stall_timeout_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, DEFAULT_DECISION_LIMIT, DEFAULT_TRACE_LIMIT_BYTES};

    #[test]
    fn every_key_has_a_default_and_unknown_keys_fail() {
        let c: Config = toml::from_str("").unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(c.trace_limit_bytes, DEFAULT_TRACE_LIMIT_BYTES);
        assert_eq!(c.decision_limit, DEFAULT_DECISION_LIMIT);
        c.validate().unwrap();
        let c: Config = toml::from_str("trace_limit_bytes = 70000").unwrap();
        assert_eq!(c.trace_limit_bytes, 70_000);
        assert!(toml::from_str::<Config>("trace_limit = 1").is_err());
    }

    #[test]
    fn ranges_are_checked() {
        let small = Config {
            trace_limit_bytes: 10,
            ..Config::default()
        };
        assert!(
            small
                .validate()
                .unwrap_err()
                .0
                .contains("trace_limit_bytes")
        );
        let zero = Config {
            export_stall_timeout_ms: 0,
            ..Config::default()
        };
        assert!(zero.validate().is_err());
        let none = Config {
            decision_limit: 0,
            ..Config::default()
        };
        assert!(none.validate().unwrap_err().0.contains("decision_limit"));
    }
}
