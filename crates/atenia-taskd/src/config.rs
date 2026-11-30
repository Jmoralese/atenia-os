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
//!
//! # The limits of a task's units while it plans, before a grant gives it a
//! # budget (ADR-0004).
//! [planning]
//! memory_max_bytes = 1073741824
//! cpu_quota_percent = 100
//! tasks_max = 64
//! wall_seconds = 600
//! ```

use std::time::Duration;

use serde::Deserialize;

use crate::exec::units::Limits;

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
    /// The limits of a task's units while it plans.
    pub planning: PlanningLimits,
}

/// The limits of a task's slice and agent service before a grant gives the
/// task a budget: while it plans (`[planning]` in `taskd.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PlanningLimits {
    /// `MemoryMax=` of the slice, in bytes.
    pub memory_max_bytes: u64,
    /// `CPUQuota=` of the slice, in percent of one CPU.
    pub cpu_quota_percent: u32,
    /// `TasksMax=` of the slice (processes and threads).
    pub tasks_max: u32,
    /// `RuntimeMaxSec=` of the agent service, in seconds.
    pub wall_seconds: u32,
}

/// Smallest accepted [`PlanningLimits::memory_max_bytes`]: 64 MiB.
pub const MIN_PLANNING_MEMORY_BYTES: u64 = 64 * 1024 * 1024;

impl Default for PlanningLimits {
    fn default() -> Self {
        Self {
            memory_max_bytes: 1024 * 1024 * 1024,
            cpu_quota_percent: 100,
            tasks_max: 64,
            wall_seconds: 600,
        }
    }
}

impl PlanningLimits {
    /// The limits of the units.
    #[must_use]
    pub fn limits(&self) -> Limits {
        Limits {
            memory_max_bytes: self.memory_max_bytes,
            cpu_quota_percent: self.cpu_quota_percent,
            tasks_max: self.tasks_max,
            runtime: Duration::from_secs(u64::from(self.wall_seconds)),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            trace_limit_bytes: DEFAULT_TRACE_LIMIT_BYTES,
            export_stall_timeout_ms: DEFAULT_EXPORT_STALL_TIMEOUT_MS,
            decision_limit: DEFAULT_DECISION_LIMIT,
            planning: PlanningLimits::default(),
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
        let p = &self.planning;
        if p.memory_max_bytes < MIN_PLANNING_MEMORY_BYTES {
            return Err(InvalidConfig(format!(
                "key `planning.memory_max_bytes`: {} is below the minimum of \
                 {MIN_PLANNING_MEMORY_BYTES}",
                p.memory_max_bytes
            )));
        }
        for (key, value) in [
            ("cpu_quota_percent", p.cpu_quota_percent),
            ("tasks_max", p.tasks_max),
            ("wall_seconds", p.wall_seconds),
        ] {
            if value == 0 {
                return Err(InvalidConfig(format!(
                    "key `planning.{key}`: must be at least 1"
                )));
            }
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

    #[test]
    fn planning_limits_have_defaults_and_ranges() {
        let c: Config = toml::from_str("[planning]\nwall_seconds = 5").unwrap();
        assert_eq!(c.planning.wall_seconds, 5);
        assert_eq!(c.planning.memory_max_bytes, 1 << 30);
        assert_eq!(c.planning.cpu_quota_percent, 100);
        assert_eq!(c.planning.tasks_max, 64);
        c.validate().unwrap();
        assert_eq!(
            c.planning.limits().runtime,
            std::time::Duration::from_secs(5)
        );
        assert!(toml::from_str::<Config>("[planning]\nwall = 5").is_err());
        for bad in [
            "[planning]\nwall_seconds = 0",
            "[planning]\ntasks_max = 0",
            "[planning]\ncpu_quota_percent = 0",
            "[planning]\nmemory_max_bytes = 1000",
        ] {
            let c: Config = toml::from_str(bad).unwrap();
            assert!(c.validate().unwrap_err().0.contains("planning."), "{bad}");
        }
    }
}
