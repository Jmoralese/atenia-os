//! systemd, for the local model's units (`model status`, `model pull`).
//!
//! atenia-ctl runs `systemctl` rather than calling the manager itself, so
//! that starting a download asks for authentication the way every other
//! `systemctl start` does (polkit's text agent on the terminal, or no
//! question for members of `atenia-llm` in a local session).

use std::process::{Command, Stdio};

/// A unit's state, as `systemctl show` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitState {
    /// `LoadState`: `loaded`, `not-found`, `masked`, ...
    pub load: String,
    /// `ActiveState`: `active`, `inactive`, `failed`, `activating`, ...
    pub active: String,
}

/// The system manager.
pub trait System: Send {
    /// The state of system unit `unit`.
    ///
    /// # Errors
    ///
    /// A message when the manager cannot be asked.
    fn unit_state(&self, unit: &str) -> Result<UnitState, String>;

    /// Starts system unit `unit` and waits for its job to end, with
    /// standard input and standard error on the terminal so that polkit can
    /// ask for a password.
    ///
    /// # Errors
    ///
    /// A message when the unit could not be started or its job failed.
    fn start_unit(&self, unit: &str) -> Result<(), String>;
}

/// `systemctl` on the running system.
#[derive(Debug, Clone, Copy, Default)]
pub struct Systemctl;

impl System for Systemctl {
    fn unit_state(&self, unit: &str) -> Result<UnitState, String> {
        let output = Command::new("systemctl")
            .args(["show", "--property=LoadState,ActiveState", "--", unit])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run systemctl: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "systemctl show {unit} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let value = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or("unknown")
                .to_owned()
        };
        Ok(UnitState {
            load: value("LoadState="),
            active: value("ActiveState="),
        })
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        let status = Command::new("systemctl")
            .args(["start", "--", unit])
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| format!("cannot run systemctl: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("systemctl start {unit} failed ({status})"))
        }
    }
}
