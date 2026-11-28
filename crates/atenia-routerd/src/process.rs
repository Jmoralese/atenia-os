//! Protecting routerd's memory before it touches a secret (ADR-0007; threat
//! model C49).
//!
//! routerd holds decrypted provider keys and prompts. [`protect_process`]
//! clears the process's dumpable attribute with `prctl(PR_SET_DUMPABLE, 0)`
//! and reads it back: the kernel then writes no core dump of the process,
//! and other processes of the person that lack `CAP_SYS_PTRACE` cannot
//! `ptrace` it or read its memory through `/proc`. The unit adds
//! `LimitCORE=0`.
//!
//! `main` starts through [`protected`], so nothing else runs (no logging,
//! no configuration, no key) unless the protection holds: routerd fails
//! closed.

use rustix::io::Errno;
use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

/// Why routerd could not protect its memory.
#[derive(Debug, thiserror::Error)]
pub enum ProtectError {
    /// `prctl(PR_SET_DUMPABLE, 0)` failed.
    #[error("cannot clear the dumpable attribute: {0}")]
    Set(#[source] Errno),
    /// `prctl(PR_GET_DUMPABLE)` failed.
    #[error("cannot read the dumpable attribute back: {0}")]
    Get(#[source] Errno),
    /// The attribute read back is not "not dumpable".
    #[error("the process is still dumpable ({0:?})")]
    StillDumpable(DumpableBehavior),
}

/// Makes the process not dumpable and checks that it is.
///
/// # Errors
///
/// [`ProtectError`] when the attribute cannot be set or read, or reads
/// back as anything other than [`DumpableBehavior::NotDumpable`].
pub fn protect_process() -> Result<(), ProtectError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(ProtectError::Set)?;
    match dumpable_behavior().map_err(ProtectError::Get)? {
        DumpableBehavior::NotDumpable => Ok(()),
        other => Err(ProtectError::StillDumpable(other)),
    }
}

/// Runs `protect` and, only if it succeeds, `start`.
///
/// # Errors
///
/// The error of `protect`; `start` is then never called.
pub fn protected<T>(
    protect: impl FnOnce() -> Result<(), ProtectError>,
    start: impl FnOnce() -> T,
) -> Result<T, ProtectError> {
    protect()?;
    Ok(start())
}
