//! The start-up check of ADR-0015 section 8: memd's store should be in a
//! btrfs subvolume of its own (`$XDG_DATA_HOME/atenia`, created by the
//! installer or `atenia-ctl`), so that home snapshots do not contain it.
//!
//! The same check as taskd's (`atenia_taskd::snapshots`), with one
//! difference: memd's directory is `$XDG_DATA_HOME/atenia/memory`, one level
//! below the directory the rule makes a subvolume, so either of the two being
//! a subvolume's root is enough.

use std::path::Path;

/// `BTRFS_SUPER_MAGIC` (`linux/magic.h`).
const BTRFS_SUPER_MAGIC: i128 = 0x9123_683e;

/// The inode number of every btrfs subvolume's root directory
/// (`BTRFS_FIRST_FREE_OBJECTID`).
const SUBVOLUME_ROOT_INODE: u64 = 256;

/// Where the store's directory lies, as far as snapshots go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Not on btrfs: no home snapshots exist (ADR-0009).
    NotBtrfs,
    /// In a subvolume of its own, outside every snapshot of the home.
    OwnSubvolume,
    /// Inside another subvolume (the home), so home snapshots contain it.
    InsideSubvolume,
}

/// Classifies `dir`, the store's directory, whose parent is `atenia_dir`.
///
/// # Errors
///
/// Returns the error of `statfs` or `stat`.
pub fn placement(dir: &Path, atenia_dir: &Path) -> std::io::Result<Placement> {
    let fs = rustix::fs::statfs(dir)?;
    if i128::from(fs.f_type) != BTRFS_SUPER_MAGIC {
        return Ok(Placement::NotBtrfs);
    }
    for d in [dir, atenia_dir] {
        if rustix::fs::stat(d)?.st_ino == SUBVOLUME_ROOT_INODE {
            return Ok(Placement::OwnSubvolume);
        }
    }
    Ok(Placement::InsideSubvolume)
}

/// Logs a warning when the store is inside a snapshotted subvolume. A
/// directory that cannot be checked is logged too; neither stops memd.
pub fn warn_if_snapshotted(dir: &Path, atenia_dir: &Path) {
    match placement(dir, atenia_dir) {
        Ok(Placement::InsideSubvolume) => tracing::warn!(
            "the memory store is inside a btrfs subvolume that home snapshots include; \
             forgotten facts may survive in older snapshots (ADR-0015 section 8)"
        ),
        Ok(Placement::NotBtrfs | Placement::OwnSubvolume) => {}
        Err(e) => {
            tracing::warn!(error = %e, "could not check whether the memory store is snapshotted");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use super::*;

    #[test]
    fn a_temporary_directory_is_classified() {
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("memory");
        std::fs::create_dir(&inner).unwrap();
        // The container's file system is not btrfs, or the directory is not
        // a subvolume; either way the call succeeds.
        let p = placement(&inner, dir.path()).unwrap();
        assert_ne!(p, Placement::OwnSubvolume);
        assert!(placement(&dir.path().join("missing"), dir.path()).is_err());
    }
}
