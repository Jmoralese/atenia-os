//! The start-up check of ADR-0015 section 8: taskd's state directory should
//! be a btrfs subvolume of its own, so that home snapshots do not contain
//! it.

use std::path::Path;

/// `BTRFS_SUPER_MAGIC` (`linux/magic.h`).
const BTRFS_SUPER_MAGIC: i128 = 0x9123_683e;

/// The inode number of every btrfs subvolume's root directory
/// (`BTRFS_FIRST_FREE_OBJECTID`).
const SUBVOLUME_ROOT_INODE: u64 = 256;

/// Where the state directory lies, as far as snapshots go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Not on btrfs: no home snapshots exist (ADR-0009).
    NotBtrfs,
    /// A subvolume of its own, outside every snapshot of the home.
    OwnSubvolume,
    /// Inside another subvolume (the home), so home snapshots contain it.
    InsideSubvolume,
}

/// Classifies `dir`.
///
/// # Errors
///
/// Returns the error of `statfs` or `stat`.
pub fn placement(dir: &Path) -> std::io::Result<Placement> {
    let fs = rustix::fs::statfs(dir)?;
    if i128::from(fs.f_type) != BTRFS_SUPER_MAGIC {
        return Ok(Placement::NotBtrfs);
    }
    let st = rustix::fs::stat(dir)?;
    Ok(if st.st_ino == SUBVOLUME_ROOT_INODE {
        Placement::OwnSubvolume
    } else {
        Placement::InsideSubvolume
    })
}

/// Logs a warning when `dir` is inside a snapshotted subvolume. A directory
/// that cannot be checked is logged too; neither stops taskd.
pub fn warn_if_snapshotted(dir: &Path) {
    match placement(dir) {
        Ok(Placement::InsideSubvolume) => tracing::warn!(
            "the task store is inside a btrfs subvolume that home snapshots include; \
             deleted tasks may survive in older snapshots (ADR-0015 section 8)"
        ),
        Ok(Placement::NotBtrfs | Placement::OwnSubvolume) => {}
        Err(e) => {
            tracing::warn!(error = %e, "could not check whether the task store is snapshotted");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_temporary_directory_is_classified() {
        let dir = tempfile::tempdir().unwrap();
        // The container's file system is not btrfs, or the directory is not
        // a subvolume; either way the call succeeds.
        let p = placement(dir.path()).unwrap();
        assert_ne!(p, Placement::OwnSubvolume);
    }
}
