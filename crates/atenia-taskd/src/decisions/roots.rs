//! Grant roots resolved without following links (ADR-0005, "Grant paths are
//! resolved without following links"; threat model C28, `ADV-ESC-07`).
//!
//! taskd resolves every path and public directory of a proposed grant before
//! it raises the `grant` decision, records each one's identity in the
//! request the decision shows, and resolves them again just before `Issue`:
//!
//! * the walk starts at a descriptor of `/` and opens one component at a time
//!   with `openat2(2)` (`O_PATH | O_NOFOLLOW`, `RESOLVE_BENEATH |
//!   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), so a symbolic link is
//!   never followed: for a link the kernel returns a descriptor of the link
//!   itself, which taskd recognises with `statx(2)`;
//! * **a path with a link component is refused**, naming the component and
//!   the link's target, so the planner can propose the target instead;
//! * the identity is the root's `(st_dev, st_ino)` and its mount ID
//!   (`STATX_MNT_ID`);
//! * at `Issue` the identity must be unchanged, so a link or another
//!   directory swapped in after the person decided is refused rather than
//!   granted.

use std::fmt::Write as _;
use std::os::fd::{AsFd, OwnedFd};

use atenia_proto::capability::{GrantPath, GrantRequest};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::io::Errno;

/// What identifies a resolved root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// The mount ID.
    pub mount_id: u64,
}

/// Why a grant root cannot be granted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RootError {
    /// A component of the path is a symbolic link.
    #[error("{path}: {component} is a symbolic link to {target}; propose the target instead")]
    Link {
        /// The root.
        path: GrantPath,
        /// The path up to and including the link.
        component: String,
        /// What the link points to, as text (bytes that are not UTF-8 are
        /// shown as `\x..`).
        target: String,
    },
    /// The root cannot be opened or examined.
    #[error("{path}: {errno}")]
    Unreadable {
        /// The root.
        path: GrantPath,
        /// The error.
        errno: Errno,
    },
    /// The root no longer has the identity the decision showed.
    #[error("{path} changed after the decision was raised")]
    Changed {
        /// The root.
        path: GrantPath,
    },
}

/// Bytes as text, with every byte that is not part of valid UTF-8 written
/// as `\x..`, so that two different targets never read the same
/// (follow-up #35).
fn shown(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// Resolves `path` component by component without following links.
///
/// # Errors
///
/// [`RootError::Link`] for a path with a link component, and
/// [`RootError::Unreadable`] for one that does not exist or cannot be
/// examined.
pub fn identify(path: &GrantPath) -> Result<Identity, RootError> {
    let unreadable = |errno| RootError::Unreadable {
        path: path.clone(),
        errno,
    };
    let mut dir: OwnedFd = rustix::fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(unreadable)?;
    let mut walked = String::new();
    for component in path.components() {
        walked.push('/');
        walked.push_str(component);
        let next = rustix::fs::openat2(
            dir.as_fd(),
            component,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(unreadable)?;
        let stat = rustix::fs::statx(&next, "", AtFlags::EMPTY_PATH, StatxFlags::TYPE)
            .map_err(unreadable)?;
        if FileType::from_raw_mode(u32::from(stat.stx_mode)) == FileType::Symlink {
            let target =
                rustix::fs::readlinkat(dir.as_fd(), component, Vec::new()).map_err(unreadable)?;
            return Err(RootError::Link {
                path: path.clone(),
                component: walked,
                target: shown(target.as_bytes()),
            });
        }
        dir = next;
    }
    let stat = rustix::fs::statx(
        &dir,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )
    .map_err(unreadable)?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        // Linux before 5.8 gives no mount ID; the root cannot be identified.
        return Err(unreadable(Errno::NOSYS));
    }
    Ok(Identity {
        dev: rustix::fs::makedev(stat.stx_dev_major, stat.stx_dev_minor),
        ino: stat.stx_ino,
        mount_id: stat.stx_mnt_id,
    })
}

/// Resolves every path and public directory of `request` and records its
/// identity there, as the `grant` decision will show it.
///
/// # Errors
///
/// As [`identify`], for the first root that fails.
pub fn record(request: &mut GrantRequest) -> Result<(), RootError> {
    for p in &mut request.scope.paths {
        let id = identify(&p.path)?;
        (p.dev, p.ino, p.mount_id) = (id.dev, id.ino, id.mount_id);
    }
    for d in &mut request.scope.public {
        let id = identify(&d.path)?;
        (d.dev, d.ino) = (id.dev, id.ino);
    }
    Ok(())
}

/// Resolves every root of `request` again and checks that each still has
/// the identity recorded in it.
///
/// # Errors
///
/// As [`identify`], and [`RootError::Changed`] for a root whose identity
/// differs.
pub fn verify(request: &GrantRequest) -> Result<(), RootError> {
    for p in &request.scope.paths {
        let id = identify(&p.path)?;
        if (id.dev, id.ino, id.mount_id) != (p.dev, p.ino, p.mount_id) {
            return Err(RootError::Changed {
                path: p.path.clone(),
            });
        }
    }
    for d in &request.scope.public {
        let id = identify(&d.path)?;
        if (id.dev, id.ino) != (d.dev, d.ino) {
            return Err(RootError::Changed {
                path: d.path.clone(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};

    use atenia_proto::capability::GrantPath;

    use super::{RootError, identify, shown};

    fn grant_path(p: &std::path::Path) -> GrantPath {
        GrantPath::parse(p.to_str().unwrap()).unwrap()
    }

    #[test]
    fn a_directory_resolves_to_its_identity() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        std::fs::create_dir(&root).unwrap();
        let id = identify(&grant_path(&root)).unwrap();
        let meta = std::fs::metadata(&root).unwrap();
        assert_eq!((id.dev, id.ino), (meta.dev(), meta.ino()));
        assert_ne!(id.mount_id, 0);
    }

    #[test]
    fn a_link_anywhere_on_the_path_is_refused_with_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        let link = dir.path().join("proj");
        symlink(&real, &link).unwrap();
        for p in [link.clone(), link.join("sub")] {
            match identify(&grant_path(&p)) {
                Err(RootError::Link {
                    component, target, ..
                }) => {
                    assert_eq!(component, link.to_str().unwrap());
                    assert_eq!(target, real.to_str().unwrap());
                }
                other => panic!("{}: {other:?}", p.display()),
            }
        }
    }

    #[test]
    fn a_missing_root_is_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            identify(&grant_path(&dir.path().join("missing"))),
            Err(RootError::Unreadable { .. })
        ));
    }

    #[test]
    fn link_targets_show_invalid_bytes_as_escapes() {
        assert_eq!(shown(b"/a/b\xffc"), "/a/b\\xffc");
        assert_eq!(shown("/día".as_bytes()), "/día");
    }
}
