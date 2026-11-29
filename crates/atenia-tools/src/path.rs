//! Path handling of the built-in tools: resistant to traversal and to
//! symbolic-link tricks (ADR-0005, ADR-0009; threat model C36).
//!
//! **What a path may be.** Every path argument must be absolute and
//! normalized, exactly as capd requires before it checks the grant
//! ([`GrantPath`]): no empty component, no `.` or `..`, no NUL; plus at most
//! 4096 bytes and 255 bytes per component. So a path cannot climb out of the
//! directory capd checked by its text.
//!
//! **How it is opened.** A path is never handed to the kernel whole. It is
//! opened from a descriptor of `/` one component at a time, each relative to
//! the descriptor of the one before, with `O_NOFOLLOW`; a component that is a
//! symbolic link, including the magic links of `/proc`, is refused (`ELOOP`),
//! and one that is not a directory before the last is refused (`ENOTDIR`).
//! The last component is acted on only through its parent's descriptor:
//! opened with `O_NOFOLLOW`, created with `O_CREAT | O_EXCL`, renamed with
//! `renameat2(2)` and removed with `unlinkat(2)`, which act on the directory
//! entry and never on a link's target. Nothing can be swapped between the
//! steps, because each step starts from a descriptor of the directory the
//! previous one checked. A link that another process plants in a component
//! after taskd resolved the path (ADR-0005, "A race on links") is therefore
//! refused here too.
//!
//! This gives the guarantee of `openat2(2)` with `RESOLVE_NO_SYMLINKS` (which
//! implies `RESOLVE_NO_MAGICLINKS`) from `/`, built from `openat(2)`, like
//! the toolhost's own `open_absolute_no_links`. It cannot use `openat2(2)`
//! itself: in a tool sandbox `openat2` fails with `ENOSYS`, because the
//! seccomp profile cannot see the mode inside its argument structure
//! (ADR-0018). `RESOLVE_BENEATH` adds nothing once `..` is refused by text.
//! **Mounts: a residual.** `RESOLVE_NO_XDEV` is not applied to the walk, so
//! a single-path `read`, `write`, `create`, `move` or `delete` does go
//! through a mount below the grant root. The tool cannot tell such a mount
//! from the ones its path must cross: in a tool sandbox `/`, every grant
//! root and every mask are mounts the toolhost made, the tool is not told
//! which path is the grant root, and bubblewrap binds a grant recursively,
//! so a mount the person has below it (a USB drive, a FUSE file system) is
//! in the view too (VM scenario `tools`, task C). A tool cannot mount
//! anything itself (seccomp, no capabilities). Threat model C36 puts
//! "never through a mount" on taskd, which does not do it yet (issues #161,
//! #163); closing it in the tool needs a decision the ADRs do not make
//! (issue #169). The recursive operations ([`crate::fs`] search and delete,
//! [`crate::sys`] disk usage) do refuse to enter another mount below the
//! directory they start from.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, OwnedFd};

use atenia_proto::capability::GrantPath;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, StatxFlags};
use rustix::io::Errno;
use serde_json::Value;

use crate::mcp::Outcome;

/// The longest path accepted (bytes), Linux's `PATH_MAX` less its NUL.
pub const MAX_PATH_BYTES: usize = 4095;

/// The longest component accepted (bytes), Linux's `NAME_MAX`.
pub const MAX_NAME_BYTES: usize = 255;

/// Why a file operation failed: an error code for the model, the errno
/// when the kernel refused, and a detail for people.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct FsError {
    /// The error code (`not_found`, `symlink`, ...).
    pub code: &'static str,
    /// The errno name, when a system call failed.
    pub errno: Option<&'static str>,
    /// What happened, naming the path.
    pub detail: String,
}

impl FsError {
    /// An error without an errno.
    #[must_use]
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            errno: None,
            detail: detail.into(),
        }
    }

    /// The error of a failed system call `op` on `path`.
    #[must_use]
    pub fn sys(op: &str, path: &str, e: Errno) -> Self {
        let (code, name) = classify(e);
        Self {
            code,
            errno: Some(name),
            detail: format!("{op} {path}: {}", std::io::Error::from(e)),
        }
    }

    /// The tool error the model sees.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        let o = Outcome::error(self.code, self.detail.clone());
        match self.errno {
            Some(e) => o.with("errno", Value::String(e.to_owned())),
            None => o,
        }
    }
}

/// The error code and errno name of `e`.
#[must_use]
pub fn classify(e: Errno) -> (&'static str, &'static str) {
    match e {
        Errno::NOENT => ("not_found", "ENOENT"),
        Errno::LOOP => ("symlink", "ELOOP"),
        Errno::NOTDIR => ("not_a_directory", "ENOTDIR"),
        Errno::ISDIR => ("is_a_directory", "EISDIR"),
        Errno::EXIST => ("exists", "EEXIST"),
        Errno::ACCESS => ("permission_denied", "EACCES"),
        Errno::PERM => ("permission_denied", "EPERM"),
        Errno::ROFS => ("read_only", "EROFS"),
        Errno::XDEV => ("crosses_mount", "EXDEV"),
        Errno::NOTEMPTY => ("not_empty", "ENOTEMPTY"),
        Errno::BUSY => ("busy", "EBUSY"),
        Errno::NOSPC => ("no_space", "ENOSPC"),
        Errno::DQUOT => ("no_space", "EDQUOT"),
        Errno::NAMETOOLONG => ("invalid_path", "ENAMETOOLONG"),
        Errno::INVAL => ("invalid", "EINVAL"),
        Errno::NXIO => ("not_regular", "ENXIO"),
        Errno::AGAIN => ("busy", "EAGAIN"),
        Errno::FBIG => ("too_large", "EFBIG"),
        _ => ("io_error", "EIO"),
    }
}

/// Checks that `s` is a path a tool accepts (module documentation).
///
/// # Errors
///
/// `invalid_path`.
pub fn parse(s: &str) -> Result<GrantPath, FsError> {
    let path = GrantPath::parse(s).map_err(|e| FsError::new("invalid_path", e.to_string()))?;
    if s.len() > MAX_PATH_BYTES {
        return Err(FsError::new(
            "invalid_path",
            "the path is longer than 4095 bytes",
        ));
    }
    if path.components().any(|c| c.len() > MAX_NAME_BYTES) {
        return Err(FsError::new(
            "invalid_path",
            "a component of the path is longer than 255 bytes",
        ));
    }
    Ok(path)
}

/// The type of `st`.
#[must_use]
pub fn file_type(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode)
}

/// A name for people and the model of a file type.
#[must_use]
pub fn kind(t: FileType) -> &'static str {
    match t {
        FileType::RegularFile => "file",
        FileType::Directory => "directory",
        FileType::Symlink => "symlink",
        FileType::Fifo => "fifo",
        FileType::Socket => "socket",
        FileType::CharacterDevice => "char_device",
        FileType::BlockDevice => "block_device",
        FileType::Unknown => "unknown",
    }
}

/// Opens the entry `name` of `dir` with `flags | O_NOFOLLOW | O_CLOEXEC`
/// and refuses a link, also under `O_PATH`, which would otherwise open the
/// link itself.
///
/// # Errors
///
/// The errno of `openat(2)`, or `ELOOP` for a link.
pub fn open_entry(
    dir: impl AsFd,
    name: &OsStr,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    let fd = match rustix::fs::openat(&dir, name, flags | OFlags::NOFOLLOW | OFlags::CLOEXEC, mode)
    {
        Ok(fd) => fd,
        // With O_DIRECTORY a link fails as ENOTDIR, not ELOOP: name it as
        // what it is, so the model learns it met a link.
        Err(Errno::NOTDIR) if flags.contains(OFlags::DIRECTORY) => {
            return match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) if file_type(&st) == FileType::Symlink => Err(Errno::LOOP),
                _ => Err(Errno::NOTDIR),
            };
        }
        Err(e) => return Err(e),
    };
    if file_type(&rustix::fs::fstat(&fd)?) == FileType::Symlink {
        return Err(Errno::LOOP);
    }
    Ok(fd)
}

/// Opens the directory `components` names below `/`, as an `O_PATH`
/// descriptor, without following any link.
fn open_dir_components<'a>(
    path: &str,
    components: impl Iterator<Item = &'a str>,
) -> Result<OwnedFd, FsError> {
    let mut cur = rustix::fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| FsError::sys("open", "/", e))?;
    for c in components {
        let next = open_entry(&cur, OsStr::new(c), OFlags::PATH, Mode::empty())
            .map_err(|e| FsError::sys("open", path, e))?;
        let st = rustix::fs::fstat(&next).map_err(|e| FsError::sys("stat", path, e))?;
        if file_type(&st) != FileType::Directory {
            return Err(FsError::sys("open", path, Errno::NOTDIR));
        }
        cur = next;
    }
    Ok(cur)
}

/// A path split into a descriptor of its parent directory and its last
/// component.
#[derive(Debug)]
pub struct Entry {
    /// The path as the call named it.
    pub path: GrantPath,
    /// Its parent directory (`O_PATH`), reached without following links.
    pub parent: OwnedFd,
    /// Its last component.
    pub name: OsString,
}

impl Entry {
    /// Resolves the parent of `path` without following links.
    ///
    /// # Errors
    ///
    /// `invalid_path` for `/`, which has no parent; otherwise the error of
    /// the walk.
    pub fn resolve(path: &GrantPath) -> Result<Self, FsError> {
        let parts: Vec<&str> = path.components().collect();
        let Some((last, dirs)) = parts.split_last() else {
            return Err(FsError::new(
                "invalid_path",
                "the root directory has no parent",
            ));
        };
        let parent = open_dir_components(path.as_str(), dirs.iter().copied())?;
        Ok(Self {
            path: path.clone(),
            parent,
            name: OsString::from(*last),
        })
    }

    /// Opens the entry itself with `flags`, without following it.
    ///
    /// # Errors
    ///
    /// The errno of the open, as an [`FsError`].
    pub fn open(&self, flags: OFlags, mode: Mode) -> Result<OwnedFd, FsError> {
        open_entry(&self.parent, &self.name, flags, mode)
            .map_err(|e| FsError::sys("open", self.path.as_str(), e))
    }

    /// `lstat` of the entry, through its parent.
    ///
    /// # Errors
    ///
    /// The errno of `fstatat(2)`.
    pub fn stat(&self) -> Result<Stat, FsError> {
        rustix::fs::statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| FsError::sys("stat", self.path.as_str(), e))
    }
}

/// Opens the directory `path` for reading its entries, without following
/// any link (also not in its last component).
///
/// # Errors
///
/// The error of the walk; `not_a_directory` when it is not one.
pub fn open_dir(path: &GrantPath) -> Result<OwnedFd, FsError> {
    let fd = if path.as_str() == "/" {
        rustix::fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| FsError::sys("open", "/", e))?
    } else {
        let entry = Entry::resolve(path)?;
        entry.open(OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?
    };
    Ok(fd)
}

/// Opens `path` as an `O_PATH` descriptor of whatever it is (not following
/// a last link: a link is refused).
///
/// # Errors
///
/// The error of the walk.
pub fn open_any(path: &GrantPath) -> Result<OwnedFd, FsError> {
    if path.as_str() == "/" {
        return rustix::fs::open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| FsError::sys("open", "/", e));
    }
    Entry::resolve(path)?.open(OFlags::PATH, Mode::empty())
}

/// The mount ID of the open file `fd`, when the kernel reports one
/// (`statx(2)`, `STATX_MNT_ID`, Linux 5.8).
#[must_use]
pub fn mount_id(fd: impl AsFd) -> Option<u64> {
    let st = rustix::fs::statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).ok()?;
    StatxFlags::from_bits_truncate(st.stx_mask)
        .contains(StatxFlags::MNT_ID)
        .then_some(st.stx_mnt_id)
}

/// Where a recursive walk is: the device and mount it started on, which it
/// never leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mount {
    dev: u64,
    mnt: Option<u64>,
}

impl Mount {
    /// The mount of the open directory `fd`.
    ///
    /// # Errors
    ///
    /// The errno of `fstat(2)`.
    pub fn of(fd: impl AsFd) -> Result<Self, Errno> {
        let st = rustix::fs::fstat(&fd)?;
        Ok(Self {
            dev: st.st_dev,
            mnt: mount_id(&fd),
        })
    }

    /// Whether the open directory `fd` is on this mount.
    #[must_use]
    pub fn holds(&self, fd: impl AsFd) -> bool {
        Self::of(fd).is_ok_and(|m| {
            m.dev == self.dev && (m.mnt.is_none() || self.mnt.is_none() || m.mnt == self.mnt)
        })
    }
}

/// The entries of the open directory `dir` (not `.` and `..`), sorted by
/// name, with names that are not UTF-8 counted apart: no path argument can
/// name them.
///
/// # Errors
///
/// The errno of reading the directory.
pub fn entries(dir: impl AsFd) -> Result<(Vec<String>, usize), Errno> {
    let fd = rustix::io::dup(dir.as_fd())?;
    let mut names = Vec::new();
    let mut not_utf8 = 0;
    for entry in rustix::fs::Dir::read_from(&fd)? {
        let entry = entry?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        match std::str::from_utf8(bytes) {
            Ok(s) => names.push(s.to_owned()),
            Err(_) => not_utf8 += 1,
        }
    }
    names.sort();
    Ok((names, not_utf8))
}

/// `path/name`, as a string.
#[must_use]
pub fn join(path: &str, name: &str) -> String {
    if path == "/" {
        format!("/{name}")
    } else {
        format!("{path}/{name}")
    }
}

/// The target of the symbolic link `name` in `dir`, for listings (never
/// followed).
#[must_use]
pub fn link_target(dir: impl AsFd, name: &str) -> Option<String> {
    let t = rustix::fs::readlinkat(dir, name, Vec::new()).ok()?;
    Some(String::from_utf8_lossy(t.as_bytes()).into_owned())
}

/// Whether the path `inner` is `outer` or lies below it, by components.
#[must_use]
pub fn is_within(outer: &GrantPath, inner: &GrantPath) -> bool {
    outer == inner || outer.is_prefix_of(inner)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use super::{MAX_NAME_BYTES, parse};

    #[test]
    fn only_absolute_normalized_paths_are_accepted() {
        for bad in [
            "",
            "notes.txt",
            "~/notes.txt",
            "/home/u/../etc/passwd",
            "/home/u/./x",
            "/home/u//x",
            "/home/u/",
            "/home/u/x\0y",
            "/..",
            "/.",
        ] {
            let e = parse(bad).unwrap_err();
            assert_eq!(e.code, "invalid_path", "{bad:?}");
        }
        assert!(parse("/").is_ok());
        assert!(parse("/home/u/..x/.y/z..").is_ok());
        let long = format!("/{}", "a".repeat(MAX_NAME_BYTES + 1));
        assert_eq!(parse(&long).unwrap_err().code, "invalid_path");
        let deep = "/a".repeat(2100);
        assert_eq!(parse(&deep).unwrap_err().code, "invalid_path");
    }
}
