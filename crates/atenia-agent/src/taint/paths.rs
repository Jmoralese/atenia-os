//! The second layer of a result's confidentiality (ADR-0012, "Who computes
//! labels"): whether the paths a call read resolve beneath their grant root
//! the plain way.
//!
//! A tool's server follows whatever links it meets, so a read of
//! `~/Public/site/assets/tax.pdf`, where `assets` is a link to
//! `~/Documents/assets`, returns private content under a public name. The
//! first layer (the join over every path bound into the sandbox) makes that
//! result private whenever the sandbox holds a private path; this layer
//! makes it private also when the sandbox holds only public paths and the
//! link leads outside them. A read path is **plain** when:
//!
//! * it is covered by an entry of the grant (the longest one is its root),
//!   and the root still has the identity (`st_dev`, `st_ino`, mount ID)
//!   recorded in the grant;
//! * every component from `/` down to it is opened with `O_NOFOLLOW`
//!   relative to the one before, and none is a symbolic link;
//! * every component below the root is on the root's file system and mount
//!   (no mount is crossed);
//! * the path itself is a directory, or a regular file with exactly one
//!   hard link (a second name could be private).
//!
//! Anything else, including a path that does not exist or cannot be
//! examined, is not plain, and the result is then `private`: failing to
//! look is never a reason to call content public.
//!
//! This reads only metadata (`openat(2)` with `O_PATH`, `statx(2)`); it
//! never opens file contents. It does not use `openat2(2)`, which task
//! units make fail with `ENOSYS` (`RestrictSUIDSGID=`, ADR-0004), so the
//! same walk works wherever taskd runs it.

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};

use atenia_proto::capability::{Access, GrantPath, PathScope, Scope};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, StatxFlags};

/// What one component is, from `statx(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Meta {
    kind: FileType,
    dev: u64,
    ino: u64,
    mount_id: u64,
    nlink: u32,
}

fn meta(fd: &OwnedFd) -> Option<Meta> {
    let want = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::NLINK | StatxFlags::MNT_ID;
    let stx = rustix::fs::statx(fd.as_fd(), "", AtFlags::EMPTY_PATH, want).ok()?;
    // A kernel that does not report a field cannot show the path is plain.
    if !StatxFlags::from_bits_retain(stx.stx_mask).contains(want) {
        return None;
    }
    Some(Meta {
        kind: FileType::from_raw_mode(u32::from(stx.stx_mode)),
        dev: rustix::fs::makedev(stx.stx_dev_major, stx.stx_dev_minor),
        ino: stx.stx_ino,
        mount_id: stx.stx_mnt_id,
        nlink: stx.stx_nlink,
    })
}

/// Opens `name` in `dir` as an `O_PATH` descriptor without following it.
/// A symbolic link is opened as itself, so [`meta`] reports it as one.
fn step(dir: &OwnedFd, name: &str) -> Option<OwnedFd> {
    rustix::fs::openat(
        dir.as_fd(),
        OsStr::new(name),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
}

/// The longest entry of `scope` that covers `path` lexically, whatever its
/// access: the root the path resolves beneath.
#[must_use]
pub fn root_of<'a>(scope: &'a Scope, path: &GrantPath) -> Option<&'a PathScope> {
    scope
        .paths
        .iter()
        .filter(|e| e.path == *path || (e.recursive && e.path.is_prefix_of(path)))
        .max_by_key(|e| e.path.components().count())
}

/// Whether `path` resolves beneath `root` without links, without crossing
/// a mount, to a directory or a file with one hard link (see the module
/// documentation).
#[must_use]
pub fn resolves_plainly(root: &PathScope, path: &GrantPath) -> bool {
    root.path.is_prefix_of(path) && walk(root, path).is_some_and(|plain| plain)
}

/// The walk of [`resolves_plainly`]; `None` when a step cannot be taken or
/// examined.
fn walk(root: &PathScope, path: &GrantPath) -> Option<bool> {
    let is_root = |m: &Meta| (m.dev, m.ino, m.mount_id) == (root.dev, root.ino, root.mount_id);
    let mut cur = rustix::fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut here = meta(&cur)?;
    let depth = root.path.components().count();
    // The root's metadata once the walk has reached it.
    let mut at_root = None;
    if depth == 0 {
        if !is_root(&here) {
            return Some(false);
        }
        at_root = Some(here);
    }
    for (i, name) in path.components().enumerate() {
        // Every component before this one must be a directory.
        if here.kind != FileType::Directory {
            return Some(false);
        }
        let next = step(&cur, name)?;
        let m = meta(&next)?;
        if m.kind == FileType::Symlink {
            return Some(false);
        }
        if let Some(r) = at_root {
            // Below the root: on its file system and its mount.
            if m.dev != r.dev || m.mount_id != r.mount_id {
                return Some(false);
            }
        }
        if i + 1 == depth {
            if !is_root(&m) {
                // Not the directory or file the grant was issued for.
                return Some(false);
            }
            at_root = Some(m);
        }
        cur = next;
        here = m;
    }
    Some(match here.kind {
        FileType::Directory => true,
        FileType::RegularFile => here.nlink == 1,
        _ => false,
    })
}

/// Whether every path the call reads resolves plainly beneath its root in
/// `scope`; `true` for a call that reads no path. Paths the call writes,
/// creates or deletes are not examined here: taskd never forwards such a
/// call unless they resolve plainly (ADR-0005 rule 5, `path_unresolvable`).
#[must_use]
pub fn reads_plainly(scope: &Scope, call_paths: &[(GrantPath, Access)]) -> bool {
    call_paths
        .iter()
        .filter(|(_, access)| *access == Access::Read)
        .all(|(p, _)| root_of(scope, p).is_some_and(|root| resolves_plainly(root, p)))
}
