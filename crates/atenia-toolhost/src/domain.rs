//! Landlock domains (ADR-0004, ADR-0006 step 3; threat model C14), through
//! the `landlock` crate's safe API.
//!
//! Every domain AtenIA makes **requires** ABI 6 (`CompatLevel::HardRequirement`
//! for the access rights and scopes of ABI 6): restricting a process with
//! less than it asks for would silently weaken the sandbox, so on an older
//! kernel nothing is restricted and nothing runs. Every domain scopes
//! signals and abstract UNIX sockets (`LANDLOCK_SCOPE_SIGNAL`,
//! `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`) and handles TCP `bind` and
//! `connect`, allowing only the listed ports. A domain either handles every
//! file-system right of ABI 6, allowing only its rules, or none (the
//! toolhost's domain, because bubblewrap needs `mount(2)`, which Landlock
//! forbids to threads restricted on file systems).
//!
//! The domain handles only ABI-6 rights even on newer kernels, so what a
//! later ABI adds (for example rights over UNIX socket paths) is not
//! restricted here; the egress socket a tool connects to is reachable
//! because it is the only one bound into its sandbox.

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use rustix::fs::{FileType, Mode, OFlags};

use crate::sandbox::{FsRule, Kind, Right};

/// The ABI every domain requires.
pub const REQUIRED_ABI: ABI = ABI::V6;

/// The highest Landlock ABI number the toolhost can tell apart.
pub const HIGHEST_KNOWN_ABI: u8 = 10;

/// What a domain allows.
#[derive(Debug, Clone, Default)]
pub struct DomainSpec {
    /// File-system rules; `None` handles no file-system access at all.
    pub fs: Option<Vec<FsRule>>,
    /// TCP ports `bind` may use.
    pub tcp_bind: Vec<u16>,
    /// TCP ports `connect` may reach.
    pub tcp_connect: Vec<u16>,
}

/// Why a domain could not be applied.
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    /// The kernel does not offer what the domain requires.
    #[error("Landlock ABI {REQUIRED:?} is required: {0}", REQUIRED = REQUIRED_ABI)]
    Unsupported(String),
    /// A rule's path cannot be opened without following links.
    #[error("Landlock rule on {path}: {source}")]
    Path {
        /// The path.
        path: String,
        /// The error.
        #[source]
        source: std::io::Error,
    },
    /// Building or applying the ruleset failed.
    #[error("Landlock: {0}")]
    Ruleset(String),
}

fn access_fs(r: Right) -> AccessFs {
    match r {
        Right::Execute => AccessFs::Execute,
        Right::ReadFile => AccessFs::ReadFile,
        Right::ReadDir => AccessFs::ReadDir,
        Right::WriteFile => AccessFs::WriteFile,
        Right::Truncate => AccessFs::Truncate,
        Right::MakeReg => AccessFs::MakeReg,
        Right::MakeDir => AccessFs::MakeDir,
        Right::MakeSym => AccessFs::MakeSym,
        Right::MakeFifo => AccessFs::MakeFifo,
        Right::MakeSock => AccessFs::MakeSock,
        Right::RemoveFile => AccessFs::RemoveFile,
        Right::RemoveDir => AccessFs::RemoveDir,
        Right::Refer => AccessFs::Refer,
    }
}

/// The Landlock flags of a rule; file rules keep only rights files have.
#[must_use]
pub fn rule_access(rule: &FsRule) -> BitFlags<AccessFs> {
    let mut flags = BitFlags::<AccessFs>::empty();
    for r in &rule.rights {
        flags |= access_fs(*r);
    }
    if rule.kind == Kind::File {
        flags &= AccessFs::from_file(REQUIRED_ABI);
    }
    flags
}

/// Opens `path` as Landlock rules need it, without following any link.
///
/// # Errors
///
/// As [`open_absolute_no_links`].
pub fn open_no_links(path: &Path) -> std::io::Result<OwnedFd> {
    open_absolute_no_links(path, OFlags::PATH)
}

fn refuse_link(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    let st = rustix::fs::fstat(&fd).map_err(std::io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
    }
    Ok(fd)
}

/// Opens the single entry `name` of the directory `dir` with `flags`,
/// without following it if it is a link: a link (magic links of `/proc`
/// included) is refused with `ELOOP`, also under `O_PATH`, which would
/// otherwise open the link itself.
///
/// # Errors
///
/// `EINVAL` when `name` is empty, `.`, `..` or contains `/`; `ELOOP` for a
/// link; otherwise the `openat(2)` error.
pub fn open_entry_no_links(
    dir: impl AsFd,
    name: &OsStr,
    flags: OFlags,
) -> std::io::Result<OwnedFd> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let fd = rustix::fs::openat(
        dir,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    refuse_link(fd)
}

/// Opens the absolute `path` with `flags` without following any link in any
/// component: the same guarantee as `openat2(2)` with `RESOLVE_NO_SYMLINKS`
/// and `RESOLVE_NO_MAGICLINKS` from `/`, which ADR-0004 and ADR-0006 name,
/// built from `openat(2)` one component at a time with `O_NOFOLLOW`, each
/// relative to the descriptor of the one before, so nothing can be swapped
/// between the steps.
///
/// It does not use `openat2(2)` because every task unit has
/// `RestrictSUIDSGID=yes` (ADR-0004), which systemd implements by making
/// `openat2(2)` fail with `ENOSYS`: seccomp cannot see the mode inside its
/// argument structure, so callers must fall back to `openat(2)`
/// (`systemd.exec(5)`, `RestrictSUIDSGID=`). The VM scenario found this.
///
/// # Errors
///
/// `EINVAL` for a relative path or one with an empty, `.` or `..`
/// component; `ELOOP` when a component is a link; `ENOTDIR` when a
/// component before the last is not a directory; otherwise the `openat(2)`
/// error.
pub fn open_absolute_no_links(path: &Path, flags: OFlags) -> std::io::Result<OwnedFd> {
    let bytes = path.as_os_str().as_bytes();
    let Some(rest) = bytes.strip_prefix(b"/") else {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    };
    let mut cur = rustix::fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    if rest.is_empty() {
        return rustix::fs::open("/", flags | OFlags::CLOEXEC, Mode::empty())
            .map_err(std::io::Error::from);
    }
    let parts: Vec<&[u8]> = rest.split(|b| *b == b'/').collect();
    let last = parts.len() - 1;
    for (i, part) in parts.iter().enumerate() {
        let name = OsStr::from_bytes(part);
        if i == last {
            return open_entry_no_links(&cur, name, flags);
        }
        // Without O_DIRECTORY, so that a link is reported as one (ELOOP)
        // rather than as "not a directory".
        let next = open_entry_no_links(&cur, name, OFlags::PATH)?;
        let st = rustix::fs::fstat(&next).map_err(std::io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        cur = next;
    }
    Err(std::io::Error::from_raw_os_error(libc::EINVAL))
}

fn ruleset_error(e: impl std::fmt::Display) -> DomainError {
    DomainError::Ruleset(e.to_string())
}

/// Whether the running kernel offers every access right and scope of
/// `abi`, without restricting anything (the ruleset is created and dropped).
#[must_use]
pub fn kernel_offers(abi: ABI) -> bool {
    let attempt = || -> Result<(), landlock::RulesetError> {
        let mut rs = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))?;
        if !AccessNet::from_all(abi).is_empty() {
            rs = rs.handle_access(AccessNet::from_all(abi))?;
        }
        if !Scope::from_all(abi).is_empty() {
            rs = rs.scope(Scope::from_all(abi))?;
        }
        rs.create().map(drop)
    };
    attempt().is_ok()
}

/// The highest ABI whose rights and scopes the kernel offers, 0 without
/// Landlock. ABIs that add only flags (ABI 7 added logging) cannot be told
/// apart from the one before, so this is a lower bound; a manifest that
/// asks for more than it reports is refused (fail closed).
#[must_use]
pub fn kernel_abi() -> u8 {
    (1..=HIGHEST_KNOWN_ABI)
        .rev()
        .find(|&n| kernel_offers(ABI::from(i32::from(n))))
        .unwrap_or(0)
}

/// Restricts the calling thread (and what it executes) with `spec`.
///
/// Call it from a single-threaded process right before `exec`: Landlock
/// restricts the calling thread only.
///
/// # Errors
///
/// [`DomainError`]; nothing is restricted when it fails before the last
/// step, and the caller must not run the program then.
pub fn restrict_self(spec: &DomainSpec) -> Result<(), DomainError> {
    let abi = REQUIRED_ABI;
    if !kernel_offers(abi) {
        return Err(DomainError::Unsupported(format!(
            "the kernel offers ABI {} at most",
            kernel_abi()
        )));
    }
    let mut rs = Ruleset::default().set_compatibility(CompatLevel::HardRequirement);
    if spec.fs.is_some() {
        rs = rs
            .handle_access(AccessFs::from_all(abi))
            .map_err(ruleset_error)?;
    }
    rs = rs
        .handle_access(AccessNet::from_all(abi))
        .map_err(ruleset_error)?
        .scope(Scope::from_all(abi))
        .map_err(ruleset_error)?;
    let mut created = rs.create().map_err(ruleset_error)?;
    for rule in spec.fs.iter().flatten() {
        let access = rule_access(rule);
        if access.is_empty() {
            continue;
        }
        let fd = open_no_links(&rule.path).map_err(|source| DomainError::Path {
            path: rule.path.display().to_string(),
            source,
        })?;
        created = created
            .add_rule(PathBeneath::new(fd.as_fd(), access))
            .map_err(ruleset_error)?;
    }
    for &port in &spec.tcp_bind {
        created = created
            .add_rule(NetPort::new(port, AccessNet::BindTcp))
            .map_err(ruleset_error)?;
    }
    for &port in &spec.tcp_connect {
        created = created
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(ruleset_error)?;
    }
    let status = created.restrict_self().map_err(ruleset_error)?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(DomainError::Unsupported(format!(
            "the domain is not fully enforced ({:?})",
            status.ruleset
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use landlock::AccessFs;

    use super::{REQUIRED_ABI, kernel_abi, rule_access};
    use crate::sandbox::{FsRule, Kind, Right};

    #[test]
    fn file_rules_keep_only_file_rights() {
        let rule = FsRule {
            path: PathBuf::from("/x"),
            kind: Kind::File,
            rights: vec![
                Right::ReadFile,
                Right::ReadDir,
                Right::MakeReg,
                Right::Truncate,
            ],
            identity: None,
        };
        let a = rule_access(&rule);
        assert!(a.contains(AccessFs::ReadFile) && a.contains(AccessFs::Truncate));
        assert!(!a.contains(AccessFs::ReadDir) && !a.contains(AccessFs::MakeReg));
        assert!(AccessFs::from_file(REQUIRED_ABI).contains(a));
    }

    #[test]
    fn the_abi_probe_does_not_restrict_anything() {
        let abi = kernel_abi();
        eprintln!("kernel Landlock ABI (lower bound): {abi}");
        // The probe only creates rulesets; this process can still read
        // everything it could before.
        assert!(std::fs::read_dir("/").is_ok());
    }

    #[test]
    fn opening_without_links_refuses_every_link_and_finds_the_same_file() {
        use std::os::unix::fs::MetadataExt;

        use rustix::fs::OFlags;

        use super::{open_absolute_no_links, open_entry_no_links};

        let errno =
            |r: std::io::Result<std::os::fd::OwnedFd>| r.err().and_then(|e| e.raw_os_error());
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        std::fs::write(real.join("inner/f"), "x").unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("via")).unwrap();
        std::os::unix::fs::symlink(real.join("inner/f"), real.join("flink")).unwrap();

        // The file itself, with the identity the file system reports.
        let fd = open_absolute_no_links(&real.join("inner/f"), OFlags::RDONLY).unwrap();
        let st = rustix::fs::fstat(&fd).unwrap();
        let m = std::fs::metadata(real.join("inner/f")).unwrap();
        assert_eq!((st.st_dev, st.st_ino), (m.dev(), m.ino()));
        assert!(open_absolute_no_links(&real, OFlags::PATH | OFlags::DIRECTORY).is_ok());
        assert!(open_absolute_no_links(std::path::Path::new("/"), OFlags::PATH).is_ok());
        // A link as a middle component, and as the last one, also under
        // O_PATH (which would otherwise open the link itself).
        assert_eq!(
            errno(open_absolute_no_links(
                &d.path().join("via/inner/f"),
                OFlags::RDONLY
            )),
            Some(libc::ELOOP)
        );
        assert_eq!(
            errno(open_absolute_no_links(&d.path().join("via"), OFlags::PATH)),
            Some(libc::ELOOP)
        );
        assert_eq!(
            errno(open_absolute_no_links(&real.join("flink"), OFlags::PATH)),
            Some(libc::ELOOP)
        );
        assert_eq!(
            errno(open_absolute_no_links(&real.join("flink"), OFlags::RDONLY)),
            Some(libc::ELOOP)
        );
        // A magic link of /proc.
        assert_eq!(
            errno(open_absolute_no_links(
                std::path::Path::new("/proc/self/root"),
                OFlags::PATH
            )),
            Some(libc::ELOOP)
        );
        // A file as a middle component; relative and dot components.
        assert_eq!(
            errno(open_absolute_no_links(
                &real.join("inner/f/x"),
                OFlags::PATH
            )),
            Some(libc::ENOTDIR)
        );
        assert_eq!(
            errno(open_absolute_no_links(
                std::path::Path::new("tmp"),
                OFlags::PATH
            )),
            Some(libc::EINVAL)
        );
        for bad in ["inner/../inner", "inner/./f", "inner//f"] {
            assert_eq!(
                errno(open_absolute_no_links(&real.join(bad), OFlags::PATH)),
                Some(libc::EINVAL),
                "{bad}"
            );
        }
        // Entries: one name, never a path, a dot or a link.
        let dir = open_absolute_no_links(&real, OFlags::PATH | OFlags::DIRECTORY).unwrap();
        assert!(open_entry_no_links(&dir, std::ffi::OsStr::new("inner"), OFlags::PATH).is_ok());
        for bad in ["", ".", "..", "inner/f"] {
            assert_eq!(
                errno(open_entry_no_links(
                    &dir,
                    std::ffi::OsStr::new(bad),
                    OFlags::PATH
                )),
                Some(libc::EINVAL),
                "{bad:?}"
            );
        }
        assert_eq!(
            errno(open_entry_no_links(
                &dir,
                std::ffi::OsStr::new("flink"),
                OFlags::PATH
            )),
            Some(libc::ELOOP)
        );
    }
}
