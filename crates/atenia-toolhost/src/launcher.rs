//! `atenia-sandbox-exec`: the launcher that checks what it was given and
//! applies a Landlock domain before `exec` (ADR-0004, ADR-0006 step 3), and
//! the TCP forwarder of a tool with `network = "proxy"` (ADR-0006 step 4).
//!
//! ```text
//! atenia-sandbox-exec tool --plan <json> -- <program> [args...]
//! atenia-sandbox-exec unit [--no-fs] [--ro <path>]... [--rw <path>]...
//!                          [--tcp-bind <port>]... [--tcp-connect <port>]...
//!                          [--expect <path>:<dev>:<ino>]... [--masked <path>]...
//!                          -- <program> [args...]
//! atenia-sandbox-exec forward --socket <path>     (stdin: the listening socket)
//! ```
//!
//! **`tool`**, inside bubblewrap, before the tool server: every bind of a
//! grant path must have the identity the toolhost recorded (exit
//! `root_identity_mismatch`), every mask must be an empty read-only tmpfs
//! and every root shown by its entries a read-only tmpfs (exit
//! `mask_not_applied`), and the kernel must offer the manifest's Landlock
//! ABI (exit `unavailable`). With an egress socket it then creates the
//! listening socket on `127.0.0.1:3128` and starts the forwarder **before**
//! it restricts itself, so the forwarder stays outside the tool's domain:
//! the tool can neither signal nor trace it. Last, it applies the tool's
//! domain (file-system rules equal to the binds, TCP `connect` only to 3128
//! with network, no TCP `bind`, signals and abstract sockets scoped) and
//! executes the tool.
//!
//! **`unit`**, as `ExecStart=` of a task unit: the same identity and mask
//! checks for the unit's binds (ADR-0004), then the unit's domain. The tools
//! unit uses `--no-fs --tcp-bind 3128 --tcp-connect 3128`.
//!
//! Exit statuses are catalog codes (`atenia_proto::catalog`), so taskd can
//! read them back as `ExecMainStatus=`.

use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use atenia_proto::catalog::Code;
use rustix::fs::OFlags;

use crate::domain::{self, DomainSpec};
use crate::sandbox::{FORWARDER_PORT, FsRule, Kind, LaunchPlan, Right};

/// `TMPFS_MAGIC` (`linux/magic.h`).
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// A launcher failure, with the catalog code it exits with.
#[derive(Debug)]
pub struct Failure {
    /// The exit status.
    pub code: Code,
    /// What went wrong, for the journal.
    pub message: String,
}

impl Failure {
    fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Checks that `path`, opened without following links, has `(dev, ino)`.
///
/// # Errors
///
/// [`Code::RootIdentityMismatch`] when it cannot be opened that way or has
/// another identity.
pub fn check_identity(path: &Path, dev: u64, ino: u64) -> Result<(), Failure> {
    let fd = domain::open_no_links(path).map_err(|e| {
        Failure::new(
            Code::RootIdentityMismatch,
            format!("{}: cannot be opened without links: {e}", path.display()),
        )
    })?;
    let st = rustix::fs::fstat(&fd).map_err(|e| {
        Failure::new(
            Code::RootIdentityMismatch,
            format!("{}: {e}", path.display()),
        )
    })?;
    if (st.st_dev, st.st_ino) != (dev, ino) {
        return Err(Failure::new(
            Code::RootIdentityMismatch,
            format!("{} is not the file the grant recorded", path.display()),
        ));
    }
    Ok(())
}

/// Checks that `path` is a read-only tmpfs, and, with `empty`, that it has
/// no entries: a mask that cannot be written and shows nothing.
///
/// # Errors
///
/// [`Code::MaskNotApplied`] otherwise.
pub fn check_mask(path: &Path, empty: bool) -> Result<(), Failure> {
    let fail =
        |why: String| Failure::new(Code::MaskNotApplied, format!("{}: {why}", path.display()));
    let fd = domain::open_absolute_no_links(path, OFlags::RDONLY | OFlags::DIRECTORY)
        .map_err(|e| fail(format!("cannot be opened: {e}")))?;
    let fs = rustix::fs::fstatfs(&fd).map_err(|e| fail(e.to_string()))?;
    if fs.f_type != TMPFS_MAGIC {
        return Err(fail("is not a tmpfs".to_owned()));
    }
    let vfs = rustix::fs::fstatvfs(&fd).map_err(|e| fail(e.to_string()))?;
    if !vfs.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY) {
        return Err(fail("is not read-only".to_owned()));
    }
    if empty {
        let dir = rustix::fs::Dir::read_from(&fd).map_err(|e| fail(e.to_string()))?;
        for entry in dir {
            let entry = entry.map_err(|e| fail(e.to_string()))?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                return Err(fail("is not empty".to_owned()));
            }
        }
    }
    Ok(())
}

/// The identity and mask checks of a launch plan.
///
/// # Errors
///
/// The first [`Failure`].
pub fn check_plan(plan: &LaunchPlan) -> Result<(), Failure> {
    for rule in &plan.rules {
        if let Some((dev, ino)) = rule.identity {
            check_identity(&rule.path, dev, ino)?;
        }
    }
    for m in &plan.masks {
        check_mask(m, true)?;
    }
    for d in &plan.empty_dirs {
        check_mask(d, false)?;
    }
    Ok(())
}

/// Starts the forwarder: a child of this launcher, created before the
/// tool's domain, listening on the sandbox's `127.0.0.1:3128` and relaying
/// each connection to `socket`.
///
/// # Errors
///
/// [`Code::Unavailable`] when the port cannot be bound or the child cannot
/// start.
pub fn start_forwarder(socket: &Path) -> Result<(), Failure> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, FORWARDER_PORT))
        .map_err(|e| {
            Failure::new(
                Code::Unavailable,
                format!("forwarder: cannot listen on 127.0.0.1:{FORWARDER_PORT}: {e}"),
            )
        })?;
    let me = std::env::current_exe()
        .map_err(|e| Failure::new(Code::Unavailable, format!("forwarder: {e}")))?;
    Command::new(me)
        .arg("forward")
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::from(OwnedFd::from(listener)))
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| Failure::new(Code::Unavailable, format!("forwarder: {e}")))?;
    Ok(())
}

/// The forwarder's loop: accepts connections on the listener it got as
/// standard input and copies bytes between each one and a new connection
/// to `socket`. It never reads what passes through.
///
/// # Errors
///
/// When standard input is not a listening socket.
pub fn forward(socket: &Path) -> Result<(), Failure> {
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| Failure::new(Code::Internal, format!("forwarder: {e}")))?;
    let listener = TcpListener::from(fd);
    for conn in listener.incoming() {
        let Ok(tcp) = conn else { continue };
        let socket = socket.to_path_buf();
        std::thread::spawn(move || relay(&tcp, &socket));
    }
    Ok(())
}

fn relay(tcp: &TcpStream, socket: &Path) {
    let Ok(unix) = UnixStream::connect(socket) else {
        // No call in flight, or no proxy: the tool sees a closed connection.
        let _ = tcp.shutdown(std::net::Shutdown::Both);
        return;
    };
    let (Ok(mut t_read), Ok(mut u_write)) = (tcp.try_clone(), unix.try_clone()) else {
        return;
    };
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut t_read, &mut u_write);
        let _ = u_write.shutdown(std::net::Shutdown::Write);
    });
    let (Ok(mut u_read), Ok(mut t_write)) = (unix.try_clone(), tcp.try_clone()) else {
        return;
    };
    let _ = std::io::copy(&mut u_read, &mut t_write);
    let _ = t_write.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
}

fn exec(program: &OsString, args: &[OsString]) -> Failure {
    let err = Command::new(program).args(args).exec();
    Failure::new(
        Code::Unavailable,
        format!("cannot execute {}: {err}", Path::new(program).display()),
    )
}

/// `tool` mode. Returns only on failure: on success the process is the tool.
#[must_use]
pub fn run_tool(plan: &LaunchPlan, program: &OsString, args: &[OsString]) -> Failure {
    let abi = domain::kernel_abi();
    if abi < plan.landlock_min_abi {
        return Failure::new(
            Code::Unavailable,
            format!(
                "the kernel's Landlock ABI is {abi}, the tool needs {}",
                plan.landlock_min_abi
            ),
        );
    }
    if let Err(f) = check_plan(plan) {
        return f;
    }
    let mut spec = DomainSpec {
        fs: Some(plan.rules.clone()),
        tcp_bind: Vec::new(),
        tcp_connect: Vec::new(),
    };
    if let Some(sock) = &plan.egress_socket {
        if let Err(f) = start_forwarder(sock) {
            return f;
        }
        spec.tcp_connect.push(FORWARDER_PORT);
    }
    if let Err(e) = domain::restrict_self(&spec) {
        return Failure::new(Code::Unavailable, e.to_string());
    }
    exec(program, args)
}

/// The options of `unit` mode.
#[derive(Debug, Clone, Default)]
pub struct UnitOptions {
    /// Handle no file-system access.
    pub no_fs: bool,
    /// Read-only (and executable) paths.
    pub ro: Vec<PathBuf>,
    /// Read-write paths.
    pub rw: Vec<PathBuf>,
    /// TCP bind ports.
    pub tcp_bind: Vec<u16>,
    /// TCP connect ports.
    pub tcp_connect: Vec<u16>,
    /// Paths with the identity they must have.
    pub expect: Vec<(PathBuf, u64, u64)>,
    /// Paths that must be masked (an inaccessible path, or an empty
    /// read-only tmpfs).
    pub masked: Vec<PathBuf>,
}

fn rw_rights() -> Vec<Right> {
    vec![
        Right::ReadFile,
        Right::ReadDir,
        Right::WriteFile,
        Right::Truncate,
        Right::MakeReg,
        Right::MakeDir,
        Right::MakeSock,
        Right::RemoveFile,
        Right::RemoveDir,
    ]
}

/// Checks that a path systemd masked with `InaccessiblePaths=` cannot be
/// read: systemd mounts an inaccessible node there, which opening fails on.
fn check_inaccessible(path: &Path) -> Result<(), Failure> {
    if check_mask(path, true).is_ok() {
        return Ok(());
    }
    match std::fs::read_dir(path) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => match std::fs::File::open(path) {
            Err(_) => Ok(()),
            Ok(_) => Err(Failure::new(
                Code::MaskNotApplied,
                format!("{} is accessible", path.display()),
            )),
        },
    }
}

/// `unit` mode. Returns only on failure.
#[must_use]
pub fn run_unit(o: &UnitOptions, program: &OsString, args: &[OsString]) -> Failure {
    for (path, dev, ino) in &o.expect {
        if let Err(f) = check_identity(path, *dev, *ino) {
            return f;
        }
    }
    for m in &o.masked {
        if let Err(f) = check_inaccessible(m) {
            return f;
        }
    }
    let fs = if o.no_fs {
        None
    } else {
        let mut rules: Vec<FsRule> =
            o.ro.iter()
                .map(|p| FsRule {
                    path: p.clone(),
                    kind: Kind::Dir,
                    rights: vec![Right::Execute, Right::ReadFile, Right::ReadDir],
                    identity: None,
                })
                .collect();
        rules.extend(o.rw.iter().map(|p| FsRule {
            path: p.clone(),
            kind: Kind::Dir,
            rights: rw_rights(),
            identity: None,
        }));
        Some(rules)
    };
    let spec = DomainSpec {
        fs,
        tcp_bind: o.tcp_bind.clone(),
        tcp_connect: o.tcp_connect.clone(),
    };
    if let Err(e) = domain::restrict_self(&spec) {
        return Failure::new(Code::Unavailable, e.to_string());
    }
    exec(program, args)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    use atenia_proto::catalog::Code;

    use super::{check_identity, check_mask};

    #[test]
    fn identity_checks_refuse_links_and_other_files() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        let m = fs::metadata(&a).unwrap();
        check_identity(&a, m.dev(), m.ino()).unwrap();
        let other = fs::metadata(&b).unwrap();
        assert_eq!(
            check_identity(&a, other.dev(), other.ino())
                .unwrap_err()
                .code,
            Code::RootIdentityMismatch
        );
        let link = d.path().join("l");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        assert_eq!(
            check_identity(&link, m.dev(), m.ino()).unwrap_err().code,
            Code::RootIdentityMismatch
        );
    }

    #[test]
    fn an_ordinary_directory_is_not_a_mask() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            check_mask(d.path(), true).unwrap_err().code,
            Code::MaskNotApplied
        );
    }
}
