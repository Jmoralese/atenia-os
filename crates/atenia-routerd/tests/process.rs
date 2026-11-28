//! routerd is not dumpable before it does anything else (threat model C49).
//!
//! `/proc/<pid>/status` has no dumpable field, so the binary test reads the
//! attribute the way the kernel exposes it to other processes: the files
//! under `/proc/<pid>` (such as `status`) of a process that is not dumpable
//! belong to root, while those of a dumpable process belong to its user
//! (`proc_pid(5)`, `PR_SET_DUMPABLE(2const)`). The check therefore runs routerd as a user
//! other than root (`nobody` when the tests run as root, as in the dev
//! container), and a control process shows that the same check reports the
//! user for a dumpable process.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use atenia_routerd::process::{ProtectError, protect_process, protected};
use rustix::io::Errno;
use rustix::process::{DumpableBehavior, dumpable_behavior, geteuid};

/// The user routerd runs as when the tests run as root.
const NOBODY: u32 = 65_534;

/// How long routerd may take to reach the bus.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// Kills the child when the test ends, however it ends.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The real user ID of `pid`, from `/proc/<pid>/status`.
fn real_uid(pid: u32) -> u32 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// The owner of `/proc/<pid>/status`: root when the process is not dumpable.
///
/// Not the owner of `/proc/<pid>` itself: the kernel keeps that directory
/// owned by the process's effective user whatever its dumpable attribute
/// (`task_dump_owner` in `fs/proc/base.c`).
fn proc_owner(pid: u32) -> u32 {
    fs::metadata(format!("/proc/{pid}/status")).unwrap().uid()
}

/// Runs `command` as [`NOBODY`] when the tests run as root.
fn as_unprivileged(command: &mut Command) -> &mut Command {
    if geteuid().is_root() {
        command.uid(NOBODY).gid(NOBODY);
    }
    command
}

/// Gives `path` to [`NOBODY`] when the tests run as root.
fn hand_over(path: &Path) {
    if geteuid().is_root() {
        std::os::unix::fs::chown(path, Some(NOBODY), Some(NOBODY)).unwrap();
    }
}

#[test]
fn protect_process_leaves_the_process_not_dumpable() {
    // This test binary is a process of its own; no other test here needs it
    // dumpable.
    protect_process().unwrap();
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}

#[test]
fn nothing_starts_when_the_protection_fails() {
    let mut started = false;
    let result = protected(|| Err(ProtectError::Set(Errno::PERM)), || started = true);
    assert!(matches!(result, Err(ProtectError::Set(Errno::PERM))));
    assert!(!started, "start ran although the protection failed");

    let result = protected(|| Ok(()), || 7);
    assert_eq!(result.unwrap(), 7);
}

#[test]
fn the_binary_is_not_dumpable_by_the_time_it_reaches_the_bus() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    hand_over(root);
    let sub = |name: &str| -> PathBuf {
        let path = root.join(name);
        fs::create_dir(&path).unwrap();
        hand_over(&path);
        path
    };
    let (home, config, state, data, cache, runtime) = (
        sub("home"),
        sub("config"),
        sub("state"),
        sub("data"),
        sub("cache"),
        sub("runtime"),
    );
    // A session bus that accepts the connection and never answers, so
    // routerd stays in the handshake, past its start-up and before it
    // serves anything.
    let bus = root.join("bus");
    let listener = UnixListener::bind(&bus).unwrap();
    hand_over(&bus);
    listener.set_nonblocking(true).unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_atenia-routerd"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config)
        .env("XDG_STATE_HOME", &state)
        .env("XDG_DATA_HOME", &data)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", bus.display()),
        )
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut routerd = Running(as_unprivileged(&mut command).spawn().unwrap());
    let pid = routerd.0.id();

    let deadline = Instant::now() + START_TIMEOUT;
    let _connection = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => panic!("accept: {e}"),
        }
        if let Some(status) = routerd.0.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(mut pipe) = routerd.0.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("routerd exited ({status}) before it reached the bus:\n{stderr}");
        }
        assert!(Instant::now() < deadline, "routerd never reached the bus");
        std::thread::sleep(Duration::from_millis(20));
    };

    let uid = real_uid(pid);
    assert_ne!(
        uid, 0,
        "the check needs routerd to run as a user other than root"
    );
    assert_eq!(
        proc_owner(pid),
        0,
        "routerd (uid {uid}) is dumpable: /proc/{pid} belongs to its user"
    );

    // Control: a dumpable process of the same user is reported as its user.
    let mut control = Command::new("sleep");
    control.arg("60").stdin(Stdio::null()).stdout(Stdio::null());
    let sleeper = Running(as_unprivileged(&mut control).spawn().unwrap());
    let sleeper_pid = sleeper.0.id();
    assert_eq!(real_uid(sleeper_pid), uid);
    assert_eq!(
        proc_owner(sleeper_pid),
        uid,
        "the control should be dumpable"
    );
}
