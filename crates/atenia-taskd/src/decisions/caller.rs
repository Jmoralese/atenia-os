//! Who may answer a decision (Decisions1, "Authorization"; threat model
//! C42, `ADV-DEC-01`).
//!
//! `Decide` is accepted only from the session user, from a process outside
//! every task slice. For each call taskd asks the bus for the sender's
//! credentials (`org.freedesktop.DBus.GetConnectionCredentials`):
//! `UnixUserID` must be taskd's own uid, and `ProcessFD`, a pidfd the bus took
//! with `SO_PEERPIDFD`, names the process whose cgroup taskd reads. A process
//! in any `app-atenia-task*.slice` is refused, and the caller's unit (the
//! last component of its cgroup, such as `atenia-shell.service` or the
//! terminal's `session-2.scope`) goes into the trace.
//!
//! The cgroup is read as capd reads it (`atenia-capd/src/caller.rs`): the
//! process ID from the pidfd's `fdinfo`, then `/proc/<pid>/cgroup`, then the
//! process ID again, so that a process that exited in between, and a later
//! process with its reused ID, is never mistaken for the caller. Nothing is
//! cached: every `Decide` is checked on its own.
//!
//! A bus that gives no uid or no `ProcessFD` makes every `Decide` fail with
//! `AccessDenied` (fail closed).

use std::fmt::Debug;
use std::fs;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use atenia_proto::Error;
use zbus::Connection;
use zbus::names::BusName;

use super::Boxed;

/// The process that answers a decision, as taskd records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answerer {
    /// The caller's systemd unit (the last component of its cgroup).
    pub unit: String,
}

/// Identifies the caller of `Decide`.
pub trait IdentifyCaller: Send + Sync + Debug + 'static {
    /// The answerer behind `sender`, or why it may not answer.
    ///
    /// # Errors
    ///
    /// [`Error::AccessDenied`] when the caller is another user, inside a
    /// task slice, or cannot be identified.
    fn identify<'a>(&'a self, sender: Option<&'a str>) -> Boxed<'a, Result<Answerer, Error>>;
}

/// The unit of a caller whose cgroup v2 path is `cgroup`, or `None` for a
/// process inside a task slice, which may never answer.
#[must_use]
pub fn answering_unit(cgroup: &str) -> Option<String> {
    let in_task = cgroup.split('/').any(|c| {
        c.strip_prefix("app-atenia-task")
            .and_then(|rest| rest.rsplit_once('.'))
            .is_some_and(|(_, kind)| kind == "slice")
    });
    if in_task {
        return None;
    }
    let unit = cgroup.rsplit('/').find(|c| !c.is_empty()).unwrap_or("/");
    Some(unit.to_owned())
}

/// Why a pidfd could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PidfdError {
    /// The process has exited.
    #[error("the calling process has exited")]
    Exited,
    /// `/proc` did not say.
    #[error("cannot read the calling process from /proc: {0}")]
    Proc(String),
}

fn fdinfo_pid(fd: BorrowedFd<'_>) -> Result<i64, PidfdError> {
    let path = format!("/proc/self/fdinfo/{}", fd.as_raw_fd());
    let text = fs::read_to_string(&path).map_err(|e| PidfdError::Proc(e.to_string()))?;
    text.lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| PidfdError::Proc(format!("{path} has no Pid line; not a pidfd?")))
}

/// The cgroup v2 path of the process `pidfd` refers to, checked against PID
/// reuse as the module documentation describes.
///
/// # Errors
///
/// [`PidfdError::Exited`] when the process has exited before or while it
/// was read.
pub fn cgroup_of_pidfd(pidfd: BorrowedFd<'_>) -> Result<String, PidfdError> {
    let pid = fdinfo_pid(pidfd)?;
    if pid <= 0 {
        return Err(PidfdError::Exited);
    }
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PidfdError::Exited
        } else {
            PidfdError::Proc(e.to_string())
        }
    })?;
    let cgroup = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or_else(|| PidfdError::Proc("no cgroup v2 line".into()))?
        .to_owned();
    if fdinfo_pid(pidfd)? != pid {
        return Err(PidfdError::Exited);
    }
    Ok(cgroup)
}

/// The production [`IdentifyCaller`]: credentials from the session bus
/// taskd serves on, compared with taskd's own uid.
#[derive(Debug, Clone)]
pub struct BusCallers {
    conn: Connection,
    uid: u32,
}

impl BusCallers {
    /// Identifies callers of `conn` against this process's uid.
    #[must_use]
    pub fn new(conn: Connection) -> Self {
        Self {
            conn,
            uid: rustix::process::getuid().as_raw(),
        }
    }
}

impl IdentifyCaller for BusCallers {
    fn identify<'a>(&'a self, sender: Option<&'a str>) -> Boxed<'a, Result<Answerer, Error>> {
        Box::pin(async move {
            let denied = |m: &str| Error::AccessDenied(m.to_owned());
            let sender = sender.ok_or_else(|| denied("the call has no sender"))?;
            let name =
                BusName::try_from(sender).map_err(|_| denied("the sender is not a bus name"))?;
            let dbus = zbus::fdo::DBusProxy::new(&self.conn).await?;
            let creds = dbus.get_connection_credentials(name).await.map_err(|e| {
                Error::AccessDenied(format!("the caller cannot be identified: {e}"))
            })?;
            answerer(
                self.uid,
                creds.unix_user_id(),
                creds.process_fd().map(AsFd::as_fd),
            )
        })
    }
}

/// The answerer the bus describes with `uid` and `process`, for a taskd
/// running as `own_uid`.
///
/// # Errors
///
/// [`Error::AccessDenied`] when either is missing, the uid is another, the
/// process has exited, or it is inside a task slice.
pub fn answerer(
    own_uid: u32,
    uid: Option<u32>,
    process: Option<BorrowedFd<'_>>,
) -> Result<Answerer, Error> {
    let denied = |m: &str| Error::AccessDenied(m.to_owned());
    let uid = uid.ok_or_else(|| denied("the bus did not give the caller's uid"))?;
    if uid != own_uid {
        return Err(denied("only the session's user answers decisions"));
    }
    let fd = process
        .ok_or_else(|| denied("the bus gave no ProcessFD, so the caller's unit is unknown"))?;
    let cgroup = cgroup_of_pidfd(fd).map_err(|e| Error::AccessDenied(e.to_string()))?;
    let unit = answering_unit(&cgroup)
        .ok_or_else(|| denied("a process inside a task answers no decision"))?;
    Ok(Answerer { unit })
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::process::Command;

    use super::{Answerer, PidfdError, answerer, answering_unit, cgroup_of_pidfd};

    const BASE: &str = "/user.slice/user-1000.slice/user@1000.service";

    #[test]
    fn units_inside_a_task_slice_never_answer() {
        for in_task in [
            "/app.slice/app-atenia.slice/app-atenia-task.slice/app-atenia-task-01jdq3v6m8x9k2c4t7w0yzab5e.slice/atenia-agent-01jdq3v6m8x9k2c4t7w0yzab5e.service",
            "/app.slice/app-atenia.slice/app-atenia-task.slice/app-atenia-task-01jdq3v6m8x9k2c4t7w0yzab5e.slice/atenia-shell.service",
            "/app.slice/app-atenia-task.slice/run-u12.scope",
        ] {
            assert_eq!(
                answering_unit(&format!("{BASE}{in_task}")),
                None,
                "{in_task}"
            );
        }
    }

    #[test]
    fn the_answering_unit_is_the_last_cgroup_component() {
        assert_eq!(
            answering_unit(&format!("{BASE}/app.slice/atenia-shell.service")).as_deref(),
            Some("atenia-shell.service")
        );
        assert_eq!(
            answering_unit("/user.slice/user-1000.slice/session-2.scope").as_deref(),
            Some("session-2.scope")
        );
        // A slice whose name only starts like a task slice is not one.
        assert_eq!(
            answering_unit(&format!("{BASE}/app.slice/app-atenia-taskbar.service")).as_deref(),
            Some("app-atenia-taskbar.service")
        );
        assert_eq!(answering_unit("/").as_deref(), Some("/"));
    }

    #[test]
    fn a_pidfd_of_this_process_gives_its_cgroup() {
        let me = rustix::process::getpid();
        let fd = rustix::process::pidfd_open(me, rustix::process::PidfdFlags::empty()).unwrap();
        let want = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let want = want.lines().find_map(|l| l.strip_prefix("0::")).unwrap();
        assert_eq!(cgroup_of_pidfd(fd.as_fd()).unwrap(), want);
    }

    #[test]
    fn only_the_own_uid_with_a_live_process_answers() {
        let me = rustix::process::getpid();
        let uid = rustix::process::getuid().as_raw();
        let fd = rustix::process::pidfd_open(me, rustix::process::PidfdFlags::empty()).unwrap();
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let cgroup = cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap();
        let unit = answering_unit(cgroup).unwrap();
        assert_eq!(
            answerer(uid, Some(uid), Some(fd.as_fd())).unwrap().unit,
            unit
        );
        let denied = |r: Result<Answerer, atenia_proto::Error>| {
            assert!(
                matches!(r, Err(atenia_proto::Error::AccessDenied(_))),
                "{r:?}"
            );
        };
        denied(answerer(uid, Some(uid.wrapping_add(1)), Some(fd.as_fd())));
        denied(answerer(uid, None, Some(fd.as_fd())));
        denied(answerer(uid, Some(uid), None));
        let mut child = Command::new("true").spawn().unwrap();
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let gone = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
        child.wait().unwrap();
        denied(answerer(uid, Some(uid), Some(gone.as_fd())));
    }

    #[test]
    fn a_pidfd_of_an_exited_process_is_refused() {
        let mut child = Command::new("true").spawn().unwrap();
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
        child.wait().unwrap();
        assert_eq!(cgroup_of_pidfd(fd.as_fd()), Err(PidfdError::Exited));
    }
}
