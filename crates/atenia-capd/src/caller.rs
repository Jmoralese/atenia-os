//! Who is calling: the caller's uid and systemd unit, read from the bus at
//! every call (ADR-0003 "Caller identity", ADR-0005 "Who may do what",
//! threat model C22).
//!
//! For each method call capd asks the bus for the sender's credentials
//! (`org.freedesktop.DBus.GetConnectionCredentials`): `UnixUserID` and
//! `ProcessFD`, a pidfd the bus took with `SO_PEERPIDFD`. From the pidfd it
//! reads the process ID (`/proc/self/fdinfo/<fd>`, line `Pid:`), then the
//! process's cgroup (`/proc/<pid>/cgroup`, the unified `0::` line), and then
//! the process ID from the pidfd again. The kernel reports `-1` there once
//! the process has exited, so if the second read still names the same
//! process, the cgroup capd read was that process's and not that of a later
//! process with a reused ID.
//!
//! Nothing is cached per connection: a process that moves into another
//! cgroup between two calls is classified again at the second.

use std::fs;
use std::future::Future;
use std::os::fd::{AsRawFd, BorrowedFd};

use atenia_proto::catalog::Error;
use zbus::Connection;
use zbus::names::BusName;

/// The systemd unit class of a caller (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// `atenia-taskd.service` of the caller's own user manager.
    Taskd,
    /// `atenia-routerd.service` of the caller's own user manager.
    Routerd,
    /// Inside some `app-atenia-task-*.slice`: refused everything but
    /// `Revoke`.
    InTask,
    /// Any other unit: only what every process of the uid may do.
    Other,
}

/// A caller as capd classified it for this call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The unique bus name.
    pub sender: String,
    /// `UnixUserID`.
    pub uid: u32,
    /// The unit class; `None` when the bus gave no `ProcessFD`, so the unit
    /// is unknown and every method that depends on it fails closed.
    pub unit: Option<Unit>,
}

/// The class of a process of `uid` whose cgroup v2 path is `cgroup`.
///
/// taskd and routerd are recognised by their **exact** cgroup in `uid`'s own
/// user manager; a process in any `app-atenia-task*.slice` is in-task
/// whatever else matches.
#[must_use]
pub fn classify(uid: u32, cgroup: &str) -> Unit {
    if cgroup.split('/').any(|c| {
        c.strip_prefix("app-atenia-task")
            .and_then(|rest| rest.rsplit_once('.'))
            .is_some_and(|(_, kind)| kind == "slice")
    }) {
        return Unit::InTask;
    }
    let base = format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/");
    match cgroup.strip_prefix(&base) {
        Some("atenia-taskd.service") => Unit::Taskd,
        Some("atenia-routerd.service") => Unit::Routerd,
        _ => Unit::Other,
    }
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

/// Classifies callers.
pub trait Identify: Send + Sync + 'static {
    /// The identity of `sender` for the call being handled now.
    ///
    /// # Errors
    ///
    /// [`Error::AccessDenied`] when the caller cannot be identified.
    fn identify(
        &self,
        sender: Option<&str>,
    ) -> impl Future<Output = Result<Identity, Error>> + Send;
}

/// The production [`Identify`]: credentials from the bus capd is on.
#[derive(Debug, Clone)]
pub struct BusIdentify {
    conn: Connection,
}

impl BusIdentify {
    /// Identifies callers of `conn`.
    #[must_use]
    pub const fn new(conn: Connection) -> Self {
        Self { conn }
    }
}

impl Identify for BusIdentify {
    async fn identify(&self, sender: Option<&str>) -> Result<Identity, Error> {
        let denied = |m: &str| Error::AccessDenied(m.to_owned());
        let sender = sender.ok_or_else(|| denied("the call has no sender"))?;
        let name = BusName::try_from(sender).map_err(|_| denied("the sender is not a bus name"))?;
        let dbus = zbus::fdo::DBusProxy::new(&self.conn).await?;
        let creds = dbus.get_connection_credentials(name).await?;
        let uid = creds
            .unix_user_id()
            .ok_or_else(|| denied("the bus did not give the caller's uid"))?;
        let unit = match creds.process_fd() {
            None => None,
            Some(fd) => {
                let cgroup = cgroup_of_pidfd(std::os::fd::AsFd::as_fd(fd))
                    .map_err(|e| Error::AccessDenied(e.to_string()))?;
                Some(classify(uid, &cgroup))
            }
        };
        Ok(Identity {
            sender: sender.to_owned(),
            uid,
            unit,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::process::Command;

    use super::{PidfdError, Unit, cgroup_of_pidfd, classify};

    const BASE: &str = "/user.slice/user-1000.slice/user@1000.service";

    #[test]
    fn units_are_recognised_exactly() {
        let at = |s: &str| classify(1000, &format!("{BASE}{s}"));
        assert_eq!(at("/app.slice/atenia-taskd.service"), Unit::Taskd);
        assert_eq!(at("/app.slice/atenia-routerd.service"), Unit::Routerd);
        for other in [
            "/app.slice/atenia-taskd.service/sub",
            "/app.slice/atenia-taskd2.service",
            "/app.slice/xatenia-taskd.service",
            "/session.slice/atenia-taskd.service",
            "/app.slice/app-gnome-firefox-1234.scope",
            "/init.scope",
        ] {
            assert_eq!(at(other), Unit::Other, "{other}");
        }
        // Another uid's taskd is not this uid's taskd.
        assert_eq!(
            classify(1001, &format!("{BASE}/app.slice/atenia-taskd.service")),
            Unit::Other
        );
        assert_eq!(
            classify(1000, "/system.slice/atenia-taskd.service"),
            Unit::Other
        );
        for in_task in [
            "/app.slice/app-atenia.slice/app-atenia-task.slice/app-atenia-task-01jdq3v6m8x9k2c4t7w0yzab5e.slice/atenia-tools-01jdq3v6m8x9k2c4t7w0yzab5e.service",
            "/app.slice/app-atenia.slice/app-atenia-task.slice/app-atenia-task-01jdq3v6m8x9k2c4t7w0yzab5e.slice/atenia-taskd.service",
        ] {
            assert_eq!(at(in_task), Unit::InTask, "{in_task}");
        }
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
    fn a_pidfd_of_an_exited_process_is_refused() {
        let mut child = Command::new("true").spawn().unwrap();
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
        child.wait().unwrap();
        assert_eq!(cgroup_of_pidfd(fd.as_fd()), Err(PidfdError::Exited));
    }
}
