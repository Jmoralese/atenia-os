//! The parts of the user manager's D-Bus API (`org.freedesktop.systemd1(5)`)
//! that taskd uses, reached on the person's session bus, where the user
//! manager owns `org.freedesktop.systemd1`.

use std::fmt::Write as _;
use std::os::fd::BorrowedFd;

use zbus::{OwnedObjectPath, Variant, proxy};

use super::units::{Property, Value};

/// The bus name of the service manager.
pub const BUS_NAME: &str = "org.freedesktop.systemd1";

/// One row of `ListUnitsByPatterns`: name, description, load, active and
/// sub state, followed unit, path, job ID, type and path.
pub type UnitRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

/// `org.freedesktop.systemd1.Manager`.
#[proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
pub trait Manager {
    /// Asks the manager to send unit and job signals to this client.
    fn subscribe(&self) -> zbus::Result<()>;

    /// Creates and starts a transient unit; returns the start job.
    fn start_transient_unit(
        &self,
        name: &str,
        mode: &str,
        properties: &[(&str, Variant<'_>)],
        aux: &[(&str, Vec<(&str, Variant<'_>)>)],
    ) -> zbus::Result<OwnedObjectPath>;

    /// Stops a unit; returns the stop job.
    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;

    /// The loaded units whose name matches one of `patterns`, in any of
    /// `states` (all states when empty).
    fn list_units_by_patterns(
        &self,
        states: &[&str],
        patterns: &[&str],
    ) -> zbus::Result<Vec<UnitRow>>;

    /// The unit a process belongs to, by pidfd: path, name and invocation
    /// ID (systemd 253 or later).
    #[zbus(name = "GetUnitByPIDFD")]
    fn get_unit_by_pidfd(
        &self,
        pidfd: zbus::Fd<'_>,
    ) -> zbus::Result<(OwnedObjectPath, String, Vec<u8>)>;

    /// A job ended with `result` (`done`, `failed`, `canceled`, ...).
    #[zbus(signal)]
    fn job_removed(
        &self,
        id: u32,
        job: OwnedObjectPath,
        unit: String,
        result: String,
    ) -> zbus::Result<()>;
}

/// `org.freedesktop.systemd1.Unit`, on a unit's object.
#[proxy(
    interface = "org.freedesktop.systemd1.Unit",
    default_service = "org.freedesktop.systemd1"
)]
pub trait Unit {
    /// Drops the reference `AddRef=` took for this client.
    fn unref(&self) -> zbus::Result<()>;

    /// `active`, `activating`, `deactivating`, `inactive`, `failed`, ...
    #[zbus(property)]
    fn active_state(&self) -> zbus::Result<String>;
}

/// `org.freedesktop.systemd1.Service`, on a service unit's object.
#[proxy(
    interface = "org.freedesktop.systemd1.Service",
    default_service = "org.freedesktop.systemd1"
)]
pub trait Service {
    /// `success`, `exit-code`, `signal`, `timeout`, `oom-kill`, ...
    #[zbus(property)]
    fn result(&self) -> zbus::Result<String>;

    /// `CLD_EXITED`, `CLD_KILLED` or `CLD_DUMPED`; 0 before the first run.
    #[zbus(property)]
    fn exec_main_code(&self) -> zbus::Result<i32>;

    /// The exit status or the signal number.
    #[zbus(property)]
    fn exec_main_status(&self) -> zbus::Result<i32>;

    /// The main process, in the manager's PID namespace; 0 when none.
    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> zbus::Result<u32>;
}

/// The object path of a loaded unit: `/org/freedesktop/systemd1/unit/` and
/// the name with every byte that is not an ASCII letter or digit, and a
/// leading digit, written as `_` and two lower-case hex digits (systemd's
/// `bus_label_escape`).
#[must_use]
pub fn unit_path(name: &str) -> String {
    let mut path = String::from("/org/freedesktop/systemd1/unit/");
    if name.is_empty() {
        path.push('_');
        return path;
    }
    for (i, b) in name.bytes().enumerate() {
        if b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()) {
            path.push(char::from(b));
        } else {
            let _ = write!(path, "_{b:02x}");
        }
    }
    path
}

/// The properties as `StartTransientUnit` takes them, with `channel` as the
/// value of every [`Value::Channel`].
#[must_use]
pub fn wire_properties<'a>(
    props: &'a [Property],
    channel: BorrowedFd<'a>,
) -> Vec<(&'a str, Variant<'a>)> {
    props
        .iter()
        .map(move |p| {
            let v = match &p.value {
                Value::Bool(b) => Variant::from(*b),
                Value::Str(s) => Variant::from(s.as_str()),
                Value::U32(n) => Variant::from(*n),
                Value::U64(n) => Variant::from(*n),
                Value::I32(n) => Variant::from(*n),
                Value::Strv(list) => Variant::from(list.clone()),
                Value::Mounts(list) => Variant::from(list.clone()),
                Value::Exec(path, argv, ignore) => {
                    Variant::from(vec![(path.clone(), argv.clone(), *ignore)])
                }
                Value::List(allow, list) => Variant::from((*allow, list.clone())),
                Value::Channel => Variant::from(zbus::Fd::from(channel)),
            };
            (p.name, v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::unit_path;

    #[test]
    fn unit_paths_are_escaped_as_systemd_does() {
        assert_eq!(
            unit_path("atenia-agent-01jd8x3k2m4n5p6q7r8s9t0v1w.service"),
            "/org/freedesktop/systemd1/unit/atenia_2dagent_2d01jd8x3k2m4n5p6q7r8s9t0v1w_2eservice"
        );
        assert_eq!(
            unit_path("app-atenia-task-0x.slice"),
            "/org/freedesktop/systemd1/unit/app_2datenia_2dtask_2d0x_2eslice"
        );
        assert_eq!(unit_path("1a"), "/org/freedesktop/systemd1/unit/_31a");
        assert_eq!(unit_path(""), "/org/freedesktop/systemd1/unit/_");
    }
}
