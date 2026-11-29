//! Exit statuses and the errors atenia-ctl reports.
//!
//! Every error has a message for people that says what went wrong, and
//! often a hint that says what to do next. Text a service sent back is
//! escaped (it can carry text from a task) before it is put in a message.

use std::fmt;
use std::io;

use atenia_proto::catalog::{Code, Error as ProtoError};

use crate::escape;

/// The exit status of a command (`atenia-ctl --help` lists them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Success; for `task run`, the task finished as done.
    Success = 0,
    /// The operation failed, or a followed task ended in another state.
    Failed = 1,
    /// The command line is wrong; nothing was done.
    Usage = 2,
    /// A service atenia-ctl needs is not reachable.
    Unreachable = 3,
    /// The `--timeout` passed while following a task.
    Timeout = 4,
}

impl Status {
    /// The status as a process exit code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The services atenia-ctl talks to, for messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// atenia-taskd: `org.atenia.Tasks1` and `org.atenia.Decisions1`.
    Taskd,
    /// atenia-routerd: `org.atenia.Router1`.
    Routerd,
}

impl Service {
    const fn unit(self) -> &'static str {
        match self {
            Self::Taskd => "atenia-taskd",
            Self::Routerd => "atenia-routerd",
        }
    }

    const fn bus_name(self) -> &'static str {
        match self {
            Self::Taskd => "org.atenia.Tasks1",
            Self::Routerd => "org.atenia.Router1",
        }
    }
}

/// An error, with the exit status it leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtlError {
    /// The exit status.
    pub status: Status,
    /// A stable code for scripts (`--json`): the catalog code of a service
    /// error (`not_found`, ...), or one of atenia-ctl's own
    /// (`unreachable`, `usage`, `refused`, `io`, `timeout`).
    pub code: String,
    /// What went wrong, for people; already escaped.
    pub message: String,
    /// What to do about it, if atenia-ctl knows.
    pub hint: Option<String>,
}

impl CtlError {
    /// An error with `status`, `code` and `message`.
    pub fn new(status: Status, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_owned(),
            message: message.into(),
            hint: None,
        }
    }

    /// A failed operation (exit status 1).
    pub fn failed(code: &str, message: impl Into<String>) -> Self {
        Self::new(Status::Failed, code, message)
    }

    /// A wrong command line (exit status 2), found after parsing.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(Status::Usage, "usage", message)
    }

    /// The same error with `hint`.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// The error for a reply of `service` to a request described by `what`
    /// (for example "cannot cancel task 01..."): unreachable services are
    /// told apart from refusals, and the service's message is escaped.
    #[must_use]
    pub fn from_service(service: Service, what: &str, error: ProtoError) -> Self {
        let code = error.code().map_or("dbus", Code::name).to_owned();
        let d = |m: &str| escape::line(m).into_owned();
        let message = match error {
            ProtoError::ZBus(e) => return Self::from_zbus(service, what, &e),
            ProtoError::NotFound(m) => format!("{what}: not found ({})", d(&m)),
            ProtoError::AccessDenied(m) => format!("{what}: access denied ({})", d(&m)),
            ProtoError::InvalidArgument(m) => format!("{what}: refused as invalid: {}", d(&m)),
            ProtoError::IllegalTransition(m) => {
                format!("{what}: not possible in its current state ({})", d(&m))
            }
            ProtoError::BindingMismatch(m) => format!(
                "{what}: the digest does not match what the decision binds ({}); nothing was decided",
                d(&m)
            ),
            ProtoError::Expired(m) => format!("{what}: it has expired ({})", d(&m)),
            ProtoError::Revoked(m) => format!("{what}: it was revoked ({})", d(&m)),
            ProtoError::BudgetExhausted(m) => {
                format!("{what}: the budget is used up ({})", d(&m))
            }
            ProtoError::Unavailable(m) => {
                format!("{what}: {} cannot do this yet ({})", service.unit(), d(&m))
            }
            ProtoError::PolicyDenied(m) => {
                format!("{what}: your policy does not allow it ({})", d(&m))
            }
            ProtoError::ScrubPending(m) => format!(
                "{what}: done, but {} has not finished erasing it from its store yet; it retries on its own ({})",
                service.unit(),
                d(&m)
            ),
        };
        Self {
            status: Status::Failed,
            code,
            message,
            hint: None,
        }
    }

    /// The error for a D-Bus failure talking to `service`.
    #[must_use]
    pub fn from_zbus(service: Service, what: &str, error: &zbus::Error) -> Self {
        // The connection's method timeout ([`crate::METHOD_TIMEOUT`]) passed.
        if let zbus::Error::InputOutput(e) = error
            && e.kind() == io::ErrorKind::TimedOut
        {
            return Self::new(
                Status::Unreachable,
                "unreachable",
                format!(
                    "{what}: {} did not answer in time ({})",
                    service.unit(),
                    escape::line(&error.to_string())
                ),
            )
            .with_hint(format!(
                "The service may still carry out the request. `journalctl --user -u {}.service` says what it is doing.",
                service.unit()
            ));
        }
        let name = match error {
            zbus::Error::MethodError(name, _, _) => Some(name.as_str().to_owned()),
            zbus::Error::FDO(e) => Some(fdo_name(e)),
            _ => None,
        };
        let missing = matches!(
            name.as_deref(),
            Some(
                "org.freedesktop.DBus.Error.ServiceUnknown"
                    | "org.freedesktop.DBus.Error.NameHasNoOwner"
                    | "org.freedesktop.DBus.Error.Spawn.ServiceNotFound"
                    | "org.freedesktop.DBus.Error.Spawn.ChildExited"
                    | "org.freedesktop.DBus.Error.Spawn.Failed"
                    | "org.freedesktop.systemd1.NoSuchUnit"
                    | "org.freedesktop.DBus.Error.NoReply"
                    | "org.freedesktop.DBus.Error.Timeout"
            )
        );
        if missing {
            return Self::new(
                Status::Unreachable,
                "unreachable",
                format!(
                    "{what}: {} is not running and could not be started ({} is not on your session bus: {})",
                    service.unit(),
                    service.bus_name(),
                    escape::line(&error.to_string())
                ),
            )
            .with_hint(format!(
                "Is the {} package installed? `systemctl --user status {}.service` and `journalctl --user -u {}.service` say more.",
                service.unit(),
                service.unit(),
                service.unit()
            ));
        }
        Self::failed(
            "dbus",
            format!(
                "{what}: {} answered with an error: {}",
                service.unit(),
                escape::line(&error.to_string())
            ),
        )
    }

    /// The error for a session bus that cannot be reached at all.
    #[must_use]
    pub fn no_session_bus(error: &zbus::Error) -> Self {
        Self::new(
            Status::Unreachable,
            "unreachable",
            format!(
                "cannot connect to your session bus: {}",
                escape::line(&error.to_string())
            ),
        )
        .with_hint(
            "atenia-ctl talks to the AtenIA services of your login session. Run it in that session \
             (a terminal of the desktop, a console login, or `machinectl shell <you>@`), where \
             DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR are set.",
        )
    }
}

impl fmt::Display for CtlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CtlError {}

impl From<io::Error> for CtlError {
    fn from(e: io::Error) -> Self {
        Self::failed("io", format!("cannot write the output: {e}"))
    }
}

fn fdo_name(e: &zbus::fdo::Error) -> String {
    use zbus::DBusError as _;
    e.name().as_str().to_owned()
}
