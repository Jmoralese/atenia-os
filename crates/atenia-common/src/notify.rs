//! The `sd_notify` protocol: readiness, status and the watchdog.
//!
//! A service with `Type=notify` tells systemd it is ready by sending
//! `READY=1` in a datagram to the `AF_UNIX` socket named by `NOTIFY_SOCKET`
//! (a file system path, or an abstract socket when it starts with `@`). With
//! `WatchdogSec=` set, systemd also sets `WATCHDOG_USEC` and expects
//! `WATCHDOG=1` regularly; `sd_watchdog_enabled(3)` recommends every half of
//! that time. See `sd_notify(3)`.
//!
//! Outside systemd `NOTIFY_SOCKET` is unset, [`Notifier::from_env`] returns
//! `None`, and a service runs the same without notifying anyone.
//!
//! The variables are not removed from the environment (that is `unsafe` in
//! Rust 2024). A service that starts other programs should not pass
//! `NOTIFY_SOCKET` on to them.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

/// Errors from the notification protocol.
#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    /// `NOTIFY_SOCKET` is neither an absolute path nor an abstract socket
    /// name (`@…`). systemd's `vsock:` addresses are not supported.
    #[error("unsupported NOTIFY_SOCKET address {address:?}")]
    UnsupportedAddress {
        /// The address as given.
        address: String,
    },
    /// A status text contains a newline or a NUL byte, which would end the
    /// assignment and let the text inject others.
    #[error("status text must not contain a newline or a NUL byte")]
    InvalidStatus,
    /// `WATCHDOG_USEC` or `WATCHDOG_PID` is not a positive integer.
    #[error("invalid {variable} value {value:?}")]
    InvalidWatchdog {
        /// The variable.
        variable: &'static str,
        /// Its value.
        value: String,
    },
    /// The datagram could not be sent.
    #[error("cannot send to the notification socket: {0}")]
    Send(#[source] io::Error),
}

/// One assignment of a notification message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyState<'a> {
    /// `READY=1`: start-up finished.
    Ready,
    /// `STOPPING=1`: shutting down.
    Stopping,
    /// `STATUS=…`: one line of free text for `systemctl status`.
    Status(&'a str),
    /// `WATCHDOG=1`: the keep-alive ping.
    Watchdog,
    /// `EXTEND_TIMEOUT_USEC=…`: ask for more time to start or stop, counted
    /// from now (for example while a database migrates).
    ExtendTimeout(Duration),
}

/// A connection to systemd's notification socket.
#[derive(Debug)]
pub struct Notifier {
    socket: UnixDatagram,
    address: SocketAddr,
}

impl Notifier {
    /// The notifier for `NOTIFY_SOCKET` in the process environment, or `None`
    /// when the variable is unset or empty (not started by systemd as
    /// `Type=notify`).
    ///
    /// # Errors
    ///
    /// [`NotifyError::UnsupportedAddress`] or [`NotifyError::Send`] as for
    /// [`Notifier::connect`].
    pub fn from_env() -> Result<Option<Self>, NotifyError> {
        Self::from_lookup(crate::process_env)
    }

    /// The notifier for `NOTIFY_SOCKET` as `lookup` returns it, or `None`
    /// when it is unset or empty.
    ///
    /// # Errors
    ///
    /// As for [`Notifier::connect`].
    pub fn from_lookup<F>(lookup: F) -> Result<Option<Self>, NotifyError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        match lookup("NOTIFY_SOCKET") {
            Some(address) if !address.is_empty() => Self::connect(&address).map(Some),
            _ => Ok(None),
        }
    }

    /// A notifier for `address`, an absolute socket path or `@` followed by
    /// an abstract socket name.
    ///
    /// # Errors
    ///
    /// [`NotifyError::UnsupportedAddress`] for any other address, and
    /// [`NotifyError::Send`] when no socket can be created.
    pub fn connect(address: &OsStr) -> Result<Self, NotifyError> {
        let bytes = address.as_bytes();
        let unsupported = || NotifyError::UnsupportedAddress {
            address: address.to_string_lossy().into_owned(),
        };
        let address = match bytes.first() {
            Some(b'@') => SocketAddr::from_abstract_name(&bytes[1..]),
            Some(b'/') => SocketAddr::from_pathname(address),
            _ => return Err(unsupported()),
        }
        .map_err(|_| unsupported())?;
        let socket = UnixDatagram::unbound().map_err(NotifyError::Send)?;
        Ok(Self { socket, address })
    }

    /// Sends `states` in one message.
    ///
    /// # Errors
    ///
    /// [`NotifyError::InvalidStatus`] when a status text contains a newline or
    /// NUL, [`NotifyError::Send`] when the datagram cannot be sent.
    pub fn notify(&self, states: &[NotifyState<'_>]) -> Result<(), NotifyError> {
        let message = message(states)?;
        self.socket
            .send_to_addr(message.as_bytes(), &self.address)
            .map_err(NotifyError::Send)?;
        Ok(())
    }

    /// Sends `READY=1`.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Send`] when the datagram cannot be sent.
    pub fn ready(&self) -> Result<(), NotifyError> {
        self.notify(&[NotifyState::Ready])
    }

    /// Sends `STOPPING=1`.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Send`] when the datagram cannot be sent.
    pub fn stopping(&self) -> Result<(), NotifyError> {
        self.notify(&[NotifyState::Stopping])
    }

    /// Sends `STATUS=<text>`.
    ///
    /// # Errors
    ///
    /// As for [`Notifier::notify`].
    pub fn status(&self, text: &str) -> Result<(), NotifyError> {
        self.notify(&[NotifyState::Status(text)])
    }

    /// Sends the watchdog keep-alive, `WATCHDOG=1`.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Send`] when the datagram cannot be sent.
    pub fn watchdog(&self) -> Result<(), NotifyError> {
        self.notify(&[NotifyState::Watchdog])
    }
}

/// The text of a notification message: one assignment per line.
fn message(states: &[NotifyState<'_>]) -> Result<String, NotifyError> {
    let mut lines = Vec::with_capacity(states.len());
    for state in states {
        lines.push(match state {
            NotifyState::Ready => "READY=1".to_owned(),
            NotifyState::Stopping => "STOPPING=1".to_owned(),
            NotifyState::Status(text) => {
                if text.contains(['\n', '\0']) {
                    return Err(NotifyError::InvalidStatus);
                }
                format!("STATUS={text}")
            }
            NotifyState::Watchdog => "WATCHDOG=1".to_owned(),
            NotifyState::ExtendTimeout(time) => {
                format!("EXTEND_TIMEOUT_USEC={}", time.as_micros())
            }
        });
    }
    Ok(lines.join("\n"))
}

/// The watchdog systemd expects this process to feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watchdog {
    timeout: Duration,
}

impl Watchdog {
    /// The watchdog of this process from `WATCHDOG_USEC` and `WATCHDOG_PID`
    /// in the process environment, or `None` when no watchdog is set for it.
    ///
    /// # Errors
    ///
    /// [`NotifyError::InvalidWatchdog`] when a variable is not a positive
    /// integer.
    pub fn from_env() -> Result<Option<Self>, NotifyError> {
        Self::from_lookup(crate::process_env, std::process::id())
    }

    /// The watchdog from the variables `lookup` returns, for process `pid`.
    /// `None` when `WATCHDOG_USEC` is unset, or when `WATCHDOG_PID` is set to
    /// another process (the variables were inherited from a parent).
    ///
    /// # Errors
    ///
    /// [`NotifyError::InvalidWatchdog`] when a variable is not a positive
    /// integer.
    pub fn from_lookup<F>(lookup: F, pid: u32) -> Result<Option<Self>, NotifyError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let positive = |variable: &'static str| -> Result<Option<u64>, NotifyError> {
            let Some(value) = lookup(variable) else {
                return Ok(None);
            };
            value
                .to_str()
                .and_then(|text| text.parse::<u64>().ok())
                .filter(|number| *number > 0)
                .map(Some)
                .ok_or_else(|| NotifyError::InvalidWatchdog {
                    variable,
                    value: value.to_string_lossy().into_owned(),
                })
        };
        let Some(usec) = positive("WATCHDOG_USEC")? else {
            return Ok(None);
        };
        if let Some(watchdog_pid) = positive("WATCHDOG_PID")?
            && watchdog_pid != u64::from(pid)
        {
            return Ok(None);
        }
        Ok(Some(Self {
            timeout: Duration::from_micros(usec),
        }))
    }

    /// The time after which systemd considers the service hung.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// How often to send [`NotifyState::Watchdog`]: half the timeout, as
    /// `sd_watchdog_enabled(3)` recommends.
    #[must_use]
    pub fn ping_interval(&self) -> Duration {
        self.timeout / 2
    }
}

#[cfg(test)]
mod tests {
    use super::{Notifier, NotifyError, NotifyState, Watchdog};
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::time::Duration;

    fn receive(socket: &UnixDatagram) -> String {
        let mut buffer = [0_u8; 512];
        let length = socket.recv(&mut buffer).unwrap();
        String::from_utf8(buffer[..length].to_vec()).unwrap()
    }

    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
        let vars: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        move |name| vars.get(name).cloned()
    }

    #[test]
    fn notifications_reach_a_path_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let server = UnixDatagram::bind(&path).unwrap();
        let notifier = Notifier::from_lookup(lookup(&[("NOTIFY_SOCKET", path.to_str().unwrap())]))
            .unwrap()
            .unwrap();

        notifier.ready().unwrap();
        assert_eq!(receive(&server), "READY=1");
        notifier.status("migrating store").unwrap();
        assert_eq!(receive(&server), "STATUS=migrating store");
        notifier.watchdog().unwrap();
        assert_eq!(receive(&server), "WATCHDOG=1");
        notifier.stopping().unwrap();
        assert_eq!(receive(&server), "STOPPING=1");
        notifier
            .notify(&[
                NotifyState::ExtendTimeout(Duration::from_secs(90)),
                NotifyState::Status("still migrating"),
            ])
            .unwrap();
        assert_eq!(
            receive(&server),
            "EXTEND_TIMEOUT_USEC=90000000\nSTATUS=still migrating"
        );
    }

    #[test]
    fn notifications_reach_an_abstract_socket() {
        let name = format!("atenia-common-test-{}", std::process::id());
        let server =
            UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap())
                .unwrap();
        let address = format!("@{name}");
        let notifier = Notifier::from_lookup(lookup(&[("NOTIFY_SOCKET", &address)]))
            .unwrap()
            .unwrap();
        notifier.ready().unwrap();
        assert_eq!(receive(&server), "READY=1");
    }

    #[test]
    fn without_notify_socket_there_is_no_notifier() {
        assert!(Notifier::from_lookup(lookup(&[])).unwrap().is_none());
        assert!(
            Notifier::from_lookup(lookup(&[("NOTIFY_SOCKET", "")]))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn unsupported_addresses_are_rejected() {
        for address in ["vsock:2:1234", "relative/socket", "notify"] {
            assert!(
                matches!(
                    Notifier::from_lookup(lookup(&[("NOTIFY_SOCKET", address)])),
                    Err(NotifyError::UnsupportedAddress { .. })
                ),
                "{address}"
            );
        }
    }

    #[test]
    fn a_status_cannot_inject_other_assignments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let server = UnixDatagram::bind(&path).unwrap();
        server.set_nonblocking(true).unwrap();
        let notifier = Notifier::connect(path.as_os_str()).unwrap();
        for text in ["ok\nREADY=1", "ok\0READY=1"] {
            assert!(matches!(
                notifier.status(text),
                Err(NotifyError::InvalidStatus)
            ));
        }
        // Nothing was sent.
        let mut buffer = [0_u8; 64];
        assert_eq!(
            server.recv(&mut buffer).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn sending_to_a_missing_socket_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let notifier = Notifier::connect(dir.path().join("absent").as_os_str()).unwrap();
        assert!(matches!(notifier.ready(), Err(NotifyError::Send(_))));
    }

    #[test]
    fn the_watchdog_comes_from_watchdog_usec() {
        let watchdog = Watchdog::from_lookup(lookup(&[("WATCHDOG_USEC", "30000000")]), 42)
            .unwrap()
            .unwrap();
        assert_eq!(watchdog.timeout(), Duration::from_secs(30));
        assert_eq!(watchdog.ping_interval(), Duration::from_secs(15));
        assert_eq!(Watchdog::from_lookup(lookup(&[]), 42).unwrap(), None);
    }

    #[test]
    fn the_watchdog_belongs_to_the_process_watchdog_pid_names() {
        let mine = lookup(&[("WATCHDOG_USEC", "1000000"), ("WATCHDOG_PID", "42")]);
        assert!(Watchdog::from_lookup(&mine, 42).unwrap().is_some());
        assert_eq!(Watchdog::from_lookup(&mine, 43).unwrap(), None);
    }

    #[test]
    fn invalid_watchdog_values_are_errors() {
        for (variable, value) in [
            ("WATCHDOG_USEC", "0"),
            ("WATCHDOG_USEC", "-5"),
            ("WATCHDOG_USEC", "soon"),
            ("WATCHDOG_USEC", ""),
            ("WATCHDOG_PID", "zero"),
        ] {
            let vars = if variable == "WATCHDOG_USEC" {
                lookup(&[(variable, value)])
            } else {
                lookup(&[("WATCHDOG_USEC", "1000000"), (variable, value)])
            };
            match Watchdog::from_lookup(vars, 42) {
                Err(NotifyError::InvalidWatchdog { variable: v, .. }) => assert_eq!(v, variable),
                other => panic!("{variable}={value:?}: unexpected {other:?}"),
            }
        }
    }
}
