//! Shared foundations for the AtenIA OS components.
//!
//! Every daemon and tool of AtenIA OS depends on this crate for what they all
//! need in the same way:
//!
//! * [`paths`]: the FHS directories of the system, the state and runtime
//!   directories systemd creates for each service, and the XDG base
//!   directories of the person, with the fallbacks of the XDG Base Directory
//!   Specification.
//! * [`config`]: TOML configuration in three layers, vendor
//!   (`/usr/share/atenia`), administrator (`/etc/atenia`) and user
//!   (`$XDG_CONFIG_HOME/atenia`), read into typed structs, with errors that
//!   name the file and the key.
//! * [`logging`]: `tracing` set up to write to the systemd journal in
//!   production and readable text on standard error in development.
//! * [`notify`]: the `sd_notify` protocol, for readiness, status and the
//!   watchdog of `Type=notify` services.
//! * [`credentials`]: secrets that systemd passes to a service in
//!   `$CREDENTIALS_DIRECTORY`, held in a type that redacts itself in `Debug`
//!   and overwrites the buffer it owns when it is dropped. Copies a caller
//!   makes of the exposed bytes are not covered, and the overwrite relies on
//!   the `zeroize` crate without a test of its own.
//!
//! Functions that read the environment come in two forms: `from_env` reads the
//! process environment, and `from_lookup` takes a function from a variable name
//! to its value, so that callers and tests can supply an environment without
//! changing the process's own (which is `unsafe` in Rust 2024).

pub mod config;
pub mod credentials;
pub mod logging;
pub mod notify;
pub mod paths;

/// Name of the directory AtenIA OS uses under the shared FHS directories and
/// each XDG base directory, for example `/etc/atenia`, `/usr/share/atenia` or
/// `$XDG_STATE_HOME/atenia`. Services' own state and runtime directories are
/// named in their units instead (see [`paths::ServiceDir`]).
pub const DIR_NAME: &str = "atenia";

/// Reads one variable of the process environment, for the `from_env`
/// constructors of this crate.
fn process_env(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name)
}

#[cfg(test)]
mod tests {
    use super::DIR_NAME;
    use std::path::{Component, Path};

    #[test]
    fn dir_name_is_one_portable_path_component() {
        // POSIX portable filename characters, lower case only, so the name is
        // the same on every file system and never needs quoting.
        assert!(
            DIR_NAME
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
            "{DIR_NAME:?} has characters outside the portable set"
        );
        let components: Vec<_> = Path::new(DIR_NAME).components().collect();
        assert_eq!(components, [Component::Normal(DIR_NAME.as_ref())]);
    }
}
