//! FHS directories of the system and XDG base directories of the person.
//!
//! System-wide locations follow the Filesystem Hierarchy Standard and are
//! fixed ([`system`]). Per-person locations follow the XDG Base Directory
//! Specification ([`UserDirs`]):
//!
//! | Variable | Fallback when unset, empty or relative |
//! |---|---|
//! | `XDG_CONFIG_HOME` | `$HOME/.config` |
//! | `XDG_DATA_HOME` | `$HOME/.local/share` |
//! | `XDG_STATE_HOME` | `$HOME/.local/state` |
//! | `XDG_CACHE_HOME` | `$HOME/.cache` |
//! | `XDG_RUNTIME_DIR` | none: the specification defines no default |
//!
//! The specification says that a relative path in any of these variables is
//! invalid and must be ignored, so a relative value is treated as unset.
//! `XDG_CONFIG_DIRS` and `XDG_DATA_DIRS` are not consulted: the system layers
//! of AtenIA's configuration are the FHS directories `/usr/share/atenia` and
//! `/etc/atenia` (see [`crate::config`]).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::DIR_NAME;

/// Fixed system-wide directories (FHS).
pub mod system {
    /// Vendor defaults shipped by packages, the lowest configuration layer.
    pub const VENDOR_DIR: &str = "/usr/share/atenia";
    /// Administrator overrides, the middle configuration layer.
    pub const ADMIN_CONFIG_DIR: &str = "/etc/atenia";
    /// Persistent state of system services.
    pub const STATE_DIR: &str = "/var/lib/atenia";
    /// Runtime files of system services (sockets, PID files).
    pub const RUNTIME_DIR: &str = "/run/atenia";
    /// Private helper programs, not meant to be run by people directly.
    pub const LIBEXEC_DIR: &str = "/usr/lib/atenia";
}

/// Errors from resolving the person's directories.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PathError {
    /// An XDG variable needed its fallback under `$HOME`, and `HOME` is unset,
    /// empty or not an absolute path.
    #[error("{variable} is not set to an absolute path and HOME is not an absolute path either")]
    NoHome {
        /// The XDG variable whose fallback needed `HOME`.
        variable: &'static str,
    },
    /// `XDG_RUNTIME_DIR` is unset, empty or not an absolute path. The
    /// specification gives it no fallback, so there is no runtime directory.
    #[error("XDG_RUNTIME_DIR is not set to an absolute path")]
    NoRuntimeDir,
}

/// The XDG base directories of one person, resolved once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDirs {
    config_home: PathBuf,
    data_home: PathBuf,
    state_home: PathBuf,
    cache_home: PathBuf,
    runtime_dir: Option<PathBuf>,
}

impl UserDirs {
    /// Resolves the directories from the process environment.
    ///
    /// # Errors
    ///
    /// [`PathError::NoHome`] when a variable needs its fallback and `HOME` is
    /// not an absolute path.
    pub fn from_env() -> Result<Self, PathError> {
        Self::from_lookup(crate::process_env)
    }

    /// Resolves the directories from `lookup`, which returns the value of an
    /// environment variable by name.
    ///
    /// `HOME` is read only when one of the variables needs its fallback.
    ///
    /// # Errors
    ///
    /// [`PathError::NoHome`] when a variable needs its fallback and `HOME` is
    /// not an absolute path.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, PathError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let home = absolute(&lookup, "HOME");
        let base = |variable: &'static str, fallback: &str| match absolute(&lookup, variable) {
            Some(path) => Ok(path),
            None => home
                .as_ref()
                .map(|home| home.join(fallback))
                .ok_or(PathError::NoHome { variable }),
        };
        Ok(Self {
            config_home: base("XDG_CONFIG_HOME", ".config")?,
            data_home: base("XDG_DATA_HOME", ".local/share")?,
            state_home: base("XDG_STATE_HOME", ".local/state")?,
            cache_home: base("XDG_CACHE_HOME", ".cache")?,
            runtime_dir: absolute(&lookup, "XDG_RUNTIME_DIR"),
        })
    }

    /// `$XDG_CONFIG_HOME`, or its fallback.
    #[must_use]
    pub fn config_home(&self) -> &Path {
        &self.config_home
    }

    /// `$XDG_DATA_HOME`, or its fallback.
    #[must_use]
    pub fn data_home(&self) -> &Path {
        &self.data_home
    }

    /// `$XDG_STATE_HOME`, or its fallback.
    #[must_use]
    pub fn state_home(&self) -> &Path {
        &self.state_home
    }

    /// `$XDG_CACHE_HOME`, or its fallback.
    #[must_use]
    pub fn cache_home(&self) -> &Path {
        &self.cache_home
    }

    /// `$XDG_RUNTIME_DIR`, if it is set to an absolute path.
    #[must_use]
    pub fn runtime_home(&self) -> Option<&Path> {
        self.runtime_dir.as_deref()
    }

    /// AtenIA's user configuration layer, `$XDG_CONFIG_HOME/atenia`.
    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        self.config_home.join(DIR_NAME)
    }

    /// AtenIA's user data, `$XDG_DATA_HOME/atenia`.
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.data_home.join(DIR_NAME)
    }

    /// AtenIA's user state, `$XDG_STATE_HOME/atenia`.
    #[must_use]
    pub fn state_dir(&self) -> PathBuf {
        self.state_home.join(DIR_NAME)
    }

    /// AtenIA's user cache, `$XDG_CACHE_HOME/atenia`.
    #[must_use]
    pub fn cache_dir(&self) -> PathBuf {
        self.cache_home.join(DIR_NAME)
    }

    /// AtenIA's user runtime directory, `$XDG_RUNTIME_DIR/atenia`.
    ///
    /// # Errors
    ///
    /// [`PathError::NoRuntimeDir`] when `XDG_RUNTIME_DIR` is not an absolute
    /// path; the specification defines no fallback, and AtenIA does not invent
    /// one.
    pub fn runtime_dir(&self) -> Result<PathBuf, PathError> {
        self.runtime_dir
            .as_ref()
            .map(|dir| dir.join(DIR_NAME))
            .ok_or(PathError::NoRuntimeDir)
    }
}

/// The value of `variable` as a path, if it is set to an absolute path.
/// Unset, empty and relative values are all `None`, as the XDG specification
/// requires for its variables.
fn absolute<F>(lookup: &F, variable: &str) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<OsString>,
{
    lookup(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::{PathError, UserDirs, system};
    use crate::DIR_NAME;
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::Path;

    fn dirs(vars: &[(&str, &str)]) -> Result<UserDirs, PathError> {
        let vars: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        UserDirs::from_lookup(|name| vars.get(name).cloned())
    }

    #[test]
    fn xdg_variables_are_honoured() {
        let dirs = dirs(&[
            ("HOME", "/home/person"),
            ("XDG_CONFIG_HOME", "/srv/conf"),
            ("XDG_DATA_HOME", "/srv/data"),
            ("XDG_STATE_HOME", "/srv/state"),
            ("XDG_CACHE_HOME", "/srv/cache"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ])
        .unwrap();
        assert_eq!(dirs.config_home(), Path::new("/srv/conf"));
        assert_eq!(dirs.data_home(), Path::new("/srv/data"));
        assert_eq!(dirs.state_home(), Path::new("/srv/state"));
        assert_eq!(dirs.cache_home(), Path::new("/srv/cache"));
        assert_eq!(dirs.runtime_home(), Some(Path::new("/run/user/1000")));
        assert_eq!(dirs.config_dir(), Path::new("/srv/conf/atenia"));
        assert_eq!(dirs.data_dir(), Path::new("/srv/data/atenia"));
        assert_eq!(dirs.state_dir(), Path::new("/srv/state/atenia"));
        assert_eq!(dirs.cache_dir(), Path::new("/srv/cache/atenia"));
        assert_eq!(
            dirs.runtime_dir().unwrap(),
            Path::new("/run/user/1000/atenia")
        );
    }

    #[test]
    fn unset_variables_fall_back_under_home() {
        let dirs = dirs(&[("HOME", "/home/person")]).unwrap();
        assert_eq!(dirs.config_home(), Path::new("/home/person/.config"));
        assert_eq!(dirs.data_home(), Path::new("/home/person/.local/share"));
        assert_eq!(dirs.state_home(), Path::new("/home/person/.local/state"));
        assert_eq!(dirs.cache_home(), Path::new("/home/person/.cache"));
        assert_eq!(
            dirs.state_dir(),
            Path::new("/home/person/.local/state/atenia")
        );
    }

    #[test]
    fn empty_variables_fall_back_under_home() {
        let dirs = dirs(&[
            ("HOME", "/home/person"),
            ("XDG_CONFIG_HOME", ""),
            ("XDG_DATA_HOME", ""),
            ("XDG_STATE_HOME", ""),
            ("XDG_CACHE_HOME", ""),
            ("XDG_RUNTIME_DIR", ""),
        ])
        .unwrap();
        assert_eq!(dirs.config_home(), Path::new("/home/person/.config"));
        assert_eq!(dirs.data_home(), Path::new("/home/person/.local/share"));
        assert_eq!(dirs.state_home(), Path::new("/home/person/.local/state"));
        assert_eq!(dirs.cache_home(), Path::new("/home/person/.cache"));
        assert_eq!(dirs.runtime_home(), None);
    }

    #[test]
    fn relative_variables_are_ignored_as_invalid() {
        let dirs = dirs(&[
            ("HOME", "/home/person"),
            ("XDG_CONFIG_HOME", "conf"),
            ("XDG_DATA_HOME", "./data"),
            ("XDG_STATE_HOME", "../state"),
            ("XDG_CACHE_HOME", "~/.cache-elsewhere"),
            ("XDG_RUNTIME_DIR", "run/user/1000"),
        ])
        .unwrap();
        assert_eq!(dirs.config_home(), Path::new("/home/person/.config"));
        assert_eq!(dirs.data_home(), Path::new("/home/person/.local/share"));
        assert_eq!(dirs.state_home(), Path::new("/home/person/.local/state"));
        assert_eq!(dirs.cache_home(), Path::new("/home/person/.cache"));
        assert_eq!(dirs.runtime_home(), None);
    }

    #[test]
    fn runtime_dir_has_no_fallback() {
        let dirs = dirs(&[("HOME", "/home/person")]).unwrap();
        assert_eq!(dirs.runtime_home(), None);
        assert_eq!(dirs.runtime_dir(), Err(PathError::NoRuntimeDir));
    }

    #[test]
    fn home_is_needed_only_for_a_fallback() {
        let all_set = dirs(&[
            ("XDG_CONFIG_HOME", "/c"),
            ("XDG_DATA_HOME", "/d"),
            ("XDG_STATE_HOME", "/s"),
            ("XDG_CACHE_HOME", "/k"),
        ])
        .unwrap();
        assert_eq!(all_set.config_home(), Path::new("/c"));

        assert_eq!(
            dirs(&[
                ("XDG_CONFIG_HOME", "/c"),
                ("XDG_DATA_HOME", "/d"),
                ("XDG_CACHE_HOME", "/k"),
            ]),
            Err(PathError::NoHome {
                variable: "XDG_STATE_HOME"
            })
        );
    }

    #[test]
    fn missing_or_relative_home_is_an_error() {
        assert_eq!(
            dirs(&[]),
            Err(PathError::NoHome {
                variable: "XDG_CONFIG_HOME"
            })
        );
        assert_eq!(
            dirs(&[("HOME", "")]),
            Err(PathError::NoHome {
                variable: "XDG_CONFIG_HOME"
            })
        );
        assert_eq!(
            dirs(&[("HOME", "home/ada")]),
            Err(PathError::NoHome {
                variable: "XDG_CONFIG_HOME"
            })
        );
    }

    #[test]
    fn system_dirs_are_absolute_and_end_in_dir_name() {
        for dir in [
            system::VENDOR_DIR,
            system::ADMIN_CONFIG_DIR,
            system::STATE_DIR,
            system::RUNTIME_DIR,
            system::LIBEXEC_DIR,
        ] {
            let path = Path::new(dir);
            assert!(path.is_absolute(), "{dir}");
            assert_eq!(path.file_name(), Some(DIR_NAME.as_ref()), "{dir}");
        }
    }
}
