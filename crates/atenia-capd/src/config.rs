//! capd's configuration, `capd.toml`, in the vendor (`/usr/share/atenia`)
//! and administrator (`/etc/atenia`) layers. capd is a system service, so
//! there is no user layer (ADR-0005).
//!
//! ```toml
//! # Protected by default (ADR-0005 tier 2): paths below the home ("~/") or
//! # below an XDG base directory ("$XDG_CONFIG_HOME/", "$XDG_DATA_HOME/",
//! # "$XDG_STATE_HOME/", "$XDG_CACHE_HOME/").
//! protected = ["~/bin", "$XDG_CONFIG_HOME/systemd"]
//!
//! # Paths outside the home that a grant may name without polkit.
//! allowed_outside_home = ["/srv/shared"]
//!
//! [limits]
//! max_active_grants = 64        # per uid (ADR-0015 section 7)
//! max_pending_approvals = 256   # per uid
//! max_calls_per_second = 50     # per uid
//! max_grant_seconds = 86400     # never above 24 hours
//! ```
//!
//! `protected` and `allowed_outside_home` are the **union** of both layers,
//! so the administrator can add a protected path and never remove one
//! (ADR-0005). Every other key of the administrator layer replaces the
//! vendor's.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atenia_common::config::ConfigLayers;
use atenia_proto::capability::{GrantPath, MAX_GRANT_DURATION};
use serde::Deserialize;

use crate::protect::check_entry;

/// The name of the configuration: `capd.toml`.
pub const NAME: &str = "capd";

/// The per-uid limits of ADR-0015 section 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Active grants per uid.
    pub max_active_grants: u32,
    /// Pending approvals per uid: `needs_decision` checks waiting for
    /// `RecordApproval` and recorded approvals not yet used.
    pub max_pending_approvals: u32,
    /// Calls to capd per uid in any one second.
    pub max_calls_per_second: u32,
    /// The longest a grant may live; never above 24 hours.
    pub max_grant_duration: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_active_grants: 64,
            max_pending_approvals: 256,
            max_calls_per_second: 50,
            max_grant_duration: MAX_GRANT_DURATION,
        }
    }
}

/// The configuration capd runs with.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// Extra tier-2 entries, checked with [`check_entry`].
    pub protected: Vec<String>,
    /// Paths outside the home that are not privileged.
    pub allowed_outside_home: Vec<GrantPath>,
    /// The limits.
    pub limits: Limits,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LayerFile {
    #[serde(default)]
    protected: Vec<String>,
    #[serde(default)]
    allowed_outside_home: Vec<GrantPath>,
    #[serde(default)]
    limits: LayerLimits,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names, reason = "the fields are the TOML keys")]
struct LayerLimits {
    max_active_grants: Option<u32>,
    max_pending_approvals: Option<u32>,
    max_calls_per_second: Option<u32>,
    max_grant_seconds: Option<u64>,
}

/// A configuration file that cannot be used. capd does not start with it.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists and cannot be read.
    #[error("{}: cannot read: {source}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The error.
        #[source]
        source: io::Error,
    },
    /// The file is not a valid configuration.
    #[error("{}: {message}", .path.display())]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// The layer files could not be named.
    #[error(transparent)]
    Layers(#[from] atenia_common::config::ConfigError),
}

impl Config {
    /// Loads `capd.toml` from the vendor and administrator layers.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the file that cannot be used.
    pub fn load() -> Result<Self, ConfigError> {
        Self::load_from(&ConfigLayers::for_system())
    }

    /// Loads `capd.toml` from `layers`, lowest precedence first.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the file that cannot be used.
    pub fn load_from(layers: &ConfigLayers) -> Result<Self, ConfigError> {
        let mut config = Self::default();
        for file in layers.files(NAME)? {
            if let Some(layer) = read_layer(&file.path)? {
                config.apply(&file.path, layer)?;
            }
        }
        config.protected.sort();
        config.protected.dedup();
        config.allowed_outside_home.sort();
        config.allowed_outside_home.dedup();
        Ok(config)
    }

    fn apply(&mut self, path: &Path, layer: LayerFile) -> Result<(), ConfigError> {
        let invalid = |message: String| ConfigError::Invalid {
            path: path.to_path_buf(),
            message,
        };
        for entry in &layer.protected {
            check_entry(entry).map_err(|e| invalid(e.to_string()))?;
        }
        self.protected.extend(layer.protected);
        self.allowed_outside_home.extend(layer.allowed_outside_home);
        let l = layer.limits;
        if let Some(v) = l.max_active_grants {
            self.limits.max_active_grants = v;
        }
        if let Some(v) = l.max_pending_approvals {
            self.limits.max_pending_approvals = v;
        }
        if let Some(v) = l.max_calls_per_second {
            if v == 0 {
                return Err(invalid(
                    "limits.max_calls_per_second must be at least 1".into(),
                ));
            }
            self.limits.max_calls_per_second = v;
        }
        if let Some(v) = l.max_grant_seconds {
            let d = Duration::from_secs(v);
            if v == 0 || d > MAX_GRANT_DURATION {
                return Err(invalid(
                    "limits.max_grant_seconds must be between 1 and 86400".into(),
                ));
            }
            self.limits.max_grant_duration = d;
        }
        Ok(())
    }
}

fn read_layer(path: &Path) -> Result<Option<LayerFile>, ConfigError> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    toml::from_str(&text)
        .map(Some)
        .map_err(|e| ConfigError::Invalid {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use atenia_common::config::ConfigLayers;

    use super::Config;

    fn layers(vendor: &str, admin: Option<&str>) -> (tempfile::TempDir, ConfigLayers) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("vendor")).unwrap();
        fs::create_dir(dir.path().join("admin")).unwrap();
        fs::write(dir.path().join("vendor/capd.toml"), vendor).unwrap();
        if let Some(admin) = admin {
            fs::write(dir.path().join("admin/capd.toml"), admin).unwrap();
        }
        let l = ConfigLayers::with_dirs(dir.path().join("vendor"), dir.path().join("admin"), None);
        (dir, l)
    }

    #[test]
    fn the_administrator_adds_protected_paths_and_cannot_remove_one() {
        let (_d, l) = layers(
            "protected = [\"~/bin\", \"$XDG_CONFIG_HOME/systemd\"]\n",
            Some("protected = [\"~/scripts\"]\n[limits]\nmax_active_grants = 8\n"),
        );
        let c = Config::load_from(&l).unwrap();
        assert_eq!(
            c.protected,
            ["$XDG_CONFIG_HOME/systemd", "~/bin", "~/scripts"]
        );
        assert_eq!(c.limits.max_active_grants, 8);
        assert_eq!(c.limits.max_pending_approvals, 256);
        assert_eq!(c.limits.max_calls_per_second, 50);
        // An empty list in /etc removes nothing.
        let (_d, l) = layers("protected = [\"~/bin\"]\n", Some("protected = []\n"));
        assert_eq!(Config::load_from(&l).unwrap().protected, ["~/bin"]);
    }

    #[test]
    fn the_vendor_file_is_valid_and_holds_the_adr_list() {
        let (_d, l) = layers(include_str!("../../../data/config/capd.toml"), None);
        let c = Config::load_from(&l).unwrap();
        assert_eq!(
            c,
            Config {
                protected: c.protected.clone(),
                ..Config::default()
            }
        );
        for entry in [
            "~/bin",
            "$XDG_CONFIG_HOME/systemd",
            "$XDG_DATA_HOME/dbus-1",
            "~/.bashrc",
        ] {
            assert!(c.protected.iter().any(|p| p == entry), "{entry}");
        }
    }

    #[test]
    fn bad_files_stop_capd() {
        for bad in [
            "protected = [\"/etc\"]\n",
            "unknown = 1\n",
            "[limits]\nmax_grant_seconds = 90000\n",
            "[limits]\nmax_calls_per_second = 0\n",
            "allowed_outside_home = [\"srv\"]\n",
            "protected = [",
        ] {
            let (_d, l) = layers(bad, None);
            assert!(Config::load_from(&l).is_err(), "{bad}");
        }
        let (_d, l) = layers("[limits]\nmax_grant_seconds = 3600\n", None);
        assert_eq!(
            Config::load_from(&l).unwrap().limits.max_grant_duration,
            Duration::from_secs(3600)
        );
    }
}
