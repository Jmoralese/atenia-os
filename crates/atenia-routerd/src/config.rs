//! routerd's configuration (`routerd.toml`, layered vendor, administrator,
//! user; `docs/reference/configuration.md`), the provider definitions in the
//! `providers` configuration directory (ADR-0007), and the privacy mode the
//! person last set, kept in routerd's state directory.

use std::path::{Path, PathBuf};

use atenia_common::config::{ConfigError, ConfigLayers, Layer};
use atenia_proto::model::ProviderConfig;
use atenia_proto::routing::{PrivacyMode, ProviderId};
use atenia_proto::task::TaskClass;
use serde::Deserialize;

use crate::egress::BaseUrl;

/// The name of routerd's configuration (`routerd.toml`).
pub const CONFIG_NAME: &str = "routerd";

/// The configuration directory of provider definitions.
pub const PROVIDERS_DIR: &str = "providers";

/// The socket of the local model (ADR-0007).
pub const DEFAULT_LOCAL_SOCKET: &str = "/run/atenia-llm/llm.sock";

/// `routerd.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    /// The privacy mode until the person sets one (`Router1.SetPrivacyMode`).
    /// `prefer-local`, which ADR-0007 assumes until Javier decides the
    /// default.
    #[serde(default = "default_mode")]
    pub privacy_mode: PrivacyMode,
    /// The classes that `prefer-remote` sends remote first (the vendor
    /// table of ADR-0007): `plan` and `draft` by default.
    #[serde(default = "default_remote_preferred")]
    pub remote_preferred: Vec<TaskClass>,
    /// The local model.
    #[serde(default)]
    pub local: LocalConfig,
    /// Which remote provider and model to use.
    #[serde(default)]
    pub remote: RemoteConfig,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            privacy_mode: default_mode(),
            remote_preferred: default_remote_preferred(),
            local: LocalConfig::default(),
            remote: RemoteConfig::default(),
        }
    }
}

const fn default_mode() -> PrivacyMode {
    PrivacyMode::PreferLocal
}

fn default_remote_preferred() -> Vec<TaskClass> {
    vec![TaskClass::Plan, TaskClass::Draft]
}

/// `[local]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    /// The socket of `atenia-llm`.
    #[serde(default = "default_socket")]
    pub socket: PathBuf,
    /// The model name sent to the local server, and the `LocalModel`
    /// property while it is ready.
    #[serde(default = "default_local_model")]
    pub model: String,
    // No setting puts the mock provider in place of the local model: only
    // the test build atenia-test-routerd (package atenia-routerd-testkit)
    // runs the mock (T044). The `mock_script` key of earlier builds is
    // therefore unknown, and routerd refuses a file that has it.
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            socket: default_socket(),
            model: default_local_model(),
        }
    }
}

fn default_socket() -> PathBuf {
    PathBuf::from(DEFAULT_LOCAL_SOCKET)
}

fn default_local_model() -> String {
    "local".into()
}

/// `[remote]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    /// The provider to use; when absent, the first provider (by ID) that
    /// has a key.
    #[serde(default)]
    pub provider: Option<ProviderId>,
    /// The model to use; when absent, the provider's first model.
    #[serde(default)]
    pub model: Option<String>,
}

/// One configured provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEntry {
    /// Its ID, the file name.
    pub id: ProviderId,
    /// Its definition.
    pub config: ProviderConfig,
    /// Its base URL, parsed.
    pub base_url: BaseUrl,
    /// The layer that defined it.
    pub layer: Layer,
}

/// Parses and checks a provider definition.
///
/// # Errors
///
/// A message naming the problem (provider definitions hold no secrets).
pub fn parse_provider(text: &str) -> Result<(ProviderConfig, BaseUrl), String> {
    let config: ProviderConfig = toml::from_str(text).map_err(|e| e.message().to_owned())?;
    config.validate().map_err(|e| e.to_string())?;
    let base = BaseUrl::parse(&config.base_url).map_err(|e| e.to_string())?;
    Ok((config, base))
}

/// Every provider of the `providers` directory layers. A file that cannot
/// be read or is not a valid definition is left out and logged: one broken
/// definition disables that provider, not the router.
///
/// # Errors
///
/// When a directory cannot be listed.
pub fn load_providers(layers: &ConfigLayers) -> Result<Vec<ProviderEntry>, ConfigError> {
    let mut out = Vec::new();
    for (name, file) in layers.directory(PROVIDERS_DIR)? {
        let Ok(id) = ProviderId::parse(&name) else {
            tracing::warn!(path = %file.path.display(), "provider file name is not a provider ID; ignored");
            continue;
        };
        let parsed = std::fs::read_to_string(&file.path)
            .map_err(|e| e.to_string())
            .and_then(|text| parse_provider(&text));
        match parsed {
            Ok((config, base_url)) => out.push(ProviderEntry {
                id,
                config,
                base_url,
                layer: file.layer,
            }),
            Err(error) => {
                tracing::warn!(path = %file.path.display(), %error, "invalid provider definition; ignored");
            }
        }
    }
    Ok(out)
}

/// The privacy mode the person set, kept in routerd's state directory.
#[derive(Debug, Clone)]
pub struct ModeFile {
    path: PathBuf,
}

impl ModeFile {
    /// The file `privacy-mode` in `state_dir`.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("privacy-mode"),
        }
    }

    /// The stored mode, if the person ever set one and the file is valid.
    #[must_use]
    pub fn read(&self) -> Option<PrivacyMode> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        match text.trim().parse() {
            Ok(mode) => Some(mode),
            Err(error) => {
                tracing::warn!(path = %self.path.display(), %error, "invalid stored privacy mode; ignored");
                None
            }
        }
    }

    /// Stores `mode`, replacing the file atomically.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub fn write(&self, mode: PrivacyMode) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, format!("{mode}\n"))?;
        std::fs::rename(&tmp, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::{ModeFile, RouterConfig, parse_provider};
    use atenia_proto::routing::PrivacyMode;

    #[test]
    fn defaults_follow_adr_0007() {
        let c: RouterConfig = toml::from_str("").unwrap();
        assert_eq!(c, RouterConfig::default());
        assert_eq!(c.privacy_mode, PrivacyMode::PreferLocal);
        assert_eq!(c.local.socket.to_str(), Some("/run/atenia-llm/llm.sock"));
        assert!(toml::from_str::<RouterConfig>("unknown = 1").is_err());
        let c: RouterConfig =
            toml::from_str("privacy_mode = \"local-only\"\n[remote]\nprovider = \"p1\"\n").unwrap();
        assert_eq!(c.privacy_mode, PrivacyMode::LocalOnly);
    }

    #[test]
    fn provider_definitions_need_an_https_base_url() {
        let good = r#"
schema = "atenia.provider/1"
adapter = "anthropic"
base_url = "https://api.example.org"
models = ["m"]
[prices]
date = "2026-11-28"
currency = "USD"
models = [{ model = "m", input_micros_per_mtok = 1, output_micros_per_mtok = 2 }]
"#;
        assert!(parse_provider(good).is_ok());
        let http = good.replace("https://", "http://");
        assert!(parse_provider(&http).unwrap_err().contains("https"));
        assert!(parse_provider("adapter = \"mock\"").is_err());
    }

    #[test]
    fn no_setting_puts_the_mock_in_place_of_the_local_model() {
        let err = toml::from_str::<RouterConfig>("[local]\nmock_script = \"/tmp/replies.jsonl\"\n")
            .unwrap_err();
        assert!(err.message().contains("mock_script"), "{err}");
        let c: RouterConfig = toml::from_str("[local]\nmodel = \"m\"\n").unwrap();
        assert_eq!(c.local.model, "m");
    }

    #[test]
    fn the_mode_file_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let file = ModeFile::new(&dir.path().join("routerd"));
        assert_eq!(file.read(), None);
        file.write(PrivacyMode::PreferRemote).unwrap();
        assert_eq!(file.read(), Some(PrivacyMode::PreferRemote));
        std::fs::write(dir.path().join("routerd/privacy-mode"), "sometimes\n").unwrap();
        assert_eq!(file.read(), None);
    }
}
