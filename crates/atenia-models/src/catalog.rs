//! The model catalog: which GGUF files the local model may load, where they
//! come from, under which licence, with which SHA-256, and the hardware each
//! tier needs (ADR-0007, threat model C55).
//!
//! The catalog is root-owned TOML in two layers, read with
//! [`atenia_common::config::ConfigLayers`]: the vendor file
//! `/usr/share/atenia/models/catalog.toml` (package `atenia-llm`) and the
//! administrator's `/etc/atenia/models/catalog.toml`, which may add models or
//! change fields of a vendor entry key by key. No user layer exists: a person
//! cannot make the system download or load a model the administrator did not
//! list.
//!
//! ```toml
//! schema = 1
//!
//! [tier.minimum]
//! min_cores = 4
//! min_ram_mib = 7372
//! min_vram_mib = 0
//! cpu_flags = ["avx2", "fma", "f16c", "bmi2"]
//!
//! # Quoted, because a TOML bare key cannot hold the dots of an ID such
//! # as "qwen3-0.6b-q8_0".
//! [model."smollm2-360m-instruct-q8_0"]
//! name = "SmolLM2 360M Instruct, Q8_0"
//! publisher = "Hugging Face (HuggingFaceTB)"
//! tiers = ["minimum"]
//! licence = "Apache-2.0"
//! licence_url = "https://huggingface.co/.../README.md"
//! url = "https://huggingface.co/.../resolve/<commit>/smollm2-360m-instruct-q8_0.gguf"
//! file = "smollm2-360m-instruct-q8_0.gguf"
//! size = 386404992
//! sha256 = "48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201"
//! ```
//!
//! Every field is checked when the catalog is loaded (see [`ModelEntry`]), so
//! a typo fails loudly instead of weakening a check later.

use std::collections::BTreeMap;
use std::fmt;

use atenia_common::config::{ConfigError, ConfigLayers};
use atenia_proto::routing::HardwareTier;
use serde::Deserialize;

/// The only catalog schema this crate reads.
pub const SCHEMA_VERSION: u32 = 1;

/// Directory of the vendor catalog.
pub const VENDOR_DIR: &str = "/usr/share/atenia/models";

/// Directory of the administrator's catalog.
pub const ADMIN_DIR: &str = "/etc/atenia/models";

/// Name of the catalog file in both directories, without `.toml`.
pub const CATALOG_NAME: &str = "catalog";

/// Largest model file the catalog accepts: 256 GiB.
pub const MAX_MODEL_SIZE: u64 = 256 * 1024 * 1024 * 1024;

/// Longest model ID.
pub const MAX_ID_LEN: usize = 64;

/// Why a catalog cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    /// A layer could not be read or parsed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The catalog parses but a value is not acceptable.
    #[error("model catalog: {0}")]
    Invalid(String),
    /// No model has that ID.
    #[error("the model catalog has no model '{0}'")]
    UnknownModel(String),
}

/// A model's catalog ID: 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and
/// `-`, starting with a letter or a digit. It is used in unit instance names
/// (`atenia-llm-pull@<id>:<licence>.service`) and as the server's model alias.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModelId(String);

impl ModelId {
    /// Checks `text`.
    ///
    /// # Errors
    ///
    /// A message saying what is wrong with it.
    pub fn new(text: &str) -> Result<Self, String> {
        let ok_first = text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let ok_rest = text.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
        if text.len() > MAX_ID_LEN || !ok_first || !ok_rest {
            return Err(format!(
                "'{text}' is not a model ID (1 to {MAX_ID_LEN} of a-z, 0-9, '.', '_', '-', starting with a letter or digit)"
            ));
        }
        Ok(Self(text.to_owned()))
    }

    /// The ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256(pub [u8; 32]);

impl Sha256 {
    /// Parses 64 lower-case hex digits.
    ///
    /// # Errors
    ///
    /// A message when `text` is not exactly that.
    pub fn from_hex(text: &str) -> Result<Self, String> {
        let bytes = text.as_bytes();
        if bytes.len() != 64
            || !bytes
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err(format!(
                "'{text}' is not a SHA-256 (64 lower-case hex digits)"
            ));
        }
        let mut out = [0_u8; 32];
        for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            out[i] = (hex_value(pair[0]) << 4) | hex_value(pair[1]);
        }
        Ok(Self(out))
    }

    /// The digest as 64 lower-case hex digits.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use std::fmt::Write as _;
        self.0.iter().fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }
}

fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        _ => digit - b'a' + 10,
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// What one tier needs (`[tier.<name>]`). A machine is in the highest tier
/// whose every requirement it meets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierRule {
    /// Physical CPU cores.
    pub min_cores: u32,
    /// `MemTotal` of `/proc/meminfo`, in MiB. The kernel reports less than
    /// the installed memory, so the vendor catalog sets the nominal size
    /// minus 10 %.
    pub min_ram_mib: u64,
    /// Memory of the largest GPU whose memory is known, in MiB; 0 needs no
    /// GPU.
    pub min_vram_mib: u64,
    /// CPU flags of `/proc/cpuinfo` that must all be present.
    #[serde(default)]
    pub cpu_flags: Vec<String>,
}

/// The rules of the three tiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierRules {
    rules: BTreeMap<TierKey, TierRule>,
}

/// [`HardwareTier`] in tier order, for maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TierKey(u8);

fn tier_key(tier: HardwareTier) -> TierKey {
    TierKey(match tier {
        HardwareTier::Minimum => 0,
        HardwareTier::Recommended => 1,
        HardwareTier::Comfortable => 2,
    })
}

impl TierRules {
    /// The rule of `tier`.
    #[must_use]
    pub fn rule(&self, tier: HardwareTier) -> &TierRule {
        // `Catalog::from_raw` refuses a catalog without all three tiers.
        &self.rules[&tier_key(tier)]
    }
}

/// One model of the catalog (`[model.<id>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelEntry {
    /// Its ID, the key of its table.
    pub id: ModelId,
    /// Human-readable name.
    pub name: String,
    /// Who publishes the file.
    pub publisher: String,
    /// The tiers it is a candidate for.
    pub tiers: Vec<HardwareTier>,
    /// The tiers it is the default model of. Set from the T018 benchmark,
    /// never by reputation (ADR-0007); empty until then.
    pub default_for: Vec<HardwareTier>,
    /// SPDX identifier of the licence the person accepts before the
    /// download: `A-Z`, `a-z`, `0-9`, `.` and `-`.
    pub licence: String,
    /// Where the licence text is (HTTPS).
    pub licence_url: String,
    /// Where the file is downloaded from (HTTPS).
    pub url: String,
    /// Its file name in the models directory: a plain name ending in
    /// `.gguf`, not starting with a dot.
    pub file: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its SHA-256.
    pub sha256: Sha256,
}

impl ModelEntry {
    /// Whether `licence` is what the person must name to accept this
    /// model's licence.
    #[must_use]
    pub fn licence_is(&self, licence: &str) -> bool {
        self.licence == licence
    }
}

/// A loaded, valid catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    tiers: TierRules,
    models: BTreeMap<ModelId, ModelEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalog {
    schema: Option<u32>,
    #[serde(default)]
    tier: BTreeMap<String, TierRule>,
    #[serde(default)]
    model: BTreeMap<String, RawModel>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModel {
    name: String,
    publisher: String,
    tiers: Vec<HardwareTier>,
    #[serde(default)]
    default_for: Vec<HardwareTier>,
    licence: String,
    licence_url: String,
    url: String,
    file: String,
    size: u64,
    sha256: String,
}

impl Catalog {
    /// The system's catalog: vendor and administrator layers.
    ///
    /// # Errors
    ///
    /// See [`Catalog::load_from`].
    pub fn load_system() -> Result<Self, CatalogError> {
        Self::load_from(&Self::system_layers())
    }

    /// The layers [`Catalog::load_system`] reads.
    #[must_use]
    pub fn system_layers() -> ConfigLayers {
        ConfigLayers::with_dirs(VENDOR_DIR, ADMIN_DIR, None)
    }

    /// The catalog of `layers`, for tests and for tools that inspect an
    /// image.
    ///
    /// # Errors
    ///
    /// [`CatalogError::Config`] when a layer cannot be read or parsed (the
    /// message names the file and the key), [`CatalogError::Invalid`] when a
    /// value is not acceptable.
    pub fn load_from(layers: &ConfigLayers) -> Result<Self, CatalogError> {
        let raw: RawCatalog = layers.load(CATALOG_NAME)?;
        Self::from_raw(raw)
    }

    /// Parses one catalog file's text on its own (no layers).
    ///
    /// # Errors
    ///
    /// [`CatalogError::Invalid`] for a syntax error or a value that is not
    /// acceptable.
    pub fn parse(text: &str) -> Result<Self, CatalogError> {
        let raw: RawCatalog =
            toml::from_str(text).map_err(|e| CatalogError::Invalid(e.to_string()))?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawCatalog) -> Result<Self, CatalogError> {
        let invalid = |m: String| CatalogError::Invalid(m);
        match raw.schema {
            Some(SCHEMA_VERSION) => {}
            Some(other) => {
                return Err(invalid(format!(
                    "schema {other} is not supported (this version reads schema {SCHEMA_VERSION})"
                )));
            }
            None => return Err(invalid("'schema' is missing".into())),
        }
        let mut rules = BTreeMap::new();
        for (name, rule) in raw.tier {
            let tier: HardwareTier = name.parse().map_err(|_| {
                invalid(format!(
                    "[tier.{name}]: not a tier (minimum, recommended, comfortable)"
                ))
            })?;
            if let Some(flag) = rule.cpu_flags.iter().find(|f| {
                f.is_empty()
                    || !f
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            }) {
                return Err(invalid(format!(
                    "[tier.{name}]: '{flag}' is not a /proc/cpuinfo flag"
                )));
            }
            rules.insert(tier_key(tier), rule);
        }
        for tier in HardwareTier::ALL {
            if !rules.contains_key(&tier_key(*tier)) {
                return Err(invalid(format!("[tier.{tier}] is missing")));
            }
        }
        // Each tier must ask at least as much as the one below it, or the
        // order "highest tier whose rule is met" would not be an order.
        for pair in HardwareTier::ALL.windows(2) {
            let (low, high) = (&rules[&tier_key(pair[0])], &rules[&tier_key(pair[1])]);
            if high.min_cores < low.min_cores
                || high.min_ram_mib < low.min_ram_mib
                || high.min_vram_mib < low.min_vram_mib
                || !low.cpu_flags.iter().all(|f| high.cpu_flags.contains(f))
            {
                return Err(invalid(format!(
                    "[tier.{}] asks less than [tier.{}]",
                    pair[1], pair[0]
                )));
            }
        }

        let mut models = BTreeMap::new();
        let mut files: BTreeMap<String, ModelId> = BTreeMap::new();
        for (key, m) in raw.model {
            let id = ModelId::new(&key).map_err(|e| invalid(format!("[model.{key}]: {e}")))?;
            let entry =
                check_model(id.clone(), m).map_err(|e| invalid(format!("[model.{key}]: {e}")))?;
            if let Some(other) = files.insert(entry.file.clone(), id.clone()) {
                return Err(invalid(format!(
                    "[model.{key}]: file '{}' is also the file of [model.{other}]",
                    entry.file
                )));
            }
            models.insert(id, entry);
        }
        for tier in HardwareTier::ALL {
            let defaults: Vec<_> = models
                .values()
                .filter(|m| m.default_for.contains(tier))
                .map(|m| m.id.as_str())
                .collect();
            if defaults.len() > 1 {
                return Err(invalid(format!(
                    "more than one default for tier {tier}: {}",
                    defaults.join(", ")
                )));
            }
        }
        Ok(Self {
            tiers: TierRules { rules },
            models,
        })
    }

    /// The tier rules.
    #[must_use]
    pub fn tiers(&self) -> &TierRules {
        &self.tiers
    }

    /// Every model, by ID.
    pub fn models(&self) -> impl Iterator<Item = &ModelEntry> {
        self.models.values()
    }

    /// The model `id`.
    ///
    /// # Errors
    ///
    /// [`CatalogError::UnknownModel`].
    pub fn model(&self, id: &str) -> Result<&ModelEntry, CatalogError> {
        ModelId::new(id)
            .ok()
            .and_then(|id| self.models.get(&id))
            .ok_or_else(|| CatalogError::UnknownModel(id.to_owned()))
    }

    /// The default model of `tier`, if the catalog names one.
    #[must_use]
    pub fn default_for(&self, tier: HardwareTier) -> Option<&ModelEntry> {
        self.models.values().find(|m| m.default_for.contains(&tier))
    }

    /// The candidates for `tier`.
    pub fn candidates(&self, tier: HardwareTier) -> impl Iterator<Item = &ModelEntry> {
        self.models
            .values()
            .filter(move |m| m.tiers.contains(&tier))
    }
}

/// Whether `url` is an `https://` URL [`crate::http::Url`] accepts.
fn is_https_url(url: &str) -> bool {
    crate::http::Url::parse(url).is_ok_and(|u| u.is_https())
}

/// Whether `name` is a plain file name the models directory may hold.
fn is_model_file_name(name: &str) -> bool {
    !name.starts_with('.')
        && name.len() <= 255
        && std::path::Path::new(name)
            .extension()
            .is_some_and(|e| e == "gguf")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn check_model(id: ModelId, m: RawModel) -> Result<ModelEntry, String> {
    let printable = |field: &str, value: &str| {
        if value.is_empty() || value.len() > 200 || value.chars().any(char::is_control) {
            Err(format!("'{field}' must be 1 to 200 printable characters"))
        } else {
            Ok(())
        }
    };
    printable("name", &m.name)?;
    printable("publisher", &m.publisher)?;
    if m.tiers.is_empty() {
        return Err("'tiers' is empty".into());
    }
    if let Some(t) = m.default_for.iter().find(|t| !m.tiers.contains(t)) {
        return Err(format!("default for tier {t}, which is not in 'tiers'"));
    }
    if m.licence.is_empty()
        || m.licence.len() > 64
        || !m
            .licence
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(format!(
            "'licence' must be an SPDX identifier of A-Z, a-z, 0-9, '.' and '-', found '{}'",
            m.licence
        ));
    }
    if !is_https_url(&m.licence_url) {
        return Err(format!(
            "'licence_url' must be an https:// URL, found '{}'",
            m.licence_url
        ));
    }
    if !is_https_url(&m.url) {
        return Err(format!("'url' must be an https:// URL, found '{}'", m.url));
    }
    if !is_model_file_name(&m.file) {
        return Err(format!(
            "'file' must be a plain file name ending in .gguf, found '{}'",
            m.file
        ));
    }
    if m.size == 0 || m.size > MAX_MODEL_SIZE {
        return Err(format!(
            "'size' must be between 1 and {MAX_MODEL_SIZE} bytes"
        ));
    }
    let sha256 = Sha256::from_hex(&m.sha256)?;
    Ok(ModelEntry {
        id,
        name: m.name,
        publisher: m.publisher,
        tiers: m.tiers,
        default_for: m.default_for,
        licence: m.licence,
        licence_url: m.licence_url,
        url: m.url,
        file: m.file,
        size: m.size,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"
schema = 1
[tier.minimum]
min_cores = 4
min_ram_mib = 7372
min_vram_mib = 0
cpu_flags = ["avx2"]
[tier.recommended]
min_cores = 6
min_ram_mib = 14745
min_vram_mib = 7372
cpu_flags = ["avx2"]
[tier.comfortable]
min_cores = 8
min_ram_mib = 29491
min_vram_mib = 11059
cpu_flags = ["avx2"]
"#;

    const MODEL: &str = r#"
[model.tiny-q8_0]
name = "Tiny"
publisher = "Example"
tiers = ["minimum"]
licence = "Apache-2.0"
licence_url = "https://example.org/LICENSE"
url = "https://example.org/tiny.gguf"
file = "tiny.gguf"
size = 10
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
"#;

    fn parse(extra: &str) -> Result<Catalog, CatalogError> {
        Catalog::parse(&format!("{RULES}{MODEL}{extra}"))
    }

    #[test]
    fn a_valid_catalog_loads() {
        let c = parse("").unwrap();
        let m = c.model("tiny-q8_0").unwrap();
        assert_eq!(m.size, 10);
        assert!(m.licence_is("Apache-2.0"));
        assert!(!m.licence_is("apache-2.0"));
        assert_eq!(c.candidates(HardwareTier::Minimum).count(), 1);
        assert!(c.default_for(HardwareTier::Minimum).is_none());
        assert_eq!(c.tiers().rule(HardwareTier::Recommended).min_cores, 6);
    }

    fn assert_invalid(catalog: &str, needle: &str) {
        let e = Catalog::parse(catalog).unwrap_err().to_string();
        assert!(e.contains(needle), "{e}");
    }

    #[test]
    fn bad_fields_are_refused() {
        let cases = [
            (
                "url = \"https://example.org/tiny.gguf\"",
                "url = \"http://example.org/tiny.gguf\"",
                "'url' must be an https",
            ),
            (
                "url = \"https://example.org/tiny.gguf\"",
                "url = \"https://user@example.org/tiny.gguf\"",
                "'url' must be an https",
            ),
            (
                "licence_url = \"https://example.org/LICENSE\"",
                "licence_url = \"file:///etc/passwd\"",
                "'licence_url'",
            ),
            (
                "file = \"tiny.gguf\"",
                "file = \"../tiny.gguf\"",
                "plain file name",
            ),
            (
                "file = \"tiny.gguf\"",
                "file = \".tiny.gguf\"",
                "plain file name",
            ),
            (
                "file = \"tiny.gguf\"",
                "file = \"tiny.bin\"",
                "plain file name",
            ),
            ("size = 10", "size = 0", "'size'"),
            (
                "licence = \"Apache-2.0\"",
                "licence = \"Apache 2.0\"",
                "SPDX",
            ),
            ("licence = \"Apache-2.0\"", "licence = \"\"", "SPDX"),
            ("tiers = [\"minimum\"]", "tiers = []", "'tiers' is empty"),
            (
                "tiers = [\"minimum\"]",
                "tiers = [\"huge\"]",
                "unknown variant `huge`",
            ),
            (
                "sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"",
                "sha256 = \"00\"",
                "not a SHA-256",
            ),
            (
                "sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"",
                "sha256 = \"000000000000000000000000000000000000000000000000000000000000000A\"",
                "not a SHA-256",
            ),
            ("name = \"Tiny\"", "name = \"Tiny\\u0007\"", "printable"),
            ("[model.tiny-q8_0]", "[model.Tiny]", "not a model ID"),
            ("size = 10", "size = 10\nextra = 1", "unknown field"),
        ];
        for (from, to, needle) in cases {
            assert_invalid(&format!("{RULES}{}", MODEL.replace(from, to)), needle);
        }
    }

    #[test]
    fn a_default_must_be_a_candidate_and_unique() {
        assert_invalid(
            &format!(
                "{RULES}{}",
                MODEL.replace(
                    "tiers = [\"minimum\"]",
                    "tiers = [\"minimum\"]\ndefault_for = [\"comfortable\"]"
                )
            ),
            "not in 'tiers'",
        );
        let two = format!(
            "{RULES}{}{}",
            MODEL.replace(
                "tiers = [\"minimum\"]",
                "tiers = [\"minimum\"]\ndefault_for = [\"minimum\"]"
            ),
            MODEL
                .replace("tiny-q8_0", "other")
                .replace("tiny.gguf", "other.gguf")
                .replace(
                    "tiers = [\"minimum\"]",
                    "tiers = [\"minimum\"]\ndefault_for = [\"minimum\"]"
                )
        );
        assert_invalid(&two, "more than one default");
    }

    #[test]
    fn two_models_cannot_share_a_file() {
        assert_invalid(
            &format!("{RULES}{MODEL}{}", MODEL.replace("tiny-q8_0", "other")),
            "also the file of",
        );
    }

    #[test]
    fn tiers_must_be_complete_and_ordered() {
        assert_invalid(
            &RULES.replace("[tier.comfortable]", "[tier.huge]"),
            "not a tier",
        );
        let without = RULES.split("[tier.comfortable]").next().unwrap();
        assert_invalid(without, "[tier.comfortable] is missing");
        assert_invalid(
            &RULES.replace("min_cores = 8", "min_cores = 2"),
            "asks less than",
        );
        assert_invalid(
            &RULES.replace("min_vram_mib = 11059", "min_vram_mib = 1"),
            "asks less than",
        );
        assert_invalid(
            &RULES.replacen("cpu_flags = [\"avx2\"]", "cpu_flags = [\"AVX2\"]", 1),
            "flag",
        );
        assert_invalid(&RULES.replace("schema = 1", "schema = 2"), "schema 2");
        assert_invalid(&RULES.replace("schema = 1", ""), "'schema' is missing");
    }

    #[test]
    fn model_ids_and_digests() {
        assert!(ModelId::new("qwen3-0.6b-q8_0").is_ok());
        for bad in ["", "-a", ".a", "A", "a/b", "a b", "a:b", &"a".repeat(65)] {
            assert!(ModelId::new(bad).is_err(), "{bad:?}");
        }
        let hex = "48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201";
        assert_eq!(Sha256::from_hex(hex).unwrap().to_hex(), hex);
    }
}
