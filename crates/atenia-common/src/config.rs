//! Layered TOML configuration read into typed structs.
//!
//! A configuration named `<name>` is read from up to three files, each one
//! optional, in this order:
//!
//! 1. vendor defaults, `/usr/share/atenia/<name>.toml`, shipped by packages;
//! 2. administrator overrides, `/etc/atenia/<name>.toml`;
//! 3. user overrides, `$XDG_CONFIG_HOME/atenia/<name>.toml` (only for
//!    components that run as the person; system services read the first two).
//!
//! Later layers override earlier ones key by key: tables are merged
//! recursively, and any other value (string, number, boolean, date, array)
//! replaces the earlier one whole. An array is never concatenated, so a layer
//! can always say exactly what a list contains. The merged table is then
//! deserialized into the caller's type, whose `serde` attributes decide which
//! keys are required, which have defaults and whether unknown keys are
//! rejected.
//!
//! Every error names the file it comes from. Syntax errors give the line and
//! column; type errors give the key, as a dotted path, and the layer file that
//! set it; a missing key lists every file that was searched. Configuration
//! files never hold secrets (those come from [`crate::credentials`]), so
//! errors may quote the offending value.
//!
//! ```no_run
//! use atenia_common::config::ConfigLayers;
//! use atenia_common::paths::UserDirs;
//!
//! #[derive(serde::Deserialize)]
//! struct TaskdConfig {
//!     max_parallel: u32,
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let layers = ConfigLayers::for_user(&UserDirs::from_env()?);
//! let config: TaskdConfig = layers.load("taskd")?;
//! # Ok(())
//! # }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use toml::{Table, Value};

use crate::paths::{UserDirs, system};

/// One of the three configuration layers, lowest precedence first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// Vendor defaults, `/usr/share/atenia`.
    Vendor,
    /// Administrator overrides, `/etc/atenia`.
    Admin,
    /// User overrides, `$XDG_CONFIG_HOME/atenia`.
    User,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Vendor => "vendor",
            Self::Admin => "admin",
            Self::User => "user",
        })
    }
}

/// The file one layer contributes to a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerFile {
    /// The layer the file belongs to.
    pub layer: Layer,
    /// The full path of the file, whether or not it exists.
    pub path: PathBuf,
}

/// Errors from loading a configuration. Each one names the file involved, or,
/// for a key no file sets, every file that was searched.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The configuration name is not a plain file name.
    #[error(
        "invalid configuration name {name:?}: expected a file name without extension, such as \"taskd\""
    )]
    InvalidName {
        /// The name that was asked for.
        name: String,
    },
    /// A layer file exists but could not be read.
    #[error("{}: cannot read: {source}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// A layer file is not valid UTF-8, which TOML requires.
    #[error("{}: not valid UTF-8 (first invalid byte at offset {offset})", .path.display())]
    NotUtf8 {
        /// The file.
        path: PathBuf,
        /// Byte offset of the first invalid byte.
        offset: usize,
    },
    /// A layer file is not valid TOML.
    #[error("{}:{line}:{column}: {message}", .path.display())]
    Syntax {
        /// The file.
        path: PathBuf,
        /// Line of the error, counting from 1.
        line: usize,
        /// Column of the error in characters, counting from 1.
        column: usize,
        /// What the parser found wrong.
        message: String,
    },
    /// A key has a value the configuration type does not accept (wrong type,
    /// unknown key, value out of range).
    #[error("{}: key `{key}`: {message}", .path.display())]
    Invalid {
        /// The layer file that set the key.
        path: PathBuf,
        /// The key, as a dotted path such as `limits.max_tasks`.
        key: String,
        /// What is wrong with it.
        message: String,
    },
    /// A key the configuration type requires is set in no layer, or an error
    /// could not be traced to a single file.
    #[error("key `{key}`: {message} (searched {})", join_paths(.searched))]
    Unset {
        /// The key, as a dotted path.
        key: String,
        /// What is wrong.
        message: String,
        /// Every layer file that was looked for, existing or not.
        searched: Vec<PathBuf>,
    },
}

fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The directories of the configuration layers a component reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLayers {
    dirs: Vec<(Layer, PathBuf)>,
}

impl ConfigLayers {
    /// The three layers of a component that runs as the person: vendor,
    /// administrator and `$XDG_CONFIG_HOME/atenia`.
    #[must_use]
    pub fn for_user(dirs: &UserDirs) -> Self {
        Self::with_dirs(
            system::VENDOR_DIR,
            system::ADMIN_CONFIG_DIR,
            Some(dirs.config_dir()),
        )
    }

    /// The two layers of a system service: vendor and administrator.
    #[must_use]
    pub fn for_system() -> Self {
        Self::with_dirs(system::VENDOR_DIR, system::ADMIN_CONFIG_DIR, None)
    }

    /// Layers in other directories, for tests and for tools that inspect an
    /// image or a chroot.
    #[must_use]
    pub fn with_dirs(
        vendor: impl Into<PathBuf>,
        admin: impl Into<PathBuf>,
        user: Option<PathBuf>,
    ) -> Self {
        let mut dirs = vec![(Layer::Vendor, vendor.into()), (Layer::Admin, admin.into())];
        dirs.extend(user.map(|user| (Layer::User, user)));
        Self { dirs }
    }

    /// The files of configuration `name`, lowest precedence first, whether or
    /// not they exist.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidName`] when `name` is not a plain file name.
    pub fn files(&self, name: &str) -> Result<Vec<LayerFile>, ConfigError> {
        if !is_valid_name(name) {
            return Err(ConfigError::InvalidName {
                name: name.to_owned(),
            });
        }
        let file_name = format!("{name}.toml");
        Ok(self
            .dirs
            .iter()
            .map(|(layer, dir)| LayerFile {
                layer: *layer,
                path: dir.join(&file_name),
            })
            .collect())
    }

    /// Reads configuration `name` from every layer, merges the layers and
    /// deserializes the result into `T`. Missing files are skipped; when none
    /// exists, `T` is deserialized from an empty table.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] naming the file (and, where it applies, the line and
    /// column or the key) when a file cannot be read, is not UTF-8, is not
    /// valid TOML, or sets a value `T` does not accept; or naming every
    /// searched file when `T` requires a key no layer sets.
    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Result<T, ConfigError> {
        load_files(self.files(name)?)
    }

    /// The files of the directory `subdir` of every layer, for
    /// configurations that are a set of files rather than one file (tool
    /// manifests, provider definitions): for each `<name>.toml` found in any
    /// layer's `subdir`, the file of the highest layer that has one, keyed by
    /// `<name>`.
    ///
    /// The rules are systemd's for drop-in directories (`systemd.unit(5)`):
    /// a file in a higher layer replaces the lower layers' file of the same
    /// name whole (files of a directory are never merged), and an empty file,
    /// or a symbolic link to `/dev/null`, masks the name: neither it nor any
    /// lower layer's file of that name is returned. A missing directory is
    /// empty. Names starting with a dot (editor and backup files) and names
    /// that do not end in `.toml` are ignored. A file may disappear between
    /// this call and reading it; [`ConfigLayers::load_file`] then fails with
    /// [`ConfigError::Read`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidName`] when `subdir` is not a plain file name or
    /// a `.toml` file's name is not a valid configuration name, and
    /// [`ConfigError::Read`] when a directory or an entry cannot be read, or
    /// an entry is neither a regular file nor a symbolic link.
    pub fn directory(&self, subdir: &str) -> Result<BTreeMap<String, LayerFile>, ConfigError> {
        if !is_valid_name(subdir) {
            return Err(ConfigError::InvalidName {
                name: subdir.to_owned(),
            });
        }
        let mut found: BTreeMap<String, Option<LayerFile>> = BTreeMap::new();
        for (layer, base) in &self.dirs {
            let dir = base.join(subdir);
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => return Err(ConfigError::Read { path: dir, source }),
            };
            for entry in entries {
                let entry = entry.map_err(|source| ConfigError::Read {
                    path: dir.clone(),
                    source,
                })?;
                let file_name = entry.file_name();
                let Some(stem) = file_name
                    .to_str()
                    .filter(|n| !n.starts_with('.'))
                    .and_then(|n| n.strip_suffix(".toml"))
                else {
                    continue;
                };
                if !is_valid_name(stem) {
                    return Err(ConfigError::InvalidName {
                        name: stem.to_owned(),
                    });
                }
                let path = entry.path();
                let file = LayerFile {
                    layer: *layer,
                    path: path.clone(),
                };
                let entry = if is_mask(&path)? { None } else { Some(file) };
                // Layers are visited lowest first, so a later insert wins.
                found.insert(stem.to_owned(), entry);
            }
        }
        Ok(found
            .into_iter()
            .filter_map(|(name, file)| file.map(|file| (name, file)))
            .collect())
    }

    /// Reads one file returned by [`ConfigLayers::directory`] into `T`, on
    /// its own: files of a directory are not merged with other layers.
    ///
    /// # Errors
    ///
    /// As [`ConfigLayers::load`], for that one file; a file that no longer
    /// exists is [`ConfigError::Read`].
    pub fn load_file<T: DeserializeOwned>(file: &LayerFile) -> Result<T, ConfigError> {
        if let Err(source) = std::fs::metadata(&file.path) {
            return Err(ConfigError::Read {
                path: file.path.clone(),
                source,
            });
        }
        load_files(vec![file.clone()])
    }
}

/// Whether the directory entry at `path` masks its name: an empty regular
/// file or a symbolic link to `/dev/null`. Other symbolic links are followed.
fn is_mask(path: &Path) -> Result<bool, ConfigError> {
    let read_error = |source: io::Error| ConfigError::Read {
        path: path.to_owned(),
        source,
    };
    let link = std::fs::symlink_metadata(path).map_err(read_error)?;
    if link.file_type().is_symlink() {
        let target = std::fs::read_link(path).map_err(read_error)?;
        if target == Path::new("/dev/null") {
            return Ok(true);
        }
    }
    let metadata = std::fs::metadata(path).map_err(read_error)?;
    if !metadata.is_file() {
        return Err(read_error(io::Error::other("not a regular file")));
    }
    Ok(metadata.len() == 0)
}

/// Reads `files` in order (missing ones are skipped), merges them and
/// deserializes the result into `T`.
fn load_files<T: DeserializeOwned>(files: Vec<LayerFile>) -> Result<T, ConfigError> {
    let mut merged = Table::new();
    let mut origins = Origins::new();
    for (index, file) in files.iter().enumerate() {
        if let Some(table) = read_layer(&file.path)? {
            merge(&mut merged, table, &mut Vec::new(), &mut origins, index);
        }
    }

    serde_path_to_error::deserialize::<_, T>(Value::Table(merged)).map_err(|error| {
        let mut key: Vec<Segment> = Vec::new();
        for segment in error.path() {
            match segment {
                serde_path_to_error::Segment::Map { key: k }
                | serde_path_to_error::Segment::Enum { variant: k } => {
                    key.push(Segment::Key(k.clone()));
                }
                serde_path_to_error::Segment::Seq { index } => key.push(Segment::Index(*index)),
                serde_path_to_error::Segment::Unknown => break,
            }
        }
        let message = error.into_inner().message().to_owned();
        let missing = quoted_field(&message, "missing field `");
        // serde_path_to_error stops at the enclosing table for a missing
        // key, and already ends with an unknown key; name the key itself.
        if let Some(field) = missing {
            key.push(Segment::Key(field.to_owned()));
        } else if let Some(field) = quoted_field(&message, "unknown field `") {
            let field = Segment::Key(field.to_owned());
            if key.last() != Some(&field) {
                key.push(field);
            }
        }
        let origin = if missing.is_some() {
            None
        } else {
            origin_of(&origins, &key)
        };
        match origin {
            Some(index) => ConfigError::Invalid {
                path: files[index].path.clone(),
                key: display_key(&key),
                message,
            },
            None => ConfigError::Unset {
                key: display_key(&key),
                message,
                searched: files.into_iter().map(|file| file.path).collect(),
            },
        }
    })
}

/// A configuration name is one portable file name that does not start with a
/// dot: letters, digits, `.`, `_` and `-`.
fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Reads and parses one layer file. `Ok(None)` when it does not exist.
fn read_layer(path: &Path) -> Result<Option<Table>, ConfigError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ConfigError::Read {
                path: path.to_owned(),
                source,
            });
        }
    };
    let text = String::from_utf8(bytes).map_err(|error| ConfigError::NotUtf8 {
        path: path.to_owned(),
        offset: error.utf8_error().valid_up_to(),
    })?;
    toml::from_str::<Table>(&text).map(Some).map_err(|error| {
        let (line, column) = error
            .span()
            .map_or((1, 1), |span| line_and_column(&text, span.start));
        ConfigError::Syntax {
            path: path.to_owned(),
            line,
            column,
            message: error.message().trim_end().to_owned(),
        }
    })
}

/// Line and column (characters), both from 1, of byte `offset` in `text`.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let mut offset = offset.min(text.len());
    while !text.is_char_boundary(offset) {
        offset -= 1;
    }
    let before = &text[..offset];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
    let column = before[line_start..].chars().count() + 1;
    (line, column)
}

/// One step of a key path: a table key or an array index.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Segment {
    Key(String),
    Index(usize),
}

/// For every key path set by some layer, the index of the last layer file
/// that set it.
type Origins = BTreeMap<Vec<Segment>, usize>;

/// Merges `upper` into `base`: tables recursively, every other value replaced.
/// `prefix` is the key path of `base`, and `origins` records which file
/// (`index`) set each key.
fn merge(
    base: &mut Table,
    upper: Table,
    prefix: &mut Vec<Segment>,
    origins: &mut Origins,
    index: usize,
) {
    for (key, value) in upper {
        prefix.push(Segment::Key(key.clone()));
        match (base.get_mut(&key), value) {
            (Some(Value::Table(base_table)), Value::Table(upper_table)) => {
                origins.insert(prefix.clone(), index);
                merge(base_table, upper_table, prefix, origins, index);
            }
            (_, value) => {
                origins.retain(|path, _| !path.starts_with(prefix.as_slice()));
                record(&value, prefix, origins, index);
                base.insert(key, value);
            }
        }
        prefix.pop();
    }
}

/// Records `index` as the origin of `value` at `path` and of every key of the
/// tables inside it. Arrays are recorded as a whole, because a layer always
/// replaces an array whole.
fn record(value: &Value, path: &mut Vec<Segment>, origins: &mut Origins, index: usize) {
    origins.insert(path.clone(), index);
    if let Value::Table(table) = value {
        for (key, value) in table {
            path.push(Segment::Key(key.clone()));
            record(value, path, origins, index);
            path.pop();
        }
    }
}

/// The file that set the value at `path`, or at the closest enclosing key that
/// some file set.
fn origin_of(origins: &Origins, path: &[Segment]) -> Option<usize> {
    (1..=path.len())
        .rev()
        .find_map(|len| origins.get(&path[..len]).copied())
}

/// The name inside serde's "missing field `x`" or "unknown field `x`, …"
/// messages, when `message` starts with `prefix`.
fn quoted_field<'a>(message: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = message.strip_prefix(prefix)?;
    rest.find('`').map(|end| &rest[..end])
}

/// A key path in TOML's dotted notation, quoting keys that are not bare keys.
fn display_key(path: &[Segment]) -> String {
    if path.is_empty() {
        return "(top level)".to_owned();
    }
    path.iter()
        .enumerate()
        .map(|(position, segment)| match segment {
            Segment::Key(key) => {
                let separator = if position == 0 { "" } else { "." };
                let bare = !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                if bare {
                    format!("{separator}{key}")
                } else {
                    // Rust's escaping of a string literal matches TOML's
                    // basic strings for quotes, backslashes and control
                    // characters, which is what a reader needs here.
                    format!("{separator}{key:?}")
                }
            }
            Segment::Index(index) => format!("[{index}]"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, ConfigLayers, Layer, LayerFile};
    use serde::Deserialize;
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Example {
        name: String,
        #[serde(default)]
        verbose: bool,
        #[serde(default)]
        limits: Limits,
        #[serde(default)]
        hosts: Vec<String>,
    }

    #[derive(Debug, Default, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Limits {
        #[serde(default)]
        max_tasks: u32,
        #[serde(default)]
        max_steps: u32,
    }

    /// Three empty layer directories in a temporary directory.
    struct Fixture {
        _root: TempDir,
        vendor: PathBuf,
        admin: PathBuf,
        user: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let make = |name: &str| {
                let dir = root.path().join(name);
                fs::create_dir(&dir).unwrap();
                dir
            };
            let (vendor, admin, user) = (make("usr-share"), make("etc"), make("xdg-config"));
            Self {
                _root: root,
                vendor,
                admin,
                user,
            }
        }

        fn layers(&self) -> ConfigLayers {
            ConfigLayers::with_dirs(&self.vendor, &self.admin, Some(self.user.clone()))
        }

        fn write(&self, layer: Layer, contents: impl AsRef<[u8]>) -> PathBuf {
            let dir = match layer {
                Layer::Vendor => &self.vendor,
                Layer::Admin => &self.admin,
                Layer::User => &self.user,
            };
            let path = dir.join("example.toml");
            fs::write(&path, contents).unwrap();
            path
        }

        fn load(&self) -> Result<Example, ConfigError> {
            self.layers().load("example")
        }
    }

    #[test]
    fn files_are_listed_lowest_precedence_first() {
        let layers = ConfigLayers::with_dirs("/v", "/a", Some(PathBuf::from("/u")));
        assert_eq!(
            layers.files("taskd").unwrap(),
            [
                LayerFile {
                    layer: Layer::Vendor,
                    path: "/v/taskd.toml".into()
                },
                LayerFile {
                    layer: Layer::Admin,
                    path: "/a/taskd.toml".into()
                },
                LayerFile {
                    layer: Layer::User,
                    path: "/u/taskd.toml".into()
                },
            ]
        );
        let system = ConfigLayers::for_system().files("capd").unwrap();
        assert_eq!(
            system
                .iter()
                .map(|file| file.path.as_path())
                .collect::<Vec<_>>(),
            [
                Path::new("/usr/share/atenia/capd.toml"),
                Path::new("/etc/atenia/capd.toml")
            ]
        );
    }

    #[test]
    fn user_layers_use_xdg_config_home() {
        let dirs = crate::paths::UserDirs::from_lookup(|name| match name {
            "HOME" => Some("/home/person".into()),
            "XDG_CONFIG_HOME" => Some("/srv/conf".into()),
            _ => None,
        })
        .unwrap();
        let files = ConfigLayers::for_user(&dirs).files("routerd").unwrap();
        assert_eq!(files[2].layer, Layer::User);
        assert_eq!(files[2].path, Path::new("/srv/conf/atenia/routerd.toml"));
    }

    #[test]
    fn names_that_are_not_plain_file_names_are_rejected() {
        let layers = ConfigLayers::for_system();
        for name in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "../etc/passwd",
            "a b",
            "a\0b",
        ] {
            assert!(
                matches!(layers.files(name), Err(ConfigError::InvalidName { .. })),
                "{name:?}"
            );
        }
        assert!(layers.files("tools.d-1_x").is_ok());
    }

    #[test]
    fn later_layers_override_earlier_ones() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"vendor\"\nverbose = false\n");
        assert_eq!(fx.load().unwrap().name, "vendor");

        fx.write(Layer::Admin, "name = \"admin\"\n");
        assert_eq!(fx.load().unwrap().name, "admin");

        fx.write(Layer::User, "name = \"user\"\nverbose = true\n");
        let config = fx.load().unwrap();
        assert_eq!(config.name, "user");
        assert!(config.verbose);
    }

    #[test]
    fn admin_overrides_vendor_without_a_user_layer() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"vendor\"\n");
        fx.write(Layer::Admin, "name = \"admin\"\n");
        fx.write(Layer::User, "name = \"user\"\n");
        let system = ConfigLayers::with_dirs(&fx.vendor, &fx.admin, None);
        assert_eq!(system.load::<Example>("example").unwrap().name, "admin");
    }

    #[test]
    fn a_lower_layer_shows_through_where_upper_layers_are_silent() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"vendor\"\nverbose = true\n");
        fx.write(Layer::User, "[limits]\nmax_tasks = 3\n");
        let config = fx.load().unwrap();
        assert_eq!(config.name, "vendor");
        assert!(config.verbose);
        assert_eq!(config.limits.max_tasks, 3);
    }

    #[test]
    fn tables_merge_key_by_key_across_all_three_layers() {
        let fx = Fixture::new();
        fx.write(
            Layer::Vendor,
            "name = \"n\"\n[limits]\nmax_tasks = 1\nmax_steps = 10\n",
        );
        fx.write(Layer::Admin, "[limits]\nmax_tasks = 2\n");
        fx.write(Layer::User, "limits.max_steps = 30\n");
        assert_eq!(
            fx.load().unwrap().limits,
            Limits {
                max_tasks: 2,
                max_steps: 30
            }
        );
    }

    #[test]
    fn arrays_are_replaced_not_concatenated() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"n\"\nhosts = [\"a\", \"b\"]\n");
        fx.write(Layer::Admin, "hosts = [\"c\"]\n");
        assert_eq!(fx.load().unwrap().hosts, ["c"]);
        fx.write(Layer::User, "hosts = []\n");
        assert_eq!(fx.load().unwrap().hosts, Vec::<String>::new());
    }

    #[test]
    fn no_files_deserializes_an_empty_table() {
        #[derive(Debug, Default, Deserialize, PartialEq)]
        struct AllDefaults {
            #[serde(default)]
            verbose: bool,
        }
        let fx = Fixture::new();
        assert_eq!(
            fx.layers().load::<AllDefaults>("example").unwrap(),
            AllDefaults::default()
        );
    }

    #[test]
    fn a_syntax_error_names_the_file_line_and_column() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"vendor\"\n");
        let admin = fx.write(Layer::Admin, "# comment\nname = \"admin\"\nverbose = \n");
        let error = fx.load().unwrap_err();
        match &error {
            ConfigError::Syntax {
                path, line, column, ..
            } => {
                assert_eq!(path, &admin);
                assert_eq!(*line, 3);
                assert!(*column >= 10, "column {column}");
            }
            other => panic!("unexpected error {other:?}"),
        }
        let text = error.to_string();
        assert!(
            text.starts_with(&format!("{}:3:", admin.display())),
            "{text}"
        );
    }

    #[test]
    fn a_duplicate_key_is_a_syntax_error() {
        let fx = Fixture::new();
        let user = fx.write(Layer::User, "name = \"a\"\nname = \"b\"\n");
        match fx.load().unwrap_err() {
            ConfigError::Syntax { path, line, .. } => {
                assert_eq!(path, user);
                assert_eq!(line, 2);
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_file_that_is_not_utf8_is_named() {
        let fx = Fixture::new();
        let vendor = fx.write(Layer::Vendor, b"name = \"\xff\"\n");
        match fx.load().unwrap_err() {
            ConfigError::NotUtf8 { path, offset } => {
                assert_eq!(path, vendor);
                assert_eq!(offset, 8);
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn an_unreadable_layer_is_an_error_not_skipped() {
        let fx = Fixture::new();
        // A directory where the file should be cannot be read as a file.
        let path = fx.admin.join("example.toml");
        fs::create_dir(&path).unwrap();
        match fx.load().unwrap_err() {
            ConfigError::Read { path: p, .. } => assert_eq!(p, path),
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_wrong_type_names_the_file_that_set_it_and_the_key() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"n\"\n[limits]\nmax_tasks = 1\n");
        let admin = fx.write(Layer::Admin, "[limits]\nmax_steps = \"many\"\n");
        let error = fx.load().unwrap_err();
        match &error {
            ConfigError::Invalid { path, key, message } => {
                assert_eq!(path, &admin);
                assert_eq!(key, "limits.max_steps");
                assert!(message.contains("many"), "{message}");
            }
            other => panic!("unexpected error {other:?}"),
        }
        assert!(
            error
                .to_string()
                .starts_with(&format!("{}: key `limits.max_steps`: ", admin.display())),
            "{error}"
        );
    }

    #[test]
    fn the_blamed_file_is_the_last_one_that_set_the_key() {
        let fx = Fixture::new();
        // Vendor sets a wrong value that admin leaves alone; user overrides a
        // sibling key. The error must point at the vendor file.
        let vendor = fx.write(Layer::Vendor, "name = \"n\"\n[limits]\nmax_tasks = -1\n");
        fx.write(Layer::Admin, "verbose = true\n");
        fx.write(Layer::User, "[limits]\nmax_steps = 5\n");
        match fx.load().unwrap_err() {
            ConfigError::Invalid { path, key, .. } => {
                assert_eq!(path, vendor);
                assert_eq!(key, "limits.max_tasks");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn replacing_a_table_with_a_scalar_blames_the_replacing_file() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"n\"\n[limits]\nmax_tasks = 1\n");
        let user = fx.write(Layer::User, "limits = 7\n");
        match fx.load().unwrap_err() {
            ConfigError::Invalid { path, key, .. } => {
                assert_eq!(path, user);
                assert_eq!(key, "limits");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn an_unknown_key_names_its_file_and_full_key() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"n\"\n");
        let user = fx.write(Layer::User, "[limits]\nmax_taks = 1\n");
        match fx.load().unwrap_err() {
            ConfigError::Invalid { path, key, message } => {
                assert_eq!(path, user);
                assert_eq!(key, "limits.max_taks");
                assert!(message.contains("unknown field"), "{message}");
            }
            other => panic!("unexpected error {other:?}"),
        }

        let fx = Fixture::new();
        let admin = fx.write(Layer::Admin, "name = \"n\"\n\"odd key\" = 1\n");
        match fx.load().unwrap_err() {
            ConfigError::Invalid { path, key, .. } => {
                assert_eq!(path, admin);
                assert_eq!(key, "\"odd key\"");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_wrong_array_element_names_the_index() {
        let fx = Fixture::new();
        let admin = fx.write(Layer::Admin, "name = \"n\"\nhosts = [\"a\", 2]\n");
        match fx.load().unwrap_err() {
            ConfigError::Invalid { path, key, .. } => {
                assert_eq!(path, admin);
                assert_eq!(key, "hosts[1]");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_missing_required_key_lists_every_searched_file() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "verbose = true\n");
        let error = fx.load().unwrap_err();
        match &error {
            ConfigError::Unset {
                key,
                message,
                searched,
            } => {
                assert_eq!(key, "name");
                assert!(message.contains("missing field"), "{message}");
                assert_eq!(
                    searched,
                    &[
                        fx.vendor.join("example.toml"),
                        fx.admin.join("example.toml"),
                        fx.user.join("example.toml"),
                    ]
                );
            }
            other => panic!("unexpected error {other:?}"),
        }
        let text = error.to_string();
        assert!(text.starts_with("key `name`: missing field"), "{text}");
        assert!(
            text.contains(&fx.user.join("example.toml").display().to_string()),
            "{text}"
        );
    }

    #[test]
    fn a_missing_nested_key_is_named_in_full() {
        #[derive(Debug, Deserialize)]
        struct Outer {
            #[expect(dead_code, reason = "only deserialization is under test")]
            limits: Inner,
        }
        #[derive(Debug, Deserialize)]
        struct Inner {
            #[expect(dead_code, reason = "only deserialization is under test")]
            limits: u32,
        }
        let fx = Fixture::new();
        fx.write(Layer::Admin, "[limits]\nother = 1\n");
        match fx.layers().load::<Outer>("example").unwrap_err() {
            ConfigError::Unset { key, .. } => assert_eq!(key, "limits.limits"),
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_syntax_error_in_a_layer_stops_loading_even_if_others_are_valid() {
        let fx = Fixture::new();
        fx.write(Layer::Vendor, "name = \"n\"\n");
        let user = fx.write(Layer::User, "[limits\n");
        match fx.load().unwrap_err() {
            ConfigError::Syntax { path, line, .. } => {
                assert_eq!(path, user);
                assert_eq!(line, 1);
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn line_and_column_count_characters_from_one() {
        assert_eq!(super::line_and_column("", 0), (1, 1));
        assert_eq!(super::line_and_column("ab\ncd", 4), (2, 2));
        assert_eq!(super::line_and_column("é = x", 3), (1, 3));
        // Offsets past the end or inside a character are clamped.
        assert_eq!(super::line_and_column("é", 1), (1, 1));
        assert_eq!(super::line_and_column("ab", 99), (1, 3));
    }
}
