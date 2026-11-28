//! Acceptance check of T011: "Tests cover precedence of the three layers and
//! malformed files."
//!
//! Black-box tests through the public API of `atenia_common::config`. They
//! state the documented behaviour (`docs/reference/configuration.md`), not the
//! implementation: the highest layer that sets a key wins, tables merge key by
//! key at any depth, every other value (arrays included) is replaced whole,
//! system services never read the user layer, and any malformed file is an
//! error that names that file, even when higher layers override every key it
//! sets.

// A panic is how a test reports failure. clippy's `allow-unwrap-in-tests`
// covers `#[test]` functions but not the helpers of an integration test.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers report failure by panicking"
)]

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use atenia_common::config::{ConfigError, ConfigLayers, Layer};
use atenia_common::paths::UserDirs;
use serde::Deserialize;
use tempfile::TempDir;
use toml::{Table, Value};

const NAME: &str = "probe";
const LAYERS: [Layer; 3] = [Layer::Vendor, Layer::Admin, Layer::User];

/// Three empty layer directories under one temporary directory.
struct Layers {
    _root: TempDir,
    dirs: [PathBuf; 3],
}

impl Layers {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let dirs = ["usr-share-atenia", "etc-atenia", "xdg-config-atenia"].map(|name| {
            let dir = root.path().join(name);
            fs::create_dir(&dir).unwrap();
            dir
        });
        Self { _root: root, dirs }
    }

    fn dir(&self, layer: Layer) -> &PathBuf {
        &self.dirs[index(layer)]
    }

    fn file(&self, layer: Layer) -> PathBuf {
        self.dir(layer).join(format!("{NAME}.toml"))
    }

    fn write(&self, layer: Layer, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.file(layer);
        fs::write(&path, contents).unwrap();
        path
    }

    /// The three layers of a component that runs as the person.
    fn user(&self) -> ConfigLayers {
        ConfigLayers::with_dirs(
            self.dir(Layer::Vendor),
            self.dir(Layer::Admin),
            Some(self.dir(Layer::User).clone()),
        )
    }

    /// The two layers of a system service, over the same directories.
    fn system(&self) -> ConfigLayers {
        ConfigLayers::with_dirs(self.dir(Layer::Vendor), self.dir(Layer::Admin), None)
    }

    fn merged(&self) -> Table {
        self.user().load(NAME).unwrap()
    }
}

fn index(layer: Layer) -> usize {
    match layer {
        Layer::Vendor => 0,
        Layer::Admin => 1,
        Layer::User => 2,
    }
}

fn name(layer: Layer) -> &'static str {
    match layer {
        Layer::Vendor => "vendor",
        Layer::Admin => "admin",
        Layer::User => "user",
    }
}

fn parse(text: &str) -> Table {
    text.parse().unwrap()
}

/// Walks `path` through nested tables of `table`.
fn lookup<'a>(table: &'a Table, path: &[&str]) -> Option<&'a Value> {
    let (last, parents) = path.split_last()?;
    let mut current = table;
    for key in parents {
        current = current.get(*key)?.as_table()?;
    }
    current.get(*last)
}

/// One key for every subset of the three layers: key `k<mask>` is written by
/// layer `L` exactly when bit `index(L)` of `mask` is set. The same keys are
/// written at the top level, three tables deep and as arrays, so one load
/// checks precedence for all eight subsets at every depth.
fn write_every_subset(layers: &Layers) {
    for layer in LAYERS {
        let bit = 1 << index(layer);
        let masks: Vec<u32> = (1..8).filter(|mask| mask & bit != 0).collect();
        let layer_name = name(layer);
        let mut text = format!("# {layer_name} layer\n");
        for mask in &masks {
            writeln!(text, "k{mask} = \"{layer_name}\"").unwrap();
        }
        text.push_str("[one.two.three]\n");
        for mask in &masks {
            writeln!(text, "k{mask} = \"{layer_name}\"").unwrap();
        }
        text.push_str("[arrays]\n");
        for mask in &masks {
            writeln!(
                text,
                "k{mask} = [\"{layer_name}\", \"{layer_name}-second\"]"
            )
            .unwrap();
        }
        layers.write(layer, text);
    }
}

/// The layer whose value must win for `mask` among `visible` layers.
fn winner(mask: u32, visible: &[Layer]) -> Option<Layer> {
    visible
        .iter()
        .rev()
        .copied()
        .find(|layer| mask & (1 << index(*layer)) != 0)
}

fn assert_every_subset(merged: &Table, visible: &[Layer]) {
    for mask in 0..8 {
        let key = format!("k{mask}");
        let expected = winner(mask, visible).map(name);
        for path in [vec![key.as_str()], vec!["one", "two", "three", &key]] {
            assert_eq!(
                lookup(merged, &path).and_then(Value::as_str),
                expected,
                "key {path:?} written by mask {mask:03b}"
            );
        }
        let array = lookup(merged, &["arrays", &key]).and_then(Value::as_array);
        let expected_array = expected.map(|layer| {
            vec![
                Value::from(layer.to_owned()),
                Value::from(format!("{layer}-second")),
            ]
        });
        assert_eq!(
            array,
            expected_array.as_ref(),
            "array {key} written by mask {mask:03b}"
        );
    }
}

#[test]
fn every_subset_of_layers_resolves_to_the_highest_layer_that_sets_the_key() {
    let layers = Layers::new();
    write_every_subset(&layers);
    assert_every_subset(&layers.merged(), &LAYERS);
}

#[test]
fn system_layers_resolve_precedence_without_the_user_layer() {
    let layers = Layers::new();
    write_every_subset(&layers);
    let merged: Table = layers.system().load(NAME).unwrap();
    assert_every_subset(&merged, &[Layer::Vendor, Layer::Admin]);
    assert!(
        !merged.values().any(|value| value.as_str() == Some("user")),
        "{merged:?}"
    );
}

#[test]
fn system_layers_never_read_the_user_file_even_when_it_is_malformed() {
    let layers = Layers::new();
    layers.write(Layer::Vendor, "name = \"vendor\"\n");
    layers.write(Layer::User, "name = \n\u{ff}[[[");
    let merged: Table = layers.system().load(NAME).unwrap();
    assert_eq!(merged, parse("name = \"vendor\"\n"));
    let files = layers.system().files(NAME).unwrap();
    assert!(
        files.iter().all(|file| file.layer != Layer::User),
        "{files:?}"
    );
}

#[test]
fn merging_is_the_same_whatever_table_syntax_each_layer_uses() {
    let layers = Layers::new();
    layers.write(Layer::Vendor, "limits = { a = 1, b = 2, c = 3 }\n");
    layers.write(Layer::Admin, "limits.b = 20\n");
    layers.write(Layer::User, "[limits]\nc = 300\nd = 4000\n");
    assert_eq!(
        layers.merged(),
        parse("[limits]\na = 1\nb = 20\nc = 300\nd = 4000\n")
    );
}

#[test]
fn a_table_and_a_scalar_replace_each_other_whole() {
    let layers = Layers::new();
    layers.write(
        Layer::Vendor,
        "scalar_then_table = 1\ntable_then_scalar = { x = 1, y = 2 }\n\
         table_then_array = { x = 1 }\n",
    );
    layers.write(
        Layer::Admin,
        "table_then_scalar = \"flat\"\n[scalar_then_table]\nz = 3\n",
    );
    layers.write(Layer::User, "table_then_array = [1, 2]\n");
    assert_eq!(
        layers.merged(),
        parse(
            "table_then_scalar = \"flat\"\ntable_then_array = [1, 2]\n\
             [scalar_then_table]\nz = 3\n"
        )
    );
}

#[test]
fn a_scalar_replaced_by_a_table_and_back_keeps_only_the_last_value() {
    let layers = Layers::new();
    layers.write(Layer::Vendor, "[t]\nold = 1\n");
    layers.write(Layer::Admin, "t = 2\n");
    layers.write(Layer::User, "[t]\nnew = 3\n");
    // The admin scalar removed the vendor table; the user table does not bring
    // the vendor key back.
    assert_eq!(layers.merged(), parse("[t]\nnew = 3\n"));
}

#[test]
fn arrays_of_tables_are_replaced_whole_not_merged_by_position() {
    let layers = Layers::new();
    layers.write(
        Layer::Vendor,
        "[[tools]]\nname = \"a\"\nenabled = true\n[[tools]]\nname = \"b\"\n",
    );
    layers.write(Layer::Admin, "[[tools]]\nname = \"c\"\n");
    assert_eq!(layers.merged(), parse("[[tools]]\nname = \"c\"\n"));

    layers.write(Layer::User, "tools = []\n");
    assert_eq!(layers.merged(), parse("tools = []\n"));
}

#[test]
fn empty_and_comment_only_layers_change_nothing() {
    let layers = Layers::new();
    let vendor = "name = \"vendor\"\n[limits]\nmax = 1\n";
    layers.write(Layer::Vendor, vendor);
    layers.write(Layer::Admin, "");
    layers.write(Layer::User, "# only a comment\n\n   \n# another\n");
    assert_eq!(layers.merged(), parse(vendor));
}

#[test]
fn files_with_crlf_line_endings_load_and_report_the_right_line() {
    let layers = Layers::new();
    layers.write(
        Layer::Vendor,
        "name = \"vendor\"\r\n[limits]\r\nmax = 1\r\n",
    );
    layers.write(Layer::Admin, "[limits]\r\nmax = 2\r\n");
    assert_eq!(
        layers.merged(),
        parse("name = \"vendor\"\n[limits]\nmax = 2\n")
    );

    let user = layers.write(Layer::User, "# c\r\nname = \"user\"\r\nbad = \r\n");
    match layers.user().load::<Table>(NAME).unwrap_err() {
        ConfigError::Syntax { path, line, .. } => {
            assert_eq!(path, user);
            assert_eq!(line, 3);
        }
        other => panic!("unexpected error {other:?}"),
    }
}

/// Malformed TOML and the line, counting from 1, the error must point at.
const MALFORMED: &[(&str, usize)] = &[
    ("name = \"n\"\nbroken = \"unterminated\n", 2),
    ("[limits\nmax = 1\n", 1),
    ("a = 1\nb =\n", 2),
    ("a = 1\na = 2\n", 2),
    ("a = 1\n\n[t]\nx = 1\n[t]\ny = 2\n", 5),
    ("a.b = 1\na = 2\n", 2),
    ("a = yes\n", 1),
    ("a = \"bad \\q escape\"\n", 1),
    ("a = 1 b = 2\n", 1),
    ("= 1\n", 1),
    ("a = 1979-13-45\n", 1),
];

#[test]
fn a_malformed_file_in_any_layer_is_an_error_naming_that_file_and_line() {
    for layer in LAYERS {
        for (text, expected_line) in MALFORMED {
            let layers = Layers::new();
            for other in LAYERS {
                layers.write(other, format!("{} = 1\n", name(other)));
            }
            let path = layers.write(layer, text);
            let error = layers.user().load::<Table>(NAME).unwrap_err();
            match &error {
                ConfigError::Syntax {
                    path: reported,
                    line,
                    column,
                    message,
                } => {
                    assert_eq!(reported, &path, "{layer} {text:?}");
                    assert_eq!(line, expected_line, "{layer} {text:?}: {message}");
                    assert!(*column >= 1, "{layer} {text:?}");
                    assert!(!message.is_empty(), "{layer} {text:?}");
                }
                other => panic!("{layer} {text:?}: unexpected error {other:?}"),
            }
            let shown = error.to_string();
            assert!(
                shown.starts_with(&format!("{}:{expected_line}:", path.display())),
                "{layer} {text:?}: {shown}"
            );
        }
    }
}

#[test]
fn a_syntax_error_reports_the_column_in_characters() {
    let layers = Layers::new();
    // The documented example: the bare word starts at column 11.
    let admin = layers.write(Layer::Admin, "# limits\nname = \"n\"\nverbose = yes\n");
    match layers.user().load::<Table>(NAME).unwrap_err() {
        ConfigError::Syntax {
            path, line, column, ..
        } => {
            assert_eq!(path, admin);
            assert_eq!((line, column), (3, 11));
        }
        other => panic!("unexpected error {other:?}"),
    }

    // Multi-byte characters before the error count as one column each.
    let layers = Layers::new();
    layers.write(Layer::Vendor, "\"título\" = \"ñandú\" ruido\n");
    match layers.user().load::<Table>(NAME).unwrap_err() {
        ConfigError::Syntax { line, column, .. } => assert_eq!((line, column), (1, 20)),
        other => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn a_malformed_lower_layer_is_an_error_even_when_upper_layers_override_it() {
    for broken in [Layer::Vendor, Layer::Admin] {
        let layers = Layers::new();
        let path = layers.write(broken, "name = \"broken\"\nverbose = \n");
        for upper in LAYERS.into_iter().filter(|layer| *layer > broken) {
            layers.write(upper, "name = \"fine\"\nverbose = true\n");
        }
        match layers.user().load::<Table>(NAME).unwrap_err() {
            ConfigError::Syntax { path: reported, .. } => assert_eq!(reported, path),
            other => panic!("{broken}: unexpected error {other:?}"),
        }
    }
}

#[test]
fn a_file_that_is_not_utf8_in_any_layer_names_that_file() {
    for layer in LAYERS {
        let layers = Layers::new();
        for other in LAYERS {
            layers.write(other, "name = \"n\"\n");
        }
        let path = layers.write(layer, b"name = \"n\"\n# caf\xe9\n");
        let error = layers.user().load::<Table>(NAME).unwrap_err();
        match &error {
            ConfigError::NotUtf8 {
                path: reported,
                offset,
            } => {
                assert_eq!(reported, &path, "{layer}");
                assert_eq!(*offset, 16, "{layer}");
            }
            other => panic!("{layer}: unexpected error {other:?}"),
        }
        assert!(
            error.to_string().starts_with(&path.display().to_string()),
            "{error}"
        );
    }
}

#[test]
fn a_layer_path_that_is_a_directory_is_an_error_naming_it() {
    for layer in LAYERS {
        let layers = Layers::new();
        let path = layers.file(layer);
        fs::create_dir(&path).unwrap();
        let error = layers.user().load::<Table>(NAME).unwrap_err();
        match &error {
            ConfigError::Read { path: reported, .. } => assert_eq!(reported, &path, "{layer}"),
            other => panic!("{layer}: unexpected error {other:?}"),
        }
        assert!(
            error.to_string().starts_with(&path.display().to_string()),
            "{error}"
        );
    }
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Typed {
    name: String,
    #[serde(default)]
    limits: Limits,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Limits {
    #[serde(default)]
    max_tasks: u32,
}

#[test]
fn a_bad_value_in_any_layer_blames_that_layer_and_the_key() {
    for bad_layer in LAYERS {
        for (bad, key) in [
            ("[limits]\nmax_tasks = \"many\"\n", "limits.max_tasks"),
            ("[limits]\nmax_tasks = -1\n", "limits.max_tasks"),
            ("[limits]\nmax_taks = 1\n", "limits.max_taks"),
            ("name = 42\n", "name"),
            ("limits = \"flat\"\n", "limits"),
        ] {
            let layers = Layers::new();
            // Layers above the bad one set a valid sibling key, which must
            // not take the blame.
            let sibling = if key == "name" {
                "[limits]\nmax_tasks = 5\n"
            } else {
                "name = \"upper\"\n"
            };
            for layer in LAYERS {
                if layer < bad_layer {
                    layers.write(layer, "name = \"n\"\n[limits]\nmax_tasks = 1\n");
                } else if layer > bad_layer {
                    layers.write(layer, sibling);
                }
            }
            let mut text = String::from(bad);
            if !bad.starts_with("name") {
                text.insert_str(0, "name = \"n\"\n");
            }
            let path = layers.write(bad_layer, text);
            match layers.user().load::<Typed>(NAME) {
                Err(ConfigError::Invalid {
                    path: reported,
                    key: reported_key,
                    ..
                }) => {
                    assert_eq!(reported, path, "{bad_layer} {bad:?}");
                    assert_eq!(reported_key, key, "{bad_layer} {bad:?}");
                }
                other => panic!("{bad_layer} {bad:?}: unexpected result {other:?}"),
            }
        }
    }
}

#[test]
fn a_bad_value_that_a_higher_layer_overrides_is_not_an_error() {
    let layers = Layers::new();
    layers.write(Layer::Vendor, "name = 42\n[limits]\nmax_tasks = \"many\"\n");
    layers.write(Layer::Admin, "name = \"admin\"\n");
    layers.write(Layer::User, "[limits]\nmax_tasks = 7\n");
    assert_eq!(
        layers.user().load::<Typed>(NAME).unwrap(),
        Typed {
            name: "admin".into(),
            limits: Limits { max_tasks: 7 },
        }
    );
}

#[test]
fn a_missing_key_lists_every_searched_file_even_when_none_exists() {
    let layers = Layers::new();
    match layers.user().load::<Typed>(NAME).unwrap_err() {
        ConfigError::Unset { key, searched, .. } => {
            assert_eq!(key, "name");
            assert_eq!(searched, LAYERS.map(|layer| layers.file(layer)));
        }
        other => panic!("unexpected error {other:?}"),
    }
    let error = layers.system().load::<Typed>(NAME).unwrap_err();
    match &error {
        ConfigError::Unset { searched, .. } => assert_eq!(
            searched,
            &[layers.file(Layer::Vendor), layers.file(Layer::Admin)]
        ),
        other => panic!("unexpected error {other:?}"),
    }
    let shown = error.to_string();
    for layer in [Layer::Vendor, Layer::Admin] {
        assert!(
            shown.contains(&layers.file(layer).display().to_string()),
            "{shown}"
        );
    }
    assert!(
        !shown.contains(&layers.file(Layer::User).display().to_string()),
        "{shown}"
    );
}

#[test]
fn the_user_layer_is_the_xdg_config_home_of_the_person() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let xdg = root.path().join("xdg");
    let vendor = root.path().join("vendor");
    let admin = root.path().join("admin");
    for dir in [&vendor, &admin] {
        fs::create_dir(dir).unwrap();
    }
    for config_home in [home.join(".config"), xdg.clone()] {
        fs::create_dir_all(config_home.join("atenia")).unwrap();
    }
    fs::write(vendor.join(format!("{NAME}.toml")), "from = \"vendor\"\n").unwrap();
    fs::write(
        home.join(".config/atenia").join(format!("{NAME}.toml")),
        "from = \"home\"\n",
    )
    .unwrap();
    fs::write(
        xdg.join("atenia").join(format!("{NAME}.toml")),
        "from = \"xdg\"\n",
    )
    .unwrap();

    let load = |config_home: Option<&std::path::Path>| -> Table {
        let dirs = UserDirs::from_lookup(|variable| match variable {
            "HOME" => Some(home.clone().into_os_string()),
            "XDG_CONFIG_HOME" => config_home.map(|dir| dir.as_os_str().to_owned()),
            _ => None,
        })
        .unwrap();
        let user_file = ConfigLayers::for_user(&dirs).files(NAME).unwrap()[2].clone();
        assert_eq!(user_file.layer, Layer::User);
        assert_eq!(
            user_file.path,
            dirs.config_dir().join(format!("{NAME}.toml"))
        );
        ConfigLayers::with_dirs(&vendor, &admin, Some(dirs.config_dir()))
            .load(NAME)
            .unwrap()
    };
    assert_eq!(load(Some(&xdg)), parse("from = \"xdg\"\n"));
    assert_eq!(load(None), parse("from = \"home\"\n"));
    // A relative XDG_CONFIG_HOME is invalid and ignored, not resolved against
    // the working directory.
    assert_eq!(
        load(Some(std::path::Path::new("xdg"))),
        parse("from = \"home\"\n")
    );
}
