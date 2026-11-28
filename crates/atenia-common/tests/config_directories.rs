//! Directory layers of `atenia_common::config` (follow-up #12): a set of
//! files per layer, where a higher layer's file replaces the lower layers'
//! file of the same name whole and an empty file or a link to `/dev/null`
//! masks the name, as systemd does for drop-in directories.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers report failure by panicking"
)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use atenia_common::config::{ConfigError, ConfigLayers, Layer};
use serde::Deserialize;
use tempfile::TempDir;

const SUBDIR: &str = "providers";
const NONE: Vec<(String, Layer)> = Vec::new();

struct Layers {
    _root: TempDir,
    vendor: PathBuf,
    admin: PathBuf,
    user: PathBuf,
}

impl Layers {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let make = |name: &str| {
            let dir = root.path().join(name);
            fs::create_dir_all(dir.join(SUBDIR)).unwrap();
            dir
        };
        let vendor = make("vendor");
        let admin = make("admin");
        let user = make("user");
        Self {
            _root: root,
            vendor,
            admin,
            user,
        }
    }

    fn dir(&self, layer: Layer) -> PathBuf {
        match layer {
            Layer::Vendor => &self.vendor,
            Layer::Admin => &self.admin,
            Layer::User => &self.user,
        }
        .join(SUBDIR)
    }

    fn write(&self, layer: Layer, file: &str, contents: &str) -> PathBuf {
        let path = self.dir(layer).join(file);
        fs::write(&path, contents).unwrap();
        path
    }

    fn layers(&self) -> ConfigLayers {
        ConfigLayers::with_dirs(&self.vendor, &self.admin, Some(self.user.clone()))
    }
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    from: String,
}

fn names(layers: &ConfigLayers) -> Vec<(String, Layer)> {
    layers
        .directory(SUBDIR)
        .unwrap()
        .into_iter()
        .map(|(name, file)| (name, file.layer))
        .collect()
}

#[test]
fn the_highest_layer_with_a_file_of_that_name_wins_whole() {
    let l = Layers::new();
    l.write(Layer::Vendor, "a.toml", "from = \"vendor\"\n");
    l.write(Layer::Vendor, "b.toml", "from = \"vendor\"\n");
    l.write(Layer::Admin, "b.toml", "from = \"admin\"\n");
    l.write(Layer::User, "c.toml", "from = \"user\"\n");
    let layers = l.layers();
    assert_eq!(
        names(&layers),
        [
            ("a".to_owned(), Layer::Vendor),
            ("b".to_owned(), Layer::Admin),
            ("c".to_owned(), Layer::User),
        ]
    );
    let files = layers.directory(SUBDIR).unwrap();
    let b: Entry = ConfigLayers::load_file(&files["b"]).unwrap();
    assert_eq!(b.from, "admin");
}

#[test]
fn files_of_a_directory_are_not_merged_with_lower_layers() {
    let l = Layers::new();
    l.write(Layer::Vendor, "a.toml", "from = \"vendor\"\nextra = 1\n");
    l.write(Layer::User, "a.toml", "from = \"user\"\n");
    let files = l.layers().directory(SUBDIR).unwrap();
    // `extra` is only in the vendor file; had it been merged, deny_unknown_fields
    // would refuse it.
    let a: Entry = ConfigLayers::load_file(&files["a"]).unwrap();
    assert_eq!(a.from, "user");
}

#[test]
fn an_empty_file_or_a_link_to_dev_null_masks_every_lower_layer() {
    let l = Layers::new();
    l.write(Layer::Vendor, "a.toml", "from = \"vendor\"\n");
    l.write(Layer::Vendor, "b.toml", "from = \"vendor\"\n");
    l.write(Layer::User, "a.toml", "");
    symlink("/dev/null", l.dir(Layer::Admin).join("b.toml")).unwrap();
    assert_eq!(names(&l.layers()), NONE);

    // A mask in a lower layer does not hide a higher layer's file.
    let l = Layers::new();
    l.write(Layer::Vendor, "a.toml", "");
    l.write(Layer::User, "a.toml", "from = \"user\"\n");
    assert_eq!(names(&l.layers()), [("a".to_owned(), Layer::User)]);
}

#[test]
fn other_symbolic_links_are_followed() {
    let l = Layers::new();
    let target = l.write(Layer::Vendor, "real.toml", "from = \"vendor\"\n");
    symlink(&target, l.dir(Layer::User).join("alias.toml")).unwrap();
    let files = l.layers().directory(SUBDIR).unwrap();
    let alias: Entry = ConfigLayers::load_file(&files["alias"]).unwrap();
    assert_eq!(alias.from, "vendor");
}

#[test]
fn dot_files_and_other_extensions_are_ignored_and_bad_names_are_errors() {
    let l = Layers::new();
    l.write(Layer::User, ".a.toml", "from = \"x\"\n");
    l.write(Layer::User, "a.toml~", "from = \"x\"\n");
    l.write(Layer::User, "a.conf", "from = \"x\"\n");
    assert_eq!(names(&l.layers()), NONE);

    l.write(Layer::User, "bad name.toml", "from = \"x\"\n");
    assert!(matches!(
        l.layers().directory(SUBDIR),
        Err(ConfigError::InvalidName { name }) if name == "bad name"
    ));

    for subdir in ["", "../etc", "a/b", ".hidden"] {
        assert!(matches!(
            l.layers().directory(subdir),
            Err(ConfigError::InvalidName { .. })
        ));
    }
}

#[test]
fn missing_directories_are_empty_and_a_directory_entry_is_an_error() {
    let root = tempfile::tempdir().unwrap();
    let none = ConfigLayers::with_dirs(root.path().join("x"), root.path().join("y"), None);
    assert_eq!(none.directory(SUBDIR).unwrap().len(), 0);

    let l = Layers::new();
    fs::create_dir(l.dir(Layer::User).join("d.toml")).unwrap();
    assert!(matches!(
        l.layers().directory(SUBDIR),
        Err(ConfigError::Read { path, .. }) if path.ends_with(Path::new("d.toml"))
    ));
}

#[test]
fn load_file_names_the_file_and_the_key() {
    let l = Layers::new();
    let path = l.write(Layer::User, "a.toml", "from = 3\n");
    let files = l.layers().directory(SUBDIR).unwrap();
    match ConfigLayers::load_file::<Entry>(&files["a"]).unwrap_err() {
        ConfigError::Invalid { path: p, key, .. } => {
            assert_eq!(p, path);
            assert_eq!(key, "from");
        }
        other => panic!("unexpected {other:?}"),
    }
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        ConfigLayers::load_file::<Entry>(&files["a"]),
        Err(ConfigError::Read { .. })
    ));
}
