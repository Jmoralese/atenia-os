//! The trusted tool manifests (ADR-0006), as far as capd reads them.
//!
//! capd takes what an action does from root-owned manifests only, never from
//! a request or a tool server (ADR-0005, "Reversibility is not taken from the
//! request"; threat model C15). It reads `/usr/share/atenia/tools/*.toml` and
//! `/etc/atenia/tools/*.toml`; a file in `/etc` replaces the vendor file with
//! the same name.
//!
//! Of each manifest capd uses the tool `id`, `sandbox.network`, and for each
//! `[[action]]` its `name`, `effect`, `journal` and `paths` (JSON pointers
//! into the arguments with their access). Other keys (`exec`, `protocol`,
//! output labels, ...) belong to the toolhost and are not interpreted here;
//! the full schema is validated by the toolhost (T020).
//!
//! A manifest is **rejected as a whole** (ADR-0006) when an action has no
//! `effect`, when an action declares `read_only` or `reversible` and has a
//! `write`, `create` or `delete` pointer, when an action is named twice, or
//! when a pointer is not an RFC 6901 pointer. Two manifests with the same
//! `id` are both rejected, since capd cannot tell which one is meant. A
//! rejected manifest is logged and its tool is unknown, so every `Check` for
//! it is `InvalidArgument`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use atenia_proto::capability::{Access, ActionName, ToolId};
use atenia_proto::reversibility::Effect;
use serde::Deserialize;

use crate::ijson::{JsonPointer, PointerError};

/// The vendor manifest directory.
pub const VENDOR_TOOLS_DIR: &str = "/usr/share/atenia/tools";
/// The administrator manifest directory.
pub const ADMIN_TOOLS_DIR: &str = "/etc/atenia/tools";

/// The network a tool's sandbox has (ADR-0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    /// No network at all.
    None,
    /// Only the egress proxy, to the grant's hosts.
    Proxy,
}

/// One path an action's arguments name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPointer {
    /// Where the path is in the arguments.
    pub pointer: JsonPointer,
    /// What the action does to it.
    pub access: Access,
}

/// One action of a tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionManifest {
    /// The declared effect.
    pub effect: Effect,
    /// `journal = true`: the action changes only the paths its pointers name.
    pub journal: bool,
    /// The paths in its arguments.
    pub paths: Vec<PathPointer>,
}

impl ActionManifest {
    /// Whether some pointer writes, creates or deletes.
    #[must_use]
    pub fn changes_files(&self) -> bool {
        self.paths.iter().any(|p| p.access.changes_files())
    }
}

/// One tool, as capd sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolManifest {
    /// Its network.
    pub network: Network,
    /// Its actions by name.
    pub actions: BTreeMap<ActionName, ActionManifest>,
}

impl ToolManifest {
    /// Whether any action names a path, so that grant paths are bound into
    /// the tool's sandbox (ADR-0006, step 1).
    #[must_use]
    pub fn uses_paths(&self) -> bool {
        self.actions.values().any(|a| !a.paths.is_empty())
    }
}

/// Every trusted tool, by ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifests {
    tools: BTreeMap<ToolId, ToolManifest>,
}

impl Manifests {
    /// The tool `id`, if a valid manifest declares it.
    #[must_use]
    pub fn tool(&self, id: &ToolId) -> Option<&ToolManifest> {
        self.tools.get(id)
    }

    /// The number of tools.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Whether no tool is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Builds the set from parsed manifests, refusing duplicate IDs.
    #[must_use]
    pub fn from_tools(list: Vec<(ToolId, ToolManifest)>) -> (Self, Vec<ManifestError>) {
        let mut tools = BTreeMap::new();
        let mut duplicates = Vec::new();
        let mut errors = Vec::new();
        for (id, tool) in list {
            if tools.insert(id.clone(), tool).is_some() {
                duplicates.push(id);
            }
        }
        for id in duplicates {
            if tools.remove(&id).is_some() {
                errors.push(ManifestError::DuplicateId(id));
            }
        }
        (Self { tools }, errors)
    }
}

/// Why a manifest was rejected.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// The file could not be read.
    #[error("{}: cannot read: {source}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not owned by root, or others can write it.
    #[error("{}: not a root-owned file that only root can write", .path.display())]
    NotTrusted {
        /// The file.
        path: PathBuf,
    },
    /// The file is not a valid manifest.
    #[error("{}: {message}", .path.display())]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// Two files declare the same tool.
    #[error("tool {0} is declared by two manifests; both are ignored")]
    DuplicateId(ToolId),
}

#[derive(Deserialize)]
struct RawManifest {
    schema: u32,
    id: ToolId,
    sandbox: RawSandbox,
    #[serde(default, rename = "action")]
    actions: Vec<RawAction>,
}

#[derive(Deserialize)]
struct RawSandbox {
    network: Network,
}

#[derive(Deserialize)]
struct RawAction {
    name: ActionName,
    effect: Option<Effect>,
    #[serde(default)]
    journal: bool,
    #[serde(default)]
    paths: Vec<RawPath>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPath {
    pointer: String,
    access: Access,
}

/// Parses one manifest.
///
/// # Errors
///
/// A message naming the rule the manifest breaks.
pub fn parse_manifest(text: &str) -> Result<(ToolId, ToolManifest), String> {
    let raw: RawManifest = toml::from_str(text).map_err(|e| e.to_string())?;
    if raw.schema != 1 {
        return Err(format!("unknown manifest schema {}", raw.schema));
    }
    if raw.id.is_reserved() {
        return Err(format!("tool ID {} is reserved for AtenIA", raw.id));
    }
    let mut actions = BTreeMap::new();
    for a in raw.actions {
        let effect = a
            .effect
            .ok_or_else(|| format!("action {} has no effect", a.name))?;
        let paths = a
            .paths
            .into_iter()
            .map(|p| {
                Ok(PathPointer {
                    pointer: JsonPointer::parse(&p.pointer)?,
                    access: p.access,
                })
            })
            .collect::<Result<Vec<_>, PointerError>>()
            .map_err(|e| format!("action {}: {e}", a.name))?;
        let action = ActionManifest {
            effect,
            journal: a.journal,
            paths,
        };
        if matches!(effect, Effect::ReadOnly | Effect::Reversible) && action.changes_files() {
            return Err(format!(
                "action {} declares {effect} but has a write, create or delete pointer",
                a.name
            ));
        }
        if actions.insert(a.name.clone(), action).is_some() {
            return Err(format!("action {} is declared twice", a.name));
        }
    }
    Ok((
        raw.id,
        ToolManifest {
            network: raw.sandbox.network,
            actions,
        },
    ))
}

/// Loads the manifests of `dirs`, lowest precedence first; a file in a later
/// directory replaces the file with the same name in an earlier one. With
/// `require_root` only root-owned files that neither group nor others can
/// write are read.
#[must_use]
pub fn load(dirs: &[&Path], require_root: bool) -> (Manifests, Vec<ManifestError>) {
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut errors = Vec::new();
    for dir in dirs {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                errors.push(ManifestError::Read {
                    path: dir.to_path_buf(),
                    source,
                });
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if path.extension().is_some_and(|e| e == "toml") {
                files.insert(name.to_owned(), path);
            }
        }
    }
    let mut list = Vec::new();
    for path in files.into_values() {
        match read_one(&path, require_root) {
            Ok(tool) => list.push(tool),
            Err(e) => errors.push(e),
        }
    }
    let (manifests, more) = Manifests::from_tools(list);
    errors.extend(more);
    (manifests, errors)
}

fn read_one(path: &Path, require_root: bool) -> Result<(ToolId, ToolManifest), ManifestError> {
    let meta = fs::symlink_metadata(path).map_err(|source| ManifestError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let trusted = meta.file_type().is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0;
    if require_root && !trusted {
        return Err(ManifestError::NotTrusted {
            path: path.to_path_buf(),
        });
    }
    let text = fs::read_to_string(path).map_err(|source| ManifestError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse_manifest(&text).map_err(|message| ManifestError::Invalid {
        path: path.to_path_buf(),
        message,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use atenia_proto::capability::{Access, ActionName, ToolId};
    use atenia_proto::reversibility::Effect;

    use super::{ManifestError, Network, load, parse_manifest};

    const FS: &str = r#"
schema = 1
id = "fs"
name = "Files"
exec = "/usr/lib/atenia/tools/atenia-tool-fs"
protocol = ["2026-07-28"]

[sandbox]
network = "none"
landlock_min_abi = 6

[[action]]
name = "read"
effect = "read_only"
paths = [{ pointer = "/path", access = "read" }]

[[action]]
name = "delete"
effect = "reversible_if_undo"
journal = true
paths = [{ pointer = "/path", access = "delete" }]
"#;

    #[test]
    fn the_adr_example_parses() {
        let (id, tool) = parse_manifest(FS).unwrap();
        assert_eq!(id, ToolId::parse("fs").unwrap());
        assert_eq!(tool.network, Network::None);
        let delete = &tool.actions[&ActionName::parse("delete").unwrap()];
        assert_eq!(delete.effect, Effect::ReversibleIfUndo);
        assert!(delete.journal && delete.changes_files());
        assert_eq!(delete.paths[0].access, Access::Delete);
        assert!(tool.uses_paths());
        let read = &tool.actions[&ActionName::parse("read").unwrap()];
        assert!(!read.journal && !read.changes_files());
    }

    #[test]
    fn manifests_that_break_the_rules_are_rejected_whole() {
        let no_effect = FS.replace("effect = \"read_only\"\n", "");
        assert!(
            parse_manifest(&no_effect)
                .unwrap_err()
                .contains("no effect")
        );
        for lie in ["read_only", "reversible"] {
            let text = FS.replace(
                "effect = \"reversible_if_undo\"",
                &format!("effect = \"{lie}\""),
            );
            assert!(
                parse_manifest(&text)
                    .unwrap_err()
                    .contains("write, create or delete"),
                "{lie}"
            );
        }
        let twice = FS.replace("name = \"delete\"", "name = \"read\"");
        assert!(parse_manifest(&twice).unwrap_err().contains("twice"));
        let bad_pointer = FS.replace(
            "pointer = \"/path\", access = \"read\"",
            "pointer = \"path\", access = \"read\"",
        );
        assert!(parse_manifest(&bad_pointer).is_err());
        let reserved = FS.replace("id = \"fs\"", "id = \"atenia.model\"");
        assert!(parse_manifest(&reserved).unwrap_err().contains("reserved"));
        assert!(parse_manifest(&FS.replace("schema = 1", "schema = 2")).is_err());
        assert!(parse_manifest(&FS.replace("network = \"none\"", "network = \"host\"")).is_err());
        assert!(parse_manifest(&FS.replace("access = \"delete\"", "access = \"remove\"")).is_err());
    }

    #[test]
    fn admin_files_replace_vendor_files_and_duplicate_ids_are_dropped() {
        let vendor = tempfile::tempdir().unwrap();
        let admin = tempfile::tempdir().unwrap();
        fs::write(vendor.path().join("fs.toml"), FS).unwrap();
        fs::write(
            admin.path().join("fs.toml"),
            FS.replace("network = \"none\"", "network = \"proxy\""),
        )
        .unwrap();
        fs::write(
            vendor.path().join("web.toml"),
            FS.replace("id = \"fs\"", "id = \"web\""),
        )
        .unwrap();
        fs::write(
            vendor.path().join("web2.toml"),
            FS.replace("id = \"fs\"", "id = \"web\""),
        )
        .unwrap();
        fs::write(vendor.path().join("broken.toml"), "schema = 1\n").unwrap();
        fs::write(vendor.path().join("notes.txt"), "ignored").unwrap();
        let (m, errors) = load(&[vendor.path(), admin.path()], false);
        assert_eq!(m.len(), 1);
        assert_eq!(
            m.tool(&ToolId::parse("fs").unwrap()).unwrap().network,
            Network::Proxy
        );
        assert!(m.tool(&ToolId::parse("web").unwrap()).is_none());
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors
                .iter()
                .any(|e| matches!(e, ManifestError::DuplicateId(_)))
        );
        // Files the test user owns are not trusted when root ownership is required.
        let (m, errors) = load(&[vendor.path()], true);
        if rustix_is_root() {
            assert!(!m.is_empty());
        } else {
            assert!(m.is_empty());
            assert!(
                errors
                    .iter()
                    .any(|e| matches!(e, ManifestError::NotTrusted { .. }))
            );
        }
    }

    fn rustix_is_root() -> bool {
        rustix::process::geteuid().is_root()
    }
}
