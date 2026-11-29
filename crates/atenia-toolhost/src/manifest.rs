//! Tool manifests, the full schema (ADR-0006, "Manifests").
//!
//! A manifest is a TOML file in `/usr/share/atenia/tools/` (vendor) or
//! `/etc/atenia/tools/` (administrator, same file name replaces the vendor
//! file). Both directories are root-owned and there is no user layer in 0.1
//! (ADR-0006, "Decision for Javier", option a). capd reads the keys it needs
//! (`atenia_capd::manifest`); the toolhost validates the whole file:
//!
//! ```toml
//! schema = 1
//! id = "fs"
//! name = "Files"
//! exec = "/usr/lib/atenia/tools/atenia-tool-fs"
//! protocol = ["2026-07-28"]
//! output_integrity = "untrusted"        # default
//! output_confidentiality = "private"    # default
//!
//! [sandbox]
//! network = "none"                      # "none" | "proxy"
//! landlock_min_abi = 6                  # default 6, the floor
//! seccomp = "default"                   # the only profile in 0.1
//!
//! [[action]]
//! name = "read"
//! effect = "read_only"
//! paths = [{ pointer = "/path", access = "read" }]
//! timeout_s = 60                        # default 60
//! ```
//!
//! A manifest is **rejected as a whole** when capd's rules reject it (an
//! action without `effect`, `read_only` or `reversible` on an action with a
//! `write`, `create` or `delete` pointer, an action named twice, a pointer
//! that is not RFC 6901, a reserved tool ID), and also when any key is
//! unknown or misspelt, when `exec` is not a normalized absolute path in
//! `/usr` (the only part of the system a tool sandbox sees), when `protocol`
//! is empty, repeats a revision or names one the toolhost does not speak,
//! when `landlock_min_abi` is below 6, when `seccomp` names another profile
//! than `default`, or when a `timeout_s` is 0 or above 3600.
//!
//! The per-action `timeout_s` key is this crate's name for the "timeout per
//! call ... overridable per action in the manifest" of ADR-0006.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atenia_capd::ijson::JsonPointer;
use atenia_proto::capability::{Access, ActionName, GrantPath, ToolId};
use atenia_proto::label::{Confidentiality, Integrity};
use atenia_proto::reversibility::Effect;
use serde::Deserialize;

pub use atenia_capd::manifest::{ADMIN_TOOLS_DIR, Network, VENDOR_TOOLS_DIR};

/// The MCP revision AtenIA's own tools speak and the toolhost prefers
/// (ADR-0006).
pub const MODERN_REVISION: &str = "2026-07-28";

/// The revisions with the `initialize` handshake that the toolhost falls back
/// to (MCP `2026-07-28`, "Versioning and Compatibility": legacy versions are
/// `2025-11-25` and earlier), newest first.
pub const LEGACY_REVISIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The lowest Landlock ABI a manifest may ask for: ABI 6 brings the signal
/// and abstract-socket scoping the sandbox promises (ADR-0006, step 3).
pub const LANDLOCK_ABI_FLOOR: u8 = 6;

/// Timeout of one call when the action does not set `timeout_s`.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// The largest `timeout_s` an action may set.
pub const MAX_CALL_TIMEOUT_S: u64 = 3600;

/// One revision of MCP the toolhost speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Revision {
    /// `2026-07-28`: no handshake, the version in every request's `_meta`.
    Modern,
    /// A revision with the `initialize` handshake; the string is one of
    /// [`LEGACY_REVISIONS`].
    Legacy(&'static str),
}

impl Revision {
    /// Parses a revision string the toolhost speaks.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        if s == MODERN_REVISION {
            return Some(Self::Modern);
        }
        LEGACY_REVISIONS
            .iter()
            .find(|r| **r == s)
            .map(|r| Self::Legacy(r))
    }

    /// The revision string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Modern => MODERN_REVISION,
            Self::Legacy(s) => s,
        }
    }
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
pub struct Action {
    /// The declared effect.
    pub effect: Effect,
    /// `journal = true`.
    pub journal: bool,
    /// The paths in its arguments.
    pub paths: Vec<PathPointer>,
    /// The timeout of one call.
    pub timeout: Duration,
}

/// A validated tool manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The tool's ID.
    pub id: ToolId,
    /// The tool's name for people.
    pub name: String,
    /// The server program, an absolute path in `/usr`.
    pub exec: PathBuf,
    /// The revisions the server may speak, as listed.
    pub protocol: Vec<Revision>,
    /// Integrity label of everything the tool returns (ADR-0012).
    pub output_integrity: Integrity,
    /// Confidentiality label of everything the tool returns (ADR-0012).
    pub output_confidentiality: Confidentiality,
    /// The sandbox's network.
    pub network: Network,
    /// The lowest Landlock ABI the tool may run under.
    pub landlock_min_abi: u8,
    /// The actions by name.
    pub actions: BTreeMap<ActionName, Action>,
}

impl Manifest {
    /// Every kind of access the tool's actions name in their path pointers.
    /// A grant path is bound into the sandbox only with these accesses
    /// (ADR-0006, step 1: "a bind ... for each grant path the tool's actions
    /// can use").
    #[must_use]
    pub fn path_accesses(&self) -> Vec<Access> {
        let mut out: Vec<Access> = self
            .actions
            .values()
            .flat_map(|a| a.paths.iter().map(|p| p.access))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether the manifest lists `2026-07-28`.
    #[must_use]
    pub fn speaks_modern(&self) -> bool {
        self.protocol.contains(&Revision::Modern)
    }

    /// The legacy revisions the manifest lists, newest first.
    #[must_use]
    pub fn legacy_revisions(&self) -> Vec<&'static str> {
        LEGACY_REVISIONS
            .iter()
            .copied()
            .filter(|r| self.protocol.contains(&Revision::Legacy(r)))
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema: u32,
    id: ToolId,
    name: String,
    exec: String,
    protocol: Vec<String>,
    #[serde(default)]
    output_integrity: Integrity,
    #[serde(default)]
    output_confidentiality: Confidentiality,
    sandbox: RawSandbox,
    #[serde(default, rename = "action")]
    actions: Vec<RawAction>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSandbox {
    network: Network,
    #[serde(default = "default_abi")]
    landlock_min_abi: u8,
    #[serde(default = "default_seccomp")]
    seccomp: String,
}

const fn default_abi() -> u8 {
    LANDLOCK_ABI_FLOOR
}

fn default_seccomp() -> String {
    "default".to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAction {
    name: ActionName,
    // Required: checked by capd's parser first, which names the action.
    effect: Option<Effect>,
    #[serde(default)]
    journal: bool,
    #[serde(default)]
    paths: Vec<RawPath>,
    timeout_s: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPath {
    pointer: String,
    access: Access,
}

/// Parses and validates one manifest.
///
/// # Errors
///
/// A message naming the rule the manifest breaks. It quotes key names and
/// values from the manifest, which is root-owned configuration, never
/// person data.
#[allow(
    clippy::too_many_lines,
    reason = "one rule after the other, in the order of ADR-0006"
)]
pub fn parse(text: &str) -> Result<Manifest, String> {
    // capd's rules first, so that a manifest capd refuses is refused here
    // for the same reason (threat model C15).
    let (capd_id, capd_tool) = atenia_capd::manifest::parse_manifest(text)?;
    let raw: RawManifest = toml::from_str(text).map_err(|e| e.to_string())?;
    if raw.schema != 1 {
        return Err(format!("unknown manifest schema {}", raw.schema));
    }
    if raw.name.trim().is_empty() || raw.name.len() > 128 || raw.name.chars().any(char::is_control)
    {
        return Err("name must be 1 to 128 characters without control characters".to_owned());
    }
    let exec = GrantPath::parse(&raw.exec)
        .map_err(|e| format!("exec: {e}"))?
        .to_string();
    if !exec.starts_with("/usr/") {
        return Err(format!(
            "exec {exec} must be in /usr, the only part of the system a tool sandbox sees"
        ));
    }
    if raw.protocol.is_empty() {
        return Err("protocol must list at least one MCP revision".to_owned());
    }
    let mut protocol = Vec::new();
    for p in &raw.protocol {
        let rev = Revision::parse(p)
            .ok_or_else(|| format!("protocol {p:?} is not an MCP revision the toolhost speaks"))?;
        if protocol.contains(&rev) {
            return Err(format!("protocol {p:?} is listed twice"));
        }
        protocol.push(rev);
    }
    if raw.sandbox.landlock_min_abi < LANDLOCK_ABI_FLOOR {
        return Err(format!(
            "sandbox.landlock_min_abi {} is below the floor {LANDLOCK_ABI_FLOOR}",
            raw.sandbox.landlock_min_abi
        ));
    }
    if raw.sandbox.seccomp != "default" {
        return Err(format!(
            "sandbox.seccomp {:?} is not a profile the toolhost ships (only \"default\")",
            raw.sandbox.seccomp
        ));
    }
    let mut actions = BTreeMap::new();
    for a in raw.actions {
        let effect = a
            .effect
            .ok_or_else(|| format!("action {} has no effect", a.name))?;
        let timeout = match a.timeout_s {
            None => DEFAULT_CALL_TIMEOUT,
            Some(s) if (1..=MAX_CALL_TIMEOUT_S).contains(&s) => Duration::from_secs(s),
            Some(s) => {
                return Err(format!(
                    "action {}: timeout_s {s} is outside 1..={MAX_CALL_TIMEOUT_S}",
                    a.name
                ));
            }
        };
        let paths = a
            .paths
            .into_iter()
            .map(|p| {
                Ok(PathPointer {
                    pointer: JsonPointer::parse(&p.pointer)
                        .map_err(|e| format!("action {}: {e}", a.name))?,
                    access: p.access,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        actions.insert(
            a.name,
            Action {
                effect,
                journal: a.journal,
                paths,
                timeout,
            },
        );
    }
    // The two parsers read the same file; they must agree on what matters
    // to policy, or capd would check calls against another manifest than
    // the one the toolhost runs.
    let agrees = capd_id == raw.id
        && capd_tool.network == raw.sandbox.network
        && capd_tool.actions.len() == actions.len()
        && capd_tool.actions.iter().all(|(name, c)| {
            actions.get(name).is_some_and(|a| {
                a.effect == c.effect
                    && a.journal == c.journal
                    && a.paths.len() == c.paths.len()
                    && a.paths
                        .iter()
                        .zip(&c.paths)
                        .all(|(x, y)| x.pointer == y.pointer && x.access == y.access)
            })
        });
    if !agrees {
        return Err("internal: capd and the toolhost read this manifest differently".to_owned());
    }
    Ok(Manifest {
        id: raw.id,
        name: raw.name,
        exec: PathBuf::from(exec),
        protocol,
        output_integrity: raw.output_integrity,
        output_confidentiality: raw.output_confidentiality,
        network: raw.sandbox.network,
        landlock_min_abi: raw.sandbox.landlock_min_abi,
        actions,
    })
}

/// Why a manifest could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// No manifest declares the tool.
    #[error("no manifest for tool {0}")]
    Missing(ToolId),
    /// The file could not be read.
    #[error("{}: cannot read: {source}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not a root-owned regular file that only root can write.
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
    /// Two files declare the tool.
    #[error("tool {0} is declared by two manifests")]
    Duplicate(ToolId),
}

/// Where the toolhost looks for manifests.
#[derive(Debug, Clone)]
pub struct ManifestDirs {
    /// Directories, lowest precedence first.
    pub dirs: Vec<PathBuf>,
    /// Whether files must be root-owned and writable by root only.
    pub require_root: bool,
}

impl ManifestDirs {
    /// The installed directories, root-owned files only.
    #[must_use]
    pub fn system() -> Self {
        Self {
            dirs: vec![
                PathBuf::from(VENDOR_TOOLS_DIR),
                PathBuf::from(ADMIN_TOOLS_DIR),
            ],
            require_root: true,
        }
    }

    /// Loads the manifest of every tool in `tools`. Files of other tools are
    /// not read, so a broken manifest of an unused tool stops nothing; two
    /// files with the same `id` for a tool in `tools` are refused.
    ///
    /// # Errors
    ///
    /// The first [`LoadError`] for one of `tools`.
    pub fn load(&self, tools: &[ToolId]) -> Result<BTreeMap<ToolId, Manifest>, LoadError> {
        let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
        for dir in &self.dirs {
            let entries = match fs::read_dir(dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(LoadError::Read {
                        path: dir.clone(),
                        source,
                    });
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
        let mut found: BTreeMap<ToolId, Manifest> = BTreeMap::new();
        for path in files.into_values() {
            let text = read_trusted(&path, self.require_root)?;
            // Only manifests whose ID is one of `tools` matter; a file that
            // does not even say which tool it is cannot be one of them.
            let Some(id) = peek_id(&text) else { continue };
            if !tools.contains(&id) {
                continue;
            }
            let manifest = parse(&text).map_err(|message| LoadError::Invalid {
                path: path.clone(),
                message,
            })?;
            if found.insert(manifest.id.clone(), manifest).is_some() {
                return Err(LoadError::Duplicate(id));
            }
        }
        for t in tools {
            if !found.contains_key(t) {
                return Err(LoadError::Missing(t.clone()));
            }
        }
        Ok(found)
    }
}

fn peek_id(text: &str) -> Option<ToolId> {
    #[derive(Deserialize)]
    struct Id {
        id: ToolId,
    }
    toml::from_str::<Id>(text).ok().map(|i| i.id)
}

/// Whether a file owner `uid`, as this process sees it, is root.
///
/// The toolhost runs in the tools unit of the person's user manager, where
/// settings such as `ProtectSystem=` imply `PrivateUsers=` (ADR-0004): the
/// unit's user namespace maps only the person's own user ID, so a file that
/// root owns shows the kernel's overflow user ID, not 0 (the VM scenario
/// found this). `usr_owner` is the owner `/usr` shows; only root owns `/usr`,
/// so that ID is what root looks like here, and it is accepted unless it is
/// the process's own ID `own`, which a namespace that maps only the person
/// would make it if the person owned `/usr`. Inside such a namespace every
/// unmapped owner shows the same overflow ID, so this cannot tell root from
/// another account; capd, which runs outside any user namespace, applies
/// the exact check to the same files and does not use a manifest that fails
/// it, so taskd never forwards a call to such a tool.
fn owned_by_root(uid: u32, usr_owner: Option<u32>, own: u32) -> bool {
    uid == 0 || (usr_owner == Some(uid) && uid != own)
}

fn read_trusted(path: &Path, require_root: bool) -> Result<String, LoadError> {
    let meta = fs::symlink_metadata(path).map_err(|source| LoadError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let usr_owner = fs::metadata("/usr").map(|m| m.uid()).ok();
    let own = rustix::process::geteuid().as_raw();
    let trusted = meta.file_type().is_file()
        && owned_by_root(meta.uid(), usr_owner, own)
        && meta.mode() & 0o022 == 0;
    if require_root && !trusted {
        return Err(LoadError::NotTrusted {
            path: path.to_path_buf(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(LoadError::NotTrusted {
            path: path.to_path_buf(),
        });
    }
    fs::read_to_string(path).map_err(|source| LoadError::Read {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use atenia_proto::capability::{Access, ActionName, ToolId};
    use atenia_proto::label::{Confidentiality, Integrity};

    use super::{LoadError, ManifestDirs, Network, Revision, owned_by_root, parse};

    pub(crate) const FS: &str = r#"
schema = 1
id = "fs"
name = "Files"
exec = "/usr/lib/atenia/tools/atenia-tool-fs"
protocol = ["2026-07-28"]
output_integrity = "untrusted"
output_confidentiality = "private"

[sandbox]
network = "none"
landlock_min_abi = 6
seccomp = "default"

[[action]]
name = "read"
effect = "read_only"
paths = [{ pointer = "/path", access = "read" }]

[[action]]
name = "delete"
effect = "reversible_if_undo"
journal = true
paths = [{ pointer = "/path", access = "delete" }]
timeout_s = 5
"#;

    #[test]
    fn the_adr_example_parses_with_every_key() {
        let m = parse(FS).unwrap();
        assert_eq!(m.id, ToolId::parse("fs").unwrap());
        assert_eq!(m.network, Network::None);
        assert_eq!(m.protocol, vec![Revision::Modern]);
        assert!(m.speaks_modern() && m.legacy_revisions().is_empty());
        assert_eq!(m.output_integrity, Integrity::Untrusted);
        assert_eq!(m.output_confidentiality, Confidentiality::Private);
        assert_eq!(m.path_accesses(), vec![Access::Read, Access::Delete]);
        let delete = &m.actions[&ActionName::parse("delete").unwrap()];
        assert_eq!(delete.timeout, Duration::from_secs(5));
        let read = &m.actions[&ActionName::parse("read").unwrap()];
        assert_eq!(read.timeout, Duration::from_secs(60));
    }

    #[test]
    fn defaults_are_the_fail_closed_ones() {
        let text = FS
            .replace("output_integrity = \"untrusted\"\n", "")
            .replace("output_confidentiality = \"private\"\n", "")
            .replace("landlock_min_abi = 6\n", "")
            .replace("seccomp = \"default\"\n", "");
        let m = parse(&text).unwrap();
        assert_eq!(m.output_integrity, Integrity::Untrusted);
        assert_eq!(m.output_confidentiality, Confidentiality::Private);
        assert_eq!(m.landlock_min_abi, 6);
    }

    #[test]
    fn an_action_without_effect_rejects_the_whole_manifest() {
        let text = FS.replace("effect = \"read_only\"\n", "");
        assert!(parse(&text).unwrap_err().contains("no effect"));
    }

    #[test]
    fn a_downgraded_effect_on_a_changing_pointer_is_rejected() {
        for lie in ["read_only", "reversible"] {
            for access in ["write", "create", "delete"] {
                let text = FS
                    .replace(
                        "effect = \"reversible_if_undo\"",
                        &format!("effect = \"{lie}\""),
                    )
                    .replace("access = \"delete\"", &format!("access = \"{access}\""));
                let err = parse(&text).unwrap_err();
                assert!(
                    err.contains("write, create or delete"),
                    "{lie}/{access}: {err}"
                );
            }
        }
    }

    #[test]
    fn schema_violations_are_rejected() {
        let cases = [
            FS.replace("name = \"Files\"\n", "name = \"Files\"\nicon = \"x\"\n"),
            FS.replace("seccomp = \"default\"", "seccomp = \"default\"\nextra = 1"),
            FS.replace("timeout_s = 5", "timeout_s = 5\nreadOnlyHint = true"),
            FS.replace(
                "exec = \"/usr/lib/atenia/tools/atenia-tool-fs\"",
                "exec = \"/home/x/tool\"",
            ),
            FS.replace(
                "exec = \"/usr/lib/atenia/tools/atenia-tool-fs\"",
                "exec = \"/usr/lib/../bin/sh\"",
            ),
            FS.replace(
                "exec = \"/usr/lib/atenia/tools/atenia-tool-fs\"",
                "exec = \"tool\"",
            ),
            FS.replace("protocol = [\"2026-07-28\"]", "protocol = []"),
            FS.replace(
                "protocol = [\"2026-07-28\"]",
                "protocol = [\"2026-07-28\", \"2026-07-28\"]",
            ),
            FS.replace("protocol = [\"2026-07-28\"]", "protocol = [\"1999-01-01\"]"),
            FS.replace("landlock_min_abi = 6", "landlock_min_abi = 5"),
            FS.replace("seccomp = \"default\"", "seccomp = \"permissive\""),
            FS.replace("timeout_s = 5", "timeout_s = 0"),
            FS.replace("timeout_s = 5", "timeout_s = 3601"),
            FS.replace("network = \"none\"", "network = \"host\""),
            FS.replace("name = \"Files\"", "name = \"\""),
            FS.replace(
                "output_confidentiality = \"private\"",
                "output_confidentiality = \"secret\"",
            ),
            FS.replace("schema = 1", "schema = 2"),
            FS.replace("name = \"delete\"", "name = \"read\""),
            FS.replace("id = \"fs\"", "id = \"atenia.memory\""),
        ];
        for (i, text) in cases.iter().enumerate() {
            assert!(parse(text).is_err(), "case {i} was accepted");
        }
    }

    #[test]
    fn legacy_revisions_are_kept_in_order() {
        let text = FS.replace(
            "protocol = [\"2026-07-28\"]",
            "protocol = [\"2025-06-18\", \"2026-07-28\", \"2025-11-25\"]",
        );
        let m = parse(&text).unwrap();
        assert!(m.speaks_modern());
        assert_eq!(m.legacy_revisions(), vec!["2025-11-25", "2025-06-18"]);
    }

    #[test]
    fn root_is_uid_0_or_what_usr_shows_inside_a_user_namespace() {
        const OVERFLOW: u32 = 65534;
        const PERSON: u32 = 1000;
        // Outside a user namespace, or in one that maps root.
        assert!(owned_by_root(0, Some(0), PERSON));
        assert!(!owned_by_root(PERSON, Some(0), PERSON));
        assert!(!owned_by_root(OVERFLOW, Some(0), PERSON));
        // In a tools unit, which maps only the person: root shows as the
        // overflow ID, as /usr does; the person's own files never pass.
        assert!(owned_by_root(OVERFLOW, Some(OVERFLOW), PERSON));
        assert!(!owned_by_root(PERSON, Some(OVERFLOW), PERSON));
        assert!(!owned_by_root(1001, Some(OVERFLOW), PERSON));
        // A /usr that shows as the person's own, or cannot be read.
        assert!(!owned_by_root(PERSON, Some(PERSON), PERSON));
        assert!(!owned_by_root(OVERFLOW, None, PERSON));
    }

    #[test]
    fn loading_reads_only_the_tools_asked_for_and_refuses_what_is_missing() {
        let vendor = tempfile::tempdir().unwrap();
        let admin = tempfile::tempdir().unwrap();
        fs::write(vendor.path().join("fs.toml"), FS).unwrap();
        fs::write(
            admin.path().join("fs.toml"),
            FS.replace("network = \"none\"", "network = \"proxy\""),
        )
        .unwrap();
        fs::write(
            vendor.path().join("broken.toml"),
            "schema = 1\nid = \"web\"\n",
        )
        .unwrap();
        let dirs = ManifestDirs {
            dirs: vec![vendor.path().to_path_buf(), admin.path().to_path_buf()],
            require_root: false,
        };
        let fs_id = ToolId::parse("fs").unwrap();
        let loaded = dirs.load(std::slice::from_ref(&fs_id)).unwrap();
        assert_eq!(loaded[&fs_id].network, Network::Proxy);
        let web = ToolId::parse("web").unwrap();
        assert!(matches!(
            dirs.load(std::slice::from_ref(&web)),
            Err(LoadError::Invalid { .. })
        ));
        let other = ToolId::parse("other").unwrap();
        assert!(matches!(dirs.load(&[other]), Err(LoadError::Missing(_))));
        fs::write(vendor.path().join("fs2.toml"), FS).unwrap();
        assert!(matches!(
            dirs.load(std::slice::from_ref(&fs_id)),
            Err(LoadError::Duplicate(_))
        ));
        if !rustix::process::geteuid().is_root() {
            let strict = ManifestDirs {
                require_root: true,
                ..dirs
            };
            assert!(matches!(
                strict.load(&[fs_id]),
                Err(LoadError::NotTrusted { .. })
            ));
        }
    }
}
