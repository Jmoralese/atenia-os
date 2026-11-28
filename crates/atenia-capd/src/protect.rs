//! Protected paths (ADR-0005, "Protected paths") and repository execution
//! points (tier 3).
//!
//! * **Tier 1, never grantable**: `$XDG_CONFIG_HOME/atenia`,
//!   `$XDG_DATA_HOME/atenia`, `$XDG_STATE_HOME/atenia` and `~/.snapshots`.
//! * **Tier 2, protected by default and grantable only by name** with polkit:
//!   every hidden entry directly in the home, the four XDG base directories
//!   and `~/.local`, and the entries of the vendor and administrator lists.
//! * **Tier 3**: `.git` entries and what lies below them that git runs,
//!   reads as configuration or follows to its configuration (`commondir`),
//!   `.envrc` and `.direnv`, at any depth.
//!
//! capd computes the tier-1 and tier-2 lists of a grant once, at `Issue`,
//! from the owner's home directory in the user database, the defaults of
//! the XDG Base Directory Specification, the directories taskd adds
//! ([`ProtectedAdditions`]) and capd's configuration, and stores them with
//! the grant, so every `Check` of the grant sees the same lists.

use atenia_proto::capability::{GrantPath, ProtectedAdditions};
use serde::{Deserialize, Serialize};

/// The protected paths of one grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protected {
    /// The owner's home directory.
    pub home: GrantPath,
    /// Tier 1.
    pub never: Vec<GrantPath>,
    /// Tier 2, besides the hidden entries of the home, which
    /// [`Protected::tier2_root`] matches by rule.
    pub by_name: Vec<GrantPath>,
}

/// An entry of the vendor or administrator list that is not a path below
/// the home or an XDG base directory.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("protected entry {0:?}: {1}")]
pub struct EntryError(pub String, pub &'static str);

/// The XDG base directories one entry of the list may start from.
const BASES: &[&str] = &[
    "$XDG_CONFIG_HOME",
    "$XDG_DATA_HOME",
    "$XDG_STATE_HOME",
    "$XDG_CACHE_HOME",
];

/// Checks one entry of the protected list: `~/<path>` or
/// `$XDG_<NAME>_HOME/<path>`, with a relative path of normal components.
///
/// # Errors
///
/// [`EntryError`] naming the rule the entry breaks.
pub fn check_entry(entry: &str) -> Result<(), EntryError> {
    let rest = entry
        .strip_prefix("~/")
        .or_else(|| {
            BASES
                .iter()
                .find_map(|b| entry.strip_prefix(b).and_then(|r| r.strip_prefix('/')))
        })
        .ok_or_else(|| {
            EntryError(
                entry.to_owned(),
                "must start with ~/ or an XDG base directory such as $XDG_CONFIG_HOME/",
            )
        })?;
    if rest.is_empty() {
        return Err(EntryError(
            entry.to_owned(),
            "must name a path below the base, not the base itself",
        ));
    }
    GrantPath::parse(&format!("/{rest}"))
        .map(|_| ())
        .map_err(|_| {
            EntryError(
                entry.to_owned(),
                "must be a relative path without '.' or '..'",
            )
        })
}

fn join(base: &GrantPath, rest: &str) -> Option<GrantPath> {
    let joined = if base.as_str() == "/" {
        format!("/{rest}")
    } else {
        format!("{base}/{rest}")
    };
    GrantPath::parse(&joined).ok()
}

/// The XDG base directories of a person.
#[derive(Debug, Clone)]
struct Bases {
    config: Vec<GrantPath>,
    data: Vec<GrantPath>,
    state: Vec<GrantPath>,
    cache: Vec<GrantPath>,
}

impl Protected {
    /// The protected paths of a grant for a person whose home is `home`,
    /// with what taskd adds and the entries of capd's list (already checked
    /// with [`check_entry`]; any other entry is ignored).
    #[must_use]
    pub fn compute(home: &GrantPath, additions: &ProtectedAdditions, list: &[String]) -> Self {
        let default = |rest: &str| join(home, rest);
        let both = |d: Option<GrantPath>, extra: &Option<GrantPath>| -> Vec<GrantPath> {
            let mut v: Vec<GrantPath> = d.into_iter().collect();
            v.extend(extra.iter().cloned());
            v
        };
        let bases = Bases {
            config: both(default(".config"), &additions.xdg_config_home),
            data: both(default(".local/share"), &additions.xdg_data_home),
            state: both(default(".local/state"), &additions.xdg_state_home),
            cache: both(default(".cache"), &additions.xdg_cache_home),
        };
        let mut never = Vec::new();
        for base in bases.config.iter().chain(&bases.data).chain(&bases.state) {
            never.extend(join(base, "atenia"));
        }
        never.extend(default(".snapshots"));

        let mut by_name: Vec<GrantPath> = Vec::new();
        by_name.extend(
            bases
                .config
                .iter()
                .chain(&bases.data)
                .chain(&bases.state)
                .chain(&bases.cache)
                .cloned(),
        );
        by_name.extend(default(".local"));
        by_name.extend(additions.paths.iter().cloned());
        for entry in list {
            if check_entry(entry).is_err() {
                continue;
            }
            if let Some(rest) = entry.strip_prefix("~/") {
                by_name.extend(default(rest));
                continue;
            }
            for (name, dirs) in [
                ("$XDG_CONFIG_HOME/", &bases.config),
                ("$XDG_DATA_HOME/", &bases.data),
                ("$XDG_STATE_HOME/", &bases.state),
                ("$XDG_CACHE_HOME/", &bases.cache),
            ] {
                if let Some(rest) = entry.strip_prefix(name) {
                    by_name.extend(dirs.iter().filter_map(|d| join(d, rest)));
                }
            }
        }
        never.sort();
        never.dedup();
        by_name.sort();
        by_name.dedup();
        Self {
            home: home.clone(),
            never,
            by_name,
        }
    }

    /// Whether `path` is equal to or below a tier-1 path.
    #[must_use]
    pub fn is_never_grantable(&self, path: &GrantPath) -> bool {
        self.never.iter().any(|p| p.is_prefix_of(path))
    }

    /// The tier-2 entries `path` is equal to or below: the hidden entry of
    /// the home it lies in, if any, and every listed entry above it.
    #[must_use]
    pub fn tier2_roots(&self, path: &GrantPath) -> Vec<GrantPath> {
        let mut roots: Vec<GrantPath> = self
            .by_name
            .iter()
            .filter(|p| p.is_prefix_of(path))
            .cloned()
            .collect();
        if self.home.is_prefix_of(path) {
            let depth = self.home.components().count();
            if let Some(first) = path.components().nth(depth)
                && first.starts_with('.')
            {
                roots.extend(join(&self.home, first));
            }
        }
        roots
    }

    /// Whether `path` is equal to or below a tier-1 or tier-2 path.
    #[must_use]
    pub fn is_protected(&self, path: &GrantPath) -> bool {
        self.is_never_grantable(path) || !self.tier2_roots(path).is_empty()
    }

    /// Whether a scope entry on `entry` may cover `path`: when `path` is
    /// protected, only an entry that is itself equal to or below every
    /// protected path above `path` (ADR-0005 rule 3). Nothing covers a
    /// tier-1 path.
    #[must_use]
    pub fn entry_may_cover(&self, entry: &GrantPath, path: &GrantPath) -> bool {
        if self.is_never_grantable(path) {
            return false;
        }
        self.tier2_roots(path)
            .iter()
            .all(|root| root.is_prefix_of(entry))
    }
}

/// Whether a write, create or delete of `path` touches a repository
/// execution point (ADR-0005 tier 3), compared lexically, component by
/// component: an entry named `.git`, `.envrc` or `.direnv`, anything below
/// `.direnv`, and below a `.git` component `config`, `config.worktree`,
/// `commondir`, `hooks/`, `info/attributes`, `modules/` and `worktrees/`.
///
/// `commondir` is not in ADR-0005's list but follows its rule: git reads it
/// in every repository and takes `config` and `hooks/` from the directory
/// it names (gitrepository-layout(5)), so a write to it can point git at a
/// project directory holding a `config` with `core.fsmonitor`.
#[must_use]
pub fn is_execution_point(path: &GrantPath) -> bool {
    let parts: Vec<&str> = path.components().collect();
    for (i, part) in parts.iter().enumerate() {
        match *part {
            ".envrc" | ".direnv" => return true,
            ".git" => {
                let rest = &parts[i + 1..];
                if matches!(
                    rest,
                    [] | ["config" | "config.worktree" | "commondir"]
                        | ["hooks" | "modules" | "worktrees", ..]
                        | ["info", "attributes", ..]
                ) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use atenia_proto::capability::{GrantPath, ProtectedAdditions};

    use super::{Protected, check_entry, is_execution_point};

    fn p(s: &str) -> GrantPath {
        GrantPath::parse(s).unwrap()
    }

    fn vendor_list() -> Vec<String> {
        ["~/bin", "$XDG_CONFIG_HOME/systemd", "$XDG_DATA_HOME/dbus-1"]
            .map(String::from)
            .to_vec()
    }

    #[test]
    fn tiers_follow_the_home_and_the_xdg_directories() {
        let home = p("/home/ana");
        let prot = Protected::compute(&home, &ProtectedAdditions::default(), &vendor_list());
        for never in [
            "/home/ana/.config/atenia",
            "/home/ana/.local/share/atenia/memory.sqlite",
            "/home/ana/.local/state/atenia",
            "/home/ana/.snapshots/1/snapshot",
        ] {
            assert!(prot.is_never_grantable(&p(never)), "{never}");
        }
        assert!(!prot.is_never_grantable(&p("/home/ana/.cache/atenia")));
        for protected in [
            "/home/ana/.bashrc",
            "/home/ana/.unknownrc",
            "/home/ana/.config/systemd/user/x.service",
            "/home/ana/.local/lib/python3.13/site-packages/x.pth",
            "/home/ana/bin/ls",
        ] {
            assert!(prot.is_protected(&p(protected)), "{protected}");
        }
        for open in [
            "/home/ana",
            "/home/ana/Documents/.hidden",
            "/home/ana/binaries",
            "/home/anab/.bashrc",
            "/etc/passwd",
        ] {
            assert!(!prot.is_protected(&p(open)), "{open}");
        }
        // Under a grant on ~ the entry never covers protected paths; an entry
        // naming the protected path does.
        let user_units = p("/home/ana/.config/systemd/user/x.service");
        assert!(!prot.entry_may_cover(&home, &user_units));
        assert!(!prot.entry_may_cover(&p("/home/ana/.config"), &p("/home/ana/bin/x")));
        assert!(prot.entry_may_cover(&p("/home/ana/.config/systemd/user"), &user_units));
        assert!(prot.entry_may_cover(&p("/home/ana/.config/systemd"), &user_units));
        assert!(
            !prot.entry_may_cover(&p("/home/ana/.config"), &user_units),
            "~/.config is above the listed ~/.config/systemd"
        );
        assert!(!prot.entry_may_cover(&p("/home/ana/.config"), &p("/home/ana/.config/atenia/x")));
        assert!(prot.entry_may_cover(&home, &p("/home/ana/Documents/a")));
    }

    #[test]
    fn taskd_can_add_directories_and_never_remove_one() {
        let home = p("/home/ana");
        let adds = ProtectedAdditions {
            xdg_config_home: Some(p("/home/ana/conf")),
            xdg_state_home: Some(p("/home/ana/state")),
            paths: vec![p("/home/ana/dotfiles")],
            ..ProtectedAdditions::default()
        };
        let prot = Protected::compute(&home, &adds, &vendor_list());
        assert!(prot.is_protected(&p("/home/ana/conf/x")));
        assert!(prot.is_protected(&p("/home/ana/conf/systemd/user/x.service")));
        assert!(prot.is_never_grantable(&p("/home/ana/conf/atenia/providers")));
        assert!(prot.is_never_grantable(&p("/home/ana/state/atenia/taskd.sqlite")));
        assert!(prot.is_protected(&p("/home/ana/dotfiles/bashrc")));
        // The defaults stay protected.
        assert!(prot.is_never_grantable(&p("/home/ana/.config/atenia")));
        assert!(prot.is_protected(&p("/home/ana/.config/x")));
    }

    #[test]
    fn list_entries_are_relative_to_the_home_or_an_xdg_directory() {
        for ok in [
            "~/bin",
            "$XDG_CONFIG_HOME/systemd",
            "$XDG_CACHE_HOME/a/b",
            "~/.profile",
        ] {
            assert!(check_entry(ok).is_ok(), "{ok}");
        }
        for bad in [
            "/etc/x",
            "~",
            "~/",
            "bin",
            "~/../etc",
            "$XDG_RUNTIME_DIR/x",
            "$XDG_CONFIG_HOMEx/y",
            "~/a//b",
        ] {
            assert!(check_entry(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn repository_execution_points_match_at_any_depth() {
        for hit in [
            "/home/ana/src/app/.git",
            "/home/ana/src/app/.git/config",
            "/home/ana/src/app/.git/config.worktree",
            "/home/ana/src/app/.git/commondir",
            "/home/ana/src/app/.git/hooks/pre-commit",
            "/home/ana/src/app/.git/hooks",
            "/home/ana/src/app/.git/info/attributes",
            "/home/ana/src/app/.git/modules/lib/config",
            "/home/ana/src/app/.git/worktrees/w/config",
            "/home/ana/src/app/sub/.git",
            "/home/ana/src/app/.envrc",
            "/home/ana/src/app/.direnv/python-3.13/bin/activate",
        ] {
            assert!(is_execution_point(&p(hit)), "{hit}");
        }
        for miss in [
            "/home/ana/src/app/src/main.rs",
            "/home/ana/src/app/.git/objects/ab/cdef",
            "/home/ana/src/app/.git/HEAD",
            "/home/ana/src/app/.git/info/exclude",
            "/home/ana/src/app/.gitignore",
            "/home/ana/src/app/git/config",
            "/home/ana/src/app/.envrc.bak",
        ] {
            assert!(!is_execution_point(&p(miss)), "{miss}");
        }
    }
}
