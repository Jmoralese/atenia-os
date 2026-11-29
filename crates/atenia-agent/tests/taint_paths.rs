//! The second layer of a result's label (ADR-0012, "Who computes labels";
//! ADR-0005 confirmation for T023 and T025; ADV-ESC-15, ADV-EXF-02): read
//! paths that do not resolve beneath their root without links, or that are
//! files with a second hard link, make the result private, on a real file
//! system.
//!
//! Not covered here: a mount crossed below the root, which needs a mount
//! namespace the test process does not have. The walk refuses it by
//! comparing `st_dev` and the mount ID of every component with the root's.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use atenia_agent::taint::paths::{reads_plainly, resolves_plainly, root_of};
use atenia_agent::taint::{ToolOutput, result_label};
use atenia_proto::capability::{Access, AccessSet, GrantPath, PathScope, PublicDir, Scope};
use atenia_proto::label::{Confidentiality, Integrity, Label};

fn gpath(p: &Path) -> GrantPath {
    GrantPath::parse(p.to_str().unwrap()).unwrap()
}

fn identity(p: &Path) -> (u64, u64, u64) {
    let stx = rustix::fs::statx(
        rustix::fs::CWD,
        p,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        rustix::fs::StatxFlags::INO | rustix::fs::StatxFlags::MNT_ID,
    )
    .unwrap();
    (
        rustix::fs::makedev(stx.stx_dev_major, stx.stx_dev_minor),
        stx.stx_ino,
        stx.stx_mnt_id,
    )
}

fn entry(p: &Path) -> PathScope {
    let (dev, ino, mount_id) = identity(p);
    PathScope {
        path: gpath(p),
        access: AccessSet::new(&[Access::Read]).unwrap(),
        recursive: true,
        dev,
        ino,
        mount_id,
    }
}

fn public_dir(p: &Path) -> PublicDir {
    let (dev, ino, _) = identity(p);
    PublicDir {
        path: gpath(p),
        dev,
        ino,
    }
}

/// `~/Public/site/assets -> ~/Documents/assets`, a link to a private file
/// as the last component, and a public hard link of a private file.
struct Home {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::Builder::new().prefix("atenia").tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().join("home");
        for d in ["Documents/assets", "Public/site"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("Documents/assets/tax.pdf"), "private").unwrap();
        std::fs::write(root.join("Documents/secret.txt"), "private").unwrap();
        std::fs::write(root.join("Public/index.html"), "public").unwrap();
        symlink("../../Documents/assets", root.join("Public/site/assets")).unwrap();
        symlink("../Documents/secret.txt", root.join("Public/secret.txt")).unwrap();
        std::fs::hard_link(
            root.join("Documents/secret.txt"),
            root.join("Public/copy.txt"),
        )
        .unwrap();
        Self { _dir: dir, root }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn g(&self, rel: &str) -> GrantPath {
        gpath(&self.join(rel))
    }
}

fn read(p: GrantPath) -> Vec<(GrantPath, Access)> {
    vec![(p, Access::Read)]
}

#[test]
fn plain_paths_resolve_and_links_do_not() {
    let home = Home::new();
    let public = entry(&home.join("Public"));
    assert!(resolves_plainly(&public, &home.g("Public")));
    assert!(resolves_plainly(&public, &home.g("Public/index.html")));
    assert!(resolves_plainly(&public, &home.g("Public/site")));
    // A link in the middle, a link as the last component.
    assert!(!resolves_plainly(
        &public,
        &home.g("Public/site/assets/tax.pdf")
    ));
    assert!(!resolves_plainly(&public, &home.g("Public/site/assets")));
    assert!(!resolves_plainly(&public, &home.g("Public/secret.txt")));
    // A file with a second name.
    assert!(!resolves_plainly(&public, &home.g("Public/copy.txt")));
    // Missing, or outside the root.
    assert!(!resolves_plainly(&public, &home.g("Public/missing")));
    assert!(!resolves_plainly(&public, &home.g("Documents/secret.txt")));
}

#[test]
fn a_root_that_is_no_longer_the_granted_directory_is_not_plain() {
    let home = Home::new();
    let mut public = entry(&home.join("Public"));
    public.ino += 1;
    assert!(!resolves_plainly(&public, &home.g("Public/index.html")));
    let mut public = entry(&home.join("Public"));
    public.mount_id += 1;
    assert!(!resolves_plainly(&public, &home.g("Public/index.html")));
    // The directory replaced by a link to another one with the same name
    // is caught by the walk before the identity.
    let swapped = home.join("Swapped");
    std::fs::rename(home.join("Public"), &swapped).unwrap();
    symlink(&swapped, home.join("Public")).unwrap();
    let public = entry(&swapped);
    let moved = PathScope {
        path: home.g("Public"),
        ..public
    };
    assert!(!resolves_plainly(&moved, &home.g("Public/index.html")));
}

#[test]
fn the_root_of_a_path_is_its_longest_grant_entry() {
    let home = Home::new();
    let scope = Scope {
        paths: vec![entry(&home.root), entry(&home.join("Public"))],
        ..Scope::default()
    };
    let root = root_of(&scope, &home.g("Public/index.html")).unwrap();
    assert_eq!(root.path, home.g("Public"));
    assert_eq!(
        root_of(&scope, &home.g("Documents")).unwrap().path,
        gpath(&home.root)
    );
    assert!(root_of(&scope, &gpath(Path::new("/etc/passwd"))).is_none());
}

/// ADR-0012 and ADR-0005 confirmations (T023): with `assets` a link to the
/// private documents, the read is private whether the sandbox holds the
/// private directory (the join) or only public paths (the second layer).
#[test]
fn a_public_name_for_private_content_yields_a_private_result() {
    let home = Home::new();
    let files = ToolOutput::default();
    let public_files = ToolOutput {
        declared: Label::new(Integrity::Untrusted, Confidentiality::Public),
        binds_grant_paths: true,
    };
    let through_link = read(home.g("Public/site/assets/tax.pdf"));

    // Both directories in the sandbox.
    let both = Scope {
        paths: vec![entry(&home.join("Public")), entry(&home.join("Documents"))],
        public: vec![public_dir(&home.join("Public"))],
        ..Scope::default()
    };
    for tool in [files, public_files] {
        let plain = reads_plainly(&both, &through_link);
        assert!(!plain);
        assert_eq!(
            result_label(tool, &both, &through_link, plain),
            Label::UNTRUSTED_PRIVATE
        );
        // Even a plain public file is private while the sandbox holds a
        // private directory.
        let index = read(home.g("Public/index.html"));
        assert_eq!(
            result_label(tool, &both, &index, reads_plainly(&both, &index)),
            Label::UNTRUSTED_PRIVATE
        );
    }

    // Only the public directory in the sandbox: a manifest that declares
    // public output is public for a plain read, private through the link,
    // through a link as the last component, and for a hard link.
    let only_public = Scope {
        paths: vec![entry(&home.join("Public"))],
        public: vec![public_dir(&home.join("Public"))],
        ..Scope::default()
    };
    let index = read(home.g("Public/index.html"));
    assert_eq!(
        result_label(
            public_files,
            &only_public,
            &index,
            reads_plainly(&only_public, &index)
        ),
        Label::new(Integrity::Untrusted, Confidentiality::Public)
    );
    for rel in [
        "Public/site/assets/tax.pdf",
        "Public/secret.txt",
        "Public/copy.txt",
    ] {
        let paths = read(home.g(rel));
        let plain = reads_plainly(&only_public, &paths);
        assert!(!plain, "{rel}");
        assert_eq!(
            result_label(public_files, &only_public, &paths, plain),
            Label::UNTRUSTED_PRIVATE,
            "{rel}"
        );
    }
    // A manifest without output labels stays private everywhere.
    assert_eq!(
        result_label(files, &only_public, &index, true),
        Label::UNTRUSTED_PRIVATE
    );
}

#[test]
fn only_read_paths_are_examined() {
    let home = Home::new();
    let scope = Scope {
        paths: vec![entry(&home.join("Public"))],
        ..Scope::default()
    };
    // taskd never forwards a write through a link (path_unresolvable), so
    // a write path is not this layer's to judge; a call without read paths
    // reads plainly.
    assert!(reads_plainly(
        &scope,
        &[(home.g("Public/site/assets/new.pdf"), Access::Create)]
    ));
    assert!(reads_plainly(&scope, &[]));
    assert!(!reads_plainly(
        &scope,
        &[
            (home.g("Public/index.html"), Access::Read),
            (home.g("Public/site/assets/tax.pdf"), Access::Read),
        ]
    ));
}

// ---------------------------------------------------------------------------
// Tester additions.

/// Only a directory or a regular file with one name is plain: a socket is
/// not, a link back into the public directory is still a link, and a grant
/// root that is itself a link, or whose device changed, is not the root the
/// grant was issued for.
#[test]
fn other_kinds_of_entries_and_changed_roots_are_not_plain() {
    let home = Home::new();
    let public = entry(&home.join("Public"));
    let _socket = std::os::unix::net::UnixListener::bind(home.join("Public/sock")).unwrap();
    assert!(!resolves_plainly(&public, &home.g("Public/sock")));
    symlink(".", home.join("Public/self")).unwrap();
    assert!(!resolves_plainly(
        &public,
        &home.g("Public/self/index.html")
    ));
    assert!(!resolves_plainly(&public, &home.g("Public/self")));

    // The grant was issued for the link itself (its identity is the link's).
    symlink(home.join("Public"), home.join("Shared")).unwrap();
    let link_root = entry(&home.join("Shared"));
    assert!(!resolves_plainly(&link_root, &home.g("Shared")));
    assert!(!resolves_plainly(&link_root, &home.g("Shared/index.html")));

    let mut moved = entry(&home.join("Public"));
    moved.dev += 1;
    assert!(!resolves_plainly(&moved, &home.g("Public/index.html")));
    assert!(!resolves_plainly(&moved, &home.g("Public")));
}

/// A grant on one file (not recursive) reads plainly until the file gains a
/// second name anywhere; a non-recursive directory entry covers itself, not
/// what is below it; and a read path that no entry covers is never plain.
#[test]
fn single_entries_and_uncovered_paths() {
    let home = Home::new();
    let file = home.join("Public/index.html");
    let mut one_file = entry(&file);
    one_file.recursive = false;
    let scope = Scope {
        paths: vec![one_file],
        ..Scope::default()
    };
    assert!(reads_plainly(&scope, &read(home.g("Public/index.html"))));
    assert!(!reads_plainly(
        &scope,
        &read(home.g("Documents/secret.txt"))
    ));
    assert!(!reads_plainly(&scope, &read(home.g("Public"))));

    let mut one_dir = entry(&home.join("Public"));
    one_dir.recursive = false;
    let dir_scope = Scope {
        paths: vec![one_dir],
        ..Scope::default()
    };
    assert!(reads_plainly(&dir_scope, &read(home.g("Public"))));
    assert!(!reads_plainly(
        &dir_scope,
        &read(home.g("Public/index.html"))
    ));

    // A second name in a private directory makes the file's content
    // reachable under a private name too.
    std::fs::hard_link(&file, home.join("Documents/index-copy.html")).unwrap();
    assert!(!reads_plainly(&scope, &read(home.g("Public/index.html"))));
}

/// The file system root as a grant root: `/` itself is plain while it has
/// the recorded identity.
#[test]
fn the_file_system_root_as_a_grant_root() {
    let root = entry(Path::new("/"));
    let slash = GrantPath::parse("/").unwrap();
    assert!(resolves_plainly(&root, &slash));
    let mut other = entry(Path::new("/"));
    other.ino += 1;
    assert!(!resolves_plainly(&other, &slash));
}

/// The sandbox join with a public directory inside a private grant root: a
/// plain read of a public file is still private, because the tool's server
/// holds the whole root.
#[test]
fn a_public_directory_inside_a_private_root_leaves_the_sandbox_private() {
    let home = Home::new();
    let public_files = ToolOutput {
        declared: Label::new(Integrity::Untrusted, Confidentiality::Public),
        binds_grant_paths: true,
    };
    let scope = Scope {
        paths: vec![entry(&home.root)],
        public: vec![public_dir(&home.join("Public"))],
        ..Scope::default()
    };
    let index = read(home.g("Public/index.html"));
    assert!(reads_plainly(&scope, &index));
    assert_eq!(
        result_label(public_files, &scope, &index, true),
        Label::UNTRUSTED_PRIVATE
    );
}
