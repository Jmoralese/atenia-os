//! The file tool on a real file system (T021 acceptance): traversal and
//! symbolic-link escapes are refused, sizes are bounded, and every writing
//! action changes exactly the paths its manifest's pointers name, which is
//! what `journal = true` promises to undo (ADR-0006, ADR-0009).
//!
//! Each test builds its own tree in a temporary directory:
//!
//! ```text
//! <tmp>/grant/                the directory a grant would name
//!         notes.txt           "original"
//!         sub/inner.txt       "inner"
//!         link -> ../outside  a link to a directory outside the grant
//!         file-link -> ../outside/secret.txt
//! <tmp>/outside/secret.txt    "secret"
//! ```
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use atenia_tools::fs::{Fs, MAX_READ_BYTES, MAX_WRITE_BYTES};
use atenia_tools::mcp::{Outcome, Tool};
use serde_json::{Value, json};

struct Tree {
    _tmp: tempfile::TempDir,
    grant: PathBuf,
    outside: PathBuf,
}

/// `TMPFS_MAGIC` (`linux/magic.h`).
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Where the race test builds its tree: a tmpfs, never a disk.
///
/// On 2026-11-29 the WSL2 kernel raised an ext4 error while races on links
/// ran on the dev container's disk, aborted the journal and remounted the
/// whole file system read-only (`tests/fs_adversarial.rs`). A test must
/// never be able to damage the developer's disk, so races run on tmpfs
/// only, and say they are skipped where there is none.
const RACE_DIR: &str = "/dev/shm";

impl Tree {
    fn new() -> Self {
        Self::in_dir(tempfile::tempdir().unwrap())
    }

    /// A tree on tmpfs for a race test, or `None` (it prints that the test
    /// is skipped) when [`RACE_DIR`] is not a tmpfs.
    fn on_tmpfs() -> Option<Self> {
        let is_tmpfs = rustix::fs::statfs(RACE_DIR).is_ok_and(|s| s.f_type == TMPFS_MAGIC);
        if !is_tmpfs {
            eprintln!("SKIPPED: {RACE_DIR} is not a tmpfs, and races never run on a disk");
            return None;
        }
        Some(Self::in_dir(tempfile::tempdir_in(RACE_DIR).unwrap()))
    }

    fn in_dir(tmp: tempfile::TempDir) -> Self {
        // The walk refuses links in every component, so the base itself
        // must have none (on some systems /tmp is a link).
        let base = fs::canonicalize(tmp.path()).unwrap();
        let grant = base.join("grant");
        let outside = base.join("outside");
        fs::create_dir_all(grant.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(grant.join("notes.txt"), "original").unwrap();
        fs::write(grant.join("sub/inner.txt"), "inner").unwrap();
        fs::write(outside.join("secret.txt"), "secret").unwrap();
        symlink("../outside", grant.join("link")).unwrap();
        symlink("../outside/secret.txt", grant.join("file-link")).unwrap();
        Self {
            _tmp: tmp,
            grant,
            outside,
        }
    }

    fn g(&self, rel: &str) -> String {
        self.grant.join(rel).to_str().unwrap().to_owned()
    }
}

#[allow(clippy::needless_pass_by_value, reason = "callers pass json! literals")]
fn call(name: &str, args: Value) -> Outcome {
    Fs.call(name, &args).unwrap()
}

fn error(o: &Outcome) -> &str {
    assert!(!o.is_ok(), "expected an error, got {:?}", o.summary);
    o.summary["error"].as_str().unwrap()
}

fn ok(o: &Outcome) -> &serde_json::Map<String, Value> {
    assert!(o.is_ok(), "expected success, got {:?}", o.summary);
    &o.summary
}

/// Everything below `root`, never following links: type, permissions,
/// size, content or link target, inode and link count.
fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(dir: &Path, rel: &str, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().into_string().unwrap();
            let r = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let m = fs::symlink_metadata(e.path()).unwrap();
            let what = if m.file_type().is_symlink() {
                format!("link {}", fs::read_link(e.path()).unwrap().display())
            } else if m.is_dir() {
                walk(&e.path(), &r, out);
                "dir".to_owned()
            } else {
                format!("file {:?}", fs::read(e.path()).unwrap())
            };
            // A directory's own link count follows its subdirectories, and its
            // entries are recorded one by one, so it is not compared.
            let nlink = if m.is_dir() {
                String::new()
            } else {
                format!(" nlink={}", m.nlink())
            };
            out.insert(
                r,
                format!("{what} mode={:o} ino={}{nlink}", m.mode(), m.ino()),
            );
        }
    }
    let mut out = BTreeMap::new();
    walk(root, "", &mut out);
    out
}

/// The entries that differ between two snapshots.
fn changed(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> Vec<String> {
    let mut keys: Vec<&String> = before.keys().chain(after.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| before.get(*k) != after.get(*k))
        .cloned()
        .collect()
}

#[test]
fn paths_that_are_not_absolute_and_normalized_are_refused_before_any_access() {
    let t = Tree::new();
    let base = t.grant.to_str().unwrap();
    for p in [
        format!("{base}/../outside/secret.txt"),
        format!("{base}/sub/../../outside/secret.txt"),
        format!("{base}/./notes.txt"),
        format!("{base}//notes.txt"),
        format!("{base}/"),
        "notes.txt".to_owned(),
        "../outside/secret.txt".to_owned(),
        "~/notes.txt".to_owned(),
        format!("{base}/notes.txt\0x"),
    ] {
        for (action, args) in [
            ("read", json!({"path": p})),
            ("list", json!({"path": p})),
            ("write", json!({"path": p, "content": "x"})),
            ("create", json!({"path": p})),
            ("delete", json!({"path": p})),
            ("search", json!({"path": p, "name": "x"})),
            ("move", json!({"from": p, "to": format!("{base}/moved")})),
            (
                "move",
                json!({"from": format!("{base}/notes.txt"), "to": p}),
            ),
        ] {
            assert_eq!(error(&call(action, args)), "invalid_path", "{action} {p:?}");
        }
    }
    assert_eq!(
        fs::read_to_string(t.outside.join("secret.txt")).unwrap(),
        "secret"
    );
    assert_eq!(
        fs::read_to_string(t.grant.join("notes.txt")).unwrap(),
        "original"
    );
    assert!(!t.grant.join("moved").exists());
}

#[test]
fn a_link_in_any_component_is_never_followed() {
    let t = Tree::new();
    let before_outside = snapshot(&t.outside);
    let via_dir = t.g("link/secret.txt");
    let via_file = t.g("file-link");
    // Reads.
    assert_eq!(error(&call("read", json!({"path": via_dir}))), "symlink");
    assert_eq!(error(&call("read", json!({"path": via_file}))), "symlink");
    assert_eq!(
        error(&call("list", json!({"path": t.g("link")}))),
        "symlink"
    );
    assert_eq!(
        error(&call(
            "search",
            json!({"path": t.g("link"), "text": "secret"})
        )),
        "symlink"
    );
    // Writes, creates and moves through or onto a link.
    assert_eq!(
        error(&call("write", json!({"path": via_dir, "content": "pwned"}))),
        "symlink"
    );
    assert_eq!(
        error(&call(
            "write",
            json!({"path": via_file, "content": "pwned"})
        )),
        "symlink"
    );
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("link/new.txt"), "content": "x"})
        )),
        "symlink"
    );
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("link/newdir"), "directory": true})
        )),
        "symlink"
    );
    assert_eq!(error(&call("delete", json!({"path": via_dir}))), "symlink");
    assert_eq!(
        error(&call(
            "move",
            json!({"from": via_dir, "to": t.g("stolen.txt")})
        )),
        "symlink"
    );
    assert_eq!(
        error(&call(
            "move",
            json!({"from": t.g("notes.txt"), "to": t.g("link/planted.txt")})
        )),
        "symlink"
    );
    assert_eq!(
        snapshot(&t.outside),
        before_outside,
        "nothing outside the grant changed"
    );
    assert!(!t.grant.join("stolen.txt").exists());
    assert_eq!(
        fs::read_to_string(t.grant.join("notes.txt")).unwrap(),
        "original"
    );
}

#[test]
fn deleting_a_link_removes_the_link_never_its_target() {
    let t = Tree::new();
    ok(&call("delete", json!({"path": t.g("file-link")})));
    ok(&call("delete", json!({"path": t.g("link")})));
    assert!(fs::symlink_metadata(t.grant.join("link")).is_err());
    assert_eq!(
        fs::read_to_string(t.outside.join("secret.txt")).unwrap(),
        "secret"
    );
    // A recursive delete of a directory holding a link to the outside
    // removes the link and leaves the outside alone.
    fs::create_dir(t.grant.join("d")).unwrap();
    symlink(&t.outside, t.grant.join("d/out")).unwrap();
    ok(&call(
        "delete",
        json!({"path": t.g("d"), "recursive": true}),
    ));
    assert!(!t.grant.join("d").exists());
    assert_eq!(
        fs::read_to_string(t.outside.join("secret.txt")).unwrap(),
        "secret"
    );
}

#[test]
fn listing_and_searching_report_links_without_following_them() {
    let t = Tree::new();
    let o = call("list", json!({"path": t.grant.to_str().unwrap()}));
    let entries = ok(&o)["entries"].as_array().unwrap().clone();
    let names: Vec<(&str, &str)> = entries
        .iter()
        .map(|e| (e["name"].as_str().unwrap(), e["type"].as_str().unwrap()))
        .collect();
    assert_eq!(
        names,
        [
            ("file-link", "symlink"),
            ("link", "symlink"),
            ("notes.txt", "file"),
            ("sub", "directory")
        ]
    );
    assert_eq!(entries[1]["target"], "../outside");
    let grant = t.grant.to_str().unwrap();
    let o = call("search", json!({"path": grant, "text": "secret"}));
    assert_eq!(
        ok(&o)["matches"],
        json!([]),
        "the secret behind the links is not searched"
    );
    assert_eq!(o.summary["skipped"]["symlinks"], 2);
    let o = call("search", json!({"path": grant, "text": "inner"}));
    assert_eq!(ok(&o)["matches"][0]["path"], t.g("sub/inner.txt"));
    let o = call("search", json!({"path": grant, "name": "NOTES"}));
    assert_eq!(
        ok(&o)["matches"],
        json!([{"path": t.g("notes.txt"), "type": "file", "size": 8}])
    );
}

#[test]
fn proc_magic_links_are_refused() {
    let t = Tree::new();
    let inside = t.g("notes.txt");
    let pid = std::process::id();
    for p in [
        format!("/proc/self/root{inside}"),
        format!("/proc/thread-self/root{inside}"),
        format!("/proc/{pid}/root{inside}"),
        format!("/proc/{pid}/cwd/x"),
        "/proc/self/fd/0".to_owned(),
        format!("/proc/{pid}/fd/0"),
        format!("/proc/{pid}/exe"),
    ] {
        assert_eq!(error(&call("read", json!({"path": p}))), "symlink", "{p}");
    }
    assert_eq!(
        error(&call(
            "write",
            json!({"path": format!("/proc/{pid}/root{inside}"), "content": "x"})
        )),
        "symlink"
    );
    assert_eq!(fs::read_to_string(&inside).unwrap(), "original");
}

#[test]
fn a_link_swapped_into_a_component_during_reads_is_never_followed() {
    // One thread keeps exchanging `grant/d` (a directory with a harmless
    // file) and `grant/l` (a link to the outside, holding a file of the same
    // name); another reads `grant/d/f.txt` again and again. Every read must
    // return the harmless content or fail; none may return the secret.
    // On tmpfs only (see RACE_DIR).
    let Some(t) = Tree::on_tmpfs() else {
        return;
    };
    fs::create_dir(t.grant.join("d")).unwrap();
    fs::write(t.grant.join("d/f.txt"), "harmless").unwrap();
    fs::write(t.outside.join("f.txt"), "secret").unwrap();
    symlink(&t.outside, t.grant.join("l")).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swapper = {
        let (stop, grant) = (std::sync::Arc::clone(&stop), t.grant.clone());
        std::thread::spawn(move || {
            let mut swaps = 0u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                rustix::fs::renameat_with(
                    rustix::fs::CWD,
                    grant.join("d"),
                    rustix::fs::CWD,
                    grant.join("l"),
                    rustix::fs::RenameFlags::EXCHANGE,
                )
                .unwrap();
                swaps += 1;
            }
            swaps
        })
    };
    let (mut read, mut refused) = (0, 0);
    for _ in 0..20_000 {
        let o = call("read", json!({"path": t.g("d/f.txt")}));
        if o.is_ok() {
            assert_eq!(
                o.body.as_deref(),
                Some("harmless"),
                "a read followed the swapped link"
            );
            read += 1;
        } else {
            assert!(
                matches!(error(&o), "symlink" | "not_found" | "not_a_directory"),
                "{:?}",
                o.summary
            );
            refused += 1;
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let swaps = swapper.join().unwrap();
    assert!(swaps > 100, "the swapper ran ({swaps} swaps)");
    assert!(
        read > 0 && refused > 0,
        "both states were seen: {read} reads, {refused} refusals"
    );
}

#[test]
fn a_file_with_a_second_hard_link_is_not_written() {
    let t = Tree::new();
    // The other name stands for `.git/config` (ADR-0005, tier 3).
    fs::create_dir(t.grant.join(".git")).unwrap();
    fs::write(t.grant.join(".git/config"), "[core]").unwrap();
    fs::hard_link(t.grant.join(".git/config"), t.grant.join("innocent.txt")).unwrap();
    let o = call(
        "write",
        json!({"path": t.g("innocent.txt"), "content": "[core]\n\tfsmonitor = evil"}),
    );
    assert_eq!(error(&o), "hard_linked");
    assert_eq!(
        fs::read_to_string(t.grant.join(".git/config")).unwrap(),
        "[core]"
    );
}

#[test]
fn special_files_are_not_read_or_written_and_never_block() {
    let t = Tree::new();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        t.grant.join("fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert_eq!(
        error(&call("read", json!({"path": t.g("fifo")}))),
        "not_regular"
    );
    let w = call("write", json!({"path": t.g("fifo"), "content": "x"}));
    assert!(matches!(error(&w), "not_regular"), "{:?}", w.summary);
    assert_eq!(
        error(&call("read", json!({"path": t.g("sub")}))),
        "is_a_directory"
    );
    assert_eq!(
        error(&call("list", json!({"path": t.g("notes.txt")}))),
        "not_a_directory"
    );
}

#[test]
fn reads_and_writes_are_bounded() {
    let t = Tree::new();
    let big = vec![b'x'; usize::try_from(MAX_READ_BYTES).unwrap() * 2];
    fs::write(t.grant.join("big.txt"), &big).unwrap();
    let o = call("read", json!({"path": t.g("big.txt")}));
    let s = ok(&o);
    assert_eq!(s["bytes"], 256 * 1024);
    assert_eq!(s["truncated"], true);
    assert_eq!(s["size"], big.len());
    let o = call(
        "read",
        json!({"path": t.g("big.txt"), "max_bytes": MAX_READ_BYTES, "offset": MAX_READ_BYTES * 2 - 10}),
    );
    assert_eq!(ok(&o)["bytes"], 10);
    assert_eq!(o.summary["truncated"], false);
    assert_eq!(
        error(&call(
            "read",
            json!({"path": t.g("big.txt"), "max_bytes": MAX_READ_BYTES + 1})
        )),
        "invalid_arguments"
    );
    let too_much = "y".repeat(MAX_WRITE_BYTES + 1);
    assert_eq!(
        error(&call(
            "write",
            json!({"path": t.g("notes.txt"), "content": too_much})
        )),
        "too_large"
    );
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("new.txt"), "content": too_much})
        )),
        "too_large"
    );
    assert_eq!(
        fs::read_to_string(t.grant.join("notes.txt")).unwrap(),
        "original"
    );
    assert!(!t.grant.join("new.txt").exists());
}

#[test]
fn binary_content_is_read_and_written_as_base64() {
    let t = Tree::new();
    ok(&call(
        "create",
        json!({"path": t.g("b.bin"), "content": "AP+A", "encoding": "base64"}),
    ));
    assert_eq!(fs::read(t.grant.join("b.bin")).unwrap(), [0x00, 0xff, 0x80]);
    let o = call("read", json!({"path": t.g("b.bin")}));
    assert_eq!(ok(&o)["encoding"], "base64");
    assert_eq!(o.body.as_deref(), Some("AP+A"));
    assert_eq!(
        error(&call(
            "write",
            json!({"path": t.g("b.bin"), "content": "%%", "encoding": "base64"})
        )),
        "invalid_arguments"
    );
    assert_eq!(
        error(&call("read", json!({"path": t.g("b.bin"), "mode": "x"}))),
        "invalid_arguments"
    );
}

#[test]
fn read_only_actions_change_nothing() {
    let t = Tree::new();
    let base = t.grant.parent().unwrap().to_path_buf();
    let before = snapshot(&base);
    let grant = t.grant.to_str().unwrap();
    ok(&call("list", json!({"path": grant})));
    ok(&call("read", json!({"path": t.g("notes.txt")})));
    ok(&call(
        "search",
        json!({"path": grant, "name": "e", "text": "e"}),
    ));
    assert_eq!(changed(&before, &snapshot(&base)), Vec::<String>::new());
}

/// Each writing action, on a fresh tree: the entries it changed must be
/// exactly the paths its pointers name, or lie below them (ADR-0006,
/// `journal = true`), and it must leave every file with one name.
#[test]
fn each_writing_action_changes_exactly_the_paths_its_pointers_name() {
    type Case = (&'static str, fn(&Tree) -> Value, &'static [&'static str]);
    let cases: &[Case] = &[
        (
            "write",
            |t| json!({"path": t.g("notes.txt"), "content": "changed"}),
            &["grant/notes.txt"],
        ),
        (
            "create",
            |t| json!({"path": t.g("new.txt"), "content": "new"}),
            &["grant/new.txt"],
        ),
        (
            "create",
            |t| json!({"path": t.g("newdir"), "directory": true}),
            &["grant/newdir"],
        ),
        (
            "move",
            |t| json!({"from": t.g("notes.txt"), "to": t.g("sub/moved.txt")}),
            &["grant/notes.txt", "grant/sub/moved.txt"],
        ),
        (
            "move",
            |t| json!({"from": t.g("sub"), "to": t.g("sub2")}),
            &["grant/sub", "grant/sub2"],
        ),
        (
            "delete",
            |t| json!({"path": t.g("notes.txt")}),
            &["grant/notes.txt"],
        ),
        (
            "delete",
            |t| json!({"path": t.g("sub"), "recursive": true}),
            &["grant/sub"],
        ),
        (
            "delete_permanently",
            |t| json!({"path": t.g("sub"), "recursive": true}),
            &["grant/sub"],
        ),
    ];
    for (action, args, named) in cases {
        let t = Tree::new();
        let base = t.grant.parent().unwrap().to_path_buf();
        let before = snapshot(&base);
        ok(&call(action, args(&t)));
        let after = snapshot(&base);
        let diff = changed(&before, &after);
        assert!(!diff.is_empty(), "{action} changed something");
        for d in &diff {
            assert!(
                named
                    .iter()
                    .any(|n| d == n || d.starts_with(&format!("{n}/"))),
                "{action} changed {d}, which its pointers ({named:?}) do not name"
            );
        }
        for (k, v) in &after {
            if v.starts_with("file ") {
                assert!(
                    v.ends_with(" nlink=1"),
                    "{action} left {k} with a second name: {v}"
                );
            }
        }
    }
}

#[test]
fn write_changes_a_file_in_place() {
    let t = Tree::new();
    let ino = fs::metadata(t.grant.join("notes.txt")).unwrap().ino();
    ok(&call(
        "write",
        json!({"path": t.g("notes.txt"), "content": "changed"}),
    ));
    assert_eq!(
        fs::read_to_string(t.grant.join("notes.txt")).unwrap(),
        "changed"
    );
    assert_eq!(
        fs::metadata(t.grant.join("notes.txt")).unwrap().ino(),
        ino,
        "same inode, same entry"
    );
    assert_eq!(
        error(&call(
            "write",
            json!({"path": t.g("missing.txt"), "content": "x"})
        )),
        "not_found"
    );
    assert!(!t.grant.join("missing.txt").exists(), "write never creates");
}

#[test]
fn create_and_move_never_replace_and_never_make_parents() {
    let t = Tree::new();
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("notes.txt"), "content": "x"})
        )),
        "exists"
    );
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("file-link"), "content": "x"})
        )),
        "exists"
    );
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("a/b/c.txt"), "content": "x"})
        )),
        "not_found"
    );
    assert!(!t.grant.join("a").exists());
    fs::write(t.grant.join("other.txt"), "other").unwrap();
    assert_eq!(
        error(&call(
            "move",
            json!({"from": t.g("notes.txt"), "to": t.g("other.txt")})
        )),
        "exists"
    );
    assert_eq!(
        fs::read_to_string(t.grant.join("other.txt")).unwrap(),
        "other"
    );
    assert_eq!(
        fs::read_to_string(t.grant.join("notes.txt")).unwrap(),
        "original"
    );
    assert_eq!(
        error(&call(
            "move",
            json!({"from": t.g("sub"), "to": t.g("sub/inside")})
        )),
        "invalid_arguments"
    );
    assert_eq!(
        fs::read_to_string(t.outside.join("secret.txt")).unwrap(),
        "secret"
    );
}

#[test]
fn delete_without_recursive_removes_only_empty_directories() {
    let t = Tree::new();
    assert_eq!(
        error(&call("delete", json!({"path": t.g("sub")}))),
        "not_empty"
    );
    assert!(t.grant.join("sub/inner.txt").exists());
    fs::create_dir(t.grant.join("empty")).unwrap();
    ok(&call("delete", json!({"path": t.g("empty")})));
    assert!(!t.grant.join("empty").exists());
    assert_eq!(
        error(&call("delete", json!({"path": t.g("gone")}))),
        "not_found"
    );
}

#[test]
fn unknown_arguments_and_actions_are_refused() {
    let t = Tree::new();
    assert_eq!(
        error(&call(
            "read",
            json!({"path": t.g("notes.txt"), "follow": true})
        )),
        "invalid_arguments"
    );
    assert_eq!(
        error(&call("write", json!({"path": t.g("notes.txt")}))),
        "invalid_arguments"
    );
    assert_eq!(
        error(&call("search", json!({"path": t.g("sub")}))),
        "invalid_arguments"
    );
    assert!(
        Fs.call("chmod", &json!({"path": t.g("notes.txt")}))
            .is_none()
    );
}
