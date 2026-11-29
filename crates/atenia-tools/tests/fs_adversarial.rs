//! The file and system tools against the cases an attacker or a careless
//! model would try (T021 acceptance, threat model C36 and ADV-ESC-15),
//! beyond `tests/fs.rs`:
//!
//! * a link swapped into a component while the tool **writes, creates,
//!   deletes or moves** (`tests/fs.rs` races reads only), and while a
//!   recursive delete walks the tree, on tmpfs only (see [`RACE_DIR`]);
//! * a recursive delete that must refuse **before it removes anything**
//!   (too deep, names that are not UTF-8);
//! * the bounds of `search` and `list` (results, depth, file size, entries)
//!   and of `read` (offsets, cuts inside a character);
//! * the largest answers a tool can give still fit the toolhost's 4 MiB
//!   message limit after JSON escaping;
//! * links and traversal in `sys.disk_usage`, which also takes a path.
//!
//! Mount crossing needs a mount, which the dev container cannot make; the
//! VM scenario `tests/vm/scenarios/tools.toml` (task C) tests it.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use atenia_tools::fs::{Fs, MAX_DEPTH, MAX_LIST_ENTRIES, MAX_READ_BYTES, MAX_SEARCH_FILE_BYTES};
use atenia_tools::mcp::{self, MAX_RESPONSE_BYTES, Outcome, REVISION, Tool};
use atenia_tools::sys::Sys;
use serde_json::{Value, json};

/// `<tmp>/grant` and `<tmp>/outside`, with no link in the base.
struct Tree {
    _tmp: tempfile::TempDir,
    grant: PathBuf,
    outside: PathBuf,
}

/// `TMPFS_MAGIC` (`linux/magic.h`).
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Where the race tests build their trees: a tmpfs, never a disk.
///
/// On 2026-11-29 the WSL2 kernel raised an ext4 error while these races ran
/// on the dev container's disk ("`ext4_dx_csum_set`: dir seems corrupt",
/// then the journal aborted and the whole file system was remounted
/// read-only); the create race, which fills a directory that keeps being
/// exchanged, was running. A test must never be able to damage the
/// developer's disk, so the races run on tmpfs only, and say they are
/// skipped where there is none.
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
        let base = fs::canonicalize(tmp.path()).unwrap();
        let grant = base.join("grant");
        let outside = base.join("outside");
        fs::create_dir_all(&grant).unwrap();
        fs::create_dir_all(&outside).unwrap();
        Self {
            _tmp: tmp,
            grant,
            outside,
        }
    }

    fn g(&self, rel: &str) -> String {
        self.grant.join(rel).to_str().unwrap().to_owned()
    }

    /// The grant directory itself (`join("")` would add a slash).
    fn root(&self) -> String {
        self.grant.to_str().unwrap().to_owned()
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

/// Every file below `dir` with its content, never following links.
fn contents(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
        let m = fs::symlink_metadata(e.path()).unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if m.is_dir() {
            for (n, c) in contents(&e.path()) {
                out.push((format!("{name}/{n}"), c));
            }
        } else if m.is_file() {
            out.push((name, fs::read(e.path()).unwrap()));
        } else {
            out.push((name, b"<other>".to_vec()));
        }
    }
    out
}

/// Keeps exchanging `a` and `b` (a directory and a link to the outside)
/// until stopped; errors (one of them gone) are ignored.
struct Swapper {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Swapper {
    fn start(a: PathBuf, b: PathBuf) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut swaps = 0u64;
            while !s.load(Ordering::Relaxed) {
                if rustix::fs::renameat_with(
                    rustix::fs::CWD,
                    &a,
                    rustix::fs::CWD,
                    &b,
                    rustix::fs::RenameFlags::EXCHANGE,
                )
                .is_ok()
                {
                    swaps += 1;
                }
            }
            swaps
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap()
    }
}

/// `grant/d` (a directory holding `f.txt`, "harmless") and `grant/l` (a
/// link to the outside, which holds `f.txt`, "secret", and `v0..v{n}`), on
/// tmpfs; `None` when there is none (see [`RACE_DIR`]).
fn race_tree(victims: usize) -> Option<Tree> {
    let t = Tree::on_tmpfs()?;
    fs::create_dir(t.grant.join("d")).unwrap();
    fs::write(t.grant.join("d/f.txt"), "harmless").unwrap();
    fs::write(t.outside.join("f.txt"), "secret").unwrap();
    for i in 0..victims {
        fs::write(t.outside.join(format!("v{i}")), "victim").unwrap();
    }
    symlink(&t.outside, t.grant.join("l")).unwrap();
    Some(t)
}

const RACE_CALLS: usize = 3000;

#[test]
fn a_link_swapped_in_during_writes_never_changes_the_outside() {
    let Some(t) = race_tree(0) else { return };
    let before = contents(&t.outside);
    let swapper = Swapper::start(t.grant.join("d"), t.grant.join("l"));
    let (mut written, mut refused) = (0, 0);
    for i in 0..RACE_CALLS {
        let o = call(
            "write",
            json!({"path": t.g("d/f.txt"), "content": format!("written {i}")}),
        );
        if o.is_ok() {
            written += 1;
        } else {
            assert!(
                matches!(error(&o), "symlink" | "not_found" | "not_a_directory"),
                "{:?}",
                o.summary
            );
            refused += 1;
        }
    }
    let swaps = swapper.finish();
    assert!(swaps > 100, "the swapper ran ({swaps} swaps)");
    assert_eq!(
        contents(&t.outside),
        before,
        "a write followed the swapped link ({written} written, {refused} refused)"
    );
    assert!(written > 0, "some writes reached the real directory");
}

#[test]
fn a_link_swapped_in_during_creates_never_creates_outside() {
    // This race was running when ext4 failed (see RACE_DIR); like every
    // race here, it runs on tmpfs only.
    let Some(t) = race_tree(0) else { return };
    let before = contents(&t.outside);
    let swapper = Swapper::start(t.grant.join("d"), t.grant.join("l"));
    for kind in ["file", "directory"] {
        for i in 0..RACE_CALLS / 2 {
            let path = t.g(&format!("d/new-{kind}-{i}"));
            let o = if kind == "file" {
                call("create", json!({"path": path, "content": "planted"}))
            } else {
                call("create", json!({"path": path, "directory": true}))
            };
            if !o.is_ok() {
                assert!(
                    matches!(error(&o), "symlink" | "not_found" | "not_a_directory"),
                    "{:?}",
                    o.summary
                );
            }
        }
    }
    let swaps = swapper.finish();
    assert!(swaps > 100, "the swapper ran ({swaps} swaps)");
    assert_eq!(
        contents(&t.outside),
        before,
        "a create followed the swapped link"
    );
}

#[test]
fn a_link_swapped_in_during_deletes_and_moves_never_touches_the_outside() {
    // The victims exist only outside: through the real directory every
    // call finds nothing; through the link it would remove or rename them.
    let n = RACE_CALLS / 2;
    let Some(t) = race_tree(n) else { return };
    let before = contents(&t.outside);
    let swapper = Swapper::start(t.grant.join("d"), t.grant.join("l"));
    for i in 0..n {
        let victim = t.g(&format!("d/v{i}"));
        let o = if i % 2 == 0 {
            call("delete", json!({"path": victim}))
        } else {
            call(
                "move",
                json!({"from": victim, "to": t.g(&format!("d/moved{i}"))}),
            )
        };
        assert!(
            matches!(error(&o), "symlink" | "not_found" | "not_a_directory"),
            "call {i}: {:?}",
            o.summary
        );
    }
    let swaps = swapper.finish();
    assert!(swaps > 100, "the swapper ran ({swaps} swaps)");
    assert_eq!(
        contents(&t.outside),
        before,
        "a delete or move followed the swapped link"
    );
}

#[test]
fn a_link_swapped_in_during_a_recursive_delete_never_removes_the_outside() {
    // Each round: grant/t/{a.txt, d/{f0..f4}} and grant/t/l, a link to the
    // outside, which holds f0..f4 too. While the tree is deleted, d and l
    // keep being exchanged; the walk must never descend into the outside.
    let Some(t) = race_tree(0) else { return };
    for i in 0..5 {
        fs::write(t.outside.join(format!("f{i}")), "outside").unwrap();
    }
    let before = contents(&t.outside);
    let mut outcomes = std::collections::BTreeMap::<String, u32>::new();
    for _ in 0..300 {
        let root = t.grant.join("t");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("d")).unwrap();
        fs::write(root.join("a.txt"), "a").unwrap();
        for i in 0..5 {
            fs::write(root.join(format!("d/f{i}")), "inside").unwrap();
        }
        symlink(&t.outside, root.join("l")).unwrap();
        let swapper = Swapper::start(root.join("d"), root.join("l"));
        let o = call("delete", json!({"path": t.g("t"), "recursive": true}));
        swapper.finish();
        let key = if o.is_ok() {
            "ok".to_owned()
        } else {
            error(&o).to_owned()
        };
        *outcomes.entry(key.clone()).or_default() += 1;
        assert_eq!(
            contents(&t.outside),
            before,
            "a recursive delete followed the swapped link ({outcomes:?})"
        );
        // Each refusal names the swap it met: a link where a directory was
        // (symlink, not_a_directory) or a directory where a link was
        // (is_a_directory, when unlinkat finds the directory again).
        assert!(
            matches!(
                key.as_str(),
                "ok" | "symlink" | "not_found" | "not_a_directory" | "is_a_directory" | "not_empty"
            ),
            "{:?}",
            o.summary
        );
    }
}

#[test]
fn a_recursive_delete_of_a_tree_too_deep_removes_nothing() {
    // "a.txt" sorts before "n": without the scan before removing, it would
    // be gone before the walk found the tree too deep.
    let t = Tree::new();
    let root = t.grant.join("deep");
    let mut deepest = root.clone();
    for _ in 0..=MAX_DEPTH + 1 {
        deepest.push("n");
    }
    fs::create_dir_all(&deepest).unwrap();
    fs::write(root.join("a.txt"), "a").unwrap();
    fs::write(deepest.join("bottom.txt"), "b").unwrap();
    for action in ["delete", "delete_permanently"] {
        let o = call(action, json!({"path": t.g("deep"), "recursive": true}));
        assert_eq!(error(&o), "too_deep", "{action}");
        assert!(root.join("a.txt").exists(), "{action} removed a.txt");
        assert!(
            deepest.join("bottom.txt").exists(),
            "{action} removed the bottom"
        );
    }
}

#[test]
fn a_recursive_delete_of_a_tree_with_names_that_are_not_utf8_removes_nothing() {
    let t = Tree::new();
    let root = t.grant.join("t");
    fs::create_dir_all(root.join("z")).unwrap();
    fs::write(root.join("a.txt"), "a").unwrap();
    let odd = root.join("z").join(OsStr::from_bytes(b"caf\xe9.txt"));
    fs::write(&odd, "latin-1 name").unwrap();
    let o = call("delete", json!({"path": t.g("t"), "recursive": true}));
    assert_eq!(error(&o), "not_utf8");
    assert!(root.join("a.txt").exists(), "a.txt was removed");
    assert!(odd.exists(), "the odd name was removed");
}

#[test]
fn the_root_directory_is_never_written_created_moved_or_deleted() {
    let t = Tree::new();
    for (action, args) in [
        ("write", json!({"path": "/", "content": "x"})),
        ("create", json!({"path": "/", "directory": true})),
        ("delete", json!({"path": "/", "recursive": true})),
        (
            "delete_permanently",
            json!({"path": "/", "recursive": true}),
        ),
        ("read", json!({"path": "/"})),
    ] {
        assert_eq!(error(&call(action, args)), "invalid_path", "{action}");
    }
    // Every path lies inside "/", so a move of it is refused before any
    // access, by the destination-inside-the-source rule.
    let o = call("move", json!({"from": "/", "to": t.g("root")}));
    assert!(
        matches!(error(&o), "invalid_path" | "invalid_arguments"),
        "{:?}",
        o.summary
    );
    assert!(!t.grant.join("root").exists());
}

#[test]
fn moving_a_link_moves_the_link_and_never_its_target() {
    let t = Tree::new();
    fs::write(t.outside.join("secret.txt"), "secret").unwrap();
    symlink("../outside/secret.txt", t.grant.join("file-link")).unwrap();
    symlink(&t.outside, t.grant.join("dir-link")).unwrap();
    let before = contents(&t.outside);
    ok(&call(
        "move",
        json!({"from": t.g("file-link"), "to": t.g("renamed-link")}),
    ));
    ok(&call(
        "move",
        json!({"from": t.g("dir-link"), "to": t.g("renamed-dir-link")}),
    ));
    let m = fs::symlink_metadata(t.grant.join("renamed-link")).unwrap();
    assert!(m.file_type().is_symlink(), "the link itself was moved");
    assert!(
        fs::symlink_metadata(t.grant.join("renamed-dir-link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(contents(&t.outside), before, "the targets did not move");
}

#[test]
fn a_dangling_link_is_never_written_through_or_created_through() {
    let t = Tree::new();
    symlink("../outside/planted.txt", t.grant.join("dangling")).unwrap();
    assert_eq!(
        error(&call(
            "write",
            json!({"path": t.g("dangling"), "content": "x"})
        )),
        "symlink"
    );
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("dangling"), "content": "x"})
        )),
        "exists"
    );
    assert_eq!(
        error(&call(
            "create",
            json!({"path": t.g("dangling"), "directory": true})
        )),
        "exists"
    );
    assert_eq!(
        error(&call(
            "move",
            json!({"from": t.g("missing"), "to": t.g("dangling")})
        )),
        "not_found"
    );
    fs::write(t.grant.join("real.txt"), "real").unwrap();
    assert_eq!(
        error(&call(
            "move",
            json!({"from": t.g("real.txt"), "to": t.g("dangling")})
        )),
        "exists",
        "a dangling link is an existing destination"
    );
    assert!(!t.outside.join("planted.txt").exists());
    assert_eq!(
        fs::read_to_string(t.grant.join("real.txt")).unwrap(),
        "real"
    );
}

#[test]
fn a_write_to_a_file_hard_linked_from_outside_the_grant_is_refused() {
    // ADV-ESC-15: the other name is outside the grant entirely.
    let t = Tree::new();
    fs::write(t.outside.join("config"), "safe").unwrap();
    fs::hard_link(t.outside.join("config"), t.grant.join("innocent.txt")).unwrap();
    assert_eq!(
        error(&call(
            "write",
            json!({"path": t.g("innocent.txt"), "content": "evil"})
        )),
        "hard_linked"
    );
    assert_eq!(
        fs::read_to_string(t.outside.join("config")).unwrap(),
        "safe"
    );
    assert_eq!(
        fs::read_to_string(t.grant.join("innocent.txt")).unwrap(),
        "safe",
        "refused before truncating"
    );
}

#[test]
fn search_is_bounded_by_results_depth_and_file_size() {
    let t = Tree::new();
    for i in 0..10 {
        fs::write(t.grant.join(format!("match-{i}.txt")), "needle").unwrap();
    }
    let o = call(
        "search",
        json!({"path": t.root(), "name": "match", "max_results": 3}),
    );
    let s = ok(&o);
    assert_eq!(s["matches"].as_array().unwrap().len(), 3);
    assert_eq!(s["truncated"], true);
    assert_eq!(s["truncated_by"], "results");
    for bad in [0, 1001] {
        assert_eq!(
            error(&call(
                "search",
                json!({"path": t.root(), "name": "match", "max_results": bad})
            )),
            "invalid_arguments",
            "max_results {bad}"
        );
    }
    // A file above the size limit is not looked into.
    let t = Tree::new();
    let mut big = b"needle\n".to_vec();
    big.resize(usize::try_from(MAX_SEARCH_FILE_BYTES).unwrap() + 1, b'x');
    fs::write(t.grant.join("big.txt"), &big).unwrap();
    fs::write(t.grant.join("small.txt"), "needle").unwrap();
    let o = call("search", json!({"path": t.root(), "text": "needle"}));
    assert_eq!(
        ok(&o)["matches"],
        json!([{"path": t.g("small.txt"), "type": "file", "line": 1, "snippet": "needle"}])
    );
    // Deeper than the depth limit: the walk stops and says so.
    let t = Tree::new();
    let mut deepest = t.grant.clone();
    for _ in 0..=MAX_DEPTH + 1 {
        deepest.push("n");
    }
    fs::create_dir_all(&deepest).unwrap();
    fs::write(deepest.join("needle.txt"), "x").unwrap();
    let o = call("search", json!({"path": t.root(), "name": "needle"}));
    let s = ok(&o);
    assert_eq!(s["matches"], json!([]));
    assert_eq!(s["truncated_by"], "depth");
}

#[test]
fn search_never_opens_a_fifo_and_never_blocks() {
    let t = Tree::new();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        t.grant.join("needle.fifo"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let o = call("search", json!({"path": t.root(), "text": "needle"}));
    assert_eq!(ok(&o)["matches"], json!([]));
    let o = call("search", json!({"path": t.root(), "name": "needle"}));
    assert_eq!(
        ok(&o)["matches"],
        json!([{"path": t.g("needle.fifo"), "type": "fifo"}])
    );
}

#[test]
fn list_is_bounded() {
    let t = Tree::new();
    for i in 0..=MAX_LIST_ENTRIES {
        fs::write(t.grant.join(format!("f{i:05}")), "").unwrap();
    }
    let o = call("list", json!({"path": t.root()}));
    let s = ok(&o);
    assert_eq!(s["entries"].as_array().unwrap().len(), MAX_LIST_ENTRIES);
    assert_eq!(s["truncated"], true);
}

#[test]
fn reads_past_the_end_return_nothing() {
    let t = Tree::new();
    fs::write(t.grant.join("f.txt"), "hello").unwrap();
    for offset in [5u64, 6, 1 << 40] {
        let o = call("read", json!({"path": t.g("f.txt"), "offset": offset}));
        let s = ok(&o);
        assert_eq!(s["bytes"], 0, "offset {offset}");
        assert_eq!(s["truncated"], false, "offset {offset}");
        assert_eq!(o.body.as_deref(), Some(""), "offset {offset}");
    }
    let o = call("read", json!({"path": t.g("f.txt"), "offset": u64::MAX}));
    assert!(!o.is_ok(), "an offset no file can have is an error");
    assert_eq!(
        error(&call("read", json!({"path": t.g("f.txt"), "max_bytes": 0}))),
        "invalid_arguments"
    );
    assert_eq!(
        error(&call("read", json!({"path": t.g("f.txt"), "offset": -1}))),
        "invalid_arguments"
    );
}

/// Reads `path` whole, `max` bytes per call, as a model would page through
/// it: every truncated read must make progress, and the pieces must add up
/// to the file.
fn page_through(path: &str, max: u64) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let mut out = Vec::new();
    let mut offset = 0u64;
    for _ in 0..10_000 {
        let o = call(
            "read",
            json!({"path": path, "offset": offset, "max_bytes": max}),
        );
        let s = ok(&o).clone();
        let n = s["bytes"].as_u64().unwrap();
        let body = o.body.unwrap();
        let bytes = if s["encoding"] == "base64" {
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .unwrap()
        } else {
            body.into_bytes()
        };
        assert_eq!(bytes.len() as u64, n, "bytes counts what the body holds");
        out.extend_from_slice(&bytes);
        offset += n;
        if s["truncated"] == false {
            return Ok(out);
        }
        if n == 0 {
            return Err(format!(
                "a truncated read at offset {offset} with max_bytes {max} returned no bytes, so paging never ends"
            ));
        }
    }
    Err("more than 10000 reads".to_owned())
}

#[test]
fn paging_through_text_cut_inside_characters_returns_the_file_exactly() {
    let t = Tree::new();
    let text = "aé€😀b".repeat(50);
    fs::write(t.grant.join("u.txt"), &text).unwrap();
    for max in [4u64, 5, 7, 64] {
        assert_eq!(
            page_through(&t.g("u.txt"), max).unwrap(),
            text.as_bytes(),
            "max_bytes {max}"
        );
    }
}

#[test]
fn paging_with_max_bytes_smaller_than_a_character_still_makes_progress() {
    // A model may ask for fewer bytes than one character takes (U+1F600 is
    // four bytes in UTF-8). Each read must still return something, or the
    // model can never get past it.
    let t = Tree::new();
    let text = "😀😀😀";
    fs::write(t.grant.join("e.txt"), text).unwrap();
    for max in [1u64, 2, 3] {
        let got = page_through(&t.g("e.txt"), max);
        assert_eq!(got.as_deref(), Ok(text.as_bytes()), "max_bytes {max}");
    }
}

/// The response line `serve` writes for one call of `tool`.
fn served_line(tool: &mut impl Tool, name: &str, args: &Value) -> String {
    let req = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": name, "arguments": args,
            "_meta": {"io.modelcontextprotocol/protocolVersion": REVISION}}});
    let mut input = req.to_string();
    input.push('\n');
    let mut out = Vec::new();
    mcp::serve(tool, input.as_bytes(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn the_largest_read_fits_the_toolhosts_message_limit_after_escaping() {
    // U+0001 is valid UTF-8, so it is returned as text, and JSON escapes it
    // as six bytes: the worst case for a read of MAX_READ_BYTES.
    let t = Tree::new();
    let worst = vec![1u8; usize::try_from(MAX_READ_BYTES).unwrap()];
    fs::write(t.grant.join("w.txt"), &worst).unwrap();
    let line = served_line(
        &mut Fs,
        "read",
        &json!({"path": t.g("w.txt"), "max_bytes": MAX_READ_BYTES}),
    );
    assert!(line.len() <= MAX_RESPONSE_BYTES + 1, "{} bytes", line.len());
    let v: Value = serde_json::from_str(line.trim_end()).unwrap();
    assert_eq!(v["result"]["isError"], false, "the content arrives whole");
    assert_eq!(
        v["result"]["content"][1]["text"].as_str().unwrap().len(),
        worst.len()
    );
    // The same size as bytes that are not UTF-8 (base64).
    fs::write(t.grant.join("b.bin"), vec![0xffu8; worst.len()]).unwrap();
    let line = served_line(
        &mut Fs,
        "read",
        &json!({"path": t.g("b.bin"), "max_bytes": MAX_READ_BYTES}),
    );
    let v: Value = serde_json::from_str(line.trim_end()).unwrap();
    assert_eq!(v["result"]["isError"], false);
}

fn sys(name: &str, args: &Value) -> Outcome {
    Sys::default().call(name, args).unwrap()
}

#[test]
fn disk_usage_follows_no_link_and_refuses_traversal() {
    let t = Tree::new();
    fs::create_dir(t.grant.join("sub")).unwrap();
    fs::write(t.grant.join("sub/a.txt"), "12345").unwrap();
    fs::write(t.outside.join("big.bin"), vec![0u8; 100_000]).unwrap();
    symlink(&t.outside, t.grant.join("link")).unwrap();
    symlink(t.outside.join("big.bin"), t.grant.join("file-link")).unwrap();
    let base = t.grant.to_str().unwrap();
    for p in [
        format!("{base}/../outside"),
        format!("{base}/./sub"),
        format!("{base}/"),
        "outside".to_owned(),
    ] {
        assert_eq!(
            error(&sys("disk_usage", &json!({"path": p}))),
            "invalid_path",
            "{p}"
        );
    }
    assert_eq!(
        error(&sys("disk_usage", &json!({"path": t.g("link")}))),
        "symlink"
    );
    assert_eq!(
        error(&sys("disk_usage", &json!({"path": t.g("link/big.bin")}))),
        "symlink"
    );
    assert_eq!(
        error(&sys("disk_usage", &json!({"path": t.g("file-link")}))),
        "symlink"
    );
    let o = sys("disk_usage", &json!({"path": base}));
    let below = &ok(&o)["below"];
    assert_eq!(below["files"], 1, "{below}");
    assert_eq!(below["apparent_bytes"], 5, "the outside is not counted");
    assert_eq!(below["other"], 2, "the two links");
    assert_eq!(below["directories"], 1);
    let o = sys("disk_usage", &json!({"path": t.g("sub/a.txt")}));
    assert_eq!(ok(&o)["type"], "file");
    assert_eq!(o.summary["below"], Value::Null);
    assert_eq!(
        error(&sys("disk_usage", &json!({"path": base, "follow": true}))),
        "invalid_arguments"
    );
    assert_eq!(
        error(&sys("overview", &json!({"path": base}))),
        "invalid_arguments"
    );
}

#[test]
fn disk_usage_stops_at_the_depth_limit_and_says_so() {
    let t = Tree::new();
    let mut deepest = t.grant.clone();
    for _ in 0..=atenia_tools::sys::MAX_USAGE_DEPTH + 1 {
        deepest.push("n");
    }
    fs::create_dir_all(&deepest).unwrap();
    let o = sys("disk_usage", &json!({"path": t.root()}));
    assert_eq!(ok(&o)["below"]["truncated"], true);
}
