//! The system information tool, `sys` (manifest `data/tools/sys.toml`).
//! Every action is read-only.
//!
//! | Action | Arguments | Reports |
//! |---|---|---|
//! | `overview` | none | operating system, kernel, uptime, load, memory, CPUs, the system's file system |
//! | `disk_usage` | `path` | the file system that holds `path`, and how much lies below it |
//!
//! **What it can see.** The tool runs in its own PID and network namespaces,
//! with a fresh `/proc`, no `/sys`, no `/var` and no `/etc` (ADR-0004,
//! ADR-0006). It reads only what is the same inside that sandbox as outside:
//! `/usr/lib/os-release`, `/proc/sys/kernel/osrelease`, `/proc/uptime`,
//! `/proc/loadavg`, `/proc/meminfo` and `/proc/cpuinfo` (which the kernel
//! keeps for the whole machine), and `statvfs(3)` of `/usr` and of granted
//! paths. Host processes, network interfaces and the package database are
//! not in its view, so it offers no action for them (docs/reference/tools.md).

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::mcp::{Outcome, Tool, ToolSpec, arguments};
use crate::path::{self, FsError, Mount, file_type};

/// The most entries `disk_usage` counts below a path.
pub const MAX_USAGE_ENTRIES: usize = 100_000;

/// The deepest `disk_usage` goes below a path.
pub const MAX_USAGE_DEPTH: usize = 64;

/// The largest system file the tool reads.
const MAX_PROC_BYTES: u64 = 1024 * 1024;

/// The system information tool, reading files below `root` (`/` in the
/// program; a fixture directory in tests).
#[derive(Debug, Clone)]
pub struct Sys {
    root: std::path::PathBuf,
}

impl Default for Sys {
    fn default() -> Self {
        Self {
            root: std::path::PathBuf::from("/"),
        }
    }
}

impl Sys {
    /// A tool that reads `/usr/lib/os-release`, `/proc/...` and `/usr` below
    /// `root` instead of `/`.
    #[must_use]
    pub fn with_root(root: impl Into<std::path::PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn read(&self, rel: &str) -> Option<String> {
        use std::io::Read;
        let mut s = String::new();
        std::fs::File::open(self.root.join(rel))
            .ok()?
            .take(MAX_PROC_BYTES)
            .read_to_string(&mut s)
            .ok()?;
        Some(s)
    }

    fn overview(&self) -> Outcome {
        let os = self.read("usr/lib/os-release").map(|t| os_release(&t));
        let kernel = self
            .read("proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_owned());
        let uptime = self.read("proc/uptime").and_then(|t| uptime_seconds(&t));
        let load = self.read("proc/loadavg").and_then(|t| loadavg(&t));
        let memory = self.read("proc/meminfo").map(|t| meminfo(&t));
        let cpus = self.read("proc/cpuinfo").map(|t| cpuinfo(&t));
        let system_fs = rustix::fs::statvfs(self.root.join("usr"))
            .ok()
            .map(|s| fs_usage(&s));
        Outcome::ok(json!({
            "os": os,
            "kernel": kernel,
            "uptime_s": uptime,
            "load": load,
            "memory": memory,
            "cpus": cpus,
            "system_fs": system_fs,
        }))
    }
}

/// The fields of `os-release(5)` the tool reports, unquoted.
#[must_use]
pub fn os_release(text: &str) -> Value {
    let mut out = Map::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if !matches!(k, "NAME" | "PRETTY_NAME" | "ID" | "VERSION_ID" | "BUILD_ID") {
            continue;
        }
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(v);
        out.insert(k.to_ascii_lowercase(), Value::String(v.to_owned()));
    }
    Value::Object(out)
}

/// Seconds since boot, from `/proc/uptime`.
#[must_use]
pub fn uptime_seconds(text: &str) -> Option<u64> {
    let first = text.split_whitespace().next()?;
    let whole = first.split('.').next()?;
    whole.parse().ok()
}

/// The 1, 5 and 15 minute load averages, from `/proc/loadavg`.
#[must_use]
pub fn loadavg(text: &str) -> Option<Value> {
    let v: Vec<f64> = text
        .split_whitespace()
        .take(3)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (v.len() == 3).then(|| json!({"1m": v[0], "5m": v[1], "15m": v[2]}))
}

/// Total and available memory and swap in bytes, from `/proc/meminfo`.
#[must_use]
pub fn meminfo(text: &str) -> Value {
    let mut out = Map::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = match k.trim() {
            "MemTotal" => "total_bytes",
            "MemAvailable" => "available_bytes",
            "SwapTotal" => "swap_total_bytes",
            "SwapFree" => "swap_free_bytes",
            _ => continue,
        };
        let mut parts = v.split_whitespace();
        let (Some(n), unit) = (
            parts.next().and_then(|n| n.parse::<u64>().ok()),
            parts.next(),
        ) else {
            continue;
        };
        let bytes = if unit == Some("kB") {
            n.saturating_mul(1024)
        } else {
            n
        };
        out.insert(key.to_owned(), json!(bytes));
    }
    Value::Object(out)
}

/// The number of logical CPUs and the first model name, from
/// `/proc/cpuinfo`.
#[must_use]
pub fn cpuinfo(text: &str) -> Value {
    let mut count = 0u32;
    let mut model = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "processor" => count += 1,
            "model name" if model.is_none() => model = Some(v.trim().to_owned()),
            _ => {}
        }
    }
    json!({"logical": count, "model": model})
}

fn fs_usage(s: &rustix::fs::StatVfs) -> Value {
    let block = s.f_frsize;
    json!({
        "total_bytes": s.f_blocks.saturating_mul(block),
        "free_bytes": s.f_bfree.saturating_mul(block),
        "available_bytes": s.f_bavail.saturating_mul(block),
        "read_only": s.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathArgs {
    path: String,
}

/// What lies below one directory.
#[derive(Debug, Default)]
struct Usage {
    files: u64,
    directories: u64,
    other: u64,
    apparent_bytes: u64,
    allocated_bytes: u64,
    entries: usize,
    truncated: bool,
    skipped_mounts: u64,
    unreadable: u64,
}

impl Usage {
    fn walk(&mut self, dir: &OwnedFd, mount: &Mount, depth: usize) {
        if self.truncated {
            return;
        }
        if depth > MAX_USAGE_DEPTH {
            self.truncated = true;
            return;
        }
        let Ok((names, not_utf8)) = path::entries(dir) else {
            self.unreadable += 1;
            return;
        };
        self.other += not_utf8 as u64;
        for name in names {
            self.entries += 1;
            if self.entries > MAX_USAGE_ENTRIES {
                self.truncated = true;
                return;
            }
            let Ok(st) = rustix::fs::statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) else {
                self.unreadable += 1;
                continue;
            };
            // A directory's mount is checked on the open directory below;
            // any other entry can be a mount point too (a bind mount of one
            // file), whose size is not this tree's.
            if file_type(&st) != FileType::Directory {
                match mount.holds_entry(dir, &name) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.skipped_mounts += 1;
                        continue;
                    }
                    Err(_) => {
                        self.unreadable += 1;
                        continue;
                    }
                }
            }
            self.allocated_bytes = self
                .allocated_bytes
                .saturating_add(u64::try_from(st.st_blocks).unwrap_or(0).saturating_mul(512));
            match file_type(&st) {
                FileType::RegularFile => {
                    self.files += 1;
                    self.apparent_bytes = self
                        .apparent_bytes
                        .saturating_add(u64::try_from(st.st_size).unwrap_or(0));
                }
                FileType::Directory => {
                    self.directories += 1;
                    match path::open_entry(
                        dir,
                        OsStr::new(&name),
                        OFlags::RDONLY | OFlags::DIRECTORY,
                        Mode::empty(),
                    ) {
                        Ok(sub) if mount.holds(&sub) => self.walk(&sub, mount, depth + 1),
                        Ok(_) => self.skipped_mounts += 1,
                        Err(_) => self.unreadable += 1,
                    }
                }
                _ => self.other += 1,
            }
        }
    }
}

fn disk_usage(p: &str) -> Result<Outcome, Outcome> {
    let gp = path::parse(p).map_err(|e| e.outcome())?;
    let fd = path::open_any(&gp).map_err(|e| e.outcome())?;
    let vfs = rustix::fs::fstatvfs(&fd).map_err(|e| FsError::sys("statvfs", p, e).outcome())?;
    let st = rustix::fs::fstat(&fd).map_err(|e| FsError::sys("stat", p, e).outcome())?;
    let mut below = Value::Null;
    if file_type(&st) == FileType::Directory {
        let dir = path::open_dir(&gp).map_err(|e| e.outcome())?;
        let mount = Mount::of(dir.as_fd()).map_err(|e| FsError::sys("stat", p, e).outcome())?;
        let mut u = Usage::default();
        u.walk(&dir, &mount, 0);
        below = json!({
            "files": u.files,
            "directories": u.directories,
            "other": u.other,
            "apparent_bytes": u.apparent_bytes,
            "allocated_bytes": u.allocated_bytes,
            "truncated": u.truncated,
            "skipped": {"mounts": u.skipped_mounts, "unreadable": u.unreadable},
        });
    }
    Ok(Outcome::ok(json!({
        "path": gp.as_str(),
        "type": path::kind(file_type(&st)),
        "file_system": fs_usage(&vfs),
        "below": below,
    })))
}

impl Tool for Sys {
    fn server_name(&self) -> &'static str {
        "atenia-tool-sys"
    }

    fn tools(&self) -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "overview",
                description: "Operating system, kernel release, uptime, load averages, memory, CPUs and the space on the system's file system.",
                input_schema: json!({"type": "object", "properties": {}, "additionalProperties": false}),
            },
            ToolSpec {
                name: "disk_usage",
                description: "Size and free space of the file system that holds a path, and the number and size of the files below it (never following links or entering other file systems).",
                input_schema: json!({"type": "object", "properties": {"path": {"type": "string", "description": "An absolute path, with no '.' or '..' components"}}, "required": ["path"], "additionalProperties": false}),
            },
        ]
    }

    fn call(&mut self, name: &str, args: &Value) -> Option<Outcome> {
        Some(match name {
            "overview" => match arguments::<Empty>(args) {
                Ok(Empty {}) => self.overview(),
                Err(e) => e,
            },
            "disk_usage" => arguments::<PathArgs>(args)
                .and_then(|a| disk_usage(&a.path))
                .unwrap_or_else(|e| e),
            _ => return None,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use serde_json::json;

    use super::{cpuinfo, loadavg, meminfo, os_release, uptime_seconds};

    #[test]
    fn system_files_parse() {
        assert_eq!(
            os_release(
                "NAME=\"Arch Linux\"\nPRETTY_NAME='Arch Linux'\nID=arch\nBUILD_ID=rolling\nHOME_URL=x\n"
            ),
            json!({"name": "Arch Linux", "pretty_name": "Arch Linux", "id": "arch", "build_id": "rolling"})
        );
        assert_eq!(uptime_seconds("12345.67 4000.00\n"), Some(12345));
        assert_eq!(uptime_seconds(""), None);
        assert_eq!(
            loadavg("0.50 1.25 2.00 1/123 4567\n"),
            Some(json!({"1m": 0.5, "5m": 1.25, "15m": 2.0}))
        );
        assert_eq!(loadavg("x y z"), None);
        assert_eq!(
            meminfo(
                "MemTotal:       2048 kB\nMemFree: 1 kB\nMemAvailable:   1024 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
            ),
            json!({"total_bytes": 2_097_152, "available_bytes": 1_048_576, "swap_total_bytes": 0, "swap_free_bytes": 0})
        );
        assert_eq!(
            cpuinfo(
                "processor\t: 0\nmodel name\t: Test CPU\n\nprocessor\t: 1\nmodel name\t: Test CPU\n"
            ),
            json!({"logical": 2, "model": "Test CPU"})
        );
    }
}
