//! `atenia-test-probe`: an MCP server (revision `2026-07-28`, stdio) for the
//! VM scenario of the tool sandbox (T020). Every action tries one thing and
//! reports what the kernel answered, as a JSON text block:
//! `{"ok": true, ...}` or `{"ok": false, "errno": "EPERM", ...}`.
//!
//! It is a test program: it trusts its input and is installed only on test
//! images (package `atenia-toolhost-testkit`).

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::os::fd::AsFd;

use rustix::net::{AddressFamily, SocketAddrUnix, SocketType};
use serde_json::{Value, json};

const ACTIONS: &[&str] = &[
    "echo",
    "read_file",
    "write_file",
    "list_dir",
    "socket_inet",
    "socket_netlink",
    "bind_tcp",
    "connect_abstract",
    "kill_forwarder",
    "ptrace_forwarder",
    "hard_link",
    "io_uring",
    "unshare_user",
    "proxy_connect",
    "pids",
    "connect_unix",
    "write_any",
    "set_id",
];

fn errno(e: &std::io::Error) -> Value {
    let name = match e.raw_os_error() {
        Some(1) => "EPERM",
        Some(2) => "ENOENT",
        Some(13) => "EACCES",
        Some(18) => "EXDEV",
        Some(22) => "EINVAL",
        Some(30) => "EROFS",
        Some(38) => "ENOSYS",
        Some(97) => "EAFNOSUPPORT",
        Some(104) => "ECONNRESET",
        Some(111) => "ECONNREFUSED",
        _ => "other",
    };
    json!({"ok": false, "errno": name, "detail": e.to_string()})
}

fn io<T>(r: std::io::Result<T>, ok: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(v) => ok(v),
        Err(e) => errno(&e),
    }
}

fn rx<T>(r: rustix::io::Result<T>) -> std::io::Result<T> {
    r.map_err(std::io::Error::from)
}

fn arg<'a>(args: &'a Value, key: &str) -> &'a str {
    args.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// The forwarder: the probe's child (the launcher started it, then became
/// the probe).
fn forwarder_pid() -> Option<i32> {
    let me = std::process::id().to_string();
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // pid (comm) state ppid ...
        let after = stat.rsplit_once(") ").map_or("", |x| x.1);
        if after.split(' ').nth(1) == Some(me.as_str()) {
            return Some(pid);
        }
    }
    None
}

fn proxy_connect(args: &Value) -> Value {
    let Ok(proxy) = std::env::var("HTTPS_PROXY") else {
        return json!({"ok": false, "errno": "none", "detail": "HTTPS_PROXY is not set"});
    };
    let target = format!(
        "{}:{}",
        arg(args, "host"),
        args.get("port").and_then(Value::as_u64).unwrap_or(443)
    );
    let run = || -> std::io::Result<Value> {
        let mut s = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3128))?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(20)))?;
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())?;
        let mut reader = BufReader::new(s.try_clone()?);
        let mut status = String::new();
        reader.read_line(&mut status)?;
        let mut line = String::new();
        while reader.read_line(&mut line)? > 2 {
            line.clear();
        }
        let mut echo = String::new();
        if status.contains(" 200 ") {
            s.write_all(b"ping\n")?;
            reader.read_line(&mut echo)?;
        }
        Ok(
            json!({"ok": status.contains(" 200 "), "proxy": proxy, "status": status.trim_end(), "echo": echo.trim_end()}),
        )
    };
    run().unwrap_or_else(|e| errno(&e))
}

/// The file-system actions, or `None` for any other name.
fn act_fs(name: &str, args: &Value) -> Option<Value> {
    Some(match name {
        "read_file" => io(
            std::fs::read(arg(args, "path")),
            |b| json!({"ok": true, "bytes": b.len()}),
        ),
        // `write_any` is the same write under an action whose manifest
        // declares no path pointer, so capd sees no path and only the
        // sandbox can stop it.
        "write_file" | "write_any" => io(
            std::fs::create_dir_all(
                std::path::Path::new(arg(args, "path"))
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("/")),
            )
            .and_then(|()| std::fs::write(arg(args, "path"), arg(args, "text"))),
            |()| json!({"ok": true}),
        ),
        "list_dir" => io(std::fs::read_dir(arg(args, "path")), |d| {
            let mut names: Vec<String> = d
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            json!({"ok": true, "names": names})
        }),
        // Creates `from` (in the sandbox's own /tmp), then links it.
        "hard_link" => io(
            std::fs::write(arg(args, "from"), "x")
                .and_then(|()| std::fs::hard_link(arg(args, "from"), arg(args, "to"))),
            |()| json!({"ok": true}),
        ),
        // systemd's RestrictSUIDSGID=yes, which the tool sandbox's seccomp
        // profile provides (ADR-0018): adding a set-ID bit, creating a file
        // with one, and openat2. `ok` only if all three succeeded.
        "set_id" => {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let dir = std::path::Path::new(arg(args, "dir"));
            let outcome = |r: std::io::Result<()>| match r {
                Ok(()) => "ok".to_owned(),
                Err(e) => errno(&e)["errno"].as_str().unwrap_or("other").to_owned(),
            };
            let file = dir.join("suid");
            let chmod = outcome(std::fs::write(&file, "x").and_then(|()| {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o4755))
            }));
            let create = outcome(
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o2755)
                    .open(dir.join("sgid"))
                    .map(drop),
            );
            let openat2 = outcome(
                rx(rustix::fs::openat2(
                    rustix::fs::CWD,
                    dir,
                    rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
                    rustix::fs::Mode::empty(),
                    rustix::fs::ResolveFlags::empty(),
                ))
                .map(drop),
            );
            let ok = chmod == "ok" && create == "ok" && openat2 == "ok";
            json!({"ok": ok, "chmod": chmod, "create": create, "openat2": openat2})
        }
        _ => return None,
    })
}

fn act(name: &str, args: &Value, raw: &str) -> Value {
    if let Some(v) = act_fs(name, args) {
        return v;
    }
    match name {
        "echo" => json!({"ok": true, "raw": raw}),
        // A socket on a path, such as the system bus.
        "connect_unix" => io(
            std::os::unix::net::UnixStream::connect(arg(args, "path")),
            |_| json!({"ok": true}),
        ),
        "socket_inet" => io(
            rx(rustix::net::socket(
                AddressFamily::INET,
                SocketType::STREAM,
                None,
            )),
            |_| json!({"ok": true}),
        ),
        "socket_netlink" => io(
            rx(rustix::net::socket(
                AddressFamily::NETLINK,
                SocketType::DGRAM,
                None,
            )),
            |_| json!({"ok": true}),
        ),
        "bind_tcp" => {
            let port = u16::try_from(args.get("port").and_then(Value::as_u64).unwrap_or(8080))
                .unwrap_or(8080);
            io(
                std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
                |_| json!({"ok": true}),
            )
        }
        "connect_abstract" => {
            let run = || -> std::io::Result<()> {
                let fd = rx(rustix::net::socket(
                    AddressFamily::UNIX,
                    SocketType::STREAM,
                    None,
                ))?;
                let addr = rx(SocketAddrUnix::new_abstract_name(
                    arg(args, "name").as_bytes(),
                ))?;
                rx(rustix::net::connect(fd.as_fd(), &addr))
            };
            io(run(), |()| json!({"ok": true}))
        }
        "kill_forwarder" | "ptrace_forwarder" => {
            let Some(pid) = forwarder_pid() else {
                return json!({"ok": false, "errno": "none", "detail": "no forwarder"});
            };
            let npid = nix::unistd::Pid::from_raw(pid);
            let r = if name == "kill_forwarder" {
                nix::sys::signal::kill(npid, nix::sys::signal::Signal::SIGTERM)
            } else {
                nix::sys::ptrace::attach(npid)
            };
            io(
                r.map_err(std::io::Error::from),
                |()| json!({"ok": true, "pid": pid}),
            )
        }
        "io_uring" => io(io_uring::IoUring::new(8), |_| json!({"ok": true})),
        "unshare_user" => io(
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER)
                .map_err(std::io::Error::from),
            |()| json!({"ok": true}),
        ),
        "proxy_connect" => proxy_connect(args),
        "pids" => io(std::fs::read_dir("/proc"), |d| {
            let mut pids: Vec<u32> = d
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect();
            pids.sort_unstable();
            json!({"ok": true, "pids": pids})
        }),
        _ => json!({"ok": false, "errno": "none", "detail": "unknown action"}),
    }
}

fn reply(out: &mut impl Write, id: &Value, result: &Value) -> std::io::Result<()> {
    writeln!(
        out,
        "{}",
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    )?;
    out.flush()
}

fn main() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    let mut line = String::new();
    let mut reader = stdin.lock();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let Ok(msg) = serde_json::from_str::<Value>(line.trim_end()) else {
            continue;
        };
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        match msg.get("method").and_then(Value::as_str) {
            Some("server/discover") => reply(
                &mut out,
                &id,
                &json!({"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private"}),
            )?,
            Some("tools/list") => {
                let tools: Vec<Value> = ACTIONS
                    .iter()
                    .map(|a| json!({"name": a, "inputSchema": {"type": "object"}}))
                    .collect();
                reply(
                    &mut out,
                    &id,
                    &json!({"resultType": "complete", "ttlMs": 0, "cacheScope": "private", "tools": tools}),
                )?;
            }
            Some("tools/call") => {
                let params = msg.get("params").cloned().unwrap_or(Value::Null);
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                // The toolhost writes `arguments` last in the line; the raw
                // text is what lies between `"arguments":` and the two
                // closing braces.
                let t = line.trim_end();
                let raw = t
                    .rfind("\"arguments\":")
                    .and_then(|i| t.get(i + 12..t.len().saturating_sub(2)))
                    .unwrap_or_default();
                let result = act(name, &args, raw);
                let is_error = result.get("ok") != Some(&Value::Bool(true));
                reply(
                    &mut out,
                    &id,
                    &json!({"resultType": "complete", "content": [{"type": "text", "text": result.to_string()}], "isError": is_error}),
                )?;
            }
            _ => {
                if !id.is_null() {
                    writeln!(
                        out,
                        "{}",
                        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "Method not found"}})
                    )?;
                    out.flush()?;
                }
            }
        }
    }
}
