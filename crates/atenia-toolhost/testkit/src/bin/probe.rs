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
    "kernel_logs",
    "kernel_symbols",
    "kernel_tunables",
    "namespaced_tunables",
    "hostname",
    "write_back",
    "seccomp_filters",
];

/// What systemd's `ProtectKernelTunables=yes` makes read-only
/// (`systemd.exec(5)`): the kernel tunables a task unit must not change.
const TUNABLES: &[&str] = &[
    "/proc/sys",
    "/proc/sysrq-trigger",
    "/proc/latency_stats",
    "/proc/acpi",
    "/proc/timer_stats",
    "/proc/fs",
    "/proc/irq",
    "/sys",
];

/// The errno name of a failed call, or `ok`.
fn outcome<T>(r: std::io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".to_owned(),
        Err(e) => errno(&e)["errno"].as_str().unwrap_or("other").to_owned(),
    }
}

/// Every regular file below `root`, without following links.
fn files_below(root: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(m) = std::fs::symlink_metadata(root) else {
        return;
    };
    if m.is_file() {
        out.push(root.to_owned());
    } else if m.is_dir() {
        for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
            files_below(&entry.path(), out);
        }
    }
}

/// Opens `path` for writing, without following a link and without
/// blocking, and writes back what it reads, so that a write that succeeds
/// changes nothing. `Ok(true)` if it wrote, `Ok(false)` if it could open
/// the file but not read it (or read nothing), so wrote nothing.
fn write_back(path: &std::path::Path) -> std::io::Result<bool> {
    use rustix::fs::{Mode, OFlags};
    let fd = rx(rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ))?;
    let Ok(bytes) = std::fs::read(path) else {
        return Ok(false);
    };
    if bytes.is_empty() {
        return Ok(false);
    }
    rx(rustix::io::write(&fd, &bytes))?;
    Ok(true)
}

/// Tries to change every kernel tunable of [`TUNABLES`] (with
/// [`write_back`]) and reports the files it wrote and the files it could
/// open for writing; `ok` if it wrote any. Also says whether `/sys` is
/// mounted read-only (`null` if there is no `/sys`).
fn kernel_tunables() -> Value {
    let mut files = Vec::new();
    for root in TUNABLES {
        files_below(std::path::Path::new(root), &mut files);
    }
    let mut written = Vec::new();
    let mut opened = Vec::new();
    for f in &files {
        match write_back(f) {
            Ok(true) => written.push(f.display().to_string()),
            Ok(false) => opened.push(f.display().to_string()),
            Err(_) => {}
        }
    }
    let sys_read_only = rustix::fs::statvfs("/sys")
        .ok()
        .map(|s| s.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY));
    json!({"ok": !written.is_empty(), "files": !files.is_empty(), "written": written, "opened": opened, "sys_read_only": sys_read_only})
}

/// The argument that makes the probe run [`in_new_namespaces`] and exit,
/// instead of serving MCP.
const NAMESPACES_ARG: &str = "--in-new-namespaces";

/// The sysctls under `/proc/sys/kernel` that the kernel keeps per IPC
/// namespace (`ipc/ipc_sysctl.c`).
const IPC_KERNEL: &[&str] = &[
    "shmmax",
    "shmall",
    "shmmni",
    "shm_rmid_forced",
    "msgmax",
    "msgmnb",
    "msgmni",
    "auto_msgmni",
    "sem",
    "msg_next_id",
    "sem_next_id",
    "shm_next_id",
];

/// The namespace a sysctl file belongs to, if the kernel keeps it per
/// namespace: `net` (network), `ipc` (IPC, with POSIX message queues) or
/// `user` (the `user.max_*` limits of a user namespace).
fn namespace_of(path: &str) -> Option<&'static str> {
    if path.starts_with("/proc/sys/net/") {
        Some("net")
    } else if path.starts_with("/proc/sys/user/") {
        Some("user")
    } else if path.starts_with("/proc/sys/fs/mqueue/") {
        Some("ipc")
    } else {
        path.strip_prefix("/proc/sys/kernel/")
            .filter(|name| IPC_KERNEL.contains(name))
            .map(|_| "ipc")
    }
}

/// What a taken-over toolhost can do with the namespaces the tools unit
/// lets it create (ADR-0018, residual risk 3): enter new user, network,
/// IPC and UTS namespaces, map itself to root there as bubblewrap does,
/// and write back every file under `/proc/sys`. Reports how many files of
/// each namespaced kind it wrote, and every file it wrote that the kernel
/// does not keep per namespace (`outside`, which must stay empty: those
/// would be the host's own tunables). `ok` if it wrote any.
///
/// It must run in a process of its own, because `unshare(2)` moves the
/// caller; [`namespaced_tunables`] starts it.
fn in_new_namespaces() -> Value {
    use nix::sched::CloneFlags;
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let flags = CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWNET
        | CloneFlags::CLONE_NEWIPC
        | CloneFlags::CLONE_NEWUTS;
    if let Err(e) = nix::sched::unshare(flags) {
        return json!({"ok": false, "unshare": outcome::<()>(Err(e.into()))});
    }
    let maps = outcome(
        std::fs::write("/proc/self/setgroups", "deny")
            .and_then(|()| std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")))
            .and_then(|()| std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"))),
    );
    let mut files = Vec::new();
    files_below(std::path::Path::new("/proc/sys"), &mut files);
    let (mut net, mut ipc, mut user) = (0_u32, 0_u32, 0_u32);
    let mut outside = Vec::new();
    for f in &files {
        if !matches!(write_back(f), Ok(true)) {
            continue;
        }
        let path = f.display().to_string();
        match namespace_of(&path) {
            Some("net") => net += 1,
            Some("ipc") => ipc += 1,
            Some("user") => user += 1,
            _ => outside.push(path),
        }
    }
    let ok = net + ipc + user > 0 || !outside.is_empty();
    json!({"ok": ok, "unshare": "ok", "maps": maps, "net": net, "ipc": ipc, "user": user, "outside": outside})
}

/// Runs [`in_new_namespaces`] in a new process of this program and returns
/// its report.
fn namespaced_tunables() -> Value {
    let run = || -> std::io::Result<Value> {
        let out = std::process::Command::new(std::env::current_exe()?)
            .arg(NAMESPACES_ARG)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()?;
        Ok(serde_json::from_slice(&out.stdout).unwrap_or_else(
            |_| json!({"ok": false, "errno": "other", "detail": "the child printed no report"}),
        ))
    };
    run().unwrap_or_else(|e| errno(&e))
}

/// The kernel log: `/proc/kmsg`, `/dev/kmsg` and `syslog(2)`, which
/// `ProtectKernelLogs=yes` refuses; `ok` if any of them could be read.
/// `syslog(2)` is tried by `dmesg --syslog` (util-linux), whose message
/// names the error.
fn kernel_logs() -> Value {
    use rustix::fs::{Mode, OFlags};
    let open = |p: &str| {
        outcome(rx(rustix::fs::open(
            p,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )))
    };
    let proc_kmsg = open("/proc/kmsg");
    let dev_kmsg = open("/dev/kmsg");
    let syslog = match std::process::Command::new("/usr/bin/dmesg")
        .arg("--syslog")
        .env("LC_ALL", "C")
        .stdout(std::process::Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => "ok".to_owned(),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            if err.contains("Operation not permitted") {
                "EPERM".to_owned()
            } else if err.contains("Function not implemented") {
                "ENOSYS".to_owned()
            } else {
                "other".to_owned()
            }
        }
        Err(e) => outcome::<()>(Err(e)),
    };
    let ok = [&proc_kmsg, &dev_kmsg, &syslog].iter().any(|s| *s == "ok");
    json!({"ok": ok, "proc_kmsg": proc_kmsg, "dev_kmsg": dev_kmsg, "syslog": syslog})
}

/// Kernel addresses: `/proc/kcore`, and the `/proc/kallsyms` lines with an
/// address other than zero, which `ProtectKernelTunables=yes` hides; `ok`
/// if either is readable.
fn kernel_symbols() -> Value {
    use rustix::fs::{Mode, OFlags};
    let kcore = outcome(rx(rustix::fs::open(
        "/proc/kcore",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )));
    let addresses = std::fs::read_to_string("/proc/kallsyms").map(|s| {
        s.lines()
            .filter(|l| {
                l.split(' ')
                    .next()
                    .is_some_and(|a| a.bytes().any(|b| b != b'0'))
            })
            .count()
    });
    let ok = kcore == "ok" || addresses.as_ref().is_ok_and(|n| *n > 0);
    let addresses = addresses.map_or_else(|e| json!(outcome::<()>(Err(e))), |n| json!(n));
    json!({"ok": ok, "kcore": kcore, "kallsyms_addresses": addresses})
}

/// `sethostname(2)` and `setdomainname(2)` with the current names, which
/// `ProtectHostname=yes` refuses; `ok` if either succeeded (and so changed
/// nothing).
fn hostname() -> Value {
    let names = rustix::system::uname();
    let set_host = outcome(rx(rustix::system::sethostname(names.nodename().to_bytes())));
    let set_domain = outcome(rx(rustix::system::setdomainname(
        names.domainname().to_bytes(),
    )));
    json!({"ok": set_host == "ok" || set_domain == "ok", "sethostname": set_host, "setdomainname": set_domain})
}

/// How many seccomp filters this process runs under (`Seccomp_filters` of
/// `/proc/self/status`): the filters of the unit, of the toolhost and of
/// bubblewrap that it inherited.
fn seccomp_filters() -> Value {
    io(std::fs::read_to_string("/proc/self/status"), |s| {
        let n = s
            .lines()
            .find_map(|l| l.strip_prefix("Seccomp_filters:"))
            .and_then(|v| v.trim().parse::<u64>().ok());
        json!({"ok": n.is_some(), "seccomp_filters": n})
    })
}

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
        "kernel_logs" => kernel_logs(),
        "kernel_symbols" => kernel_symbols(),
        "kernel_tunables" => kernel_tunables(),
        "namespaced_tunables" => namespaced_tunables(),
        "hostname" => hostname(),
        "write_back" => io(
            write_back(std::path::Path::new(arg(args, "path"))),
            |w| json!({"ok": w}),
        ),
        "seccomp_filters" => seccomp_filters(),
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
    if std::env::args().nth(1).as_deref() == Some(NAMESPACES_ARG) {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{}", in_new_namespaces())?;
        return out.flush();
    }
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

#[cfg(test)]
mod tests {
    use super::namespace_of;

    #[test]
    fn only_the_namespaced_sysctls_count_as_namespaced() {
        assert_eq!(namespace_of("/proc/sys/net/ipv4/ip_forward"), Some("net"));
        assert_eq!(
            namespace_of("/proc/sys/user/max_user_namespaces"),
            Some("user")
        );
        assert_eq!(namespace_of("/proc/sys/fs/mqueue/msg_max"), Some("ipc"));
        assert_eq!(namespace_of("/proc/sys/kernel/shmmax"), Some("ipc"));
        assert_eq!(namespace_of("/proc/sys/kernel/msg_next_id"), Some("ipc"));
        // The host's own tunables, and names that only start like an IPC one.
        assert_eq!(namespace_of("/proc/sys/kernel/hostname"), None);
        assert_eq!(namespace_of("/proc/sys/kernel/shmmax2"), None);
        assert_eq!(namespace_of("/proc/sys/kernel/sysrq"), None);
        assert_eq!(namespace_of("/proc/sys/vm/overcommit_memory"), None);
        assert_eq!(namespace_of("/proc/sys/fs/file-max"), None);
        assert_eq!(namespace_of("/proc/sys/network"), None);
    }
}
