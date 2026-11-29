//! `atenia-test-agent`: a stand-in for `atenia-agent` (T014) that proves, in
//! the VM scenario `tests/vm/scenarios/task-units.toml`, what taskd's task
//! units are (T013, ADR-0004). It is a test program, installed only on test
//! images; the scenario copies it over `/usr/lib/atenia/atenia-agent`.
//!
//! It runs as the main process of a task's agent service, under the
//! launcher, so it starts with an empty environment, its standard input and
//! output are the channel to taskd and its standard error is the journal. It
//! calls `TaskRuntime1.Hello` and then does what the first word of the
//! task's request says:
//!
//! ```text
//! hold                 wait until SIGTERM or until taskd's end of the channel closes
//! exit <n>             exit with status n
//! finish <outcome> <n> call Finish(outcome, "") and exit with status n
//! threads              start threads until the slice's TasksMax refuses one, then hold
//! oom                  allocate memory until the slice's MemoryMax ends it
//! crash                abort, which must leave no core dump
//! probe <json>         try, from inside the unit, what ADR-0004 says a task unit
//!                      cannot reach; print one `probe {...}` line per group, then hold
//! ```
//!
//! `<json>` gives the targets that exist only outside the unit:
//! `{"uid": u, "session_pid": p, "taskd_pid": p, "home_file": path,
//! "pts": path, "shm": path, "journal": path, "mail": path}`. Every result is
//! `ok` or the name of the error the call failed with.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Map, Value, json};
use zbus::OwnedVariant;
use zbus::fdo::PeerProxy;

const PATH: &str = "/org/atenia/TaskRuntime1";
const INTERFACE: &str = "org.atenia.TaskRuntime1";

/// `agent_failed`, the exit status of a stand-in that cannot do its job.
const FAILED: u8 = 45;

/// The name of an OS error, or `ok`.
fn errno<T>(r: &std::io::Result<T>) -> String {
    let Err(e) = r else {
        return "ok".to_owned();
    };
    let n = e.raw_os_error().unwrap_or_default();
    match n {
        1 => "EPERM",
        2 => "ENOENT",
        3 => "ESRCH",
        6 => "ENXIO",
        13 => "EACCES",
        16 => "EBUSY",
        19 => "ENODEV",
        20 => "ENOTDIR",
        22 => "EINVAL",
        30 => "EROFS",
        38 => "ENOSYS",
        93 => "EPROTONOSUPPORT",
        97 => "EAFNOSUPPORT",
        _ => return format!("E{n}"),
    }
    .to_owned()
}

fn rustix_errno<T>(r: rustix::io::Result<T>) -> String {
    errno(&r.map_err(std::io::Error::from))
}

/// The sorted entry names of a directory, or the error.
fn entries(dir: &str) -> Value {
    match std::fs::read_dir(dir) {
        Ok(rd) => {
            let mut names: Vec<String> = rd
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            json!(names)
        }
        Err(e) => json!(errno::<()>(&Err(e))),
    }
}

fn open_read(path: &str) -> String {
    errno(&File::open(path))
}

fn open_rw(path: &str) -> String {
    errno(&OpenOptions::new().read(true).write(true).open(path))
}

fn print(group: &str, mut fields: Map<String, Value>) {
    fields.insert("probe".to_owned(), json!(group));
    eprintln!("probe {}", Value::Object(fields));
}

macro_rules! fields {
    ($($k:expr => $v:expr),* $(,)?) => {{
        let mut m = Map::new();
        $( m.insert($k.to_string(), json!($v)); )*
        m
    }};
}

fn probe_sockets() {
    use rustix::net::{AddressFamily, SocketType, socket};
    let try_family = |family, kind| rustix_errno(socket(family, kind, None));
    print(
        "sockets",
        fields! {
            "unix" => try_family(AddressFamily::UNIX, SocketType::STREAM),
            "inet" => try_family(AddressFamily::INET, SocketType::STREAM),
            "inet6" => try_family(AddressFamily::INET6, SocketType::DGRAM),
            "netlink" => try_family(AddressFamily::NETLINK, SocketType::RAW),
            "packet" => try_family(AddressFamily::PACKET, SocketType::RAW),
        },
    );
}

fn probe_run(uid: u64) {
    let mut m = fields! { "entries" => entries("/run") };
    for (key, path) in [
        ("session_bus", format!("/run/user/{uid}/bus")),
        ("wayland", format!("/run/user/{uid}/wayland-0")),
        ("pipewire", format!("/run/user/{uid}/pipewire-0")),
        ("user_manager", format!("/run/user/{uid}/systemd/private")),
        ("system_bus", "/run/dbus/system_bus_socket".to_owned()),
        ("llm", "/run/atenia-llm/llm.sock".to_owned()),
        ("journal", "/run/systemd/journal/socket".to_owned()),
        ("varlink", "/run/systemd/io.systemd.Manager".to_owned()),
    ] {
        m.insert(
            key.to_owned(),
            json!(errno(&std::fs::symlink_metadata(&path))),
        );
    }
    print("run", m);
}

fn probe_env() {
    let mut names: Vec<String> = std::env::vars_os()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    names.sort();
    print("env", fields! { "names" => names });
}

fn probe_home(home_file: &str) {
    print(
        "home",
        fields! {
            "file" => open_read(home_file),
            "home" => entries("/home"),
            "root" => entries("/root"),
        },
    );
}

fn probe_pids(uid: u64, session: i32, taskd: i32) {
    // The PIDs in /proc, or the error: an unreadable /proc (the launcher's
    // Landlock domain) is not an empty one.
    let own = match std::fs::read_dir("/proc") {
        Ok(rd) => {
            let mut pids: Vec<u64> = rd
                .filter_map(Result::ok)
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect();
            pids.sort_unstable();
            json!(pids)
        }
        Err(e) => json!(errno::<()>(&Err(e))),
    };
    let kill = |pid: i32| match rustix::process::Pid::from_raw(pid) {
        Some(p) => rustix_errno(rustix::process::test_kill_process(p)),
        None => "EINVAL".to_owned(),
    };
    print(
        "pids",
        fields! {
            "proc" => own,
            "session_root_home" => open_read(&format!("/proc/{session}/root/home")),
            "session_root_bus" => errno(&std::fs::symlink_metadata(format!(
                "/proc/{session}/root/run/user/{uid}/bus"
            ))),
            "kill_taskd" => kill(taskd),
            "kill_session" => kill(session),
        },
    );
}

fn probe_cgroup() {
    print(
        "cgroup",
        fields! {
            "list" => entries("/sys/fs/cgroup"),
            "procs" => open_rw("/sys/fs/cgroup/cgroup.procs"),
            "user_procs" => open_rw("/sys/fs/cgroup/user.slice/cgroup.procs"),
        },
    );
}

fn probe_dev(pts: &str, shm: &str) {
    let mut m = fields! { "entries" => entries("/dev"), "shm_entries" => entries("/dev/shm") };
    for path in [
        "/dev/kvm",
        "/dev/snd/controlC0",
        "/dev/video0",
        "/dev/hidraw0",
        "/dev/input/event0",
        "/dev/vda",
        "/dev/sda",
        "/dev/sr0",
        "/dev/kmsg",
        pts,
        shm,
    ] {
        m.insert(path.to_owned(), json!(open_rw(path)));
    }
    print("dev", m);
}

fn probe_system(journal: &str, mail: &str) {
    print(
        "system",
        fields! {
            "var" => entries("/var"),
            "srv" => entries("/srv"),
            "opt" => entries("/opt"),
            "mnt" => entries("/mnt"),
            "media" => entries("/media"),
            "coredump" => entries("/var/lib/systemd/coredump"),
            "journal" => open_read(journal),
            "mail" => open_read(mail),
        },
    );
}

fn probe_limits() {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .map_or_else(String::new, |l| {
            l.split_whitespace()
                .skip(4)
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        });
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map_or_else(String::new, |v| v.trim().to_owned())
    };
    print(
        "limits",
        fields! {
            "core" => core,
            "no_new_privs" => field("NoNewPrivs:"),
            "seccomp" => field("Seccomp:"),
        },
    );
}

fn probe_kernel() {
    let ring = io_uring::IoUring::new(8).map(|_| ());
    let unshare = nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER)
        .map_err(|e| std::io::Error::from_raw_os_error(e as i32));
    print(
        "kernel",
        fields! {
            "io_uring_setup" => errno(&ring),
            "unshare_user" => errno(&unshare),
            // ProtectSystem= leaves /etc readable; the launcher's Landlock
            // domain allows /usr only.
            "etc_hostname" => open_read("/etc/hostname"),
            "usr_os_release" => open_read("/usr/lib/os-release"),
            "tmp_write" => errno(&File::create("/tmp/atenia-test-agent")),
        },
    );
}

fn probes(json: &str) {
    let p: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    let s = |k: &str| p[k].as_str().unwrap_or("/nonexistent").to_owned();
    let n = |k: &str| p[k].as_u64().unwrap_or(0);
    let pid = |k: &str| i32::try_from(n(k)).unwrap_or(0);
    probe_sockets();
    probe_run(n("uid"));
    probe_env();
    probe_home(&s("home_file"));
    probe_pids(n("uid"), pid("session_pid"), pid("taskd_pid"));
    probe_cgroup();
    probe_dev(&s("pts"), &s("shm"));
    probe_system(&s("journal"), &s("mail"));
    probe_limits();
    probe_kernel();
    eprintln!("probe {{\"probe\":\"done\"}}");
}

/// Starts threads that sleep until one cannot be started; returns how many
/// started.
fn threads() -> usize {
    let mut started = 0;
    while started < 100_000 {
        let spawned = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| std::thread::sleep(Duration::from_secs(3600)));
        match spawned {
            Ok(_) => started += 1,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(11) => break,
            Err(_) => break,
        }
    }
    started
}

/// Allocates and touches memory until the kernel stops it.
fn oom() -> ! {
    let mut kept: Vec<Vec<u8>> = Vec::new();
    loop {
        kept.push(vec![1_u8; 16 * 1024 * 1024]);
        if kept.len().is_multiple_of(16) {
            eprintln!("atenia-test-agent: {} MiB", kept.len() * 16);
        }
    }
}

/// Waits until taskd's end of the channel closes; SIGTERM ends it before
/// that, by its default action. No handler: tokio's signal handling needs a
/// socket pair, and the agent service allows no socket of any family.
async fn hold(peer: &PeerProxy<'_>) -> ExitCode {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if peer.ping().await.is_err() {
            eprintln!("atenia-test-agent: the channel to taskd closed");
            return ExitCode::SUCCESS;
        }
    }
}

async fn run() -> Result<ExitCode, String> {
    let fd = rustix::stdio::stdin()
        .try_clone_to_owned()
        .map_err(|e| format!("stdin: {e}"))?;
    let conn = zbus::connection::Builder::unix_stream(UnixStream::from(fd))
        .p2p()
        .build()
        .await
        .map_err(|e| format!("channel: {e}"))?;
    let runtime = zbus::Proxy::new(&conn, INTERFACE, PATH, INTERFACE)
        .await
        .map_err(|e| e.to_string())?;
    let peer = PeerProxy::builder(&conn)
        .destination(INTERFACE)
        .path(PATH)
        .build()
        .await
        .map_err(|e| e.to_string())?;
    let hello: HashMap<String, OwnedVariant> = runtime
        .call("Hello", &(1_u32,))
        .await
        .map_err(|e| format!("Hello: {e}"))?;
    let request = hello
        .get("request")
        .and_then(|v| v.try_clone().ok())
        .and_then(|v| String::try_from(v).ok())
        .unwrap_or_default();
    let (mode, rest) = request.split_once(' ').unwrap_or((request.as_str(), ""));
    eprintln!("atenia-test-agent: hello, mode {mode}");
    let status = |s: &str| s.trim().parse::<u8>().map_err(|e| format!("status: {e}"));
    match mode {
        "hold" => Ok(hold(&peer).await),
        "exit" => Ok(ExitCode::from(status(rest)?)),
        "finish" => {
            let (outcome, code) = rest.split_once(' ').unwrap_or((rest, "0"));
            let () = runtime
                .call("Finish", &(outcome, ""))
                .await
                .map_err(|e| format!("Finish: {e}"))?;
            Ok(ExitCode::from(status(code)?))
        }
        "threads" => {
            let started = threads();
            print("threads", fields! { "started" => started });
            Ok(hold(&peer).await)
        }
        "oom" => oom(),
        "crash" => std::process::abort(),
        "probe" => {
            probes(rest);
            Ok(hold(&peer).await)
        }
        other => Err(format!("unknown mode {other:?}")),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("atenia-test-agent: {e}");
            ExitCode::from(FAILED)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_named() {
        assert_eq!(errno(&File::open("/nonexistent/x")), "ENOENT");
        assert_eq!(errno(&Ok::<(), std::io::Error>(())), "ok");
    }
}
