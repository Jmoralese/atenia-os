//! `atenia-test-drive`: a stand-in for taskd (T012, T013) in the VM scenario
//! of the tool sandbox (T020). It does what `docs/architecture/dbus/internal.md`
//! says taskd does around a tool call, and nothing more:
//!
//! ```text
//! atenia-test-drive run <spec.json>            issue, start units, check and call
//! atenia-test-drive listen <ip:port>           a TCP echo server that prints "accepted"
//! atenia-test-drive listen-unix <path>         the same on a UNIX socket path
//! atenia-test-drive listen-abstract <name>     the same on an abstract UNIX socket
//! atenia-test-drive watch-opens <dir>          (root) the files below <dir> that
//!                                              tools and egress units open
//! ```
//!
//! `run` must itself run as `atenia-taskd.service` of the person's user
//! manager, because capd answers only that unit. It:
//!
//! 1. fills in the identity (`dev`, `ino`, `mount_id`) of every grant path,
//!    issues the grant with `Capabilities1.Issue` on the system bus;
//! 2. applies the spec's `after_issue` changes (a grant root replaced by a
//!    symbolic link after the decision, ADR-0006 confirmation);
//! 3. starts `atenia-egress-<id>.service` (when the spec has egress hosts) and
//!    `atenia-tools-<id>.service` with `systemd-run --user --pipe` and the
//!    properties of ADR-0004, each with one end of a socket pair as its
//!    standard input and output, and the launcher as `ExecStart=`; the tools
//!    unit's launcher checks the identity of every bound root and every mask
//!    before the toolhost runs (`--expect`, `--masked`), unless the spec sets
//!    `"unit_checks": false` so that the toolhost's own check is what is
//!    tested;
//! 4. configures both over peer-to-peer D-Bus;
//! 5. for each call, asks capd (`Check`); only on `allow` it opens the call
//!    on the egress proxy and forwards capd's check ID and canonical
//!    arguments to `ToolHost1.Call`;
//! 6. with egress, connects to the tool's egress socket itself while no
//!    call is open and reports what the proxy answered (`idle_connect`).
//!
//! It prints one JSON line per step. It is a test program and is installed
//! only on test images.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;

use atenia_proto::dbus::capabilities::{Capabilities1Proxy, CheckResponse};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use zbus::OwnedVariant as OwnedValue;
use zbus::connection::Builder;
use zbus::proxy;
use zbus::proxy::CacheProperties;

#[proxy(
    interface = "org.atenia.ToolHost1",
    default_path = "/org/atenia/ToolHost1"
)]
trait ToolHost1 {
    fn configure(
        &self,
        task_id: &str,
        scope_json: &str,
        options: HashMap<String, OwnedValue>,
    ) -> zbus::Result<HashMap<String, OwnedValue>>;
    fn list_tools(&self) -> zbus::Result<String>;
    fn call(
        &self,
        check_id: &str,
        tool: &str,
        name: &str,
        canonical_arguments: &str,
    ) -> zbus::Result<(String, String)>;
    fn shutdown(&self) -> zbus::Result<()>;
}

#[proxy(interface = "org.atenia.Egress1", default_path = "/org/atenia/Egress1")]
trait Egress1 {
    fn configure(
        &self,
        task_id: &str,
        tools_hosts: Vec<(String, Vec<(String, u16)>)>,
    ) -> zbus::Result<HashMap<String, OwnedValue>>;
    fn open(&self, tool: &str, check_id: &str) -> zbus::Result<()>;
    fn close(&self, check_id: &str) -> zbus::Result<()>;
}

const LIB: &str = "/usr/lib/atenia";

/// The baseline of every task service (ADR-0004, "Confinement"), except
/// `RestrictSUIDSGID=yes`, `ProtectKernelTunables=yes`,
/// `ProtectKernelLogs=yes` and `ProtectHostname=yes`, which the tools unit
/// cannot have because bubblewrap could not start under them (ADR-0018) and
/// [`EGRESS`] adds.
const BASELINE: &[&str] = &[
    "NoNewPrivileges=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "SystemCallArchitectures=native",
    "UMask=0077",
    "LimitCORE=0",
    "ProtectSystem=strict",
    "ProtectHome=tmpfs",
    "PrivateTmp=yes",
    "TemporaryFileSystem=/var:ro /srv:ro /opt:ro /mnt:ro /media:ro",
    "InaccessiblePaths=-/var/lib/systemd/coredump -/var/log/journal",
    "PrivateDevices=yes",
    "TemporaryFileSystem=/dev/shm",
    "InaccessiblePaths=/dev/pts -/dev/mqueue -/dev/hugepages",
    "TemporaryFileSystem=/run",
    "PrivatePIDs=yes",
    "InaccessiblePaths=/sys/fs/cgroup",
    "ProtectKernelModules=yes",
    "ProtectClock=yes",
    "PrivateIPC=yes",
];

/// The tools unit (ADR-0004, "Per service"), with the system-call filter
/// T020 tuned: `@system-service @mount`, plus `@sandbox` for the launcher's
/// Landlock calls and bubblewrap's seccomp, minus `io_uring`, and minus the
/// calls the settings ADR-0018 drops would have refused; and `/sys`
/// read-only, the half of `ProtectKernelTunables=yes` that leaves the
/// unit's `/proc` alone, so bubblewrap can still mount a new one (ADR-0018).
const TOOLS: &[&str] = &[
    "ReadOnlyPaths=/sys",
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
    "RestrictNamespaces=user mnt pid net ipc uts cgroup",
    "SystemCallFilter=@system-service @mount @sandbox",
    "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register",
    "SystemCallFilter=~syslog sethostname setdomainname",
    // A call the filter refuses fails with EPERM, like the sandbox's own
    // seccomp profile, instead of killing the tool server with SIGSYS.
    "SystemCallErrorNumber=EPERM",
    "MemoryDenyWriteExecute=no",
];

/// The egress unit (ADR-0004, "Per service").
const EGRESS: &[&str] = &[
    "RestrictSUIDSGID=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelLogs=yes",
    "ProtectHostname=yes",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "RestrictNamespaces=yes",
    "SystemCallFilter=@system-service @sandbox",
    "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register",
    "MemoryDenyWriteExecute=yes",
];

fn out(v: &Value) {
    println!("{v}");
}

type Res<T> = Result<T, String>;

fn e(what: &str) -> impl Fn(zbus::Error) -> String + '_ {
    move |err| format!("{what}: {err}")
}

/// Fills in `dev`, `ino` and `mount_id` of each path from the file system.
fn identify(scope: &mut Value) -> Res<()> {
    let Some(paths) = scope.get_mut("paths").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for p in paths {
        let path = p
            .get("path")
            .and_then(Value::as_str)
            .ok_or("a path without path")?
            .to_owned();
        let m = std::fs::symlink_metadata(&path).map_err(|err| format!("{path}: {err}"))?;
        let stx = rustix::fs::statx(
            rustix::fs::CWD,
            path.as_str(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            rustix::fs::StatxFlags::MNT_ID,
        )
        .map_err(|err| format!("{path}: {err}"))?;
        p["dev"] = json!(m.dev());
        p["ino"] = json!(m.ino());
        p["mount_id"] = json!(stx.stx_mnt_id);
    }
    Ok(())
}

/// Starts a transient service of the user manager with `props`, whose
/// standard input and output are one end of a new socket pair; returns the
/// other end and the `systemd-run` child.
fn start_unit(
    unit: &str,
    props: &[String],
    command: &[String],
) -> Res<(std::os::unix::net::UnixStream, Child)> {
    let (mine, theirs) = std::os::unix::net::UnixStream::pair().map_err(|err| err.to_string())?;
    let theirs_out: OwnedFd = theirs.try_clone().map_err(|err| err.to_string())?.into();
    let mut cmd = Command::new("systemd-run");
    cmd.args(["--user", "--pipe", "--quiet", "--collect", "--unit", unit]);
    for p in props {
        cmd.arg("-p").arg(p);
    }
    cmd.arg("--").args(command);
    cmd.stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::from(theirs_out))
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    let child = cmd.spawn().map_err(|err| format!("systemd-run: {err}"))?;
    Ok((mine, child))
}

async fn p2p(stream: std::os::unix::net::UnixStream) -> Res<zbus::Connection> {
    stream
        .set_nonblocking(true)
        .map_err(|err| err.to_string())?;
    Builder::unix_stream(stream)
        .p2p()
        .build()
        .await
        .map_err(e("p2p"))
}

/// Replaces each `{"link": path, "target": t}` of the spec's `after_issue`
/// by a symbolic link to `t`, keeping the original at `<path>.orig`.
fn after_issue(spec: &Value) -> Res<()> {
    for change in spec["after_issue"].as_array().into_iter().flatten() {
        let path = change["link"].as_str().ok_or("after_issue: link")?;
        let target = change["target"].as_str().ok_or("after_issue: target")?;
        std::fs::rename(path, format!("{path}.orig")).map_err(|err| format!("{path}: {err}"))?;
        std::os::unix::fs::symlink(target, path).map_err(|err| format!("{path}: {err}"))?;
        out(&json!({"step": "after_issue", "link": path, "target": target}));
    }
    Ok(())
}

/// Connects to a tool's egress socket while no call to it is open, as a
/// tool server that prefetches would, and returns the proxy's first line
/// ("" when it closed the connection without answering).
async fn idle_connect(socket: &str, target: &str) -> String {
    let attempt = async {
        let mut s = tokio::net::UnixStream::connect(socket).await.ok()?;
        s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .ok()?;
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line).await.ok()?;
        Some(line.trim_end().to_owned())
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), attempt)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Runs the probe itself as the main program of a unit with the tools
/// unit's properties and launcher (ADR-0004), without bubblewrap, sends it
/// the spec's `unit_probes` as `tools/call` lines and prints each result:
/// what any process of the tools unit, the toolhost included, can reach.
async fn unit_probes(task: &str, spec: &Value) -> Res<()> {
    let probes = spec["unit_probes"].as_array().cloned().unwrap_or_default();
    if probes.is_empty() {
        return Ok(());
    }
    let props: Vec<String> = BASELINE
        .iter()
        .chain(TOOLS)
        .map(|s| (*s).to_owned())
        .collect();
    let cmd: Vec<String> = [
        format!("{LIB}/atenia-sandbox-exec"),
        "unit".to_owned(),
        "--no-fs".to_owned(),
        "--tcp-bind".to_owned(),
        "3128".to_owned(),
        "--tcp-connect".to_owned(),
        "3128".to_owned(),
        "--".to_owned(),
        format!("{LIB}/test/atenia-test-probe"),
    ]
    .into();
    let (sock, mut child) = start_unit(&format!("atenia-tools-{task}-probe"), &props, &cmd)?;
    sock.set_nonblocking(true).map_err(|err| err.to_string())?;
    let sock = tokio::net::UnixStream::from_std(sock).map_err(|err| err.to_string())?;
    let (r, mut w) = sock.into_split();
    let mut lines = BufReader::new(r).lines();
    for (i, p) in probes.iter().enumerate() {
        let request = json!({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": p["name"], "arguments": p["arguments"]}});
        w.write_all(format!("{request}\n").as_bytes())
            .await
            .map_err(|err| err.to_string())?;
        let line = tokio::time::timeout(std::time::Duration::from_secs(20), lines.next_line())
            .await
            .map_err(|_| "unit probe: no answer".to_owned())?
            .map_err(|err| err.to_string())?
            .unwrap_or_default();
        let reply: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        let mut result = text(&reply["result"].to_string());
        if let Some(o) = result.as_object_mut() {
            o.remove("detail");
        }
        out(&json!({"unit_probe": i, "name": p["name"], "result": result}));
    }
    drop(w);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait()).await;
    Ok(())
}

fn text(result_json: &str) -> Value {
    let v: Value = serde_json::from_str(result_json).unwrap_or(Value::Null);
    let t = v["content"][0]["text"].as_str().unwrap_or_default();
    serde_json::from_str(t).unwrap_or_else(|_| Value::String(t.to_owned()))
}

#[allow(
    clippy::too_many_lines,
    reason = "the steps taskd takes around a call, in order, in one place"
)]
async fn run(spec_path: &str) -> Res<()> {
    let spec: Value =
        serde_json::from_str(&std::fs::read_to_string(spec_path).map_err(|err| err.to_string())?)
            .map_err(|err| err.to_string())?;
    let task = spec["task_id"].as_str().ok_or("task_id")?.to_owned();
    let mut request = spec["grant_request"].clone();
    identify(&mut request["scope"])?;
    let scope = request["scope"].clone();

    let system = zbus::Connection::system().await.map_err(e("system bus"))?;
    let capd = Capabilities1Proxy::new(&system)
        .await
        .map_err(|err| err.to_string())?;
    let grant = capd
        .issue(&task, &request.to_string(), &HashMap::new())
        .await
        .map_err(|err| format!("Issue: {err}"))?;
    out(&json!({"step": "issue", "ok": true}));
    after_issue(&spec)?;
    unit_probes(&task, &spec).await?;

    let uid = rustix::process::getuid().as_raw();
    let egress_dir = format!("/run/user/{uid}/atenia/egress/{task}");
    let hosts: Vec<(String, Vec<(String, u16)>)> =
        serde_json::from_value(spec["egress"].clone()).unwrap_or_default();
    let mut children = Vec::new();
    let mut egress = None;
    if !hosts.is_empty() {
        std::fs::create_dir_all(&egress_dir).map_err(|err| err.to_string())?;
        let mut props: Vec<String> = BASELINE
            .iter()
            .chain(EGRESS)
            .map(|s| (*s).to_owned())
            .collect();
        props.push(format!("BindPaths={egress_dir}:/run/atenia-egress"));
        props.push("BindReadOnlyPaths=-/run/systemd/resolve/stub-resolv.conf".to_owned());
        let mut cmd = vec![format!("{LIB}/atenia-sandbox-exec"), "unit".to_owned()];
        for ro in ["/usr", "/etc"] {
            cmd.extend(["--ro".to_owned(), ro.to_owned()]);
        }
        cmd.extend([
            "--rw".to_owned(),
            "/run/atenia-egress".to_owned(),
            "--tcp-connect".to_owned(),
            "53".to_owned(),
        ]);
        for (_, list) in &hosts {
            for (_, port) in list {
                cmd.extend(["--tcp-connect".to_owned(), port.to_string()]);
            }
        }
        cmd.extend(["--".to_owned(), format!("{LIB}/atenia-egress")]);
        let (sock, child) = start_unit(&format!("atenia-egress-{task}"), &props, &cmd)?;
        children.push(child);
        let conn = p2p(sock).await?;
        // A peer-to-peer connection has no bus names; zbus still requires a
        // destination, which the peer ignores.
        let proxy = Egress1Proxy::builder(&conn)
            .destination("org.atenia.Egress1")
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(e("Egress1"))?;
        let info = proxy
            .configure(&task, hosts.clone())
            .await
            .map_err(e("Egress1.Configure"))?;
        out(&json!({"step": "egress", "sockets": info.get("sockets").map(|v| format!("{v:?}"))}));
        egress = Some((conn, proxy));
    }

    let mut props: Vec<String> = BASELINE
        .iter()
        .chain(TOOLS)
        .map(|s| (*s).to_owned())
        .collect();
    for p in scope["paths"].as_array().into_iter().flatten() {
        if let Some(path) = p["path"].as_str() {
            props.push(format!("BindPaths={path}"));
        }
    }
    for m in spec["masked"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        props.push(format!("InaccessiblePaths=-{m}"));
    }
    if egress.is_some() {
        props.push(format!("BindPaths={egress_dir}:/run/atenia-egress"));
    }
    let mut cmd: Vec<String> = [
        format!("{LIB}/atenia-sandbox-exec"),
        "unit".to_owned(),
        "--no-fs".to_owned(),
        "--tcp-bind".to_owned(),
        "3128".to_owned(),
        "--tcp-connect".to_owned(),
        "3128".to_owned(),
    ]
    .into();
    // ADR-0004: inside the unit, before the toolhost runs, every bound root
    // must have the grant's identity and every mask must hold.
    if spec["unit_checks"].as_bool() != Some(false) {
        for p in scope["paths"].as_array().into_iter().flatten() {
            if let (Some(path), Some(dev), Some(ino)) =
                (p["path"].as_str(), p["dev"].as_u64(), p["ino"].as_u64())
            {
                cmd.extend(["--expect".to_owned(), format!("{path}:{dev}:{ino}")]);
            }
        }
        for m in spec["masked"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            cmd.extend(["--masked".to_owned(), m.to_owned()]);
        }
    }
    cmd.extend(["--".to_owned(), format!("{LIB}/atenia-toolhost")]);
    let (sock, mut child) = start_unit(&format!("atenia-tools-{task}"), &props, &cmd)?;
    let conn = match p2p(sock).await {
        Ok(c) => c,
        Err(err) => {
            // The unit ended before it served ToolHost1: report how.
            let status = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(|s| s.code());
            out(&json!({"step": "tools_unit", "started": false, "exit": status, "error": err}));
            drop(egress);
            for mut c in children {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(10), c.wait()).await;
            }
            out(&json!({"step": "done"}));
            return Ok(());
        }
    };
    children.push(child);
    let toolhost = ToolHost1Proxy::builder(&conn)
        .destination("org.atenia.ToolHost1")
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .map_err(e("ToolHost1"))?;
    let info = toolhost
        .configure(&task, &scope.to_string(), HashMap::new())
        .await
        .map_err(e("ToolHost1.Configure"))?;
    let abi = info.get("landlock_abi").and_then(|v| u32::try_from(v).ok());
    out(&json!({"step": "configure", "landlock_abi": abi}));
    match toolhost.list_tools().await {
        Ok(listed) => {
            let listed: Value = serde_json::from_str(&listed).unwrap_or(Value::Null);
            let count = listed
                .as_array()
                .into_iter()
                .flatten()
                .filter(|t| t["name"].is_string())
                .count();
            out(&json!({"step": "list", "count": count}));
        }
        // A server that cannot start (a grant root that is no longer the
        // file the grant recorded) is reported, and every call fails too.
        Err(err) => out(&json!({"step": "list", "error": err.to_string()})),
    }
    let idle = |when: &'static str| {
        let hosts = &hosts;
        let egress_dir = &egress_dir;
        async move {
            for (tool, list) in hosts {
                if let Some((host, port)) = list.first() {
                    let status = idle_connect(
                        &format!("{egress_dir}/{tool}.sock"),
                        &format!("{host}:{port}"),
                    )
                    .await;
                    out(
                        &json!({"step": "idle_connect", "when": when, "tool": tool, "status": status}),
                    );
                }
            }
        }
    };
    idle("before_calls").await;

    for (i, call) in spec["calls"].as_array().into_iter().flatten().enumerate() {
        let tool = call["tool"].as_str().unwrap_or_default();
        let name = call["name"].as_str().unwrap_or_default();
        let args = call
            .get("raw")
            .and_then(Value::as_str)
            .map_or_else(|| call["arguments"].to_string(), str::to_owned);
        // The labels taskd would compute (ADR-0012); the spec sets them per
        // call, untrusted and private by default.
        let label = |k: usize, d: &str| {
            call["labels"][k]
                .as_str()
                .map_or_else(|| d.to_owned(), str::to_owned)
        };
        let labels = (label(0, "untrusted"), label(1, "private"));
        let wire = capd.check(&grant, tool, name, &args, &labels).await;
        let checked = match wire
            .map_err(|err| err.to_string())
            .and_then(|w| CheckResponse::from_wire(&w).map_err(|err| err.to_string()))
        {
            Ok(c) => c,
            Err(err) => {
                out(&json!({"call": i, "name": name, "check_error": err}));
                continue;
            }
        };
        let verdict = checked.verdict.kind().as_str().to_owned();
        if verdict != "allow" {
            out(&json!({"call": i, "name": name, "verdict": verdict}));
            continue;
        }
        let check_id = checked.check_id.to_string();
        if let Some((_, proxy)) = &egress {
            let _ = proxy.open(tool, &check_id).await;
        }
        let result = toolhost
            .call(&check_id, tool, name, &checked.canonical_arguments)
            .await;
        if let Some((_, proxy)) = &egress {
            let _ = proxy.close(&check_id).await;
        }
        match result {
            Ok((outcome, result_json)) => {
                // Short and stable for the scenario: no OS messages, the raw
                // arguments compared with capd's canonical bytes, a count of
                // PIDs.
                let mut r = text(&result_json);
                if let Some(o) = r.as_object_mut() {
                    o.remove("detail");
                    if let Some(raw) = o.remove("raw") {
                        o.insert(
                            "same_bytes".to_owned(),
                            json!(raw.as_str() == Some(checked.canonical_arguments.as_str())),
                        );
                    }
                    if let Some(p) = o.remove("pids") {
                        o.insert(
                            "pid_count".to_owned(),
                            json!(p.as_array().map_or(0, Vec::len)),
                        );
                    }
                }
                out(&json!({"call": i, "name": name, "outcome": outcome, "result": r}));
            }
            Err(err) => {
                out(
                    &json!({"call": i, "name": name, "verdict": verdict, "error": err.to_string()}),
                );
            }
        }
    }
    idle("after_calls").await;
    let _ = toolhost.shutdown().await;
    drop(conn);
    drop(egress);
    for mut c in children {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), c.wait()).await;
    }
    out(&json!({"step": "done"}));
    Ok(())
}

async fn listen(addr: &str) -> Res<()> {
    let l = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|err| err.to_string())?;
    println!("listening");
    loop {
        let (s, _) = l.accept().await.map_err(|err| err.to_string())?;
        println!("accepted");
        tokio::spawn(async move {
            let (r, mut w) = s.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if w.write_all(format!("{line}\n").as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// The task unit a process runs in, from its cgroup: `tools` or `egress`
/// (the tools-unit probe of [`unit_probes`] excluded), or `None`.
fn task_unit_of(pid: i32) -> Option<&'static str> {
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    if cgroup.contains("-probe.service") {
        None
    } else if cgroup.contains("/atenia-tools-") {
        Some("tools")
    } else if cgroup.contains("/atenia-egress-") {
        Some("egress")
    } else {
        None
    }
}

/// Watches every open on the file system that holds `dir` (fanotify, as
/// root) and prints, once each, `<unit> <comm> <path>` for the files below
/// `dir` that a process of a tools or egress unit opens: which files of
/// `/etc` those units need (threat model R13).
fn watch_opens(dir: &str) -> Res<()> {
    use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};
    let group = Fanotify::init(
        InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC,
        EventFFlags::O_RDONLY | EventFFlags::O_CLOEXEC | EventFFlags::O_LARGEFILE,
    )
    .map_err(|err| format!("fanotify_init: {err}"))?;
    group
        .mark(
            MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM,
            MaskFlags::FAN_OPEN,
            rustix::fs::CWD,
            Some(dir),
        )
        .map_err(|err| format!("fanotify_mark {dir}: {err}"))?;
    println!("watching");
    let prefix = format!("{}/", dir.trim_end_matches('/'));
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let events = group
            .read_events()
            .map_err(|err| format!("fanotify read: {err}"))?;
        for ev in events {
            let Some(fd) = ev.fd() else {
                println!("overflow");
                continue;
            };
            let Some(unit) = task_unit_of(ev.pid()) else {
                continue;
            };
            let Ok(path) = std::fs::read_link(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(&fd)
            )) else {
                continue;
            };
            let path = path.to_string_lossy().into_owned();
            if !path.starts_with(&prefix) {
                continue;
            }
            let comm = std::fs::read_to_string(format!("/proc/{}/comm", ev.pid()))
                .unwrap_or_default()
                .trim_end()
                .to_owned();
            if seen.insert((unit, comm.clone(), path.clone())) {
                println!("{unit} {comm} {path}");
            }
        }
    }
}

/// A UNIX listener on a path, or on an abstract name in this process's
/// network namespace, that prints "accepted" for every connection.
async fn listen_unix(name: &str, abstract_name: bool) -> Res<()> {
    let std_listener = if abstract_name {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
            .map_err(|err| err.to_string())?;
        std::os::unix::net::UnixListener::bind_addr(&addr)
    } else {
        std::os::unix::net::UnixListener::bind(name)
    }
    .map_err(|err| format!("{name}: {err}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|err| err.to_string())?;
    let l = tokio::net::UnixListener::from_std(std_listener).map_err(|err| err.to_string())?;
    println!("listening");
    loop {
        let _ = l.accept().await.map_err(|err| err.to_string())?;
        println!("accepted");
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let r = match (args.get(1).map(String::as_str), args.get(2)) {
        (Some("run"), Some(spec)) => run(spec).await,
        (Some("listen"), Some(addr)) => listen(addr).await,
        (Some("listen-unix"), Some(path)) => listen_unix(path, false).await,
        (Some("listen-abstract"), Some(name)) => listen_unix(name, true).await,
        (Some("watch-opens"), Some(dir)) => watch_opens(dir),
        _ => Err(
            "usage: atenia-test-drive run <spec.json> | listen <ip:port> | listen-unix <path> | listen-abstract <name> | watch-opens <dir>"
                .to_owned(),
        ),
    };
    match r {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("atenia-test-drive: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
