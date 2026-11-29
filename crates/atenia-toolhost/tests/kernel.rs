//! The sandbox's parts on the running kernel, as far as the machine allows.
//!
//! * The seccomp profile is applied for real in a child process (this test
//!   binary run again for one test): without network a tool's
//!   `socket(AF_INET)` fails with `EAFNOSUPPORT`, and `io_uring_setup`,
//!   and `linkat` fail with `EPERM`. What the toolhost loads on itself
//!   (`seccomp::restrict_self_set_id`) refuses set-ID modes and leaves
//!   `openat2` open, as ADR-0018 says.
//! * bubblewrap with the generated arguments hides a path outside the grant
//!   and shows the granted one. It needs unprivileged user namespaces, which
//!   a default Docker container (the development container) does not give;
//!   the test then says it is skipped and passes. The VM scenario
//!   `tests/vm/scenarios/toolhost.toml` runs everything inside the real
//!   tools unit, with Landlock.
//! * The launcher refuses to run a tool on a kernel below the manifest's
//!   Landlock ABI, and exits with `unavailable`.

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use atenia_capd::protect::Protected;
use atenia_proto::capability::{Access, AccessSet, GrantPath, PathScope, ProtectedAdditions};
use atenia_toolhost::manifest::Network;
use atenia_toolhost::sandbox::{SandboxSpec, bwrap_args, launch_plan, plan_view};
use atenia_toolhost::{domain, seccomp};

const CHILD: &str = "ATENIA_TOOLHOST_SECCOMP_CHILD";

#[allow(clippy::needless_pass_by_value, reason = "takes the result of a call")]
fn errno_of<T>(r: rustix::io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".to_owned(),
        Err(e) => format!("{}", e.raw_os_error()),
    }
}

const TOOLHOST_CHILD: &str = "ATENIA_TOOLHOST_SET_ID_CHILD";

/// Runs only in the child: loads what the toolhost loads on itself when it
/// starts ([`seccomp::restrict_self_set_id`]), tries, prints.
#[test]
fn toolhost_set_id_child() {
    if std::env::var_os(TOOLHOST_CHILD).is_none() {
        return;
    }
    seccomp::restrict_self_set_id().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    fs::write(&a, "x").unwrap();
    let mode = |m: u32| rustix::fs::Mode::from_raw_mode(m);
    let suid = errno_of(rustix::fs::chmod(&a, mode(0o4755)));
    let plain = errno_of(rustix::fs::chmod(&a, mode(0o755)));
    let create = errno_of(rustix::fs::open(
        dir.path().join("c"),
        rustix::fs::OFlags::CREATE | rustix::fs::OFlags::WRONLY,
        mode(0o2755),
    ));
    let mkdir = errno_of(rustix::fs::mkdir(dir.path().join("d"), mode(0o2755)));
    let openat2 = errno_of(rustix::fs::openat2(
        rustix::fs::CWD,
        &a,
        rustix::fs::OFlags::RDONLY,
        mode(0),
        rustix::fs::ResolveFlags::empty(),
    ));
    println!("RESULT suid={suid} plain={plain} create={create} mkdir={mkdir} openat2={openat2}");
}

#[test]
fn the_toolhost_restricts_set_id_bits_on_itself_but_keeps_openat2() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "toolhost_set_id_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(TOOLHOST_CHILD, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let Some(result) = text
        .lines()
        .find_map(|l| l.split_once("RESULT ").map(|x| x.1))
    else {
        panic!("no result: {text} {}", String::from_utf8_lossy(&out.stderr));
    };
    let eperm = libc::EPERM;
    assert_eq!(
        result,
        format!("suid={eperm} plain=ok create={eperm} mkdir={eperm} openat2=ok"),
        "the set-ID rule holds for the toolhost and openat2 stays open for bubblewrap (threat model R34)"
    );
}

/// Runs only in the child: applies the profile, tries, prints.
#[test]
fn seccomp_child() {
    let Ok(net) = std::env::var(CHILD) else {
        return;
    };
    let network = if net == "proxy" {
        Network::Proxy
    } else {
        Network::None
    };
    let allow = seccomp::allow_list().unwrap();
    let families = seccomp::address_families(network).unwrap();
    // bubblewrap loads the programs with prctl(PR_SET_SECCOMP), which the
    // allow-list permits; seccompiler uses seccomp(2), which it denies, so
    // the address-family program goes first here. Every loaded program runs
    // on every call, so the order does not change what is allowed.
    seccompiler::apply_filter(&families).unwrap();
    seccompiler::apply_filter(&seccomp::set_id().unwrap()).unwrap();
    seccompiler::apply_filter(&seccomp::no_openat2().unwrap()).unwrap();
    seccompiler::apply_filter(&allow).unwrap();
    let inet = errno_of(rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        None,
    ));
    let unix = errno_of(rustix::net::socket(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        None,
    ));
    let netlink = errno_of(rustix::net::socket(
        rustix::net::AddressFamily::NETLINK,
        rustix::net::SocketType::DGRAM,
        None,
    ));
    let uring = match io_uring::IoUring::new(4) {
        Ok(_) => "ok".to_owned(),
        Err(e) => format!("{:?}", e.raw_os_error()),
    };
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    fs::write(&a, "x").unwrap();
    let link = match fs::hard_link(&a, dir.path().join("b")) {
        Ok(()) => "ok".to_owned(),
        Err(e) => format!("{:?}", e.raw_os_error()),
    };
    let mode = |m: u32| rustix::fs::Mode::from_raw_mode(m);
    let suid = errno_of(rustix::fs::chmod(&a, mode(0o4755)));
    let plain = errno_of(rustix::fs::chmod(&a, mode(0o755)));
    let create = errno_of(rustix::fs::open(
        dir.path().join("c"),
        rustix::fs::OFlags::CREATE | rustix::fs::OFlags::WRONLY,
        mode(0o2755),
    ));
    let openat2 = errno_of(rustix::fs::openat2(
        rustix::fs::CWD,
        &a,
        rustix::fs::OFlags::RDONLY,
        mode(0),
        rustix::fs::ResolveFlags::empty(),
    ));
    println!(
        "RESULT inet={inet} unix={unix} netlink={netlink} uring={uring} link={link} suid={suid} plain={plain} create={create} openat2={openat2}"
    );
}

fn child(network: &str) -> String {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "seccomp_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, network)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let Some(result) = text
        .lines()
        .find_map(|l| l.split_once("RESULT ").map(|x| x.1))
    else {
        panic!("no result: {text} {}", String::from_utf8_lossy(&out.stderr));
    };
    result.to_owned()
}

#[test]
fn the_seccomp_profile_holds_on_this_kernel() {
    let eafnosupport = libc::EAFNOSUPPORT.to_string();
    let eperm = libc::EPERM.to_string();
    let none = child("none");
    assert!(none.contains(&format!("inet={eafnosupport}")), "{none}");
    assert!(none.contains("unix=ok"), "{none}");
    assert!(none.contains(&format!("netlink={eafnosupport}")), "{none}");
    assert!(none.contains(&format!("uring=Some({eperm})")), "{none}");
    assert!(none.contains(&format!("link=Some({eperm})")), "{none}");
    // The set-ID rule (systemd's RestrictSUIDSGID=yes, ADR-0018).
    assert!(none.contains(&format!("suid={eperm}")), "{none}");
    assert!(none.contains("plain=ok"), "{none}");
    assert!(none.contains(&format!("create={eperm}")), "{none}");
    assert!(
        none.contains(&format!("openat2={}", libc::ENOSYS)),
        "{none}"
    );
    let proxy = child("proxy");
    assert!(proxy.contains("inet=ok"), "{proxy}");
    assert!(
        proxy.contains(&format!("netlink={eafnosupport}")),
        "{proxy}"
    );
}

fn scope(path: &Path, access: &[Access]) -> PathScope {
    let m = fs::metadata(path).unwrap();
    PathScope {
        path: GrantPath::parse(path.to_str().unwrap()).unwrap(),
        access: AccessSet::new(access).unwrap(),
        recursive: true,
        dev: m.dev(),
        ino: m.ino(),
        mount_id: 0,
    }
}

fn userns_works() -> bool {
    Command::new("bwrap")
        .args([
            "--unshare-user",
            "--ro-bind",
            "/usr",
            "/usr",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn bubblewrap_shows_the_grant_and_nothing_else() {
    if !userns_works() {
        eprintln!(
            "SKIPPED bubblewrap_shows_the_grant_and_nothing_else: this machine gives no unprivileged user namespaces (the VM scenario runs it)"
        );
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let granted = d.path().join("granted");
    let outside = d.path().join("outside");
    fs::create_dir(&granted).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(granted.join("in.txt"), "in").unwrap();
    fs::write(outside.join("out.txt"), "out").unwrap();
    let protected = Protected::compute(
        &GrantPath::parse(d.path().join("home").to_str().unwrap()).unwrap(),
        &ProtectedAdditions::default(),
        &[],
    );
    let view = plan_view(
        &[scope(&granted, &[Access::Read])],
        &[Access::Read],
        &protected,
    )
    .unwrap();
    let plan = launch_plan(Network::None, None, &view, 6);
    let fds = seccomp::profile_fds(Network::None).unwrap();
    let mut args = bwrap_args(&SandboxSpec {
        network: Network::None,
        egress_socket: None,
        view: &view,
        seccomp_fds: [-1; 4],
        plan: &plan,
        exec: Path::new("/usr/bin/true"),
        launcher: Path::new("/usr/bin/true"),
    })
    .unwrap();
    drop(fds);
    // Without the launcher (it needs Landlock ABI 6) and the seccomp
    // descriptors: only the view is under test here.
    let cut = args.iter().position(|a| a == "--add-seccomp-fd").unwrap();
    let end = args.iter().rposition(|a| a == "--chdir").unwrap();
    args.drain(cut..end);
    let dash = args.iter().position(|a| a == "--").unwrap();
    args.truncate(dash + 1);
    let script = format!(
        "cat {}; echo; cat {} 2>/dev/null || echo hidden; ls /home 2>/dev/null || echo nohome",
        granted.join("in.txt").display(),
        outside.join("out.txt").display()
    );
    args.extend([OsString::from("/usr/bin/sh"), "-c".into(), script.into()]);
    let out = Command::new("bwrap").args(&args).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        vec!["in", "hidden", "nohome"],
        "{text}"
    );
}

fn exe(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_atenia-sandbox-exec")).with_file_name(name)
}

#[test]
fn the_launcher_refuses_a_kernel_below_the_floor() {
    let abi = domain::kernel_abi();
    let out = Command::new(exe("atenia-sandbox-exec"))
        .args([
            "unit",
            "--no-fs",
            "--tcp-bind",
            "3128",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    if abi < 6 {
        assert_eq!(
            out.status.code(),
            Some(16),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("unavailable"));
        eprintln!("this kernel offers Landlock ABI {abi}: the launcher refused, as it must");
    } else {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
