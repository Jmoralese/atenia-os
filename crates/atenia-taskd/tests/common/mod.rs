//! Shared harness of the taskd integration tests: a private `dbus-daemon`,
//! the real `atenia-taskd` binary on it, and fixtures.

#![allow(dead_code, reason = "each test binary uses part of the harness")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test fails by panicking"
)]

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use atenia_proto::capability::Sha256Digest;
use atenia_proto::decision::{
    APPROVE, Binding, DENY, Decision, DecisionOption, DecisionReason, DecisionState,
};
use atenia_proto::id::{DecisionId, TaskId};
use atenia_proto::time::Timestamp;
use zbus::Connection;
use zbus::connection::AuthMechanism;
use zbus::fdo::DBusProxy;

/// A private session bus, stopped when dropped.
pub struct Bus {
    child: Child,
    /// Its address.
    pub address: String,
    _dir: tempfile::TempDir,
}

impl Bus {
    /// Starts `dbus-daemon` with a minimal session configuration.
    ///
    /// The bus accepts only `ANONYMOUS`, like taskd on
    /// [`atenia_taskd::daemon::Bus::Address`] and [`Bus::connect`]. With
    /// `EXTERNAL`, `dbus-daemon` looks the connecting uid up in the password
    /// database and drops every connection when the uid has no entry, as in
    /// CI, where the dev container runs under the runner's bare uid. The bus
    /// is private to one test: its socket is in a fresh temporary directory
    /// and nobody else is told its address.
    pub fn start() -> Self {
        Self::with_auth("<auth>ANONYMOUS</auth>\n  <allow_anonymous/>")
    }

    /// Starts `dbus-daemon` that accepts only `EXTERNAL`, as the stock
    /// `session.conf` of dbus does. Only for checking that taskd's test-bus
    /// connection is refused there: under a uid without a password database
    /// entry, no `EXTERNAL` client can use it either.
    pub fn start_external_only() -> Self {
        Self::with_auth("<auth>EXTERNAL</auth>")
    }

    fn with_auth(auth: &str) -> Self {
        // Mode 0700, which taskd requires of a test bus's directory
        // (issue #92); a temporary directory otherwise follows the umask.
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let config = dir.path().join("session.conf");
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={dir}</listen>
  {auth}
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
                dir = dir.path().display()
            ),
        )
        .unwrap();
        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon must be installed (it is in the dev container)");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Self {
            child,
            address: line.trim().to_owned(),
            _dir: dir,
        }
    }

    /// A client connection to the bus, authenticated with `ANONYMOUS`.
    pub async fn connect(&self) -> Connection {
        zbus::connection::Builder::address(self.address.as_str())
            .auth_mechanism(AuthMechanism::Anonymous)
            .build()
            .await
            .unwrap()
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The person's directories for one taskd: `$XDG_STATE_HOME` and friends
/// under a temporary home.
pub struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    pub fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `$XDG_STATE_HOME/atenia`, where the store lives.
    pub fn state_dir(&self) -> PathBuf {
        self.path().join("state/atenia")
    }

    /// The store file.
    pub fn store(&self) -> PathBuf {
        self.state_dir().join(atenia_taskd::store::FILE_NAME)
    }

    /// `$XDG_CONFIG_HOME/atenia/taskd.toml`.
    pub fn write_config(&self, toml: &str) {
        let dir = self.path().join("config/atenia");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("taskd.toml"), toml).unwrap();
    }

    /// The command for the real binary in this home on `bus`.
    pub fn command(&self, bus: &Bus) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_atenia-taskd"));
        cmd.env_clear()
            .env("HOME", self.path())
            .env("XDG_STATE_HOME", self.path().join("state"))
            .env("XDG_CONFIG_HOME", self.path().join("config"))
            .env("XDG_DATA_HOME", self.path().join("data"))
            .env("XDG_CACHE_HOME", self.path().join("cache"))
            .env("ATENIA_TASKD_BUS_ADDRESS", &bus.address)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default());
        cmd
    }
}

/// Numbers the log files of the processes a test starts.
static STARTS: AtomicUsize = AtomicUsize::new(0);

/// A running `atenia-taskd` process; killed when dropped.
pub struct Taskd {
    pub child: Child,
    log: PathBuf,
}

impl Taskd {
    /// Starts the binary with `ATENIA_LOG=log_filter` and waits until it owns
    /// both names.
    pub async fn start(home: &Home, bus: &Bus, log_filter: &str) -> Self {
        let n = STARTS.fetch_add(1, Ordering::Relaxed);
        let log = home.path().join(format!("taskd-{n}.log"));
        let child = home
            .command(bus)
            .env("ATENIA_LOG", log_filter)
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut taskd = Self { child, log };
        taskd.wait_for_names(bus).await;
        taskd
    }

    async fn wait_for_names(&mut self, bus: &Bus) {
        let conn = bus.connect().await;
        let dbus = DBusProxy::new(&conn).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let tasks = dbus
                .name_has_owner(atenia_proto::dbus::tasks::BUS_NAME.try_into().unwrap())
                .await
                .unwrap();
            let decisions = dbus
                .name_has_owner(atenia_proto::dbus::decisions::BUS_NAME.try_into().unwrap())
                .await
                .unwrap();
            if tasks && decisions {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("atenia-taskd exited with {status}:\n{}", self.log());
            }
            assert!(
                Instant::now() < deadline,
                "taskd did not start:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Everything the process logged so far.
    pub fn log(&self) -> String {
        let mut s = String::new();
        let _ = File::open(&self.log).and_then(|mut f| f.read_to_string(&mut s));
        s
    }

    /// Sends SIGTERM and waits for the exit status.
    pub fn stop(mut self) -> std::process::ExitStatus {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        self.child.wait().unwrap()
    }
}

impl Drop for Taskd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn ts(s: u64) -> Timestamp {
    Timestamp::from_micros(1_700_000_000_000_000 + s * 1_000_000).unwrap()
}

/// A pending `grant` decision of `task`.
pub fn pending_decision(id: DecisionId, task: &TaskId, now: Timestamp) -> Decision {
    let option = |id: &str, recommended| DecisionOption {
        id: id.to_owned(),
        label: id.to_owned(),
        description: id.to_owned(),
        recommended,
    };
    Decision {
        id,
        task_id: task.clone(),
        state: DecisionState::Pending,
        created_at: now,
        expires_at: now.checked_add(Duration::from_hours(24)).unwrap(),
        decided_at: None,
        irreversible: false,
        title: "Approve the plan?".into(),
        explanation: "The plan needs a grant".into(),
        reasons: vec![DecisionReason::GrantApproval],
        options: vec![option(APPROVE, false), option(DENY, true)],
        recommendation: DENY.into(),
        binding: Binding::Grant {
            grant_request_digest: Sha256Digest::parse(&"a".repeat(64)).unwrap(),
        },
        arguments: "{}".into(),
        highlights: Vec::new(),
        chosen: None,
    }
}

/// The code of a failed call.
pub fn code<T: std::fmt::Debug>(r: Result<T, atenia_proto::Error>) -> atenia_proto::Code {
    r.unwrap_err().code().unwrap()
}
