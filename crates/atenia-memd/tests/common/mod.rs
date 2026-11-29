//! Shared harness of the memd integration tests: a private `dbus-daemon`,
//! the stand-in embedding server, and the real `atenia-memd` binary.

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

use atenia_memd_testkit::{Counter, Settings};
use atenia_proto::dbus::memory::Memory1Proxy;
use zbus::Connection;
use zbus::connection::AuthMechanism;
use zbus::fdo::DBusProxy;
use zbus::proxy::CacheProperties;

/// A private session bus, stopped when dropped. Only `ANONYMOUS`, as in
/// taskd's harness: under a uid without a password-database entry (CI),
/// `EXTERNAL` connections are dropped.
pub struct Bus {
    child: Child,
    /// Its address.
    pub address: String,
    _dir: tempfile::TempDir,
}

impl Bus {
    /// Starts `dbus-daemon` with a minimal session configuration.
    pub fn start() -> Self {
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
  <auth>ANONYMOUS</auth>
  <allow_anonymous/>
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

    /// A client connection, authenticated with `ANONYMOUS`.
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

/// The person's directories under a temporary home, and the socket of the
/// stand-in embedding server.
pub struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    pub fn new() -> Self {
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        home.write_config(&format!(
            "[embeddings]\nsocket = \"{}\"\ntimeout_ms = 5000\n",
            home.embedder_socket().display()
        ));
        home
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `$XDG_DATA_HOME/atenia`.
    pub fn data_dir(&self) -> PathBuf {
        self.path().join("data/atenia")
    }

    /// The database file.
    pub fn store(&self) -> PathBuf {
        self.data_dir()
            .join("memory")
            .join(atenia_memd::store::FILE_NAME)
    }

    /// Where memd looks for the local model.
    pub fn embedder_socket(&self) -> PathBuf {
        self.path().join("llm.sock")
    }

    /// `$XDG_CONFIG_HOME/atenia/memd.toml`.
    pub fn write_config(&self, toml: &str) {
        let dir = self.path().join("config/atenia");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("memd.toml"), toml).unwrap();
    }

    /// Starts the stand-in embedding server on [`Home::embedder_socket`].
    pub fn serve_embeddings(&self, settings: Settings) -> (tokio::task::JoinHandle<()>, Counter) {
        let _ = std::fs::remove_file(self.embedder_socket());
        let listener = tokio::net::UnixListener::bind(self.embedder_socket()).unwrap();
        let counter = Counter::default();
        let c = counter.clone();
        let task = tokio::spawn(async move {
            let _ = atenia_memd_testkit::serve(listener, settings, c).await;
        });
        (task, counter)
    }

    /// The command for the real binary in this home on `bus`.
    pub fn command(&self, bus: &Bus) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_atenia-memd"));
        cmd.env_clear()
            .env("HOME", self.path())
            .env("XDG_STATE_HOME", self.path().join("state"))
            .env("XDG_CONFIG_HOME", self.path().join("config"))
            .env("XDG_DATA_HOME", self.path().join("data"))
            .env("XDG_CACHE_HOME", self.path().join("cache"))
            .env("ATENIA_MEMD_BUS_ADDRESS", &bus.address)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default());
        cmd
    }
}

/// Numbers the log files of the processes a test starts.
static STARTS: AtomicUsize = AtomicUsize::new(0);

/// A running `atenia-memd` process; killed when dropped.
pub struct Memd {
    pub child: Child,
    log: PathBuf,
}

impl Memd {
    /// Starts the binary with `ATENIA_LOG=log_filter` and waits until it owns
    /// its name.
    pub async fn start(home: &Home, bus: &Bus, log_filter: &str) -> Self {
        let n = STARTS.fetch_add(1, Ordering::Relaxed);
        let log = home.path().join(format!("memd-{n}.log"));
        let child = home
            .command(bus)
            .env("ATENIA_LOG", log_filter)
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut memd = Self { child, log };
        memd.wait_for_name(bus).await;
        memd
    }

    async fn wait_for_name(&mut self, bus: &Bus) {
        let conn = bus.connect().await;
        let dbus = DBusProxy::new(&conn).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if dbus
                .name_has_owner(atenia_proto::dbus::memory::BUS_NAME.try_into().unwrap())
                .await
                .unwrap()
            {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("atenia-memd exited with {status}:\n{}", self.log());
            }
            assert!(
                Instant::now() < deadline,
                "memd did not start:\n{}",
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

impl Drop for Memd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A proxy that reads properties fresh on every call.
pub async fn memory(conn: &Connection) -> Memory1Proxy<'static> {
    Memory1Proxy::builder(conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap()
}

/// Waits until `Status` is `want`.
pub async fn wait_status(memory: &Memory1Proxy<'_>, want: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let status = memory.status().await.unwrap();
        if status == want {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "Status stayed {status:?}, not {want:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The code of a failed call.
pub fn code<T: std::fmt::Debug>(r: Result<T, atenia_proto::Error>) -> atenia_proto::Code {
    r.unwrap_err().code().unwrap()
}
