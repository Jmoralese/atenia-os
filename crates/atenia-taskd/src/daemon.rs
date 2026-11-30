//! Starting taskd: the store, crash recovery, the objects and the bus names.

use std::fs::DirBuilder;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atenia_proto::dbus::decisions::Decisions1Server;
use atenia_proto::dbus::tasks::Tasks1Server;
use atenia_proto::dbus::{decisions, tasks};
use atenia_proto::time::Timestamp;
use zbus::Connection;
use zbus::connection::AuthMechanism;
use zbus::fdo::ObjectManager;

use atenia_proto::Code;
use atenia_proto::task::TaskState;

use crate::config::{Config, PlanningLimits};
use crate::decisions::Dependencies;
use crate::exec::Executor;
use crate::objects::{DecisionsRoot, TasksRoot};
use crate::service::Taskd;
use crate::snapshots;
use crate::store::{self, Store, StoreError};

/// Which bus taskd serves on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bus {
    /// The session bus of the person (`DBUS_SESSION_BUS_ADDRESS`),
    /// authenticated with `EXTERNAL`: the bus learns the person's uid from
    /// the socket.
    Session,
    /// A private test bus at this address, authenticated with `ANONYMOUS`.
    ///
    /// A `dbus-daemon` that accepts `EXTERNAL` looks the connecting uid up in
    /// the password database and drops the connection if the uid has none, as
    /// in a container run under a bare `--user` uid (CI). A test bus has no
    /// person to identify, so it accepts `ANONYMOUS` instead (and nothing in
    /// taskd reads a caller's uid). A bus configured like dbus's stock
    /// `session.conf` accepts only `EXTERNAL` and refuses this connection.
    /// The binary builds it only through [`Bus::private`].
    Address(String),
}

/// Why [`Bus::private`] refuses a test bus address (issue #92).
#[derive(Debug, thiserror::Error)]
pub enum PrivateBusError {
    /// The address is not one `unix:path=` address with at most a `guid=`
    /// key: another transport (`tcp:`, `unix:abstract=`, ...), a list of
    /// addresses, an escaped or relative path, or another key.
    #[error("not a single unix:path= address with an absolute, unescaped path")]
    Form,
    /// The socket's directory cannot be read.
    #[error("socket directory {path}: {source}")]
    Dir {
        /// The directory.
        path: PathBuf,
        /// The cause.
        #[source]
        source: std::io::Error,
    },
    /// The socket's directory is a link, not owned by taskd's user, or
    /// open to its group or others.
    #[error("socket directory {0} is not a directory of this user with mode 0700")]
    DirNotPrivate(PathBuf),
    /// The socket cannot be read, or is not a socket (a link, for example).
    #[error("{0} is not a socket")]
    NotSocket(PathBuf),
}

impl Bus {
    /// The private test bus at `address`, which must be a socket in a
    /// directory only taskd's user can reach: a single `unix:path=` address
    /// (optionally with `guid=`), whose socket's directory is not a link,
    /// belongs to the effective user and has no permission for group or
    /// others.
    ///
    /// taskd connects to a test bus with `ANONYMOUS` and, since T013, starts
    /// the task units through whoever owns `org.freedesktop.systemd1` there
    /// and hands it the agents' channels. A bus another local user can reach
    /// (TCP, an abstract socket, a socket in a shared directory) would let
    /// that user take every task, so such an address is refused (issue #92).
    ///
    /// # Errors
    ///
    /// Returns a [`PrivateBusError`] saying what is wrong with `address`.
    pub fn private(address: &str) -> Result<Self, PrivateBusError> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        let rest = address
            .strip_prefix("unix:path=")
            .ok_or(PrivateBusError::Form)?;
        let mut keys = rest.split(',');
        let path = keys.next().ok_or(PrivateBusError::Form)?;
        if address.contains(';')
            || path.contains('%')
            || !path.starts_with('/')
            || keys.any(|k| !k.starts_with("guid="))
        {
            return Err(PrivateBusError::Form);
        }
        let socket = Path::new(path);
        let dir = socket.parent().ok_or(PrivateBusError::Form)?;
        let meta = std::fs::symlink_metadata(dir).map_err(|source| PrivateBusError::Dir {
            path: dir.to_owned(),
            source,
        })?;
        if !meta.is_dir()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(PrivateBusError::DirNotPrivate(dir.to_owned()));
        }
        match std::fs::symlink_metadata(socket) {
            Ok(m) if m.file_type().is_socket() => Ok(Self::Address(address.to_owned())),
            _ => Err(PrivateBusError::NotSocket(socket.to_owned())),
        }
    }
}

/// What [`start`] needs.
#[derive(Debug, Clone)]
pub struct Options {
    /// The directory of the store, `$XDG_STATE_HOME/atenia` in production;
    /// created with mode 0700 if missing.
    pub state_dir: PathBuf,
    /// The configuration.
    pub config: Config,
    /// The bus.
    pub bus: Bus,
}

/// Why taskd could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The state directory cannot be created or secured.
    #[error("state directory {path}: {source}")]
    StateDir {
        /// The directory.
        path: PathBuf,
        /// The cause.
        #[source]
        source: std::io::Error,
    },
    /// The store cannot be opened or recovered.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The bus cannot be reached, or an object or name cannot be taken.
    #[error("bus: {0}")]
    Bus(#[from] zbus::Error),
    /// Exporting an object failed.
    #[error("exporting objects: {0}")]
    Export(#[from] atenia_proto::Error),
    /// The system clock is before 1970.
    #[error("the system clock is before 1970")]
    Clock,
    /// The blocking start-up work did not finish.
    #[error("start-up task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// A started taskd.
#[derive(Debug)]
pub struct Running {
    /// The service.
    pub taskd: Arc<Taskd>,
    /// Its bus connection; dropping it releases the names.
    pub connection: Connection,
    /// How many tasks crash recovery marked `interrupted`.
    pub interrupted: usize,
}

/// Creates the state directory with mode 0700, or tightens an existing one.
fn state_dir(path: &Path) -> Result<(), StartError> {
    let err = |source| StartError::StateDir {
        path: path.to_owned(),
        source,
    };
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(err)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(err)
}

/// Gives `taskd` task execution when the person's user manager is on its
/// bus, after stopping every task unit left from before (ADR-0004): none has
/// a channel to this taskd. A task that still had units and was not already
/// marked by crash recovery becomes `interrupted` too.
async fn executor(
    taskd: &Arc<Taskd>,
    connection: &Connection,
    planning: PlanningLimits,
) -> Result<(), StartError> {
    let Some(exec) = Executor::connect(connection, Arc::downgrade(taskd), planning).await? else {
        tracing::warn!("no service manager on the bus: tasks are stored but not executed");
        return Ok(());
    };
    for task in exec.reconcile().await? {
        let interrupted = match taskd.task(&task).await {
            Ok(r) => r.task.state.can_transition_to(TaskState::Interrupted),
            Err(_) => false,
        };
        if interrupted {
            let _ = taskd
                .transition(&task, TaskState::Interrupted, Some(Code::TaskdStopped))
                .await;
        }
    }
    taskd.set_executor(exec);
    Ok(())
}

/// Opens the store, runs crash recovery (ADR-0004), exports every object,
/// starts the expiry timers of the pending decisions, and only then takes
/// the names `org.atenia.Tasks1` and `org.atenia.Decisions1`, so a client
/// that sees a name sees every object.
///
/// # Errors
///
/// Returns a [`StartError`]; nothing is served then.
pub async fn start(options: Options) -> Result<Running, StartError> {
    start_with(options, Dependencies::default()).await
}

/// [`start`] with `deps` for the decision flow instead of the production
/// ones (capd on the system bus, the notification server, the session bus's
/// credentials).
///
/// # Errors
///
/// As [`start`].
pub async fn start_with(options: Options, deps: Dependencies) -> Result<Running, StartError> {
    state_dir(&options.state_dir)?;
    snapshots::warn_if_snapshotted(&options.state_dir);
    let path = options.state_dir.join(store::FILE_NAME);
    let limit = options.config.trace_limit_bytes;
    let (store, recovered) = tokio::task::spawn_blocking(move || {
        let mut store = Store::open(&path, limit)?;
        let now = Timestamp::now().ok_or(StartError::Clock)?;
        let recovered = store.recover(now)?;
        Ok::<_, StartError>((store, recovered))
    })
    .await??;
    for t in &recovered {
        tracing::info!(
            atenia_task = %t.task,
            from = %t.from,
            withdrawn = t.withdrawn.len(),
            "task interrupted by a taskd restart"
        );
    }
    let connection = match &options.bus {
        Bus::Session => zbus::connection::Builder::session(),
        Bus::Address(a) => {
            zbus::connection::Builder::address(a.as_str()).auth_mechanism(AuthMechanism::Anonymous)
        }
    }
    .build()
    .await?;
    let planning = options.config.planning;
    let taskd = Taskd::with_dependencies(store, options.config, &connection, deps);
    executor(&taskd, &connection, planning).await?;
    let objects = connection.object_server();
    objects.at(tasks::ROOT_PATH, ObjectManager).await?;
    objects.at(decisions::ROOT_PATH, ObjectManager).await?;
    objects
        .at(
            tasks::ROOT_PATH,
            Tasks1Server::new(TasksRoot::new(Arc::clone(&taskd))),
        )
        .await?;
    objects
        .at(
            decisions::ROOT_PATH,
            Decisions1Server::new(DecisionsRoot::new(Arc::clone(&taskd))),
        )
        .await?;
    taskd.export_all().await?;
    taskd.start_expiry_timers().await?;
    connection.request_name(tasks::BUS_NAME).await?;
    connection.request_name(decisions::BUS_NAME).await?;
    tracing::info!(interrupted = recovered.len(), "atenia-taskd serving");
    Ok(Running {
        taskd,
        connection,
        interrupted: recovered.len(),
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    /// A listening socket in a fresh directory with mode `mode`; the
    /// directory and the listener live as long as the returned values.
    fn socket_in(mode: u32) -> (tempfile::TempDir, UnixListener, String) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        let path = dir.path().join("bus");
        let listener = UnixListener::bind(&path).unwrap();
        let address = format!("unix:path={}", path.display());
        (dir, listener, address)
    }

    #[test]
    fn a_socket_in_a_private_directory_is_accepted() {
        let (_dir, _l, address) = socket_in(0o700);
        assert_eq!(
            Bus::private(&address).unwrap(),
            Bus::Address(address.clone())
        );
        let with_guid = format!("{address},guid=0123456789abcdef0123456789abcdef");
        assert_eq!(Bus::private(&with_guid).unwrap(), Bus::Address(with_guid));
    }

    #[test]
    fn other_transports_lists_and_odd_paths_are_refused() {
        let (_dir, _l, address) = socket_in(0o700);
        for bad in [
            "tcp:host=127.0.0.1,port=4000".to_owned(),
            "unix:abstract=atenia-test".to_owned(),
            "unix:dir=/tmp".to_owned(),
            "unix:tmpdir=/tmp".to_owned(),
            "unixexec:path=/bin/sh".to_owned(),
            "unix:path=bus".to_owned(),
            "unix:path=".to_owned(),
            format!("{address};tcp:host=127.0.0.1,port=4000"),
            format!("{address},abstract=x"),
            address.replace("/bus", "/%62us"),
        ] {
            assert!(
                matches!(Bus::private(&bad), Err(PrivateBusError::Form)),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_directory_open_to_others_is_refused() {
        for mode in [0o755, 0o750, 0o701, 0o1777] {
            let (_dir, _l, address) = socket_in(mode);
            assert!(
                matches!(
                    Bus::private(&address),
                    Err(PrivateBusError::DirNotPrivate(_))
                ),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_link_for_the_directory_or_the_socket_is_refused() {
        let (dir, _l, _address) = socket_in(0o700);
        let outer = tempfile::tempdir().unwrap();
        let linked_dir = outer.path().join("dir");
        std::os::unix::fs::symlink(dir.path(), &linked_dir).unwrap();
        let through_link = format!("unix:path={}/bus", linked_dir.display());
        assert!(matches!(
            Bus::private(&through_link),
            Err(PrivateBusError::DirNotPrivate(_))
        ));

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("bus"), &link).unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        for path in [link, file, dir.path().join("missing")] {
            let address = format!("unix:path={}", path.display());
            assert!(
                matches!(Bus::private(&address), Err(PrivateBusError::NotSocket(_))),
                "{address}"
            );
        }
        let missing = format!("unix:path={}/none/bus", dir.path().display());
        assert!(matches!(
            Bus::private(&missing),
            Err(PrivateBusError::Dir { .. })
        ));
    }
}
