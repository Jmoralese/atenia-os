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

use crate::config::Config;
use crate::decisions::Dependencies;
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
    Address(String),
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
    let taskd = Taskd::with_dependencies(store, options.config, &connection, deps);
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
