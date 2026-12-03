//! Starting memd: the directory, the store, the bus name and the background
//! work (indexer and scrub retries).

use std::fs::DirBuilder;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atenia_proto::dbus::memory::{self, Memory1Server};
use zbus::Connection;
use zbus::connection::AuthMechanism;

use crate::config::Config;
use crate::embed::LocalEmbedder;
use crate::service::{Memd, Memory};
use crate::snapshots;
use crate::store::{self, Store, StoreError};

/// The directory of the store below `$XDG_DATA_HOME/atenia`.
pub const STORE_DIR: &str = "memory";

/// Which bus memd serves on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bus {
    /// The session bus of the person (`DBUS_SESSION_BUS_ADDRESS`),
    /// authenticated with `EXTERNAL`.
    Session,
    /// A private test bus at this address, authenticated with `ANONYMOUS`,
    /// as taskd's (`atenia_taskd::daemon::Bus`): a `dbus-daemon` that
    /// accepts `EXTERNAL` drops a uid without a password-database entry,
    /// as in CI. The binary builds it only through [`Bus::private`].
    Address(String),
}

/// Why [`Bus::private`] refuses a test bus address.
#[derive(Debug, thiserror::Error)]
pub enum PrivateBusError {
    /// Not one `unix:path=` address with an absolute, unescaped path and at
    /// most a `guid=` key.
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
    /// The socket's directory is a link, not owned by memd's user, or open
    /// to its group or others.
    #[error("socket directory {0} is not a directory of this user with mode 0700")]
    DirNotPrivate(PathBuf),
    /// The socket cannot be read, or is not a socket.
    #[error("{0} is not a socket")]
    NotSocket(PathBuf),
}

impl Bus {
    /// The private test bus at `address`, which must be a socket in a
    /// directory only memd's user can reach, the same rule taskd applies
    /// (issue #92): memory served on a bus another local user can reach
    /// would be theirs to read.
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
    /// `$XDG_DATA_HOME/atenia`; the store is in its `memory` directory,
    /// created with mode 0700 if missing.
    pub data_dir: PathBuf,
    /// The configuration.
    pub config: Config,
    /// The bus.
    pub bus: Bus,
}

/// Why memd could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The store's directory cannot be created or secured.
    #[error("data directory {path}: {source}")]
    DataDir {
        /// The directory.
        path: PathBuf,
        /// The cause.
        #[source]
        source: std::io::Error,
    },
    /// The store cannot be opened.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The bus cannot be reached, or the object or name cannot be taken.
    #[error("bus: {0}")]
    Bus(#[from] zbus::Error),
    /// The blocking start-up work did not finish.
    #[error("start-up task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// A started memd.
#[derive(Debug)]
pub struct Running {
    /// The service.
    pub memd: Arc<Memd>,
    /// Its bus connection; dropping it releases the name.
    pub connection: Connection,
}

/// Creates `path` and its parents with mode 0700, and sets `path` itself to
/// 0700 if it existed.
fn private_dir(path: &Path) -> Result<(), StartError> {
    let err = |source| StartError::DataDir {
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

/// Opens the store (finishing a scrub left pending), exports the object,
/// starts the indexer and the scrub retries, and only then takes the name
/// `org.atenia.Memory1`.
///
/// # Errors
///
/// Returns a [`StartError`]; nothing is served then.
pub async fn start(options: Options) -> Result<Running, StartError> {
    let dir = options.data_dir.join(STORE_DIR);
    private_dir(&dir)?;
    snapshots::warn_if_snapshotted(&dir, &options.data_dir);
    let path = dir.join(store::FILE_NAME);
    let store = tokio::task::spawn_blocking(move || Store::open(&path)).await??;
    let report = (
        store.pragma("journal_mode")?,
        store.pragma("secure_delete")?,
        store.pragma("temp_store")?,
        store.scrub_pending(),
    );
    let e = &options.config.embeddings;
    let embedder = LocalEmbedder::new(&e.socket, &e.model, e.timeout());
    let memd = Memd::new(store, embedder);
    let connection = match &options.bus {
        Bus::Session => zbus::connection::Builder::session(),
        Bus::Address(a) => {
            zbus::connection::Builder::address(a.as_str()).auth_mechanism(AuthMechanism::Anonymous)
        }
    }
    .build()
    .await?;
    connection
        .object_server()
        .at(memory::PATH, Memory1Server::new(Memory(Arc::clone(&memd))))
        .await?;
    memd.set_connection(connection.clone());
    tokio::spawn(Arc::clone(&memd).run_indexer());
    tokio::spawn(Arc::clone(&memd).run_scrub_retries());
    connection.request_name(memory::BUS_NAME).await?;
    tracing::info!(
        journal_mode = %report.0,
        secure_delete = %report.1,
        temp_store = %report.2,
        sqlite_vec = crate::vector::PINNED_VERSION,
        scrub_pending = report.3,
        "atenia-memd serving"
    );
    Ok(Running { memd, connection })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

    use std::os::unix::net::UnixListener;

    use super::*;

    fn socket_in(mode: u32) -> (tempfile::TempDir, UnixListener, String) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        let path = dir.path().join("bus");
        let listener = UnixListener::bind(&path).unwrap();
        let address = format!("unix:path={}", path.display());
        (dir, listener, address)
    }

    #[test]
    fn only_a_socket_in_a_private_directory_is_accepted() {
        let (_dir, _l, address) = socket_in(0o700);
        assert_eq!(
            Bus::private(&address).unwrap(),
            Bus::Address(address.clone())
        );
        for bad in [
            "tcp:host=127.0.0.1,port=4000".to_owned(),
            "unix:abstract=atenia-test".to_owned(),
            "unix:path=bus".to_owned(),
            format!("{address};tcp:host=127.0.0.1,port=4000"),
            format!("{address},abstract=x"),
        ] {
            assert!(
                matches!(Bus::private(&bad), Err(PrivateBusError::Form)),
                "{bad}"
            );
        }
        for mode in [0o755, 0o750, 0o701] {
            let (_dir, _l, address) = socket_in(mode);
            assert!(matches!(
                Bus::private(&address),
                Err(PrivateBusError::DirNotPrivate(_))
            ));
        }
    }
}
