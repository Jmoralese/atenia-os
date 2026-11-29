//! `atenia-toolhost`: serves `org.atenia.ToolHost1` to taskd over the
//! peer-to-peer D-Bus connection on its standard input and output
//! (`docs/architecture/dbus/internal.md`), and runs the task's tool servers
//! in their sandboxes (ADR-0006).
//!
//! It runs inside the task's tools unit, under the launcher's Landlock
//! domain (ADR-0004). It has no bus and no network; it exits when taskd
//! calls `Shutdown` or closes the connection.

use std::os::fd::AsFd;
use std::process::ExitCode;

use atenia_common::logging;
use atenia_toolhost::host::Host;
use atenia_toolhost::manifest::ManifestDirs;
use atenia_toolhost::seccomp;
use atenia_toolhost::service::{Bubblewrap, PATH, ToolHost1Server};
use futures_util::StreamExt;
use zbus::Guid;
use zbus::connection::Builder;

async fn run() -> Result<(), String> {
    let spawner = Bubblewrap::system();
    tracing::info!(landlock_abi = spawner.abi, "kernel Landlock ABI");
    let uid = rustix::process::getuid().as_raw();
    let home = atenia_capd::service::home_from_user_database(uid);
    let config =
        atenia_capd::config::Config::load().map_err(|e| format!("capd configuration: {e}"))?;
    let host = Host::new(spawner, ManifestDirs::system(), home, config.protected);

    // Standard input and output are the same end of taskd's socket pair.
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("standard input: {e}"))?;
    let std_stream = std::os::unix::net::UnixStream::from(fd);
    std_stream
        .set_nonblocking(true)
        .map_err(|e| format!("standard input is not a socket: {e}"))?;

    let (done_tx, mut done_rx) = tokio::sync::watch::channel(false);
    let conn = Builder::unix_stream(std_stream)
        .server(Guid::generate())
        .p2p()
        .serve_at(PATH, ToolHost1Server::new(host, done_tx))
        .build()
        .await
        .map_err(|e| format!("D-Bus: {e}"))?;
    tracing::info!("serving org.atenia.ToolHost1");
    let mut messages = zbus::MessageStream::from(&conn);
    let closed = async { while messages.next().await.is_some() {} };
    tokio::select! {
        _ = done_rx.wait_for(|d| *d) => tracing::info!("shutdown requested"),
        () = closed => tracing::info!("taskd closed the connection"),
    }
    Ok(())
}

/// Loads the set-ID program ([`seccomp::set_id`]) on this process, before any
/// other thread exists, so that the toolhost and the bubblewrap processes it
/// starts can neither create nor mark a set-user-ID or set-group-ID file:
/// the tools unit has no `RestrictSUIDSGID=yes` because bubblewrap needs
/// `openat2` (ADR-0017). The unit's `NoNewPrivileges=yes` lets an
/// unprivileged process load a filter.
fn restrict_set_id() -> Result<(), String> {
    let program = seccomp::set_id().map_err(|e| e.to_string())?;
    seccompiler::apply_filter(&program).map_err(|e| format!("seccomp: {e}"))
}

fn main() -> ExitCode {
    if let Err(error) = logging::init("atenia-toolhost") {
        eprintln!("atenia-toolhost: logging: {error}");
        return ExitCode::FAILURE;
    }
    if let Err(error) = restrict_set_id() {
        tracing::error!(%error, "atenia-toolhost cannot restrict set-ID files");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(error) => {
            tracing::error!(%error, "atenia-toolhost: runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "atenia-toolhost failed");
            ExitCode::FAILURE
        }
    }
}
