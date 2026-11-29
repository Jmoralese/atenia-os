//! `atenia-egress`: the egress proxy of one task (ADR-0006, step 4). It
//! serves `org.atenia.Egress1` to taskd over the peer-to-peer D-Bus
//! connection on its standard input and output, and the tools' sockets in
//! `/run/atenia-egress/`. See [`atenia_toolhost::egress`].

use std::os::fd::AsFd;
use std::path::PathBuf;
use std::process::ExitCode;

use atenia_common::logging;
use atenia_toolhost::egress::{
    AddressTable, Egress, Egress1Server, PATH, REGISTRY_DATE, SystemResolver,
};
use atenia_toolhost::sandbox::EGRESS_DIR;
use futures_util::StreamExt;
use zbus::Guid;
use zbus::connection::Builder;

async fn run() -> Result<(), String> {
    let table = AddressTable::shipped()?;
    tracing::info!(registries = REGISTRY_DATE, "address table loaded");
    let egress = Egress::new(PathBuf::from(EGRESS_DIR), table, Box::new(SystemResolver));
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("standard input: {e}"))?;
    let std_stream = std::os::unix::net::UnixStream::from(fd);
    std_stream
        .set_nonblocking(true)
        .map_err(|e| format!("standard input is not a socket: {e}"))?;
    let conn = Builder::unix_stream(std_stream)
        .server(Guid::generate())
        .p2p()
        .serve_at(PATH, Egress1Server(egress.clone()))
        .build()
        .await
        .map_err(|e| format!("D-Bus: {e}"))?;
    egress.set_connection(conn.clone());
    tracing::info!("serving org.atenia.Egress1");
    let mut messages = zbus::MessageStream::from(&conn);
    while messages.next().await.is_some() {}
    tracing::info!("taskd closed the connection");
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    if let Err(error) = logging::init("atenia-egress") {
        eprintln!("atenia-egress: logging: {error}");
        return ExitCode::FAILURE;
    }
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "atenia-egress failed");
            ExitCode::FAILURE
        }
    }
}
