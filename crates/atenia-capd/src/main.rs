//! `atenia-capd`: the capability broker service (ADR-0005).
//!
//! Started by systemd as `atenia-capd.service` (D-Bus activated on the system
//! bus), as the system user `atenia-capd`. It reads `capd.toml` and the
//! trusted tool manifests, opens `$STATE_DIRECTORY/grants.sqlite`, serves
//! `org.atenia.Capabilities1` and then takes its name, which tells systemd
//! the service is ready (`Type=dbus`). `SIGHUP` reloads the manifests;
//! `SIGTERM` stops it. Every 30 seconds it expires the grants whose time has
//! passed.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atenia_capd::caller::BusIdentify;
use atenia_capd::config::Config;
use atenia_capd::manifest::{self, Manifests};
use atenia_capd::polkit::Polkit;
use atenia_capd::service::{Capd, Parts, home_from_user_database};
use atenia_capd::store::{FILE_NAME, Store};
use atenia_common::logging;
use atenia_common::paths::ServiceDir;
use atenia_proto::dbus::capabilities::{BUS_NAME, Capabilities1Server, PATH};
use atenia_proto::time::Timestamp;
use tokio::signal::unix::{SignalKind, signal};

type Service = Capd<BusIdentify, Polkit>;

fn load_manifests() -> Manifests {
    let (manifests, errors) = manifest::load(
        &[
            Path::new(manifest::VENDOR_TOOLS_DIR),
            Path::new(manifest::ADMIN_TOOLS_DIR),
        ],
        true,
    );
    for error in errors {
        tracing::warn!(%error, "tool manifest ignored");
    }
    tracing::info!(tools = manifests.len(), "tool manifests loaded");
    manifests
}

async fn run() -> Result<(), String> {
    let config = Config::load().map_err(|e| format!("configuration: {e}"))?;
    let state = ServiceDir::State
        .from_env()
        .map_err(|e| format!("state directory: {e}"))?;
    let dir = state
        .first()
        .ok_or("state directory: StateDirectory= is not set")?;
    let db = dir.join(FILE_NAME);
    let store = Store::open(&db).map_err(|e| format!("{}: {e}", db.display()))?;
    tracing::info!(database = %db.display(), "grant store opened");

    let conn = zbus::Connection::system()
        .await
        .map_err(|e| format!("system bus: {e}"))?;
    let service: Service = Capd::new(
        config,
        Parts {
            store,
            manifests: load_manifests(),
            identify: BusIdentify::new(conn.clone()),
            authorize: Polkit::new(conn.clone()),
            home_of: Arc::new(home_from_user_database),
            clock: Arc::new(Timestamp::now),
        },
    );
    service.set_signal_connection(conn.clone());
    conn.object_server()
        .at(PATH, Capabilities1Server::new(service))
        .await
        .map_err(|e| format!("serving {PATH}: {e}"))?;
    let iface = conn
        .object_server()
        .interface::<_, Capabilities1Server<Service>>(PATH)
        .await
        .map_err(|e| format!("serving {PATH}: {e}"))?;
    conn.request_name(BUS_NAME)
        .await
        .map_err(|e| format!("owning {BUS_NAME}: {e}"))?;
    tracing::info!(name = BUS_NAME, "serving");

    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            _ = hup.recv() => {
                let manifests = load_manifests();
                iface.get().await.service().set_manifests(manifests);
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = sweep.tick() => {
                if let Err(error) = iface.get().await.service().expire_due().await {
                    tracing::error!(%error, "expiring grants failed");
                }
            }
        }
    }
    tracing::info!("stopping");
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    if let Err(error) = logging::init("atenia-capd") {
        eprintln!("atenia-capd: logging: {error}");
        return std::process::ExitCode::FAILURE;
    }
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "atenia-capd failed");
            std::process::ExitCode::FAILURE
        }
    }
}
