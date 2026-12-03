//! `atenia-memd`: the personal memory, run by `atenia-memd.service` in the
//! person's user manager.

use std::process::ExitCode;

use atenia_common::config::ConfigLayers;
use atenia_common::notify::Notifier;
use atenia_common::paths::UserDirs;
use atenia_memd::config::{self, Config};
use atenia_memd::daemon::{self, Bus, Options};
use tokio::signal::unix::{SignalKind, signal};

/// Environment variable naming a bus address to serve on instead of the
/// session bus, for tests against a private bus that accepts `ANONYMOUS`
/// ([`Bus::Address`]). Only a socket in a directory of memd's own user with
/// mode 0700 is accepted ([`Bus::private`]); anything else stops memd before
/// it serves.
const BUS_VARIABLE: &str = "ATENIA_MEMD_BUS_ADDRESS";

fn main() -> ExitCode {
    if let Err(e) = atenia_common::logging::init("atenia-memd") {
        eprintln!("atenia-memd: logging: {e}");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "no async runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            tracing::error!(error = %message, "atenia-memd stopped");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let dirs = UserDirs::from_env().map_err(|e| e.to_string())?;
    let config: Config = ConfigLayers::for_user(&dirs)
        .load(config::NAME)
        .map_err(|e| e.to_string())?;
    config.validate().map_err(|e| e.to_string())?;
    let bus = match std::env::var(BUS_VARIABLE) {
        Ok(address) => Bus::private(&address).map_err(|e| format!("{BUS_VARIABLE}: {e}"))?,
        Err(_) => Bus::Session,
    };
    let notifier = Notifier::from_env().map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;

    let running = daemon::start(Options {
        data_dir: dirs.data_dir(),
        config,
        bus,
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Some(n) = &notifier {
        n.ready().map_err(|e| e.to_string())?;
    }
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    if let Some(n) = &notifier {
        let _ = n.stopping();
    }
    tracing::info!("atenia-memd stopping");
    drop(running);
    Ok(())
}
