//! `atenia-taskd`: the task service, run by `atenia-taskd.service` in the
//! person's user manager.

use std::process::ExitCode;
use std::time::Duration;

use atenia_common::config::ConfigLayers;
use atenia_common::notify::{Notifier, Watchdog};
use atenia_common::paths::UserDirs;
use atenia_taskd::config::{self, Config};
use atenia_taskd::daemon::{self, Bus, Options};
use tokio::signal::unix::{SignalKind, signal};

/// Environment variable naming a bus address to serve on instead of the
/// session bus, for tests against a private bus that accepts `ANONYMOUS`
/// ([`Bus::Address`]). Only a socket in a directory of taskd's own user with
/// mode 0700 is accepted ([`Bus::private`], issue #92); anything else stops
/// taskd before it serves.
const BUS_VARIABLE: &str = "ATENIA_TASKD_BUS_ADDRESS";

fn main() -> ExitCode {
    if let Err(e) = atenia_common::logging::init("atenia-taskd") {
        eprintln!("atenia-taskd: logging: {e}");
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
            tracing::error!(error = %message, "atenia-taskd stopped");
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
    let watchdog = Watchdog::from_env().map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;

    let running = daemon::start(Options {
        state_dir: dirs.state_dir(),
        config,
        bus,
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Some(n) = &notifier {
        n.ready().map_err(|e| e.to_string())?;
    }

    // The watchdog is fed only while the store answers, so a wedged store
    // makes systemd restart taskd.
    let interval = watchdog.map_or(Duration::from_secs(3600), |w| w.ping_interval());
    let mut ticks = tokio::time::interval(interval);
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = ticks.tick() => {
                if watchdog.is_some()
                    && let Some(n) = &notifier
                    && running.taskd.with_store(|s| s.schema_version()).await.is_ok()
                    && let Err(e) = n.watchdog()
                {
                    tracing::warn!(error = %e, "watchdog not fed");
                }
            }
        }
    }
    if let Some(n) = &notifier {
        let _ = n.stopping();
    }
    tracing::info!("atenia-taskd stopping");
    drop(running);
    Ok(())
}
