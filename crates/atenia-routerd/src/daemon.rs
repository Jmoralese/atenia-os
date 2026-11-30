//! The daemon: everything `atenia-routerd` does from start to stop, with the
//! local model as a parameter.
//!
//! `atenia-routerd` (`src/main.rs`) passes llama-server behind the socket of
//! `routerd.toml`. The only other caller is the test build
//! `atenia-test-routerd` (`crates/atenia-routerd/testkit`, package
//! `atenia-routerd-testkit`), which passes the mock provider. That is how the
//! mock stays out of the program a real system runs: no setting of
//! `routerd.toml` can put it in place of the local model (T044).

use std::process::ExitCode;
use std::sync::Arc;

use atenia_common::config::ConfigLayers;
use atenia_common::notify::Notifier;
use atenia_common::paths::UserDirs;
use atenia_proto::dbus::router::{BUS_NAME, PATH, Router1Server};

use crate::capd::BusCapd;
use crate::config::{CONFIG_NAME, LocalConfig, ModeFile, RouterConfig};
use crate::http::HttpsTransport;
use crate::keys::SystemdCredsStore;
use crate::local::LocalRuntime;
use crate::process::{protect_process, protected};
use crate::router::{Router, RouterParts};
use crate::service::RouterService;

/// Where `systemd-creds` is installed.
const SYSTEMD_CREDS: &str = "/usr/bin/systemd-creds";

/// Makes the local model from `[local]` of `routerd.toml`, once, after
/// logging is set up and before the router starts. An error stops the
/// daemon with that message.
pub type LocalFactory = Box<dyn FnOnce(&LocalConfig) -> Result<Arc<dyn LocalRuntime>, String>>;

/// Runs the daemon until SIGTERM or SIGINT: makes the process not dumpable,
/// sets up logging to the journal as `identifier`, serves
/// `org.atenia.Router1` on the session bus and tells systemd when it is
/// ready and when it stops.
///
/// Returns success after a signal and failure on any error, which it logs.
#[must_use]
pub fn main(identifier: &str, local: LocalFactory) -> ExitCode {
    // C49: not dumpable before anything else, so before any key is
    // decrypted. Fail closed: a router that cannot protect its memory does
    // not start.
    match protected(protect_process, || run(identifier, local)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{identifier}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(identifier: &str, local: LocalFactory) -> ExitCode {
    if let Err(e) = atenia_common::logging::init(identifier) {
        eprintln!("{identifier}: cannot set up logging: {e}");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(local)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "atenia-routerd stopped");
            ExitCode::FAILURE
        }
    }
}

async fn serve(local: LocalFactory) -> Result<(), String> {
    let dirs = UserDirs::from_env().map_err(|e| e.to_string())?;
    let layers = ConfigLayers::for_user(&dirs);
    let config: RouterConfig = layers.load(CONFIG_NAME).map_err(|e| e.to_string())?;
    let local = local(&config.local)?;
    let transport = HttpsTransport::with_system_roots().map_err(|e| e.to_string())?;
    let config_dir = dirs.config_dir();
    let router = Router::new(RouterParts {
        config,
        layers,
        user_config_dir: Some(config_dir.clone()),
        mode_file: Some(ModeFile::new(&dirs.state_dir().join("routerd"))),
        keys: Arc::new(SystemdCredsStore::new(
            config_dir.join("credentials"),
            SYSTEMD_CREDS,
        )),
        local,
        capd: Arc::new(BusCapd::new()),
        transport: Arc::new(transport),
    })
    .map_err(|e| e.to_string())?;
    let mut modes = router.watch_mode();
    let connection = zbus::connection::Builder::session()
        .name(BUS_NAME)
        .serve_at(PATH, Router1Server::new(RouterService::new(router)))
        .build()
        .await
        .map_err(|e| format!("cannot serve {BUS_NAME}: {e}"))?;
    let interface = connection
        .object_server()
        .interface::<_, Router1Server<RouterService>>(PATH)
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        while modes.changed().await.is_ok() {
            let emitter = interface.signal_emitter();
            if let Err(error) = interface.get().await.privacy_mode_changed(emitter).await {
                tracing::warn!(%error, "cannot signal the privacy mode change");
            }
        }
    });
    let notifier = Notifier::from_env().map_err(|e| e.to_string())?;
    if let Some(n) = &notifier {
        n.ready().map_err(|e| e.to_string())?;
    }
    tracing::info!("atenia-routerd ready");
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    if let Some(n) = &notifier {
        let _ = n.stopping();
    }
    tracing::info!("atenia-routerd stopping");
    Ok(())
}
