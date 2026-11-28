//! `atenia-routerd`: the model router, a systemd user service on the
//! person's session bus (`atenia-routerd.service`).

use std::process::ExitCode;
use std::sync::Arc;

use atenia_common::config::ConfigLayers;
use atenia_common::notify::Notifier;
use atenia_common::paths::UserDirs;
use atenia_proto::dbus::router::{BUS_NAME, PATH, Router1Server};
use atenia_routerd::capd::BusCapd;
use atenia_routerd::config::{CONFIG_NAME, ModeFile, RouterConfig};
use atenia_routerd::http::HttpsTransport;
use atenia_routerd::keys::SystemdCredsStore;
use atenia_routerd::local::{LlamaServer, LocalRuntime, MockLocal};
use atenia_routerd::provider::mock::MockProvider;
use atenia_routerd::router::{Router, RouterParts};
use atenia_routerd::service::RouterService;
use rustix::process::{DumpableBehavior, set_dumpable_behavior};

/// Where `systemd-creds` is installed.
const SYSTEMD_CREDS: &str = "/usr/bin/systemd-creds";

fn main() -> ExitCode {
    // C49: no core dumps and no ptrace by other processes of the person
    // before any key is decrypted. Fail closed: a router that cannot protect
    // its memory does not start.
    if let Err(e) = set_dumpable_behavior(DumpableBehavior::NotDumpable) {
        eprintln!("atenia-routerd: cannot clear the dumpable flag: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = atenia_common::logging::init("atenia-routerd") {
        eprintln!("atenia-routerd: cannot set up logging: {e}");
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
    match runtime.block_on(serve()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "atenia-routerd stopped");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> Result<(), String> {
    let dirs = UserDirs::from_env().map_err(|e| e.to_string())?;
    let layers = ConfigLayers::for_user(&dirs);
    let config: RouterConfig = layers.load(CONFIG_NAME).map_err(|e| e.to_string())?;
    let local: Arc<dyn LocalRuntime> = match &config.local.mock_script {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let mock = MockProvider::from_script(&text).map_err(|e| e.to_string())?;
            tracing::warn!(path = %path.display(), "the local model is a mock script");
            Arc::new(MockLocal::new(mock))
        }
        None => Arc::new(LlamaServer::new(&config.local.socket, &config.local.model)),
    };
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
