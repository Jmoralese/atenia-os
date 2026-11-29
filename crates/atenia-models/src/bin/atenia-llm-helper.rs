//! `atenia-llm-helper`: what the units of atenia-llm run (ADR-0007).
//!
//! ```text
//! atenia-llm-helper launch            atenia-llm.service: pick the model,
//!                                     check its file, exec llama-server
//! atenia-llm-helper pull <id>:<lic>   atenia-llm-pull@<id>:<lic>.service:
//!                                     download, verify, move into place
//! atenia-llm-helper tier [--json]     print the hardware and its tier
//! ```
//!
//! Exit status: 0 success, 1 failure (the journal says why), 2 usage.

use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, ExitCode};

use atenia_models::catalog::Catalog;
use atenia_models::config::LlmConfig;
use atenia_models::hardware::{self, Hardware};
use atenia_models::http::Client;
use atenia_models::launch::{self, LaunchError};
use atenia_models::pull::{self, PullOutcome, PullRequest, Store};

const USAGE: &str = "usage: atenia-llm-helper launch | pull <model>:<licence> | tier [--json]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["launch"] => with_logging(launch),
        ["pull", instance] => with_logging(|| pull(instance)),
        ["tier"] => tier(false),
        ["tier", "--json"] => tier(true),
        ["-h" | "--help"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn with_logging(run: impl FnOnce() -> Result<(), String>) -> ExitCode {
    if let Err(e) = atenia_common::logging::init("atenia-llm-helper") {
        eprintln!("atenia-llm-helper: cannot set up logging: {e}");
        return ExitCode::FAILURE;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "atenia-llm-helper failed");
            ExitCode::FAILURE
        }
    }
}

fn launch() -> Result<(), String> {
    let catalog = Catalog::load_system().map_err(|e| e.to_string())?;
    let config = LlmConfig::load_system().map_err(|e| e.to_string())?;
    let store = Store::new(atenia_models::STATE_DIR);
    let tier = match Hardware::probe() {
        Ok(hw) => hardware::assess(&hw, catalog.tiers()).tier,
        Err(e) => {
            tracing::warn!(error = %e, "cannot read the hardware; no tier default applies");
            None
        }
    };
    let entry = launch::select_model(&catalog, &config, tier, &store).map_err(|e| e.to_string())?;
    let uid = rustix::process::getuid().as_raw();
    let path =
        launch::check_model_file(entry, &store, uid).map_err(|e: LaunchError| e.to_string())?;
    let command = launch::server_command(
        entry,
        &path,
        &config,
        Path::new(launch::SOCKET),
        Path::new(atenia_models::STATE_DIR),
    );
    if !command.program.is_file() {
        return Err(format!(
            "{} is missing: install atenia-llama-server, atenia-llama-server-vulkan or atenia-llama-server-cuda",
            command.program.display()
        ));
    }
    tracing::info!(
        model = %entry.id,
        file = %path.display(),
        ctx_size = config.ctx_size,
        parallel = config.parallel,
        "starting llama-server"
    );
    // exec only returns on failure.
    let error = Command::new(&command.program)
        .args(&command.args)
        .env_clear()
        .envs(command.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .exec();
    Err(format!("cannot run {}: {error}", command.program.display()))
}

fn pull(instance: &str) -> Result<(), String> {
    let request = PullRequest::from_instance(instance).map_err(|e| e.to_string())?;
    let catalog = Catalog::load_system().map_err(|e| e.to_string())?;
    let config = LlmConfig::load_system().map_err(|e| e.to_string())?;
    let store = Store::new(atenia_models::STATE_DIR);
    let client = Client::with_system_roots().map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    runtime.block_on(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("cannot handle SIGTERM: {e}"))?;
        let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .map_err(|e| format!("cannot handle SIGINT: {e}"))?;
        // Dropping the pull on a signal removes its partial file.
        tokio::select! {
            result = pull::pull(&catalog, &config, &request, &store, &client) => match result {
                Ok(PullOutcome::Downloaded { path, from }) => {
                    tracing::info!(model = %request.model, path = %path.display(), from = %from, "pulled");
                    Ok(())
                }
                Ok(PullOutcome::AlreadyPresent { path }) => {
                    tracing::info!(model = %request.model, path = %path.display(), "already present and verified");
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            },
            _ = term.recv() => Err("stopped by SIGTERM; the partial download was removed".to_owned()),
            _ = int.recv() => Err("stopped by SIGINT; the partial download was removed".to_owned()),
        }
    })
}

fn tier(json: bool) -> ExitCode {
    let run = || -> Result<String, String> {
        let catalog = Catalog::load_system().map_err(|e| e.to_string())?;
        let hw = Hardware::probe().map_err(|e| e.to_string())?;
        let assessment = hardware::assess(&hw, catalog.tiers());
        if json {
            let value = serde_json::json!({ "hardware": hw, "assessment": assessment });
            return serde_json::to_string_pretty(&value).map_err(|e| e.to_string());
        }
        Ok(hardware::describe(&hw, &assessment))
    };
    match run() {
        Ok(text) => {
            print!("{text}");
            if json {
                println!();
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("atenia-llm-helper: {e}");
            ExitCode::FAILURE
        }
    }
}
