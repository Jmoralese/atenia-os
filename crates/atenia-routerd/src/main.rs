//! `atenia-routerd`: the model router, a systemd user service on the
//! person's session bus (`atenia-routerd.service`).
//!
//! The local model is always llama-server behind the socket of
//! `routerd.toml` (`atenia-llm`); the mock provider is only in the test
//! build `atenia-test-routerd` (package `atenia-routerd-testkit`).

use std::process::ExitCode;
use std::sync::Arc;

use atenia_routerd::daemon;
use atenia_routerd::local::{LlamaServer, LocalRuntime};

fn main() -> ExitCode {
    daemon::main(
        "atenia-routerd",
        Box::new(|local| {
            let local: Arc<dyn LocalRuntime> = Arc::new(LlamaServer::new(&local.socket, &local.model));
            Ok(local)
        }),
    )
}
