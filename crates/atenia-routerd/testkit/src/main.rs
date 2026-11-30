//! `atenia-test-routerd`: the daemon of `atenia-routerd` with the mock
//! provider as the local model, for the VM scenario
//! `tests/vm/scenarios/routerd.toml` (T044). It is a test program in the
//! package `atenia-routerd-testkit`, which no image installs; the scenario
//! installs it and points `atenia-routerd.service` at it with the drop-in
//! the package ships.
//!
//! ```text
//! atenia-test-routerd <script>
//! ```
//!
//! `<script>` is a JSON Lines file with one scripted reply of the mock per
//! line (`atenia_routerd::provider::mock::MockReply`); each model call that
//! the router sends to the local model takes the next one. Everything else
//! is the daemon `atenia-routerd` runs (`atenia_routerd::daemon`): the same
//! process protection, configuration layers, routing policy, capd checks,
//! provider keys and bus name. It logs to the journal as
//! `atenia-test-routerd`, so its lines are never mistaken for routerd's.
//!
//! Exit status: `0` after SIGTERM, `1` when the daemon fails (an unreadable
//! or invalid script among others), `2` for a wrong command line.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use atenia_routerd::daemon;
use atenia_routerd::local::{LocalRuntime, MockLocal};
use atenia_routerd::provider::mock::MockProvider;

/// The journal identifier of the test build.
const IDENTIFIER: &str = "atenia-test-routerd";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(script), None) = (args.next(), args.next()) else {
        eprintln!("usage: {IDENTIFIER} <mock script>");
        return ExitCode::from(2);
    };
    let script = PathBuf::from(script);
    daemon::main(
        IDENTIFIER,
        Box::new(move |_| {
            let text = std::fs::read_to_string(&script)
                .map_err(|e| format!("cannot read {}: {e}", script.display()))?;
            let mock = MockProvider::from_script(&text).map_err(|e| e.to_string())?;
            tracing::warn!(path = %script.display(), "test build: the local model is the mock provider");
            let local: Arc<dyn LocalRuntime> = Arc::new(MockLocal::new(mock));
            Ok(local)
        }),
    )
}
