//! `atenia-agent`: runs the agent loop of one task (ADR-0004).
//!
//! taskd starts it as `atenia-agent-<id>.service` with one end of a socket
//! pair as standard input and output; it speaks `TaskRuntime1` there as the
//! client, runs the loop and exits with the status of its outcome: 0 when
//! the task is done, otherwise the number of the catalog code that says why
//! (`atenia_proto::catalog`). It takes no arguments: everything about the
//! task comes from `Hello`.
//!
//! It is PID 1 of its unit's PID namespace, where a signal without a
//! handler is ignored, so it handles `SIGTERM` (taskd's `StopUnit`, the
//! person cancelling) by exiting at once with status 143, the status of a
//! process that `SIGTERM` ended; taskd records the cancellation itself.

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use atenia_agent::agent::{self, Limits};
use atenia_agent::session::Session;
use atenia_common::logging;
use atenia_proto::catalog::Code;
use tokio::signal::unix::{SignalKind, signal};

/// The exit status after `SIGTERM`: 128 plus the signal number.
const TERMINATED: u8 = 128 + 15;

async fn run() -> u8 {
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(error) => {
            tracing::error!(%error, "cannot handle SIGTERM");
            return Code::Internal.number();
        }
    };
    // Standard input and output are the same end of taskd's socket pair.
    let stream = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => UnixStream::from(fd),
        Err(error) => {
            tracing::error!(%error, "standard input");
            return Code::Internal.number();
        }
    };
    let session = tokio::select! {
        s = Session::connect(stream) => match s {
            Ok(s) => s,
            Err(error) => {
                tracing::error!(%error, "cannot reach taskd on standard input");
                return Code::TaskdStopped.number();
            }
        },
        _ = terminate.recv() => return TERMINATED,
    };
    tokio::select! {
        ending = agent::run(&session, Limits::default()) => ending.outcome.exit_status(),
        _ = terminate.recv() => {
            tracing::info!("stopped by SIGTERM");
            TERMINATED
        }
    }
}

/// Logging to standard error only, which systemd connects to the journal:
/// the journal's native protocol needs a socket, and the agent unit may not
/// create one (`RestrictAddressFamilies=none`, ADR-0004).
fn init_logging() -> Result<(), logging::LogError> {
    let settings = logging::LogSettings {
        output: logging::LogOutput::Stderr,
        ..logging::LogSettings::from_env("atenia-agent")?
    };
    logging::init_with(settings).map(drop)
}

fn main() -> ExitCode {
    if let Err(error) = init_logging() {
        eprintln!("atenia-agent: logging: {error}");
        return ExitCode::from(Code::Internal.number());
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(error) => {
            tracing::error!(%error, "atenia-agent: runtime");
            return ExitCode::from(Code::Internal.number());
        }
    };
    ExitCode::from(runtime.block_on(run()))
}
