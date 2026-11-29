//! `atenia-test-embedder`: a stand-in for the local model's embeddings
//! endpoint, for test images only.
//!
//! ```text
//! atenia-test-embedder --socket PATH [--model NAME] [--dims N] [--not-supported]
//! ```
//!
//! Listens on the UNIX socket `PATH` (which must not exist), prints `ready`
//! once it listens, and answers `POST /v1/embeddings` with the deterministic
//! embedding of `atenia_memd_testkit::embed` until it is killed. With
//! `--not-supported` it answers HTTP 501, as llama-server does without
//! `--embeddings`.

use std::path::PathBuf;
use std::process::ExitCode;

use atenia_memd_testkit::{Counter, Mode, Settings, serve};

fn usage() -> ExitCode {
    eprintln!(
        "usage: atenia-test-embedder --socket PATH [--model NAME] [--dims N] [--not-supported]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut socket = None;
    let mut settings = Settings::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => socket = args.next().map(PathBuf::from),
            "--model" => match args.next() {
                Some(m) => settings.model = m,
                None => return usage(),
            },
            "--dims" => match args.next().and_then(|d| d.parse().ok()) {
                Some(d) if d > 0 => settings.dims = d,
                _ => return usage(),
            },
            "--not-supported" => settings.mode = Mode::NotSupported,
            _ => return usage(),
        }
    }
    let Some(socket) = socket else {
        return usage();
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("atenia-test-embedder: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let listener = tokio::net::UnixListener::bind(&socket)?;
        println!("ready");
        serve(listener, settings, Counter::default()).await
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atenia-test-embedder: {}: {e}", socket.display());
            ExitCode::FAILURE
        }
    }
}
