//! `atenia-ctl`: the AtenIA OS command line. Everything is in the library
//! (`atenia_ctl`); this binary connects it to the process's streams, the
//! person's session bus and systemctl.

use std::process::ExitCode;

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("atenia-ctl: cannot start: {e}");
            return ExitCode::from(atenia_ctl::error::Status::Failed.code());
        }
    };
    let mut ctx = atenia_ctl::Ctx::system();
    let code = runtime.block_on(atenia_ctl::run_args(std::env::args_os(), &mut ctx));
    ExitCode::from(code)
}
