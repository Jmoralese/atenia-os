//! `atenia-tool-web`: the built-in web tool, an MCP server (revision
//! `2026-07-28`) on standard input and output. The toolhost starts it in the
//! tool's sandbox with `HTTPS_PROXY` pointing at the sandbox's forwarder to
//! the egress proxy (ADR-0006); see `atenia_tools::web`.

fn main() -> std::process::ExitCode {
    let run = || -> std::io::Result<()> {
        let mut tool = atenia_tools::web::Web::from_env()?;
        let stdin = std::io::stdin().lock();
        let stdout = std::io::stdout().lock();
        atenia_tools::mcp::serve(&mut tool, stdin, stdout)
    };
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atenia-tool-web: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
