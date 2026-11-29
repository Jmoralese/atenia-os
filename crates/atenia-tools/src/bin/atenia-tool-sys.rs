//! `atenia-tool-sys`: the built-in system information tool, an MCP server
//! (revision `2026-07-28`) on standard input and output. The toolhost starts
//! it in the tool's sandbox (ADR-0006); see `atenia_tools::sys`.

fn main() -> std::process::ExitCode {
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    let mut tool = atenia_tools::sys::Sys::default();
    match atenia_tools::mcp::serve(&mut tool, stdin, stdout) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atenia-tool-sys: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
