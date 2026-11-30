//! `atenia-tool-fs`: the built-in file tool, an MCP server (revision
//! `2026-07-28`) on standard input and output. The toolhost starts it in the
//! tool's sandbox (ADR-0006); see `atenia_tools::fs`.

fn main() -> std::process::ExitCode {
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    match atenia_tools::mcp::serve(&mut atenia_tools::fs::Fs, stdin, stdout) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atenia-tool-fs: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
