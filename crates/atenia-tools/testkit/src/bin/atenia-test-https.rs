//! `atenia-test-https`: the HTTPS test server of the VM scenario
//! `tests/vm/scenarios/tools.toml` (T021), with the routes of
//! `atenia_tools_testkit`.
//!
//! ```text
//! atenia-test-https <ip:port> <name> <ca.pem>
//! ```
//!
//! It makes a CA, writes its certificate to `<ca.pem>` (the scenario adds it
//! to the system's trust store), serves `<name>` on `<ip:port>` with a
//! certificate from that CA, prints `listening`, then one `request <path>`
//! line per request. A test program, installed only on test images.

use std::net::SocketAddr;

use atenia_tools_testkit::{Error, HttpsServer, TestCa};

async fn run(args: &[String]) -> Result<(), Error> {
    let [addr, name, ca_out] = args else {
        return Err("usage: atenia-test-https <ip:port> <name> <ca.pem>".into());
    };
    let addr: SocketAddr = addr.parse()?;
    let ca = TestCa::new()?;
    std::fs::write(ca_out, ca.pem())?;
    let (cert, key) = ca.issue(&[name.as_str()])?;
    let _server = HttpsServer::start(addr, cert, key).await?;
    println!("listening");
    std::future::pending::<()>().await;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atenia-test-https: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
