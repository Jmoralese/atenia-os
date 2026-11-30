//! The three programs speak MCP `2026-07-28` as the toolhost's own client
//! (`atenia_toolhost::mcp::Client`, which validates every message) expects:
//! the handshake succeeds from their manifests, `tools/list` offers exactly
//! the manifest's actions, and calls come back as `CallToolResult`s whose
//! first block is the JSON summary. Run here outside a sandbox; the VM
//! scenario `tests/vm/scenarios/tools.toml` runs them in one.
#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::collections::BTreeSet;
use std::process::Stdio;
use std::time::Duration;

use atenia_toolhost::manifest::parse;
use atenia_toolhost::mcp::Client;
use serde_json::Value;
use tokio::io::BufReader;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const T: Duration = Duration::from_secs(20);

async fn start(exe: &str, manifest: &str) -> (Child, Client<BufReader<ChildStdout>, ChildStdin>) {
    let mut child = Command::new(exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let stdin = child.stdin.take().unwrap();
    let mut client = Client::new(stdout, stdin);
    let m = parse(manifest).unwrap();
    client.handshake(&m, T).await.unwrap();
    let listed: BTreeSet<String> = client
        .list_tools(T)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect();
    let declared: BTreeSet<String> = m.actions.keys().map(|a| a.as_str().to_owned()).collect();
    assert_eq!(
        listed, declared,
        "{exe} offers exactly its manifest's actions"
    );
    (child, client)
}

/// The summary (first text block) of a call, and its `isError`.
async fn call(
    client: &mut Client<BufReader<ChildStdout>, ChildStdin>,
    name: &str,
    args: &str,
) -> (Value, bool) {
    let (result, is_error) = client.call_tool(name, args, T).await.unwrap();
    let text = result["content"][0]["text"].as_str().unwrap();
    (serde_json::from_str(text).unwrap(), is_error)
}

#[tokio::test]
async fn fs_speaks_mcp_and_answers_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    std::fs::write(base.join("a.txt"), "alpha").unwrap();
    let (mut child, mut c) = start(
        env!("CARGO_BIN_EXE_atenia-tool-fs"),
        include_str!("../../../data/tools/fs.toml"),
    )
    .await;
    let dir = base.to_str().unwrap();
    let (s, err) = call(&mut c, "list", &format!(r#"{{"path":"{dir}"}}"#)).await;
    assert!(!err);
    assert_eq!(s["entries"][0]["name"], "a.txt");
    let (result, err) = c
        .call_tool("read", &format!(r#"{{"path":"{dir}/a.txt"}}"#), T)
        .await
        .unwrap();
    assert!(!err);
    assert_eq!(
        result["content"][1]["text"], "alpha",
        "the content is the second block"
    );
    let (s, err) = call(&mut c, "read", &format!(r#"{{"path":"{dir}/../a.txt"}}"#)).await;
    assert!(err, "a refused path is a tool error the model sees");
    assert_eq!(s["error"], "invalid_path");
    let (s, err) = call(
        &mut c,
        "create",
        &format!(r#"{{"path":"{dir}/b.txt","content":"beta"}}"#),
    )
    .await;
    assert!(!err);
    assert_eq!(
        s["changed"],
        serde_json::json!([{"path": format!("{dir}/b.txt"), "change": "created"}])
    );
    assert_eq!(std::fs::read_to_string(base.join("b.txt")).unwrap(), "beta");
    c.close().await.unwrap();
    // A pipe has no half-close: the server sees the end of its input when
    // the write end is dropped.
    drop(c);
    assert!(
        child.wait().await.unwrap().success(),
        "it ends cleanly when its input closes"
    );
}

#[tokio::test]
async fn sys_speaks_mcp_and_answers_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    std::fs::write(base.join("a.txt"), "alpha").unwrap();
    let (mut child, mut c) = start(
        env!("CARGO_BIN_EXE_atenia-tool-sys"),
        include_str!("../../../data/tools/sys.toml"),
    )
    .await;
    let (s, err) = call(&mut c, "overview", "{}").await;
    assert!(!err, "{s}");
    assert!(s["memory"]["total_bytes"].as_u64().unwrap() > 0, "{s}");
    let (s, err) = call(
        &mut c,
        "disk_usage",
        &format!(r#"{{"path":"{}"}}"#, base.to_str().unwrap()),
    )
    .await;
    assert!(!err, "{s}");
    assert_eq!(s["below"]["files"], 1, "{s}");
    assert_eq!(s["below"]["apparent_bytes"], 5, "{s}");
    c.close().await.unwrap();
    // A pipe has no half-close: the server sees the end of its input when
    // the write end is dropped.
    drop(c);
    assert!(child.wait().await.unwrap().success());
}

#[tokio::test]
async fn web_speaks_mcp_and_refuses_without_the_proxy() {
    let (mut child, mut c) = start(
        env!("CARGO_BIN_EXE_atenia-tool-web"),
        include_str!("../../../data/tools/web.toml"),
    )
    .await;
    let (s, err) = call(&mut c, "fetch", r#"{"url":"http://example.org/"}"#).await;
    assert!(err);
    assert_eq!(s["error"], "not_https");
    let (s, err) = call(&mut c, "fetch", r#"{"url":"https://example.org/"}"#).await;
    assert!(err);
    assert_eq!(
        s["error"], "no_proxy",
        "HTTPS_PROXY is unset, so nothing is fetched"
    );
    c.close().await.unwrap();
    // A pipe has no half-close: the server sees the end of its input when
    // the write end is dropped.
    drop(c);
    assert!(child.wait().await.unwrap().success());
}
