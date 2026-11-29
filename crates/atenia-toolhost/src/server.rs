//! One running tool server: its process, its MCP client and its tools.
//!
//! The process is started from a [`Spawn`] (normally bubblewrap with the
//! arguments of [`crate::sandbox::bwrap_args`]). Its standard input and
//! output are the MCP channel; its standard error goes to the toolhost's
//! log at `debug`, cut to [`STDERR_LINE_BYTES`] per line, because what a
//! server writes is untrusted and may contain what it read.
//!
//! Stopping follows the MCP stdio transport: close the server's input, wait,
//! `SIGTERM`, wait, `SIGKILL` ([`ToolServer::shutdown`]). A server that
//! breaks the protocol or times out is killed at once ([`ToolServer::kill`]).

use std::ffi::OsString;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::manifest::{Manifest, Revision};
use crate::mcp::{Client, ClientError, HANDSHAKE_TIMEOUT, ListedTool};

/// The longest line of a server's standard error that is logged.
pub const STDERR_LINE_BYTES: usize = 512;

/// How long a server has to exit after its input is closed, and again after
/// `SIGTERM`.
pub const STOP_GRACE: Duration = Duration::from_secs(2);

/// How to start one server.
#[derive(Debug)]
pub struct Spawn {
    /// The program (bubblewrap).
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<OsString>,
    /// Descriptors the child inherits under their own numbers (the seccomp
    /// programs); everything else is closed on `exec`.
    pub inherit: Vec<OwnedFd>,
}

/// Why a server could not be started or used.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// The process could not start.
    #[error("cannot start the tool server: {0}")]
    Start(#[source] std::io::Error),
    /// MCP failed.
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// Serializes the window in which inherited descriptors lack `FD_CLOEXEC`,
/// so that no other child of the toolhost inherits another server's
/// descriptors.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

fn spawn(s: Spawn) -> Result<Child, std::io::Error> {
    let _guard = SPAWN_LOCK
        .lock()
        .map_err(|_| std::io::Error::other("spawn lock poisoned"))?;
    for fd in &s.inherit {
        rustix::io::fcntl_setfd(fd.as_fd(), rustix::io::FdFlags::empty())?;
    }
    let child = Command::new(&s.program)
        .args(&s.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    // The parent's copies are closed when `s.inherit` drops, right after.
    drop(s.inherit);
    child
}

/// A started, initialized tool server.
#[derive(Debug)]
pub struct ToolServer {
    child: Child,
    client: Client<BufReader<ChildStdout>, ChildStdin>,
    /// The tools the server listed.
    pub tools: Vec<ListedTool>,
    tool: String,
}

impl ToolServer {
    /// Starts the server, runs the handshake for `manifest` and lists its
    /// tools.
    ///
    /// # Errors
    ///
    /// [`ServerError`]; the process is killed on any error.
    pub async fn start(s: Spawn, manifest: &Manifest) -> Result<Self, ServerError> {
        let mut child = spawn(s).map_err(ServerError::Start)?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let _ = child.start_kill();
            return Err(ServerError::Start(std::io::Error::other("no pipes")));
        };
        let tool = manifest.id.to_string();
        let log_tool = tool.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                // Bounded read of one line: at most STDERR_LINE_BYTES are kept.
                let mut limited = (&mut lines).take(64 * 1024);
                match limited.read_until(b'\n', &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        buf.truncate(STDERR_LINE_BYTES);
                        let text = String::from_utf8_lossy(&buf);
                        tracing::debug!(tool = %log_tool, stderr = %text.trim_end(), "tool server");
                    }
                }
            }
        });
        let mut server = Self {
            child,
            client: Client::new(BufReader::new(stdout), stdin),
            tools: Vec::new(),
            tool,
        };
        let ready = async {
            let era = server.client.handshake(manifest, HANDSHAKE_TIMEOUT).await?;
            let tools = server.client.list_tools(HANDSHAKE_TIMEOUT).await?;
            Ok::<_, ClientError>((era, tools))
        }
        .await;
        match ready {
            Ok((era, tools)) => {
                tracing::info!(tool = %server.tool, revision = era.as_str(), tools = tools.len(), "tool server ready");
                server.tools = tools;
                Ok(server)
            }
            Err(e) => {
                server.kill().await;
                Err(e.into())
            }
        }
    }

    /// The negotiated revision.
    #[must_use]
    pub const fn era(&self) -> Revision {
        self.client.era()
    }

    /// `tools/call`.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; when [`ClientError::kills_server`] holds the caller
    /// must [`kill`](Self::kill) this server.
    pub async fn call(
        &mut self,
        name: &str,
        arguments: &str,
        timeout: Duration,
    ) -> Result<(serde_json::Value, bool), ClientError> {
        self.client.call_tool(name, arguments, timeout).await
    }

    /// Kills the server at once.
    pub async fn kill(mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
        tracing::info!(tool = %self.tool, "tool server killed");
    }

    /// Stops the server as the MCP stdio transport describes: close its
    /// input, then `SIGTERM`, then `SIGKILL`.
    pub async fn shutdown(mut self) {
        let _ = self.client.close().await;
        if tokio::time::timeout(STOP_GRACE, self.child.wait())
            .await
            .is_err()
        {
            if let Some(pid) = self
                .child
                .id()
                .and_then(|p| i32::try_from(p).ok())
                .and_then(rustix::process::Pid::from_raw)
            {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            }
            if tokio::time::timeout(STOP_GRACE, self.child.wait())
                .await
                .is_err()
            {
                let _ = self.child.start_kill();
                let _ = self.child.wait().await;
            }
        }
        tracing::info!(tool = %self.tool, "tool server stopped");
    }
}
