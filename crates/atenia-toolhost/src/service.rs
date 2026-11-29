//! `org.atenia.ToolHost1` over peer-to-peer D-Bus, and the bubblewrap
//! spawner that starts each tool server in its sandbox.

use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

use atenia_capd::protect::Protected;
use atenia_proto::Scope;
use atenia_proto::capability::ProtectedAdditions;
use atenia_proto::catalog::Error;
use atenia_proto::dbus::Dict;
use zbus::interface;
use zbus::{OwnedVariant as OwnedValue, Variant as Value};

use crate::host::{ConfigureOptions, Host, Spawner};
use crate::manifest::{Manifest, Network};
use crate::sandbox::{self, SandboxSpec, ViewError};
use crate::{domain, seccomp};

/// The object path of `org.atenia.ToolHost1`.
pub const PATH: &str = "/org/atenia/ToolHost1";

/// bubblewrap on Arch Linux.
pub const BWRAP: &str = "/usr/bin/bwrap";

/// Starts tool servers with bubblewrap (ADR-0006).
#[derive(Debug, Clone)]
pub struct Bubblewrap {
    /// The bubblewrap program.
    pub bwrap: PathBuf,
    /// The launcher.
    pub launcher: PathBuf,
    /// The directory of the egress sockets.
    pub egress_dir: PathBuf,
    /// The kernel's Landlock ABI, probed once at start.
    pub abi: u8,
}

impl Bubblewrap {
    /// The system's bubblewrap, launcher and egress directory.
    #[must_use]
    pub fn system() -> Self {
        Self {
            bwrap: PathBuf::from(BWRAP),
            launcher: PathBuf::from(sandbox::SANDBOX_EXEC),
            egress_dir: PathBuf::from(sandbox::EGRESS_DIR),
            abi: domain::kernel_abi(),
        }
    }
}

impl Spawner for Bubblewrap {
    fn spawn(&self, m: &Manifest, scope: &Scope, protected: &Protected) -> Result<Spawn, Error> {
        let view = sandbox::plan_view(&scope.paths, &m.path_accesses(), protected).map_err(
            |e| match e {
                ViewError::IdentityMismatch(_) | ViewError::Unresolvable { .. } => {
                    Error::Unavailable(format!(
                        "{}: {e}",
                        atenia_proto::catalog::Code::RootIdentityMismatch.name()
                    ))
                }
                other => Error::Unavailable(other.to_string()),
            },
        )?;
        let socket = self.egress_dir.join(format!("{}.sock", m.id));
        if m.network == Network::Proxy && !socket.exists() {
            return Err(Error::Unavailable(format!(
                "tool {} has network = \"proxy\" but the egress proxy has no socket for it",
                m.id
            )));
        }
        let plan = sandbox::launch_plan(m.network, Some(&socket), &view, m.landlock_min_abi);
        let fds = seccomp::profile_fds(m.network)
            .map_err(|e| Error::Unavailable(format!("seccomp: {e}")))?;
        let args = sandbox::bwrap_args(&SandboxSpec {
            network: m.network,
            egress_socket: Some(socket),
            view: &view,
            seccomp_fds: fds.each_ref().map(AsRawFd::as_raw_fd),
            plan: &plan,
            exec: &m.exec,
            launcher: &self.launcher,
        })
        .map_err(|e| Error::Unavailable(format!("sandbox arguments: {e}")))?;
        Ok(Spawn {
            program: self.bwrap.clone(),
            args,
            inherit: fds.into(),
        })
    }

    fn landlock_abi(&self) -> u8 {
        self.abi
    }
}

use crate::server::Spawn;

/// The zbus server of `org.atenia.ToolHost1`.
pub struct ToolHost1Server<S> {
    host: Host<S>,
    done: tokio::sync::watch::Sender<bool>,
}

impl<S> ToolHost1Server<S> {
    /// A server for `host`; `done` is set to `true` after `Shutdown`.
    pub const fn new(host: Host<S>, done: tokio::sync::watch::Sender<bool>) -> Self {
        Self { host, done }
    }
}

impl<S> std::fmt::Debug for ToolHost1Server<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolHost1Server")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

fn options(dict: Dict) -> Result<ConfigureOptions, Error> {
    let mut o = ConfigureOptions::default();
    for (key, value) in dict {
        match key.as_str() {
            "protected_json" => {
                let text: String = String::try_from(value).map_err(|_| {
                    Error::InvalidArgument("option \"protected_json\" is not a string".to_owned())
                })?;
                atenia_capd::ijson::parse(&text)
                    .map_err(|e| Error::InvalidArgument(format!("protected_json: {e}")))?;
                o.additions = serde_json::from_str::<ProtectedAdditions>(&text)
                    .map_err(|e| Error::InvalidArgument(format!("protected_json: {e}")))?;
            }
            other => return Err(Error::InvalidArgument(format!("unknown option {other:?}"))),
        }
    }
    Ok(o)
}

fn owned(v: Value<'_>) -> Result<OwnedValue, Error> {
    OwnedValue::try_from(v).map_err(Error::ZBus)
}

#[interface(name = "org.atenia.ToolHost1", introspection_docs = false)]
impl<S: Spawner + 'static> ToolHost1Server<S> {
    #[zbus(out_args("info"))]
    async fn configure(
        &self,
        task_id: String,
        scope_json: String,
        options_dict: Dict,
    ) -> Result<HashMap<String, OwnedValue>, Error> {
        let opts = options(options_dict)?;
        let info = self.host.configure(&task_id, &scope_json, opts).await?;
        let mut out = HashMap::new();
        out.insert(
            "landlock_abi".to_owned(),
            owned(Value::U32(u32::from(info.landlock_abi)))?,
        );
        out.insert("tools".to_owned(), owned(Value::from(info.tools))?);
        Ok(out)
    }

    #[zbus(out_args("tools_json"))]
    async fn list_tools(&self) -> Result<String, Error> {
        self.host.list_tools().await
    }

    #[zbus(out_args("outcome", "result_json"))]
    async fn call(
        &self,
        check_id: String,
        tool: String,
        name: String,
        canonical_arguments: String,
    ) -> Result<(String, String), Error> {
        let (outcome, result) = self
            .host
            .call(&check_id, &tool, &name, &canonical_arguments)
            .await?;
        Ok((outcome.as_str().to_owned(), result))
    }

    async fn shutdown(&self) {
        self.host.shutdown().await;
        let _ = self.done.send(true);
    }
}
