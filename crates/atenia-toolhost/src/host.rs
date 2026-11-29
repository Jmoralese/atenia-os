//! The logic of `org.atenia.ToolHost1` (`docs/architecture/dbus/internal.md`),
//! apart from D-Bus.
//!
//! **Configure** parses the scope, loads the manifests of the tools in it
//! (root-owned files only), refuses a manifest whose Landlock floor the
//! kernel does not reach, and computes the protected paths of the owner
//! (capd's tiers, from the user database, capd's configuration and the
//! additions taskd passes).
//!
//! **Call** runs one call that capd allowed. The toolhost has no bus and
//! cannot ask capd itself (ADR-0004, ADR-0006); taskd checks every call
//! with `Capabilities1.Check` and forwards only allowed ones with capd's
//! check ID and canonical arguments. The toolhost still refuses a call
//! unless all of these hold, so a confused caller cannot widen what runs:
//! the check ID is well formed; the tool and action are in the grant's tool
//! scope, declared by the manifest and listed by the server; and the
//! arguments are strict I-JSON whose RFC 8785 form is exactly the bytes
//! given, an object (what capd returns). Those bytes are then placed
//! verbatim as `params.arguments` (threat model C17).
//!
//! A server is started on first use, in its own sandbox, and reused for
//! later calls of the task. Calls to one server are serialized. A server
//! that breaks the protocol or times out is killed, the call fails, and the
//! next call starts a new one.

use std::collections::BTreeMap;
use std::sync::Arc;

use atenia_capd::ijson;
use atenia_capd::protect::Protected;
use atenia_proto::Scope;
use atenia_proto::capability::{ActionName, Capability, GrantPath, ProtectedAdditions, ToolId};
use atenia_proto::catalog::Error;
use atenia_proto::id::{CheckId, TaskId};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::manifest::{Manifest, ManifestDirs};
use crate::mcp::ClientError;
use crate::server::{Spawn, ToolServer};

/// The outcome of a call that reached the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `isError` was false.
    Ok,
    /// `isError` was true, or the server answered with a JSON-RPC error.
    ToolError,
}

impl Outcome {
    /// The wire string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ToolError => "tool_error",
        }
    }
}

/// How the host starts servers: bubblewrap on a real system
/// ([`crate::service::Bubblewrap`]), a plain process in unit tests.
pub trait Spawner: Send + Sync {
    /// The command that starts `manifest`'s server for a task with `scope`
    /// and `protected` paths.
    ///
    /// # Errors
    ///
    /// The catalog error to return to taskd (a root whose identity changed
    /// is `Unavailable` with the reason `root_identity_mismatch`).
    fn spawn(
        &self,
        manifest: &Manifest,
        scope: &Scope,
        protected: &Protected,
    ) -> Result<Spawn, Error>;

    /// The Landlock ABI the kernel offers.
    fn landlock_abi(&self) -> u8;
}

/// What Configure set.
struct Configured {
    task: TaskId,
    scope: Scope,
    manifests: BTreeMap<ToolId, Manifest>,
    protected: Protected,
    servers: BTreeMap<ToolId, Arc<Mutex<Option<ToolServer>>>>,
}

/// The `ToolHost1` state of one task.
pub struct Host<S> {
    spawner: S,
    dirs: ManifestDirs,
    protected_list: Vec<String>,
    home: Option<GrantPath>,
    state: Mutex<Option<Configured>>,
}

impl<S> std::fmt::Debug for Host<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Host")
            .field("dirs", &self.dirs)
            .finish_non_exhaustive()
    }
}

/// The `options` of `Configure`.
#[derive(Debug, Clone, Default)]
pub struct ConfigureOptions {
    /// Protected paths taskd adds (`protected_json`, the
    /// `ProtectedAdditions` of the grant).
    pub additions: ProtectedAdditions,
}

/// What `Configure` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigureInfo {
    /// The kernel's Landlock ABI.
    pub landlock_abi: u8,
    /// The tools whose manifests were loaded.
    pub tools: Vec<String>,
}

fn invalid(m: impl Into<String>) -> Error {
    Error::InvalidArgument(m.into())
}

impl<S: Spawner> Host<S> {
    /// A host that loads manifests from `dirs`, protects the owner's `home`
    /// with capd's tier-2 `protected_list`.
    pub fn new(
        spawner: S,
        dirs: ManifestDirs,
        home: Option<GrantPath>,
        protected_list: Vec<String>,
    ) -> Self {
        Self {
            spawner,
            dirs,
            protected_list,
            home,
            state: Mutex::new(None),
        }
    }

    /// `Configure`.
    ///
    /// # Errors
    ///
    /// `IllegalTransition` when already configured, `InvalidArgument` for a
    /// malformed scope, `NotFound` or `Unavailable` for manifests.
    pub async fn configure(
        &self,
        task_id: &str,
        scope_json: &str,
        options: ConfigureOptions,
    ) -> Result<ConfigureInfo, Error> {
        let mut state = self.state.lock().await;
        if state.is_some() {
            return Err(Error::IllegalTransition(
                "the toolhost is already configured".to_owned(),
            ));
        }
        let task: TaskId = task_id
            .parse()
            .map_err(|e| invalid(format!("task_id: {e}")))?;
        // Strict I-JSON first (no repeated names, I-JSON numbers), then the
        // proto type, which refuses unknown members.
        ijson::parse(scope_json).map_err(|e| invalid(format!("scope_json: {e}")))?;
        let scope: Scope =
            serde_json::from_str(scope_json).map_err(|e| invalid(format!("scope_json: {e}")))?;
        let tools: Vec<ToolId> = scope
            .tools
            .iter()
            .map(|t| t.tool.clone())
            .filter(|t| !t.is_reserved())
            .collect();
        let manifests = self.dirs.load(&tools).map_err(|e| match e {
            crate::manifest::LoadError::Missing(_) => Error::NotFound(e.to_string()),
            _ => Error::Unavailable(e.to_string()),
        })?;
        let abi = self.spawner.landlock_abi();
        if let Some(m) = manifests.values().find(|m| m.landlock_min_abi > abi) {
            return Err(Error::Unavailable(format!(
                "tool {} needs Landlock ABI {}, the kernel offers {abi}",
                m.id, m.landlock_min_abi
            )));
        }
        let home = self.home.clone().ok_or_else(|| {
            Error::Unavailable("the owner has no home directory in the user database".to_owned())
        })?;
        let protected = Protected::compute(&home, &options.additions, &self.protected_list);
        let info = ConfigureInfo {
            landlock_abi: abi,
            tools: manifests.keys().map(ToString::to_string).collect(),
        };
        let servers = manifests
            .keys()
            .map(|k| (k.clone(), Arc::new(Mutex::new(None))))
            .collect();
        tracing::info!(task = %task, tools = ?info.tools, landlock_abi = abi, "configured");
        *state = Some(Configured {
            task,
            scope,
            manifests,
            protected,
            servers,
        });
        Ok(info)
    }

    async fn server_slot(
        &self,
        tool: &ToolId,
    ) -> Result<(Arc<Mutex<Option<ToolServer>>>, Manifest, Scope, Protected), Error> {
        let state = self.state.lock().await;
        let c = state
            .as_ref()
            .ok_or_else(|| Error::IllegalTransition("Configure has not been called".to_owned()))?;
        let slot = c
            .servers
            .get(tool)
            .ok_or_else(|| Error::NotFound(format!("tool {tool} is not configured")))?
            .clone();
        let manifest = c
            .manifests
            .get(tool)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("tool {tool}")))?;
        Ok((slot, manifest, c.scope.clone(), c.protected.clone()))
    }

    async fn ensure_started(
        &self,
        server: &mut Option<ToolServer>,
        manifest: &Manifest,
        scope: &Scope,
        protected: &Protected,
    ) -> Result<(), Error> {
        if server.is_none() {
            let spawn = self.spawner.spawn(manifest, scope, protected)?;
            let started = ToolServer::start(spawn, manifest)
                .await
                .map_err(|e| Error::Unavailable(format!("tool {}: {e}", manifest.id)))?;
            *server = Some(started);
        }
        Ok(())
    }

    /// `ListTools`: per configured tool, the tools its server lists that the
    /// manifest declares and the grant allows, as a JSON array of
    /// `{tool, name, description, inputSchema}`.
    ///
    /// # Errors
    ///
    /// `IllegalTransition` before Configure; `Unavailable` when a server
    /// cannot start.
    pub async fn list_tools(&self) -> Result<String, Error> {
        let tools: Vec<ToolId> = {
            let state = self.state.lock().await;
            let c = state.as_ref().ok_or_else(|| {
                Error::IllegalTransition("Configure has not been called".to_owned())
            })?;
            c.manifests.keys().cloned().collect()
        };
        let mut out = Vec::new();
        for tool in tools {
            let (slot, manifest, scope, protected) = self.server_slot(&tool).await?;
            let mut server = slot.lock().await;
            self.ensure_started(&mut server, &manifest, &scope, &protected)
                .await?;
            let Some(s) = server.as_ref() else { continue };
            for t in &s.tools {
                let Ok(action) = ActionName::parse(&t.name) else {
                    continue;
                };
                if !manifest.actions.contains_key(&action) {
                    continue;
                }
                let cap = Capability {
                    tool: tool.clone(),
                    action,
                };
                if !scope.allows(&cap) {
                    continue;
                }
                out.push(json!({
                    "tool": tool.as_str(),
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.input_schema,
                }));
            }
        }
        Ok(Value::Array(out).to_string())
    }

    /// `Call`.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a malformed check ID or arguments that are not
    /// capd's canonical form; `AccessDenied` for a tool or action outside the
    /// grant or the manifest; `NotFound` for an action the server does not
    /// list; `Unavailable` when the server cannot start, breaks the protocol
    /// or times out.
    pub async fn call(
        &self,
        check_id: &str,
        tool: &str,
        name: &str,
        canonical_arguments: &str,
    ) -> Result<(Outcome, String), Error> {
        let check: CheckId = check_id
            .parse()
            .map_err(|e| invalid(format!("check_id: {e}")))?;
        let tool_id = ToolId::parse(tool).map_err(|e| invalid(format!("tool: {e}")))?;
        let action = ActionName::parse(name).map_err(|e| invalid(format!("name: {e}")))?;
        let parsed = ijson::parse(canonical_arguments)
            .map_err(|e| invalid(format!("canonical_arguments: {e}")))?;
        if !matches!(parsed, ijson::Value::Object(_)) {
            return Err(invalid("canonical_arguments is not an object"));
        }
        if parsed.canonical() != canonical_arguments {
            return Err(invalid(
                "canonical_arguments is not in the canonical form capd returns",
            ));
        }
        let (slot, manifest, scope, protected) = self.server_slot(&tool_id).await?;
        let Some(spec) = manifest.actions.get(&action) else {
            return Err(Error::AccessDenied(format!(
                "tool {tool_id} declares no action {action}"
            )));
        };
        if !scope.allows(&Capability {
            tool: tool_id.clone(),
            action: action.clone(),
        }) {
            return Err(Error::AccessDenied(format!(
                "{tool_id}.{action} is outside the grant"
            )));
        }
        let mut server = slot.lock().await;
        self.ensure_started(&mut server, &manifest, &scope, &protected)
            .await?;
        let Some(s) = server.as_mut() else {
            return Err(Error::Unavailable(format!("tool {tool_id} did not start")));
        };
        if !s.tools.iter().any(|t| t.name == name) {
            return Err(Error::NotFound(format!(
                "the server of {tool_id} does not list {action}"
            )));
        }
        tracing::info!(check = %check, tool = %tool_id, action = %action, "call");
        match s.call(name, canonical_arguments, spec.timeout).await {
            Ok((result, is_error)) => {
                let outcome = if is_error {
                    Outcome::ToolError
                } else {
                    Outcome::Ok
                };
                tracing::info!(check = %check, outcome = outcome.as_str(), "call done");
                Ok((outcome, result.to_string()))
            }
            Err(ClientError::Rpc(e)) => {
                tracing::info!(check = %check, code = e.code, "call answered with a JSON-RPC error");
                let text = format!("{}: {}", e.code, e.message);
                Ok((
                    Outcome::ToolError,
                    json!({"content": [{"type": "text", "text": text}], "isError": true})
                        .to_string(),
                ))
            }
            Err(e) => {
                tracing::warn!(check = %check, tool = %tool_id, error = %e, "call failed");
                if e.kills_server()
                    && let Some(dead) = server.take()
                {
                    dead.kill().await;
                }
                Err(Error::Unavailable(format!("tool {tool_id}: {e}")))
            }
        }
    }

    /// `Shutdown`: stops every server.
    pub async fn shutdown(&self) {
        let slots: Vec<Arc<Mutex<Option<ToolServer>>>> = {
            let state = self.state.lock().await;
            state
                .as_ref()
                .map_or_else(Vec::new, |c| c.servers.values().cloned().collect())
        };
        for slot in slots {
            if let Some(s) = slot.lock().await.take() {
                s.shutdown().await;
            }
        }
        if let Some(c) = self.state.lock().await.as_ref() {
            tracing::info!(task = %c.task, "shut down");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use atenia_capd::protect::Protected;
    use atenia_proto::Scope;
    use atenia_proto::capability::GrantPath;
    use atenia_proto::catalog::Error;

    use super::{ConfigureOptions, Host, Outcome, Spawner};
    use crate::manifest::{Manifest, ManifestDirs};
    use crate::server::Spawn;

    /// Runs a shell script as the server, unsandboxed: unit tests check the
    /// host's rules; the sandbox is proven in the VM.
    struct Plain(PathBuf);

    impl Spawner for Plain {
        fn spawn(&self, _: &Manifest, _: &Scope, _: &Protected) -> Result<Spawn, Error> {
            Ok(Spawn {
                program: PathBuf::from("/bin/sh"),
                args: vec![OsString::from(self.0.as_os_str())],
                inherit: Vec::new(),
            })
        }
        fn landlock_abi(&self) -> u8 {
            6
        }
    }

    /// A modern MCP server in shell: answers discover, lists three tools,
    /// answers `other` with a JSON-RPC error and echoes the raw request line
    /// of any other `tools/call` back as text.
    const SERVER: &str = r#"
while IFS= read -r line; do
  id=${line#*\"id\":}; id=${id%%,*}; id=${id%%\}*}
  case "$line" in
    *'"server/discover"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}}\n' "$id" ;;
    *'"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[{"name":"echo","inputSchema":{"type":"object"}},{"name":"other","inputSchema":{"type":"object"}},{"name":"undeclared","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
    *'"name":"other"'*) printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"bad"}}\n' "$id" ;;
    *'"tools/call"'*) esc=$(printf '%s' "$line" | sed 's/\\/\\\\/g; s/"/\\"/g'); printf '{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[{"type":"text","text":"%s"}]}}\n' "$id" "$esc" ;;
  esac
done
"#;

    fn setup(dir: &Path) -> Host<Plain> {
        let script = dir.join("server.sh");
        std::fs::write(&script, SERVER).unwrap();
        let tools = dir.join("tools");
        std::fs::create_dir(&tools).unwrap();
        std::fs::write(
            tools.join("t.toml"),
            "schema = 1\nid = \"t\"\nname = \"T\"\nexec = \"/usr/bin/true\"\nprotocol = [\"2026-07-28\"]\n[sandbox]\nnetwork = \"none\"\n[[action]]\nname = \"echo\"\neffect = \"read_only\"\n[[action]]\nname = \"other\"\neffect = \"read_only\"\n[[action]]\nname = \"secret\"\neffect = \"read_only\"\n",
        )
        .unwrap();
        Host::new(
            Plain(script),
            ManifestDirs {
                dirs: vec![tools],
                require_root: false,
            },
            GrantPath::parse("/home/tester").ok(),
            Vec::new(),
        )
    }

    const SCOPE: &str = r#"{"tools":[{"tool":"t","actions":["echo","other","undeclared"]}]}"#;
    const CHECK: &str = "01hx0000000000000000000000";
    const TASK: &str = "01hx0000000000000000000001";

    #[tokio::test]
    async fn calls_need_configure_scope_manifest_and_canonical_arguments() {
        let d = tempfile::tempdir().unwrap();
        let host = setup(d.path());
        assert!(matches!(
            host.call(CHECK, "t", "echo", "{}").await,
            Err(Error::IllegalTransition(_))
        ));
        host.configure(TASK, SCOPE, ConfigureOptions::default())
            .await
            .unwrap();
        assert!(matches!(
            host.configure(TASK, SCOPE, ConfigureOptions::default())
                .await,
            Err(Error::IllegalTransition(_))
        ));
        for bad in [
            "{\"b\":1,\"a\":2}",
            "{ }",
            "[1]",
            "{\"a\":1,\"a\":1}",
            "{\"a\":1.0}",
            "nope",
        ] {
            assert!(
                matches!(
                    host.call(CHECK, "t", "echo", bad).await,
                    Err(Error::InvalidArgument(_))
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            host.call("not an id", "t", "echo", "{}").await,
            Err(Error::InvalidArgument(_))
        ));
        // Listed by the server and in scope, but not declared by the manifest.
        assert!(matches!(
            host.call(CHECK, "t", "undeclared", "{}").await,
            Err(Error::AccessDenied(_))
        ));
        // Declared, but outside the grant.
        assert!(matches!(
            host.call(CHECK, "t", "secret", "{}").await,
            Err(Error::AccessDenied(_))
        ));
        assert!(matches!(
            host.call(CHECK, "u", "echo", "{}").await,
            Err(Error::NotFound(_))
        ));

        let args = r#"{"a":[1," ",true],"b":{"c":null}}"#;
        let (outcome, result) = host.call(CHECK, "t", "echo", args).await.unwrap();
        assert_eq!(outcome, Outcome::Ok);
        let v: serde_json::Value = serde_json::from_str(&result).unwrap();
        let line = v["content"][0]["text"].as_str().unwrap();
        assert!(
            line.ends_with(&format!("\"arguments\":{args}}}}}")),
            "{line}"
        );

        let (outcome, result) = host.call(CHECK, "t", "other", "{}").await.unwrap();
        assert_eq!(outcome, Outcome::ToolError);
        assert!(result.contains("-32602: bad"));

        let listed: serde_json::Value =
            serde_json::from_str(&host.list_tools().await.unwrap()).unwrap();
        let names: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["echo", "other"]);
        host.shutdown().await;
    }

    #[tokio::test]
    async fn configure_refuses_malformed_scopes_and_missing_manifests() {
        let d = tempfile::tempdir().unwrap();
        let host = setup(d.path());
        for bad in [
            r#"{"tools":[],"tools":[]}"#,
            r#"{"unknown":1}"#,
            r#"{"tools":[{"tool":"T","actions":[]}]}"#,
        ] {
            assert!(
                matches!(
                    host.configure(TASK, bad, ConfigureOptions::default()).await,
                    Err(Error::InvalidArgument(_))
                ),
                "{bad}"
            );
        }
        let missing = r#"{"tools":[{"tool":"absent","actions":["x"]}]}"#;
        assert!(matches!(
            host.configure(TASK, missing, ConfigureOptions::default())
                .await,
            Err(Error::NotFound(_))
        ));
    }
}
