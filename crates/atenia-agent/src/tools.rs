//! The tools the agent may offer to the model, and the names the model
//! calls them by.
//!
//! taskd sends the tools in `Hello`'s `tools_json`, as `ToolHost1.ListTools`
//! returns them: one object per action, `{"tool", "name", "description",
//! "inputSchema"}`, already narrowed to the grant's tool scope and the
//! manifests' declared actions (`docs/architecture/dbus/internal.md`).
//!
//! A model sees one flat name per tool. A tool ID has `.` (`atenia.fs`) and
//! an action name may too, which the providers' tool names do not allow
//! (`atenia_proto::model::MAX_TOOL_NAME`), so each action gets a model name
//! derived from both, and the agent maps a model's call back through the
//! [`Toolbox`]. A model that names anything else gets an error result and
//! nothing reaches taskd. The mapping is only a convenience for the model:
//! taskd and capd check every call against the grant whatever the agent
//! asks for (ADR-0005), so a confused or compromised agent gains nothing
//! here.

use std::collections::HashSet;

use atenia_proto::capability::{ActionName, Capability, ToolId};
use atenia_proto::model::{MAX_TOOL_NAME, ToolSchema, is_tool_name};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most tools `Hello` may offer. More is a malformed `tools_json`.
pub const MAX_TOOLS: usize = 256;

/// One action of one tool, as `ToolHost1.ListTools` lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedTool {
    /// The tool.
    pub tool: ToolId,
    /// The action (the MCP tool name).
    pub name: ActionName,
    /// The server's description of the action, if it gave one. It comes
    /// from a tool server, so it is untrusted text for the model like any
    /// tool output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The JSON Schema of the arguments, an object.
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Why `tools_json` cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum ToolsError {
    /// Not a JSON array of tools.
    #[error("not a list of tools: {0}")]
    Json(#[from] serde_json::Error),
    /// More than [`MAX_TOOLS`].
    #[error("{0} tools, more than the limit of {MAX_TOOLS}")]
    TooMany(usize),
    /// An input schema that is not an object.
    #[error("the input schema of {0} is not a JSON object")]
    Schema(String),
    /// The same action twice.
    #[error("{0} is listed twice")]
    Duplicate(String),
}

/// Reads `tools_json`.
///
/// # Errors
///
/// [`ToolsError`] for anything but a list of distinct tools with object
/// schemas.
pub fn parse_offered(text: &str) -> Result<Vec<OfferedTool>, ToolsError> {
    let tools: Vec<OfferedTool> = serde_json::from_str(text)?;
    if tools.len() > MAX_TOOLS {
        return Err(ToolsError::TooMany(tools.len()));
    }
    let mut seen = HashSet::new();
    for t in &tools {
        let cap = capability(t);
        if !t.input_schema.is_object() {
            return Err(ToolsError::Schema(show(&cap)));
        }
        if !seen.insert(cap.clone()) {
            return Err(ToolsError::Duplicate(show(&cap)));
        }
    }
    Ok(tools)
}

fn capability(t: &OfferedTool) -> Capability {
    Capability {
        tool: t.tool.clone(),
        action: t.name.clone(),
    }
}

/// The tools of one task under the names the model uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Toolbox {
    entries: Vec<(String, Capability, ToolSchema)>,
}

/// A capability as `tool.action`, for notes and errors.
#[must_use]
pub fn show(cap: &Capability) -> String {
    format!("{}.{}", cap.tool, cap.action)
}

/// The model's name for `tool` and `action`: both joined by `__`, every
/// character the providers do not accept replaced by `_`.
fn derived_name(tool: &ToolId, action: &ActionName) -> String {
    format!("{tool}__{action}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

impl Toolbox {
    /// Names every offered tool. A derived name that is too long or already
    /// taken (two actions can differ only where `_` replaced a character)
    /// becomes `tool_<n>`, with the first free `n`.
    #[must_use]
    pub fn new(offered: &[OfferedTool]) -> Self {
        let mut taken = HashSet::new();
        let mut entries = Vec::with_capacity(offered.len());
        for t in offered {
            let mut name = derived_name(&t.tool, &t.name);
            if name.len() > MAX_TOOL_NAME || !is_tool_name(&name) || taken.contains(&name) {
                let mut n = entries.len();
                loop {
                    name = format!("tool_{n}");
                    if !taken.contains(&name) {
                        break;
                    }
                    n += 1;
                }
            }
            taken.insert(name.clone());
            let schema = ToolSchema {
                name: name.clone(),
                description: t.description.clone().unwrap_or_default(),
                input_schema: t.input_schema.clone(),
            };
            entries.push((name, capability(t), schema));
        }
        Self { entries }
    }

    /// The schemas to offer the model.
    #[must_use]
    pub fn schemas(&self) -> Vec<ToolSchema> {
        self.entries.iter().map(|(_, _, s)| s.clone()).collect()
    }

    /// The tool and action a model name stands for.
    #[must_use]
    pub fn resolve(&self, model_name: &str) -> Option<&Capability> {
        self.entries
            .iter()
            .find(|(n, _, _)| n == model_name)
            .map(|(_, c, _)| c)
    }

    /// Whether no tool is offered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The model names, in the order taskd listed the tools.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(n, _, _)| n.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::{OfferedTool, Toolbox, parse_offered};
    use serde_json::json;

    fn offered(tool: &str, name: &str) -> OfferedTool {
        serde_json::from_value(json!({
            "tool": tool, "name": name, "description": null,
            "inputSchema": {"type": "object"}
        }))
        .unwrap()
    }

    #[test]
    fn names_are_valid_unique_and_map_back() {
        let tools = vec![
            offered("atenia.fs", "read_file"),
            offered("atenia.fs", "read.file"),
            offered("a", &"x".repeat(100)),
        ];
        let box_ = Toolbox::new(&tools);
        let names: Vec<&str> = box_.names().collect();
        assert_eq!(names, ["atenia_fs__read_file", "tool_1", "tool_2"]);
        for (name, t) in names.iter().zip(&tools) {
            let cap = box_.resolve(name).unwrap();
            assert_eq!((&cap.tool, &cap.action), (&t.tool, &t.name));
            assert!(atenia_proto::model::is_tool_name(name));
        }
        assert!(box_.resolve("atenia.fs__read_file").is_none());
        assert!(box_.resolve("").is_none());
    }

    #[test]
    fn tools_json_is_checked() {
        assert_eq!(parse_offered("[]").unwrap().len(), 0);
        let one = r#"[{"tool":"t","name":"a","description":"d","inputSchema":{}}]"#;
        assert_eq!(parse_offered(one).unwrap().len(), 1);
        for bad in [
            "{}",
            r#"[{"tool":"T","name":"a","inputSchema":{}}]"#,
            r#"[{"tool":"t","name":"a","inputSchema":true}]"#,
            r#"[{"tool":"t","name":"a","inputSchema":{},"extra":1}]"#,
            r#"[{"tool":"t","name":"a","inputSchema":{}},{"tool":"t","name":"a","inputSchema":{}}]"#,
        ] {
            assert!(parse_offered(bad).is_err(), "{bad}");
        }
    }
}
