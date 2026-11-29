//! `atenia-ctl config show`: the files each component reads and what they
//! set, merged as the component merges them
//! ([`atenia_common::config::ConfigLayers`]).

use std::fmt::Write as _;

use atenia_common::config::{ConfigLayers, LayerFile};
use serde_json::{Value, json};

use crate::Ctx;
use crate::cli::{Component, ConfigCommand};
use crate::error::{CtlError, Status};
use crate::escape::{self, Field};

/// Runs `command`.
pub fn run(command: &ConfigCommand, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let ConfigCommand::Show(args) = command;
    let components: Vec<Component> = match args.component {
        Some(c) => vec![c],
        None => Component::ALL.to_vec(),
    };
    let mut docs = Vec::new();
    let mut text = String::new();
    let mut failed = false;
    for component in components {
        let shown = show(ctx, component);
        failed |= shown.error.is_some();
        text.push_str(&shown.human);
        docs.push(shown.json);
    }
    if ctx.json {
        ctx.print_json(&json!({ "components": docs }))?;
    } else {
        ctx.print(&text)?;
    }
    Ok(if failed {
        Status::Failed
    } else {
        Status::Success
    })
}

struct Shown {
    human: String,
    json: Value,
    error: Option<String>,
}

fn layers(ctx: &Ctx, component: Component) -> ConfigLayers {
    let user = if component.runs_as_user() {
        ctx.dirs.user.clone()
    } else {
        None
    };
    ConfigLayers::with_dirs(&ctx.dirs.vendor, &ctx.dirs.admin, user)
}

fn show(ctx: &Ctx, component: Component) -> Shown {
    let layers = layers(ctx, component);
    let name = component.name();
    let mut human = format!("{name}.toml\n");
    let mut files_json = Vec::new();
    let files: Vec<LayerFile> = layers.files(name).unwrap_or_default();
    for f in &files {
        let exists = f.path.is_file();
        let _ = writeln!(
            human,
            "  {:<7} {}{}",
            f.layer.to_string(),
            escape::escape_path(&f.path),
            if exists { "" } else { " (absent)" }
        );
        files_json.push(json!({
            "layer": f.layer.to_string(),
            "path": escape::escape_path(&f.path),
            "exists": exists,
        }));
    }
    if component.runs_as_user() && ctx.dirs.user.is_none() {
        human.push_str("  user    (unknown: HOME is not set)\n");
    }
    let merged = layers.load::<toml::Table>(name);
    let (values, error) = match merged {
        Ok(table) => {
            if table.is_empty() {
                human.push_str("  No file sets a key: every key has its default.\n");
            } else {
                let printed = toml::to_string(&table).unwrap_or_default();
                human.push_str("  Merged:\n");
                human.push_str(&crate::output::indent(
                    &escape::escape(&printed, Field::Text),
                    "    ",
                ));
            }
            let value = serde_json::to_value(&table).unwrap_or(Value::Null);
            (escape::json_value(&value, Field::Text), None)
        }
        Err(e) => {
            let message = escape::line(&e.to_string()).into_owned();
            let _ = writeln!(human, "  Error: {message}");
            (Value::Null, Some(message))
        }
    };
    let mut doc = json!({
        "component": name,
        "files": files_json,
        "values": values,
        "error": error,
    });
    if component == Component::Routerd {
        let (h, j) = providers(&layers);
        human.push_str(&h);
        doc["providers"] = j;
    }
    Shown {
        human,
        json: doc,
        error,
    }
}

/// The provider definitions routerd reads (`providers/`).
fn providers(layers: &ConfigLayers) -> (String, Value) {
    match layers.directory("providers") {
        Ok(found) if found.is_empty() => (
            "  providers/: none (add one with atenia-ctl provider add)\n".to_owned(),
            json!([]),
        ),
        Ok(found) => {
            let mut human = String::from("  providers/:\n");
            let mut list = Vec::new();
            for (name, file) in &found {
                let _ = writeln!(
                    human,
                    "    {:<16} {} ({})",
                    escape::line(name),
                    escape::escape_path(&file.path),
                    file.layer
                );
                list.push(json!({
                    "id": escape::line(name),
                    "layer": file.layer.to_string(),
                    "path": escape::escape_path(&file.path),
                }));
            }
            (human, Value::Array(list))
        }
        Err(e) => (
            format!("  providers/: error: {}\n", escape::line(&e.to_string())),
            json!({ "error": escape::line(&e.to_string()) }),
        ),
    }
}
