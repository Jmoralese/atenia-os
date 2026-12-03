//! `atenia-ctl model`: the local model's status, the hardware tier and
//! downloads, through the `atenia-models` library (T016) and systemd.

use std::fmt::Write as _;

use atenia_common::config::ConfigLayers;
use atenia_models::catalog::{CATALOG_NAME, Catalog, ModelEntry};
use atenia_models::config::{CONFIG_NAME, LlmConfig};
use atenia_models::hardware::{self, Hardware as Machine, TierAssessment};
use atenia_models::launch;
use atenia_models::pull::Store;
use atenia_proto::routing::HardwareTier;
use serde_json::{Value, json};

use crate::cli::{ModelCommand, PullArgs};
use crate::error::{CtlError, Status};
use crate::escape::{self, Field};
use crate::output;
use crate::system::UnitState;
use crate::{Ctx, Hardware};

/// The service that serves the local model.
const SERVICE: &str = "atenia-llm.service";

/// Runs `command`.
pub fn run(command: &ModelCommand, ctx: &mut Ctx) -> Result<Status, CtlError> {
    match command {
        ModelCommand::Status => status(ctx),
        ModelCommand::Tier => tier(ctx),
        ModelCommand::Pull(args) => pull(args, ctx),
    }
}

fn catalog(ctx: &Ctx) -> Result<Catalog, CtlError> {
    let layers = ConfigLayers::with_dirs(
        ctx.dirs.vendor.join("models"),
        ctx.dirs.admin.join("models"),
        None,
    );
    let files = layers.files(CATALOG_NAME).map_or_else(
        |_| String::new(),
        |f| {
            f.iter()
                .map(|f| escape::escape_path(&f.path))
                .collect::<Vec<_>>()
                .join(" and ")
        },
    );
    Catalog::load_from(&layers).map_err(|e| {
        CtlError::failed(
            "catalog",
            format!(
                "cannot read the model catalog: {}",
                escape::line(&e.to_string())
            ),
        )
        .with_hint(format!(
            "The catalog is {files}; the atenia-llm package installs it."
        ))
    })
}

fn llm_config(ctx: &Ctx) -> Result<LlmConfig, CtlError> {
    let layers = ConfigLayers::with_dirs(&ctx.dirs.vendor, &ctx.dirs.admin, None);
    LlmConfig::load_from(&layers).map_err(|e| {
        CtlError::failed(
            "config",
            format!(
                "cannot read {CONFIG_NAME}.toml: {}",
                escape::line(&e.to_string())
            ),
        )
    })
}

fn machine(ctx: &Ctx) -> Result<Machine, CtlError> {
    let read = match &ctx.hardware {
        Hardware::Probe => Machine::probe(),
        Hardware::Root(root) => Machine::read(root, None),
    };
    read.map_err(|e| {
        CtlError::failed(
            "hardware",
            format!("cannot read the hardware: {}", escape::line(&e.to_string())),
        )
    })
}

fn tier_name(a: &TierAssessment) -> &'static str {
    a.tier.map_or("below minimum", |t| t.as_str())
}

fn tier(ctx: &mut Ctx) -> Result<Status, CtlError> {
    let catalog = catalog(ctx)?;
    let hw = machine(ctx)?;
    let assessment = hardware::assess(&hw, catalog.tiers());
    if ctx.json {
        let doc = json!({ "hardware": hw, "assessment": assessment });
        ctx.print_json(&escape::json_value(&doc, Field::Line))?;
    } else {
        let text = hardware::describe(&hw, &assessment);
        ctx.print(&escape::text(&text))?;
    }
    Ok(Status::Success)
}

/// What `model status` reports.
struct Report<'c> {
    unit: Result<UnitState, String>,
    assessment: Option<TierAssessment>,
    selected: Result<&'c ModelEntry, String>,
    from_config: bool,
    /// The downloaded models; `None` when this user cannot read the models
    /// directory (only `atenia-llm` and root can open it).
    downloaded: Option<Vec<&'c ModelEntry>>,
}

impl Report<'_> {
    fn is_downloaded(&self, m: &ModelEntry) -> Option<bool> {
        self.downloaded
            .as_ref()
            .map(|d| d.iter().any(|x| x.id == m.id))
    }
}

fn status(ctx: &mut Ctx) -> Result<Status, CtlError> {
    let catalog = catalog(ctx)?;
    let config = llm_config(ctx)?;
    let store = Store::new(&ctx.dirs.llm_state);
    let assessment = machine(ctx)
        .ok()
        .map(|hw| hardware::assess(&hw, catalog.tiers()));
    let downloaded = match std::fs::read_dir(store.models_dir()) {
        Ok(_) => Some(store.installed(&catalog)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    };
    let selected = launch::select_model(
        &catalog,
        &config,
        assessment.as_ref().and_then(|a| a.tier),
        &store,
    )
    .map_err(|e| e.to_string());
    let report = Report {
        unit: ctx.system.unit_state(SERVICE),
        assessment,
        selected,
        from_config: config.model.is_some(),
        downloaded,
    };
    if ctx.json {
        let doc = status_json(&catalog, &report);
        ctx.print_json(&escape::json_value(&doc, Field::Line))?;
    } else {
        let text = status_text(&catalog, &report, &store);
        ctx.print(&text)?;
    }
    Ok(Status::Success)
}

fn status_json(catalog: &Catalog, r: &Report<'_>) -> Value {
    let tiers = |t: &[HardwareTier]| t.iter().map(|t| t.as_str()).collect::<Vec<_>>();
    let models: Vec<Value> = catalog
        .models()
        .map(|m| {
            json!({
                "id": m.id.as_str(),
                "name": m.name,
                "publisher": m.publisher,
                "licence": m.licence,
                "licence_url": m.licence_url,
                "size": m.size,
                "tiers": tiers(&m.tiers),
                "default_for": tiers(&m.default_for),
                "downloaded": r.is_downloaded(m),
            })
        })
        .collect();
    json!({
        "service": match &r.unit {
            Ok(u) => json!({ "unit": SERVICE, "load_state": u.load, "active_state": u.active }),
            Err(e) => json!({ "unit": SERVICE, "error": e }),
        },
        "tier": r.assessment.as_ref().map(|a| a.tier.map(HardwareTier::as_str)),
        "selected": match &r.selected {
            Ok(m) => json!({ "id": m.id.as_str(), "from": if r.from_config { "llm.toml" } else { "tier default" } }),
            Err(e) => json!({ "id": null, "reason": e }),
        },
        "models": models,
    })
}

fn status_text(catalog: &Catalog, r: &Report<'_>, store: &Store) -> String {
    let mut out = String::from("Local model (atenia-llm)\n");
    let service = match &r.unit {
        Ok(u) if u.load == "not-found" => format!("{SERVICE} is not installed"),
        Ok(u) => format!("{SERVICE} is {}", escape::line(&u.active)),
        Err(e) => format!("unknown ({})", escape::line(e)),
    };
    // Writing to a String cannot fail.
    let _ = writeln!(out, "  {:<11}{service}", "Service:");
    let tier = r
        .assessment
        .as_ref()
        .map_or("unknown (the hardware could not be read)", tier_name);
    let _ = writeln!(
        out,
        "  {:<11}{tier} (atenia-ctl model tier says why)",
        "Tier:"
    );
    let selected = match &r.selected {
        Ok(m) if r.from_config => format!("{} (model in llm.toml)", m.id),
        Ok(m) => format!("{} (the catalog's default for the tier)", m.id),
        Err(e) => format!("none ({})", escape::line(e)),
    };
    let _ = writeln!(out, "  {:<11}{selected}", "Selected:");
    out.push_str("Catalog models:\n");
    let rows: Vec<Vec<String>> = catalog
        .models()
        .map(|m| {
            vec![
                m.id.to_string(),
                output::size(m.size),
                escape::line(&m.licence).into_owned(),
                m.tiers
                    .iter()
                    .map(|t| t.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                match r.is_downloaded(m) {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                }
                .to_owned(),
                escape::line(&m.name).into_owned(),
            ]
        })
        .collect();
    let table = output::table(
        &["ID", "SIZE", "LICENCE", "TIERS", "DOWNLOADED", "NAME"],
        &rows,
    );
    out.push_str(&output::indent(&table, "  "));
    if r.downloaded.is_none() {
        let _ = writeln!(
            out,
            "DOWNLOADED is unknown: only atenia-llm and root can read {}.",
            escape::escape_path(&store.models_dir())
        );
    }
    out.push_str("Download one with: atenia-ctl model pull <ID> --accept-licence <LICENCE>\n");
    out
}

fn pull(args: &PullArgs, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let catalog = catalog(ctx)?;
    let shown = escape::line(&args.model).into_owned();
    let entry = catalog.model(&args.model).map_err(|_| {
        let ids: Vec<String> = catalog.models().map(|m| m.id.to_string()).collect();
        CtlError::failed(
            "not_found",
            format!("'{shown}' is not in the model catalog"),
        )
        .with_hint(format!(
            "The catalog has: {}. `atenia-ctl model status` lists them with sizes and licences.",
            ids.join(", ")
        ))
    })?;
    let licence = escape::line(&entry.licence).into_owned();
    let accept = format!(
        "atenia-ctl model pull {} --accept-licence {licence}",
        entry.id
    );
    let Some(accepted) = args.accept_licence.as_deref() else {
        return Err(CtlError::failed(
            "licence_not_accepted",
            format!(
                "{} ({}, {}) is under the licence {licence}: read it at {}; nothing was downloaded",
                entry.id,
                escape::line(&entry.name),
                output::size(entry.size),
                escape::escape(&entry.licence_url, Field::Name)
            ),
        )
        .with_hint(format!(
            "To accept it and download the model, run: {accept}"
        )));
    };
    if !entry.licence_is(accepted) {
        return Err(CtlError::failed(
            "licence_not_accepted",
            format!(
                "{} is under the licence {licence}, not '{}'; nothing was downloaded",
                entry.id,
                escape::line(accepted)
            ),
        )
        .with_hint(format!("To accept its licence, run: {accept}")));
    }
    let unit = format!("atenia-llm-pull@{}:{}.service", entry.id, entry.licence);
    if !ctx.json {
        ctx.note(&format!(
            "Downloading {} ({}) with {unit}; this can take a while.\n",
            entry.id,
            output::size(entry.size)
        ))?;
    }
    ctx.system.start_unit(&unit).map_err(|e| {
        CtlError::failed(
            "pull_failed",
            format!("the download of {} failed: {}", entry.id, escape::line(&e)),
        )
        .with_hint(format!(
            "`journalctl -u {unit}` says why. Nothing partial or unverified is left in place."
        ))
    })?;
    if ctx.json {
        ctx.print_json(&json!({ "model": entry.id.as_str(), "unit": unit, "downloaded": true }))?;
    } else {
        ctx.print(&format!(
            "Downloaded and verified {id}.\nTo serve it, as root: add model = \"{id}\" to /etc/atenia/llm.toml, then run systemctl enable --now {SERVICE}\n",
            id = entry.id
        ))?;
    }
    Ok(Status::Success)
}
