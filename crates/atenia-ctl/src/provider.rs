//! `atenia-ctl provider`: remote model providers through routerd
//! (`org.atenia.Router1`).
//!
//! A provider key is read from standard input only, never from an argument
//! (threat model C48, CT-3): typed at the terminal without echo, or piped
//! in. It is checked here the way routerd checks it, then written into a
//! new pipe whose read end is passed to `AddProvider`; it never travels in
//! a D-Bus message, an argument or the environment, and every buffer that
//! held it is zeroized when dropped.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::AsFd as _;

use atenia_proto::model::ProviderConfig;
use atenia_proto::routing::ProviderId;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::cli::{ProviderAddArgs, ProviderCommand};
use crate::error::{CtlError, Service, Status};
use crate::escape;
use crate::output;
use crate::{Ctx, proxies};

/// The longest key routerd accepts (`atenia-routerd` `keys::MAX_KEY_BYTES`).
pub const MAX_KEY_BYTES: usize = 16 * 1024;

/// The largest provider definition read.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Runs `command`.
pub async fn run(command: ProviderCommand, ctx: &mut Ctx) -> Result<Status, CtlError> {
    match command {
        ProviderCommand::Add(args) => add(&args, ctx).await,
        ProviderCommand::List => list(ctx).await,
        ProviderCommand::Remove(arg) => remove(&arg.id, ctx).await,
        ProviderCommand::Test(arg) => test(&arg.id, ctx).await,
    }
}

fn parse_id(text: &str) -> Result<ProviderId, CtlError> {
    ProviderId::parse(text).map_err(|e| {
        CtlError::usage(format!(
            "'{}' is not a provider ID: {e}",
            escape::line(text)
        ))
    })
}

fn routerd(what: &str) -> impl Fn(atenia_proto::Error) -> CtlError + '_ {
    move |e| CtlError::from_service(Service::Routerd, what, e)
}

/// Reads and checks the definition at `args.config`.
fn read_config(args: &ProviderAddArgs) -> Result<String, CtlError> {
    use std::io::Read as _;
    let shown = escape::escape_path(&args.config);
    let file = File::open(&args.config)
        .map_err(|e| CtlError::failed("io", format!("cannot read {shown}: {e}")))?;
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| CtlError::failed("io", format!("cannot read {shown}: {e}")))?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(CtlError::usage(format!("{shown} is larger than 1 MiB")));
    }
    let config: ProviderConfig = toml::from_str(&text).map_err(|e| {
        CtlError::usage(format!(
            "{shown} is not a provider definition: {}",
            escape::text(&e.to_string()).trim_end()
        ))
        .with_hint("A definition is atenia.provider/1 TOML; see `atenia-ctl provider add --help`.")
    })?;
    config.validate().map_err(|e| {
        CtlError::usage(format!(
            "{shown} is not a valid provider definition: {}",
            escape::line(&e.0)
        ))
    })?;
    Ok(text)
}

/// The key from standard input: hidden at a terminal, else the whole input
/// with one line end removed.
fn read_key(id: &ProviderId, ctx: &mut Ctx) -> Result<Zeroizing<Vec<u8>>, CtlError> {
    let io = |e: std::io::Error| CtlError::failed("io", format!("cannot read the key: {e}"));
    let mut key = if ctx.input.is_terminal() {
        ctx.note(&format!(
            "Key for provider {id} (it is not shown; press Enter when done): "
        ))?;
        let key = ctx.input.read_secret(MAX_KEY_BYTES).map_err(io);
        ctx.note("\n")?;
        key?.ok_or_else(|| CtlError::failed("refused", "no key entered; nothing was added"))?
    } else {
        ctx.input.read_all(MAX_KEY_BYTES + 2).map_err(io)?
    };
    if key.ends_with(b"\n") {
        key.pop();
        if key.ends_with(b"\r") {
            key.pop();
        }
    }
    if key.is_empty() {
        return Err(CtlError::usage("the key is empty; nothing was added").with_hint(
            "Type or paste the key when asked, or pipe it: atenia-ctl provider add <ID> --config <FILE> < key.txt",
        ));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(CtlError::usage(format!(
            "the key is longer than {MAX_KEY_BYTES} bytes; nothing was added"
        )));
    }
    if !key.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(CtlError::usage(
            "the key holds a space, a control character or a character outside ASCII; nothing was added",
        )
        .with_hint("A key is printable ASCII without spaces; check that only the key was pasted."));
    }
    Ok(key)
}

async fn add(args: &ProviderAddArgs, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(&args.id)?;
    let config = read_config(args)?;
    let key = read_key(&id, ctx)?;
    let conn = ctx.bus().await?;
    let router = proxies::router(&conn).await?;
    // The key fits in the pipe's buffer (64 KiB on Linux, the key is at
    // most 16 KiB), so it is written whole before routerd reads it.
    let (reader, writer) = rustix::pipe::pipe()
        .map_err(|e| CtlError::failed("io", format!("cannot make a pipe for the key: {e}")))?;
    {
        let mut writer = File::from(writer);
        writer
            .write_all(&key)
            .map_err(|e| CtlError::failed("io", format!("cannot hand over the key: {e}")))?;
    }
    drop(key);
    router
        .add_provider(id.as_str(), &config, reader.as_fd().into())
        .await
        .map_err(routerd(&format!("cannot add provider {id}")))?;
    if ctx.json {
        ctx.print_json(&json!({ "id": id.as_str(), "added": true }))?;
    } else {
        ctx.print(&format!(
            "Added provider {id}; its key is stored encrypted. Check it with: atenia-ctl provider test {id}\n"
        ))?;
    }
    Ok(Status::Success)
}

async fn list(ctx: &mut Ctx) -> Result<Status, CtlError> {
    let conn = ctx.bus().await?;
    let router = proxies::router(&conn).await?;
    let providers = router
        .list_providers()
        .await
        .map_err(routerd("cannot list providers"))?;
    if ctx.json {
        let list: Vec<Value> = providers
            .iter()
            .map(|(id, adapter, base_url, has_key)| {
                json!({
                    "id": escape::line(id),
                    "adapter": escape::line(adapter),
                    "base_url": escape::escape(base_url, escape::Field::Name),
                    "host_a_label": escape::url_host(base_url).and_then(escape::a_label),
                    "has_key": has_key,
                })
            })
            .collect();
        ctx.print_json(&json!({ "providers": list }))?;
        return Ok(Status::Success);
    }
    if providers.is_empty() {
        ctx.print("No providers. Add one with: atenia-ctl provider add <ID> --config <FILE>\n")?;
        return Ok(Status::Success);
    }
    let rows: Vec<Vec<String>> = providers
        .iter()
        .map(|(id, adapter, base_url, has_key)| {
            let mut url = escape::escape(base_url, escape::Field::Name).into_owned();
            if let Some(a) = escape::url_host(base_url).and_then(escape::a_label) {
                let _ = write!(url, " ({a})");
            }
            vec![
                escape::line(id).into_owned(),
                escape::line(adapter).into_owned(),
                if *has_key { "yes" } else { "no" }.to_owned(),
                url,
            ]
        })
        .collect();
    ctx.print(&output::table(&["ID", "ADAPTER", "KEY", "BASE URL"], &rows))?;
    Ok(Status::Success)
}

async fn remove(id: &str, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(id)?;
    let conn = ctx.bus().await?;
    let router = proxies::router(&conn).await?;
    router
        .remove_provider(id.as_str())
        .await
        .map_err(routerd(&format!("cannot remove provider {id}")))?;
    if ctx.json {
        ctx.print_json(&json!({ "id": id.as_str(), "removed": true }))?;
    } else {
        ctx.print(&format!("Removed provider {id} and its key.\n"))?;
    }
    Ok(Status::Success)
}

async fn test(id: &str, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(id)?;
    let conn = ctx.bus().await?;
    let router = proxies::router(&conn).await?;
    let (ok, message) = router
        .test_provider(id.as_str())
        .await
        .map_err(routerd(&format!("cannot test provider {id}")))?;
    let message = escape::line(&message).into_owned();
    if ctx.json {
        ctx.print_json(&json!({ "id": id.as_str(), "ok": ok, "message": message }))?;
    } else if ok {
        ctx.print(&format!("Provider {id} works: {message}\n"))?;
    } else {
        ctx.print(&format!("Provider {id} does not work: {message}\n"))?;
    }
    Ok(if ok { Status::Success } else { Status::Failed })
}
