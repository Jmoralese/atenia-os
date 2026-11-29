//! `atenia-ctl decision`: list, show and answer decisions
//! (`org.atenia.Decisions1`, `org.atenia.Decision1`).
//!
//! Before approving, atenia-ctl prints the decision with its arguments
//! exactly as taskd holds them (escaped, never cut short), and checks that
//! the digest it quotes to `Decide` is the SHA-256 of what it printed: for
//! a `grant` the digest of `Arguments`; for an `action` the digest of the
//! canonical call `{action, arguments, grant_id, tool}` built from the
//! binding and `Arguments` (ADR-0005); for an `escalation` or an
//! `undo_conflict` the digest of `Arguments`. If they differ, nothing is
//! approved.

use std::fmt::Write as _;
use std::str::FromStr as _;

use atenia_proto::dbus::Dict;
use atenia_proto::dbus::decisions::{DecideOptions, Decision1Proxy, WireDecisionSummary};
use atenia_proto::decision::{APPROVE, DENY};
use atenia_proto::id::DecisionId;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zbus::Connection;
use zbus::Variant as ZValue;

use crate::cli::{AnswerArgs, ApproveArgs, DecisionCommand, DecisionListArgs, DenyArgs};
use crate::error::{CtlError, Service, Status};
use crate::escape::{self, Field};
use crate::output::{self, indent};
use crate::{Ctx, proxies};

/// Runs `command`.
pub async fn run(command: DecisionCommand, ctx: &mut Ctx) -> Result<Status, CtlError> {
    match command {
        DecisionCommand::List(args) => list(&args, ctx).await,
        DecisionCommand::Show(arg) => show(&arg.id, ctx).await,
        DecisionCommand::Approve(ApproveArgs { id, yes, note }) => {
            answer_command(ctx, &id, APPROVE, yes, note).await
        }
        DecisionCommand::Deny(DenyArgs { id, note }) => {
            answer_command(ctx, &id, DENY, true, note).await
        }
        DecisionCommand::Answer(AnswerArgs {
            id,
            option,
            yes,
            note,
        }) => answer_command(ctx, &id, &option, yes, note).await,
    }
}

fn parse_id(text: &str) -> Result<DecisionId, CtlError> {
    DecisionId::from_str(text).map_err(|e| {
        CtlError::usage(format!(
            "'{}' is not a decision ID: {e}",
            escape::line(text)
        ))
        .with_hint("Decision IDs are 26 characters; `atenia-ctl decision list` shows them.")
    })
}

/// Everything `Decision1` says about one decision.
#[derive(Debug, Clone)]
struct DecisionView {
    id: String,
    task_id: String,
    kind: String,
    state: String,
    created_at: u64,
    expires_at: u64,
    decided_at: u64,
    irreversible: bool,
    title: String,
    explanation: String,
    reasons: Vec<String>,
    options: Vec<(String, String, String, bool)>,
    recommendation: String,
    binding: Dict,
    arguments: String,
    highlights: Vec<(String, String)>,
}

/// Errors for reading a decision object: an object taskd does not export
/// is a decision that does not exist.
fn read_error(id: &DecisionId) -> impl Fn(zbus::Error) -> CtlError + '_ {
    move |e| {
        let unknown = match &e {
            zbus::Error::MethodError(name, _, _) => matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.UnknownObject"
                    | "org.freedesktop.DBus.Error.UnknownInterface"
                    | "org.freedesktop.DBus.Error.UnknownMethod"
                    | "org.freedesktop.DBus.Error.UnknownProperty"
            ),
            zbus::Error::FDO(f) => matches!(
                **f,
                zbus::fdo::Error::UnknownObject(_)
                    | zbus::fdo::Error::UnknownInterface(_)
                    | zbus::fdo::Error::UnknownMethod(_)
                    | zbus::fdo::Error::UnknownProperty(_)
            ),
            _ => false,
        };
        if unknown {
            CtlError::failed("not_found", format!("decision {id}: not found"))
                .with_hint("`atenia-ctl decision list --all` lists every decision.")
        } else {
            CtlError::from_zbus(Service::Taskd, &format!("cannot read decision {id}"), &e)
        }
    }
}

impl DecisionView {
    async fn read(id: &DecisionId, d: &Decision1Proxy<'_>) -> Result<Self, CtlError> {
        let e = read_error(id);
        Ok(Self {
            id: d.id().await.map_err(&e)?,
            task_id: d.task_id().await.map_err(&e)?,
            kind: d.kind().await.map_err(&e)?,
            state: d.state().await.map_err(&e)?,
            created_at: d.created_at().await.map_err(&e)?,
            expires_at: d.expires_at().await.map_err(&e)?,
            decided_at: d.decided_at().await.map_err(&e)?,
            irreversible: d.irreversible().await.map_err(&e)?,
            title: d.title().await.map_err(&e)?,
            explanation: d.explanation().await.map_err(&e)?,
            reasons: d.reasons().await.map_err(&e)?,
            options: d.options().await.map_err(&e)?,
            recommendation: d.recommendation().await.map_err(&e)?,
            binding: d.binding().await.map_err(&e)?,
            arguments: d.arguments().await.map_err(&e)?,
            highlights: d.highlights().await.map_err(&e)?,
        })
    }

    fn binding_str(&self, key: &str) -> Option<&str> {
        match self.binding.get(key).map(|v| &**v) {
            Some(ZValue::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn binding_lines(&self) -> Vec<(String, String)> {
        let mut keys: Vec<&String> = self.binding.keys().collect();
        keys.sort();
        keys.into_iter()
            .map(|k| {
                let v = self
                    .binding_str(k)
                    .map_or_else(|| self.binding[k].to_string(), ToOwned::to_owned);
                (escape::line(k).into_owned(), escape::line(&v).into_owned())
            })
            .collect()
    }

    /// Hosts that are not plain ASCII: in the arguments, the highlights, and
    /// the text the decision shows (title, explanation, options), where
    /// ADR-0015 section 5 counts "origins named in explanations" as
    /// untrusted text.
    fn hosts(&self) -> Vec<String> {
        let mut hosts = serde_json::from_str::<Value>(&self.arguments)
            .map_or_else(|_| Vec::new(), |v| escape::non_ascii_hosts(&v));
        for (_, origin) in &self.highlights {
            let h = escape::url_host(origin).unwrap_or(origin);
            if !h.is_ascii() && !hosts.iter().any(|x| x == h) {
                hosts.push(h.to_owned());
            }
        }
        escape::push_non_ascii_hosts(&self.title, &mut hosts);
        escape::push_non_ascii_hosts(&self.explanation, &mut hosts);
        for (_, label, description, _) in &self.options {
            escape::push_non_ascii_hosts(label, &mut hosts);
            escape::push_non_ascii_hosts(description, &mut hosts);
        }
        hosts
    }

    fn human(&self) -> String {
        let l = |s: &str| escape::line(s).into_owned();
        let mut out = format!("Decision {}: {}\n", l(&self.id), l(&self.title));
        let mut field = |name: &str, value: String| {
            let _ = writeln!(out, "  {name:<14}{value}");
        };
        field("Kind:", l(&self.kind));
        let state = if self.state == "pending" {
            format!("pending, expires {}", output::utc(self.expires_at))
        } else {
            format!("{}, {}", l(&self.state), output::utc(self.decided_at))
        };
        field("State:", state);
        field("Task:", l(&self.task_id));
        field(
            "Irreversible:",
            if self.irreversible {
                "YES: this action cannot be undone".to_owned()
            } else {
                "no".to_owned()
            },
        );
        let reasons: Vec<String> = self.reasons.iter().map(|r| l(r)).collect();
        field("Reasons:", reasons.join(", "));
        field("Raised:", output::utc(self.created_at));
        // What an answer is bound to: the digest `Decide` must quote.
        for (i, (k, v)) in self.binding_lines().into_iter().enumerate() {
            field(if i == 0 { "Binds:" } else { "" }, format!("{k} {v}"));
        }
        out.push_str("Why:\n");
        out.push_str(&indent(&escape::text(&self.explanation), "  "));
        out.push_str("Options:\n");
        for (id, label, description, recommended) in &self.options {
            let mark = if *recommended { "  (recommended)" } else { "" };
            let _ = writeln!(out, "  {:<10}{}{mark}", l(id), l(label));
            if !description.is_empty() {
                out.push_str(&indent(&escape::text(description), "            "));
            }
        }
        let what = match self.kind.as_str() {
            "grant" => "The plan and permissions approving gives (exactly):",
            "action" => "The call approving allows once (exact arguments):",
            "escalation" => "What would be sent to the remote provider:",
            _ => "What the decision covers (exactly):",
        };
        out.push_str(what);
        out.push('\n');
        out.push_str(&indent(&escape::escape(&self.arguments, Field::Json), "  "));
        if !self.highlights.is_empty() {
            out.push_str("Values that came from untrusted content:\n");
            for (pointer, origin) in &self.highlights {
                let origin = escape::url_host(origin).map_or_else(
                    || escape::host(origin),
                    |h| {
                        format!(
                            "{} ({})",
                            escape::host(h),
                            escape::escape(origin, Field::Name)
                        )
                    },
                );
                let _ = writeln!(
                    out,
                    "  {}  from {origin}",
                    escape::escape(pointer, Field::Name)
                );
            }
        }
        let hosts = self.hosts();
        if !hosts.is_empty() {
            out.push_str("Host names that are not plain ASCII (A-label in parentheses):\n");
            for h in hosts {
                let _ = writeln!(out, "  {}", escape::host(&h));
            }
        }
        out
    }

    fn json(&self) -> Value {
        let l = |s: &str| Value::String(escape::line(s).into_owned());
        let time = |t: u64| if t == 0 { Value::Null } else { json!(t) };
        json!({
            "id": l(&self.id),
            "task_id": l(&self.task_id),
            "kind": l(&self.kind),
            "state": l(&self.state),
            "created_at_us": time(self.created_at),
            "expires_at_us": time(self.expires_at),
            "decided_at_us": time(self.decided_at),
            "irreversible": self.irreversible,
            "title": l(&self.title),
            "explanation": escape::text(&self.explanation),
            "reasons": self.reasons.iter().map(|r| l(r)).collect::<Vec<_>>(),
            "options": self.options.iter().map(|(id, label, description, recommended)| json!({
                "id": l(id),
                "label": l(label),
                "description": escape::text(description),
                "recommended": recommended,
            })).collect::<Vec<_>>(),
            "recommendation": l(&self.recommendation),
            "binding": self.binding_lines().into_iter().map(|(k, v)| (k, Value::String(v))).collect::<serde_json::Map<_, _>>(),
            "arguments": escape::escape(&self.arguments, Field::Json),
            "highlights": self.highlights.iter().map(|(p, o)| json!({
                "json_pointer": escape::escape(p, Field::Name),
                "origin": escape::escape(o, Field::Name),
            })).collect::<Vec<_>>(),
            "hosts": self.hosts().iter().map(|h| json!({
                "shown": escape::escape(h, Field::Name),
                "a_label": escape::a_label(h),
            })).collect::<Vec<_>>(),
        })
    }

    /// The digest `Decide` must quote, checked against what was printed.
    fn digest_to_quote(&self, approving: bool) -> Result<String, CtlError> {
        let of_arguments = sha256_hex(self.arguments.as_bytes());
        let (computed, bound) = match self.kind.as_str() {
            "grant" => (
                of_arguments,
                self.binding_str("grant_request_digest")
                    .map(ToOwned::to_owned),
            ),
            "action" => {
                let part = |k: &str| {
                    self.binding_str(k)
                        .map(|v| serde_json::to_string(v).unwrap_or_default())
                };
                let call = match (part("action"), part("grant_id"), part("tool")) {
                    (Some(action), Some(grant), Some(tool)) => Some(format!(
                        "{{\"action\":{action},\"arguments\":{},\"grant_id\":{grant},\"tool\":{tool}}}",
                        self.arguments
                    )),
                    _ => None,
                };
                (
                    call.map_or_else(String::new, |c| sha256_hex(c.as_bytes())),
                    self.binding_str("args_digest").map(ToOwned::to_owned),
                )
            }
            "escalation" | "undo_conflict" => (of_arguments.clone(), Some(of_arguments)),
            other => {
                return Err(CtlError::failed(
                    "refused",
                    format!(
                        "decision {}: atenia-ctl does not know decisions of kind '{}' and does not answer them",
                        escape::line(&self.id),
                        escape::line(other)
                    ),
                ));
            }
        };
        match bound {
            Some(b) if b == computed => Ok(b),
            // Denying allows nothing, so the bound digest is quoted as it is.
            Some(b) if !approving => Ok(b),
            _ => Err(CtlError::failed(
                "refused",
                format!(
                    "decision {}: the digest taskd binds to it is not the digest of the arguments shown; nothing was decided",
                    escape::line(&self.id)
                ),
            )
            .with_hint("This should not happen. Report it with the output of `atenia-ctl --json decision show`.")),
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            // Writing to a String cannot fail.
            let _ = write!(s, "{b:02x}");
            s
        })
}

async fn list(args: &DecisionListArgs, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let conn = ctx.bus().await?;
    let decisions = proxies::decisions(&conn).await?;
    let states: Vec<&str> = if args.all {
        Vec::new()
    } else if args.state.is_empty() {
        vec!["pending"]
    } else {
        args.state.iter().map(String::as_str).collect()
    };
    let mut items: Vec<WireDecisionSummary> = Vec::new();
    let mut cursor = String::new();
    loop {
        let (page, next) = decisions
            .list(&states, &cursor, 100)
            .await
            .map_err(|e| CtlError::from_service(Service::Taskd, "cannot list decisions", e))?;
        items.extend(page);
        let full = args.limit != 0 && items.len() >= args.limit as usize;
        if next.is_empty() || full {
            break;
        }
        cursor = next;
    }
    if args.limit != 0 {
        items.truncate(args.limit as usize);
    }
    // Titles come from each decision object.
    let mut titles = Vec::with_capacity(items.len());
    for (_, id, ..) in &items {
        let title = match DecisionId::from_str(id) {
            Ok(id) => {
                let d = proxies::decision(&conn, &id).await?;
                d.title().await.map_err(read_error(&id))?
            }
            Err(_) => String::new(),
        };
        titles.push(title);
    }
    if ctx.json {
        let list: Vec<Value> = items
            .iter()
            .zip(&titles)
            .map(|((_, id, task, kind, state, irreversible), title)| {
                json!({
                    "id": escape::line(id),
                    "task_id": escape::line(task),
                    "kind": escape::line(kind),
                    "state": escape::line(state),
                    "irreversible": irreversible,
                    "title": escape::line(title),
                })
            })
            .collect();
        ctx.print_json(&json!({ "decisions": list }))?;
        return Ok(Status::Success);
    }
    if items.is_empty() {
        let text = if states == ["pending"] {
            "No decisions wait for you.\n".to_owned()
        } else if states.is_empty() {
            "No decisions.\n".to_owned()
        } else {
            format!("No decisions in state {}.\n", states.join(", "))
        };
        ctx.print(&text)?;
        return Ok(Status::Success);
    }
    let rows: Vec<Vec<String>> = items
        .iter()
        .zip(&titles)
        .map(|((_, id, task, kind, state, irreversible), title)| {
            vec![
                escape::line(id).into_owned(),
                escape::line(kind).into_owned(),
                escape::line(state).into_owned(),
                if *irreversible { "IRREVERSIBLE" } else { "" }.to_owned(),
                escape::line(task).into_owned(),
                escape::line(title).into_owned(),
            ]
        })
        .collect();
    ctx.print(&output::table(
        &["ID", "KIND", "STATE", "", "TASK", "TITLE"],
        &rows,
    ))?;
    Ok(Status::Success)
}

async fn show(id: &str, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(id)?;
    let conn = ctx.bus().await?;
    let d = proxies::decision(&conn, &id).await?;
    let view = DecisionView::read(&id, &d).await?;
    if ctx.json {
        ctx.print_json(&view.json())?;
    } else {
        ctx.print(&view.human())?;
    }
    Ok(Status::Success)
}

async fn answer_command(
    ctx: &mut Ctx,
    id: &str,
    option: &str,
    yes: bool,
    note: Option<String>,
) -> Result<Status, CtlError> {
    let id = parse_id(id)?;
    let conn = ctx.bus().await?;
    let d = proxies::decision(&conn, &id).await?;
    let view = DecisionView::read(&id, &d).await?;
    // The person sees the decision before anything is answered: on
    // standard output as the command's text, or on standard error when
    // standard output carries JSON.
    let shown = view.human();
    if ctx.json {
        ctx.note(&shown)?;
    } else {
        ctx.print(&shown)?;
    }
    let chosen = decide(ctx, &d, &view, option, yes, note).await?;
    let state = d.state().await.map_err(read_error(&id))?;
    if ctx.json {
        ctx.print_json(&json!({
            "id": escape::line(&view.id),
            "option": escape::line(&chosen),
            "state": escape::line(&state),
        }))?;
    } else {
        ctx.print(&format!(
            "Decision {} is {} (option {}).\n",
            escape::line(&view.id),
            escape::line(&state),
            escape::line(&chosen)
        ))?;
    }
    Ok(Status::Success)
}

/// Checks, confirms and sends one answer; returns the option sent.
async fn decide(
    ctx: &mut Ctx,
    d: &Decision1Proxy<'_>,
    view: &DecisionView,
    option: &str,
    yes: bool,
    note: Option<String>,
) -> Result<String, CtlError> {
    let shown_id = escape::line(&view.id).into_owned();
    if view.state != "pending" {
        return Err(CtlError::failed(
            "illegal_transition",
            format!(
                "decision {shown_id} is {}; only pending decisions can be answered",
                escape::line(&view.state)
            ),
        ));
    }
    if !view.options.iter().any(|o| o.0 == option) {
        let ids: Vec<String> = view
            .options
            .iter()
            .map(|o| escape::line(&o.0).into_owned())
            .collect();
        return Err(CtlError::usage(format!(
            "decision {shown_id} has no option '{}'; its options are: {}",
            escape::line(option),
            ids.join(", ")
        )));
    }
    let approving = option != DENY;
    let digest = view.digest_to_quote(approving)?;
    if approving && !yes {
        confirm(ctx, view, option)?;
    }
    let options = DecideOptions { note }.to_dict();
    d.decide(option, &digest, &options).await.map_err(|e| {
        CtlError::from_service(
            Service::Taskd,
            &format!("cannot answer decision {shown_id}"),
            e,
        )
    })?;
    Ok(option.to_owned())
}

fn confirm(ctx: &mut Ctx, view: &DecisionView, option: &str) -> Result<(), CtlError> {
    let shown_id = escape::line(&view.id).into_owned();
    if !ctx.input.is_terminal() {
        return Err(CtlError::usage(format!(
            "answering decision {shown_id} with '{}' needs your confirmation at a terminal; nothing was decided",
            escape::line(option)
        ))
        .with_hint("Run it in a terminal, or pass --yes to answer without being asked (the decision is still printed)."));
    }
    let (prompt, wanted): (String, &[&str]) = if view.irreversible {
        (
            format!(
                "This action cannot be undone. Type yes to answer '{}': ",
                escape::line(option)
            ),
            &["yes"],
        )
    } else {
        (
            format!("Answer '{}'? [y/N] ", escape::line(option)),
            &["y", "yes"],
        )
    };
    ctx.note(&prompt)?;
    let answer = ctx
        .input
        .read_line()
        .map_err(|e| CtlError::failed("io", format!("cannot read your answer: {e}")))?
        .unwrap_or_default();
    if wanted.contains(&answer.trim().to_lowercase().as_str()) {
        Ok(())
    } else {
        Err(CtlError::failed(
            "refused",
            format!("decision {shown_id}: not answered, nothing was decided"),
        ))
    }
}

/// Shows decision `id` and asks the person at the terminal how to answer
/// it (`task run`). Leaving it for later is an answer too.
pub async fn ask(ctx: &mut Ctx, conn: &Connection, id: &str) -> Result<(), CtlError> {
    let id = parse_id(id)?;
    let d = proxies::decision(conn, &id).await?;
    let view = DecisionView::read(&id, &d).await?;
    if view.state != "pending" {
        return Ok(());
    }
    let shown = view.human();
    ctx.note(&shown)?;
    let ids: Vec<String> = view
        .options
        .iter()
        .map(|o| escape::line(&o.0).into_owned())
        .collect();
    ctx.note(&format!(
        "Answer with one of: {}, or press Enter to leave it for later: ",
        ids.join(", ")
    ))?;
    let answer = ctx
        .input
        .read_line()
        .map_err(|e| CtlError::failed("io", format!("cannot read your answer: {e}")))?
        .unwrap_or_default();
    let answer = answer.trim();
    if answer.is_empty() {
        ctx.note(&format!(
            "Left for later: atenia-ctl decision show {}\n",
            escape::line(&view.id)
        ))?;
        return Ok(());
    }
    // Typing the option is the answer; an irreversible action is still
    // confirmed with `yes`.
    let chosen = decide(ctx, &d, &view, answer, !view.irreversible, None).await?;
    ctx.note(&format!(
        "Answered decision {} with {}.\n",
        escape::line(&view.id),
        escape::line(&chosen)
    ))?;
    Ok(())
}
