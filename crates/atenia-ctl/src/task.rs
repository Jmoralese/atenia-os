//! `atenia-ctl task`: run, list, show, cancel, undo and trace tasks
//! (`org.atenia.Tasks1`, `org.atenia.Task1`).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::str::FromStr as _;
use std::time::Duration;

use atenia_proto::dbus::Dict;
use atenia_proto::dbus::tasks::{CreateOptions, Task1Proxy, UndoOptions, WireTaskSummary};
use atenia_proto::id::TaskId;
use atenia_proto::task::TaskState;
use atenia_proto::trace::{TraceKind, TracePayload, WireTraceEvent};
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use zbus::Connection;
use zbus::Variant as ZValue;

use crate::cli::{RunArgs, TaskCommand, TaskListArgs, TraceArgs, UndoArgs};
use crate::error::{CtlError, Service, Status};
use crate::escape::{self, Field};
use crate::output::{self, indent};
use crate::{Ctx, decision, proxies};

/// The largest request `Tasks1.Create` accepts (the document limit).
const MAX_REQUEST: usize = 1024 * 1024;

/// Runs `command`.
pub async fn run(command: TaskCommand, ctx: &mut Ctx) -> Result<Status, CtlError> {
    match command {
        TaskCommand::Run(args) => run_task(args, ctx).await,
        TaskCommand::List(args) => list(&args, ctx).await,
        TaskCommand::Show(arg) => show(&arg.id, ctx).await,
        TaskCommand::Cancel(arg) => cancel(&arg.id, ctx).await,
        TaskCommand::Undo(args) => undo(&args, ctx).await,
        TaskCommand::Trace(args) => trace(&args, ctx).await,
    }
}

/// A task ID from the command line.
pub fn parse_id(text: &str) -> Result<TaskId, CtlError> {
    TaskId::from_str(text).map_err(|e| {
        CtlError::usage(format!("'{}' is not a task ID: {e}", escape::line(text)))
            .with_hint("Task IDs are 26 characters; `atenia-ctl task list` shows them.")
    })
}

fn taskd(what: &str) -> impl Fn(atenia_proto::Error) -> CtlError + '_ {
    move |e| CtlError::from_service(Service::Taskd, what, e)
}

fn taskd_bus(what: &str) -> impl Fn(zbus::Error) -> CtlError + '_ {
    move |e| CtlError::from_zbus(Service::Taskd, what, &e)
}

fn is_final(state: &str) -> bool {
    TaskState::from_str(state).is_ok_and(TaskState::is_final)
}

fn is_waiting(state: &str) -> bool {
    matches!(state, "awaiting_approval" | "waiting_decision")
}

// ------------------------------------------------------------------ views

/// Everything `Task1` says about one task.
#[derive(Debug, Clone)]
pub struct TaskView {
    id: String,
    title: String,
    request: String,
    class: String,
    state: String,
    state_reason: String,
    created_at: u64,
    updated_at: u64,
    finished_at: u64,
    plan: String,
    grant_id: String,
    budget: Dict,
    usage: Dict,
    labels: (String, String),
    pending: Vec<String>,
    undo: String,
    units: HashMap<String, String>,
}

impl TaskView {
    /// Reads every property of `task`.
    pub async fn read(task: &Task1Proxy<'_>) -> Result<Self, CtlError> {
        let e = taskd_bus("cannot read the task");
        Ok(Self {
            id: task.id().await.map_err(&e)?,
            title: task.title().await.map_err(&e)?,
            request: task.request().await.map_err(&e)?,
            class: task.class().await.map_err(&e)?,
            state: task.state().await.map_err(&e)?,
            state_reason: task.state_reason().await.map_err(&e)?,
            created_at: task.created_at().await.map_err(&e)?,
            updated_at: task.updated_at().await.map_err(&e)?,
            finished_at: task.finished_at().await.map_err(&e)?,
            plan: task.plan().await.map_err(&e)?,
            grant_id: task.grant_id().await.map_err(&e)?,
            budget: task.budget().await.map_err(&e)?,
            usage: task.usage().await.map_err(&e)?,
            labels: task.labels().await.map_err(&e)?,
            pending: task
                .pending_decisions()
                .await
                .map_err(&e)?
                .iter()
                .map(proxies::last_segment)
                .collect(),
            undo: task.undo_state().await.map_err(&e)?,
            units: task.units().await.map_err(&e)?,
        })
    }

    fn state_line(&self) -> String {
        if self.state_reason.is_empty() {
            escape::line(&self.state).into_owned()
        } else {
            format!(
                "{} ({})",
                escape::line(&self.state),
                escape::line(&self.state_reason)
            )
        }
    }

    /// The task as text for people; `result` is its `GetResult`, if read.
    fn human(&self, result: Option<&str>) -> String {
        let l = |s: &str| escape::line(s).into_owned();
        let mut out = format!("Task {}\n", l(&self.id));
        let mut field = |name: &str, value: String| {
            // Writing to a String cannot fail.
            let _ = writeln!(out, "  {name:<18}{value}");
        };
        field("Title:", l(&self.title));
        field("State:", self.state_line());
        field("Class:", l(&self.class));
        field("Created:", output::utc(self.created_at));
        field("Updated:", output::utc(self.updated_at));
        field("Finished:", output::utc(self.finished_at));
        field(
            "Labels:",
            format!(
                "integrity {}, confidentiality {}",
                l(&self.labels.0),
                l(&self.labels.1)
            ),
        );
        field(
            "Grant:",
            if self.grant_id.is_empty() {
                "none yet".to_owned()
            } else {
                l(&self.grant_id)
            },
        );
        field("Budget:", budget_text(&self.budget, "none yet"));
        field("Used:", budget_text(&self.usage, "nothing"));
        field("Undo:", l(&self.undo));
        if !self.pending.is_empty() {
            let ids: Vec<String> = self.pending.iter().map(|d| l(d)).collect();
            field("Waiting for you:", ids.join(", "));
        }
        if !self.units.is_empty() {
            let mut units: Vec<String> = self
                .units
                .iter()
                .map(|(k, v)| format!("{}={}", l(k), l(v)))
                .collect();
            units.sort();
            field("Units:", units.join(", "));
        }
        out.push_str("Request:\n");
        out.push_str(&indent(&escape::text(&self.request), "  "));
        if !self.plan.is_empty() {
            out.push_str("Plan:\n");
            out.push_str(&indent(&json_for_people(&self.plan, true), "  "));
        }
        if let Some(r) = result {
            out.push_str("Result:\n");
            out.push_str(&indent(&result_for_people(r), "  "));
        }
        if !self.pending.is_empty() {
            let _ = writeln!(
                out,
                "The task waits for your decision: atenia-ctl decision show {}",
                l(&self.pending[0])
            );
        }
        out
    }

    /// The task as JSON; strings are escaped as for people.
    fn json(&self, result: Option<&str>) -> Value {
        let l = |s: &str| Value::String(escape::line(s).into_owned());
        let opt = |s: &str| {
            if s.is_empty() {
                Value::Null
            } else {
                Value::String(escape::line(s).into_owned())
            }
        };
        let time = |t: u64| if t == 0 { Value::Null } else { json!(t) };
        let mut units: Vec<(&String, &String)> = self.units.iter().collect();
        units.sort();
        json!({
            "id": l(&self.id),
            "title": l(&self.title),
            "request": escape::text(&self.request),
            "class": l(&self.class),
            "state": l(&self.state),
            "state_reason": opt(&self.state_reason),
            "created_at_us": time(self.created_at),
            "updated_at_us": time(self.updated_at),
            "finished_at_us": time(self.finished_at),
            "plan": json_document(&self.plan),
            "grant_id": opt(&self.grant_id),
            "budget": dict_json(&self.budget),
            "usage": dict_json(&self.usage),
            "labels": {
                "integrity": l(&self.labels.0),
                "confidentiality": l(&self.labels.1),
            },
            "pending_decisions": self.pending.iter().map(|d| l(d)).collect::<Vec<_>>(),
            "undo": l(&self.undo),
            "units": units
                .into_iter()
                .map(|(k, v)| (escape::line(k).into_owned(), l(v)))
                .collect::<serde_json::Map<_, _>>(),
            "result": result.map_or(Value::Null, json_document),
        })
    }
}

/// A JSON document a service returned, as JSON with its strings escaped;
/// text that is not JSON as an escaped string; empty as `null`.
fn json_document(text: &str) -> Value {
    if text.is_empty() {
        return Value::Null;
    }
    match serde_json::from_str::<Value>(text) {
        Ok(v) => escape::json_value(&v, Field::Text),
        Err(_) => Value::String(escape::text(text).into_owned()),
    }
}

/// JSON text for people: re-printed (pretty when asked) and escaped as
/// [`Field::Json`]; text that is not JSON is escaped as text.
pub fn json_for_people(text: &str, pretty: bool) -> String {
    match serde_json::from_str::<Value>(text) {
        Ok(v) => {
            let printed = if pretty {
                serde_json::to_string_pretty(&v)
            } else {
                serde_json::to_string(&v)
            };
            match printed {
                Ok(p) => escape::escape(&p, Field::Json).into_owned(),
                Err(_) => escape::text(text).into_owned(),
            }
        }
        Err(_) => escape::text(text).into_owned(),
    }
}

fn result_for_people(result: &str) -> String {
    if result.is_empty() {
        "(none)".to_owned()
    } else {
        json_for_people(result, true)
    }
}

/// An `a{sv}` value as JSON: numbers, booleans and escaped strings.
fn variant_json(v: &ZValue<'_>) -> Value {
    match v {
        ZValue::U8(n) => json!(n),
        ZValue::Bool(b) => json!(b),
        ZValue::I16(n) => json!(n),
        ZValue::U16(n) => json!(n),
        ZValue::I32(n) => json!(n),
        ZValue::U32(n) => json!(n),
        ZValue::I64(n) => json!(n),
        ZValue::U64(n) => json!(n),
        ZValue::F64(n) => json!(n),
        ZValue::Str(s) => Value::String(escape::line(s.as_str()).into_owned()),
        ZValue::Variant(inner) => variant_json(inner),
        other => Value::String(escape::line(&other.to_string()).into_owned()),
    }
}

fn dict_json(d: &Dict) -> Value {
    let mut keys: Vec<&String> = d.keys().collect();
    keys.sort();
    Value::Object(
        keys.into_iter()
            .map(|k| (escape::line(k).into_owned(), variant_json(&d[k])))
            .collect(),
    )
}

fn dict_u64(d: &Dict, key: &str) -> Option<u64> {
    match d.get(key).map(|v| &**v) {
        Some(ZValue::U64(n)) => Some(*n),
        Some(ZValue::U32(n)) => Some(u64::from(*n)),
        _ => None,
    }
}

/// `Budget` or `Usage` for people.
fn budget_text(d: &Dict, empty: &str) -> String {
    if d.is_empty() {
        return empty.to_owned();
    }
    let currency = match d.get("currency").map(|v| &**v) {
        Some(ZValue::Str(s)) => escape::line(s.as_str()).into_owned(),
        _ => String::new(),
    };
    let mut parts = Vec::new();
    let mut part = |key: &str, show: &dyn Fn(u64) -> String| {
        if let Some(n) = dict_u64(d, key) {
            parts.push(show(n));
        }
    };
    part("steps", &|n| format!("{n} steps"));
    part("input_tokens", &|n| format!("{n} input tokens"));
    part("output_tokens", &|n| format!("{n} output tokens"));
    part("money_micros", &|n| output::money(n, &currency));
    part("wall_us", &|n| format!("{} s", n / 1_000_000));
    part("memory_max_bytes", &|n| {
        format!("{} memory", output::size(n))
    });
    part("cpu_quota_percent", &|n| format!("{n} % CPU"));
    part("tasks_max", &|n| format!("{n} processes"));
    parts.join(", ")
}

// ----------------------------------------------------------------- traces

/// Every trace event after `after`, in order.
pub async fn trace_after(
    task: &Task1Proxy<'_>,
    mut after: u64,
) -> Result<Vec<WireTraceEvent>, CtlError> {
    let mut events = Vec::new();
    loop {
        let (page, next) = task
            .get_trace(after, 0)
            .await
            .map_err(taskd("cannot read the trace"))?;
        let last = page.last().map(|e| e.0);
        events.extend(page);
        match (next, last) {
            (0, _) | (_, None) => break,
            (n, _) => after = n,
        }
    }
    Ok(events)
}

/// One trace event for people: one line, then the hosts it names that are
/// not plain ASCII.
pub fn trace_line(event: &WireTraceEvent) -> String {
    let (seq, kind, at, source, payload) = event;
    let summary = summary(kind, payload);
    let mut out = format!(
        "{seq:>4}  {}  {:<5}  {:<11}  {summary}\n",
        output::utc_millis(*at),
        escape::line(source),
        escape::line(kind)
    );
    if let Ok(v) = serde_json::from_str::<Value>(payload) {
        for h in escape::non_ascii_hosts(&v) {
            let _ = writeln!(out, "{:>4}  host {}", "", escape::host(&h));
        }
    }
    out
}

fn summary(kind: &str, payload: &str) -> String {
    let typed = TraceKind::from_str(kind)
        .ok()
        .and_then(|k| TracePayload::from_json(k, payload).ok());
    match typed {
        Some(TracePayload::State(s)) => {
            let mut text = format!("{} -> {}", s.from.as_str(), s.to.as_str());
            if let Some(r) = s.reason {
                let _ = write!(text, " ({})", r.name());
            }
            text
        }
        Some(TracePayload::Note(n)) => escape::line(&n.text).into_owned(),
        Some(TracePayload::Decision(d)) => {
            let mut text = format!(
                "{} decision {}: {}",
                d.kind.as_str(),
                d.decision_id,
                d.state.as_str()
            );
            if let Some(c) = &d.chosen {
                let _ = write!(text, ", option {}", escape::line(c));
            }
            if let Some(u) = &d.caller_unit {
                let _ = write!(text, ", from {}", escape::line(u));
            }
            if let Some(n) = &d.note {
                let _ = write!(text, ", note: {}", escape::line(n));
            }
            text
        }
        _ => json_for_people(payload, false),
    }
}

/// One trace event as JSON.
pub fn trace_json(event: &WireTraceEvent) -> Value {
    let (seq, kind, at, source, payload) = event;
    json!({
        "seq": seq,
        "kind": escape::line(kind),
        "at_us": at,
        "source": escape::line(source),
        "payload": json_document(payload),
    })
}

fn trace_text(events: &[WireTraceEvent]) -> String {
    if events.is_empty() {
        return "  (no events)\n".to_owned();
    }
    events.iter().map(trace_line).collect()
}

// ------------------------------------------------------------- task run

fn request_text(words: &[String], ctx: &mut Ctx) -> Result<String, CtlError> {
    let request = if words.len() == 1 && words[0] == "-" {
        let bytes = ctx
            .input
            .read_all(MAX_REQUEST)
            .map_err(|e| CtlError::failed("io", format!("cannot read the request: {e}")))?;
        if bytes.len() > MAX_REQUEST {
            return Err(CtlError::usage("the request is longer than 1 MiB"));
        }
        String::from_utf8(bytes.to_vec())
            .map_err(|_| CtlError::usage("the request on standard input is not UTF-8 text"))?
    } else {
        words.join(" ")
    };
    if request.trim().is_empty() {
        return Err(
            CtlError::usage("the request is empty: say what you want done")
                .with_hint("For example: atenia-ctl task run 'Summarise ~/notes/meeting.txt'"),
        );
    }
    Ok(request)
}

fn create_options(args: &RunArgs) -> Result<Dict, CtlError> {
    let parse =
        |what: &str, s: &str| CtlError::usage(format!("unknown {what} '{}'", escape::line(s)));
    let options = CreateOptions {
        class: args
            .class
            .as_deref()
            .map(|c| c.parse().map_err(|_| parse("class", c)))
            .transpose()?,
        parent: None,
        privacy_mode: args
            .privacy_mode
            .as_deref()
            .map(|m| m.parse().map_err(|_| parse("privacy mode", m)))
            .transpose()?,
        plan_only: args.plan_only,
        public_request: args.public,
    };
    options.to_dict().map_err(taskd("cannot build the options"))
}

async fn run_task(args: RunArgs, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let request = request_text(&args.request, ctx)?;
    let options = create_options(&args)?;
    let conn = ctx.bus().await?;
    let tasks = proxies::tasks(&conn).await?;
    // Subscribed before the task exists, so no transition is missed.
    let mut changes = if args.no_wait {
        None
    } else {
        Some(
            tasks
                .receive_task_state_changed()
                .await
                .map_err(taskd_bus("cannot follow tasks"))?,
        )
    };
    let (path, id) = tasks
        .create(&request, &options)
        .await
        .map_err(taskd("cannot create the task"))?;
    let task = proxies::task_at(&conn, path).await?;
    let title = task
        .title()
        .await
        .map_err(taskd_bus("cannot read the task"))?;
    let shown_id = escape::line(&id).into_owned();
    let Some(changes) = changes.as_mut() else {
        if ctx.json {
            ctx.print_json(&json!({ "id": shown_id, "title": escape::line(&title) }))?;
        } else {
            ctx.print(&format!(
                "Created task {shown_id}: {}\nFollow it with: atenia-ctl task trace --follow {shown_id}\n",
                escape::line(&title)
            ))?;
        }
        return Ok(Status::Success);
    };
    ctx.note(&format!(
        "Created task {shown_id}: {}\nFollowing it (Ctrl-C stops following, not the task).\n",
        escape::line(&title)
    ))?;

    let deadline = args
        .timeout
        .map(|s| tokio::time::Instant::now() + Duration::from_secs(s));
    let mut last_state = String::new();
    let mut asked: HashSet<String> = HashSet::new();
    loop {
        let state = task
            .state()
            .await
            .map_err(taskd_bus("cannot read the task"))?;
        if state != last_state {
            ctx.note(&format!("Task {shown_id}: {}\n", escape::line(&state)))?;
            last_state.clone_from(&state);
        }
        if is_final(&state) {
            break;
        }
        if is_waiting(&state) {
            ask_pending(ctx, &conn, &task, &mut asked).await?;
        }
        let poll = ctx.poll_interval;
        let wake = async {
            while let Some(signal) = changes.next().await {
                if signal.args().is_ok_and(|a| a.task_id == id) {
                    return;
                }
            }
            // The signal stream ended (the bus went away): poll instead.
            std::future::pending::<()>().await;
        };
        let expired = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = wake => {}
            () = tokio::time::sleep(poll) => {}
            () = expired => {
                return Err(CtlError::new(
                    Status::Timeout,
                    "timeout",
                    format!(
                        "stopped following task {shown_id} after {} s; it is {} and goes on",
                        args.timeout.unwrap_or_default(),
                        escape::line(&state)
                    ),
                )
                .with_hint(format!(
                    "`atenia-ctl task show {shown_id}` shows where it is; `atenia-ctl task cancel {shown_id}` stops it."
                )));
            }
        }
    }
    report_final(ctx, &task).await
}

/// Shows each new pending decision of `task` and, at a terminal, asks the
/// person to answer it.
async fn ask_pending(
    ctx: &mut Ctx,
    conn: &Connection,
    task: &Task1Proxy<'_>,
    asked: &mut HashSet<String>,
) -> Result<(), CtlError> {
    let pending: Vec<String> = task
        .pending_decisions()
        .await
        .map_err(taskd_bus("cannot read the task"))?
        .iter()
        .map(proxies::last_segment)
        .collect();
    for id in pending {
        if !asked.insert(id.clone()) {
            continue;
        }
        if ctx.input.is_terminal() {
            decision::ask(ctx, conn, &id).await?;
        } else {
            let shown = escape::line(&id).into_owned();
            ctx.note(&format!(
                "The task waits for your decision {shown}.\n  See it: atenia-ctl decision show {shown}\n  Answer it: atenia-ctl decision approve {shown} (or deny)\n"
            ))?;
        }
    }
    Ok(())
}

/// Prints a final task with its result and trace; done is success.
async fn report_final(ctx: &mut Ctx, task: &Task1Proxy<'_>) -> Result<Status, CtlError> {
    let view = TaskView::read(task).await?;
    let result = task
        .get_result()
        .await
        .map_err(taskd("cannot read the result"))?;
    let events = trace_after(task, 0).await?;
    if ctx.json {
        let doc = json!({
            "task": view.json(Some(&result)),
            "trace": events.iter().map(trace_json).collect::<Vec<_>>(),
        });
        ctx.print_json(&doc)?;
    } else {
        let mut text = format!(
            "Task {} {}: {}\nResult:\n",
            escape::line(&view.id),
            view.state_line(),
            escape::line(&view.title)
        );
        text.push_str(&indent(&result_for_people(&result), "  "));
        text.push_str("Trace:\n");
        text.push_str(&trace_text(&events));
        ctx.print(&text)?;
    }
    Ok(if view.state == "done" {
        Status::Success
    } else {
        Status::Failed
    })
}

// ------------------------------------------------------- other commands

async fn list(args: &TaskListArgs, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let conn = ctx.bus().await?;
    let tasks = proxies::tasks(&conn).await?;
    let states: Vec<&str> = args.state.iter().map(String::as_str).collect();
    let mut items: Vec<WireTaskSummary> = Vec::new();
    let mut cursor = String::new();
    loop {
        let want = if args.limit == 0 {
            100
        } else {
            (args.limit - u32::try_from(items.len()).unwrap_or(u32::MAX)).min(100)
        };
        let (page, next) = tasks
            .list(&states, &cursor, want)
            .await
            .map_err(taskd("cannot list tasks"))?;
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
    if ctx.json {
        let tasks: Vec<Value> = items
            .iter()
            .map(|(id, _, state, title, created, updated)| {
                json!({
                    "id": escape::line(id),
                    "state": escape::line(state),
                    "title": escape::line(title),
                    "created_at_us": created,
                    "updated_at_us": updated,
                })
            })
            .collect();
        ctx.print_json(&json!({ "tasks": tasks }))?;
        return Ok(Status::Success);
    }
    if items.is_empty() {
        let text = if states.is_empty() {
            "No tasks. Start one with: atenia-ctl task run '<what you want done>'\n".to_owned()
        } else {
            format!("No tasks in state {}.\n", states.join(", "))
        };
        ctx.print(&text)?;
        return Ok(Status::Success);
    }
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|(id, _, state, title, _, updated)| {
            vec![
                escape::line(id).into_owned(),
                escape::line(state).into_owned(),
                output::utc(*updated),
                escape::line(title).into_owned(),
            ]
        })
        .collect();
    ctx.print(&output::table(&["ID", "STATE", "UPDATED", "TITLE"], &rows))?;
    Ok(Status::Success)
}

async fn show(id: &str, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(id)?;
    let conn = ctx.bus().await?;
    let task = proxies::task(&conn, &id).await?;
    let view = TaskView::read(&task).await?;
    let result = if is_final(&view.state) {
        Some(
            task.get_result()
                .await
                .map_err(taskd("cannot read the result"))?,
        )
    } else {
        None
    };
    if ctx.json {
        ctx.print_json(&view.json(result.as_deref()))?;
    } else {
        ctx.print(&view.human(result.as_deref()))?;
    }
    Ok(Status::Success)
}

async fn cancel(id: &str, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(id)?;
    let conn = ctx.bus().await?;
    let task = proxies::task(&conn, &id).await?;
    task.cancel().await.map_err(|e| {
        CtlError::from_service(Service::Taskd, &format!("cannot cancel task {id}"), e)
    })?;
    let state = task
        .state()
        .await
        .map_err(taskd_bus("cannot read the task"))?;
    if ctx.json {
        ctx.print_json(&json!({ "id": id.as_str(), "state": escape::line(&state) }))?;
    } else {
        ctx.print(&format!("Task {id} is {}.\n", escape::line(&state)))?;
    }
    Ok(Status::Success)
}

async fn undo(args: &UndoArgs, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(&args.id)?;
    let conn = ctx.bus().await?;
    let task = proxies::task(&conn, &id).await?;
    let options = UndoOptions {
        dry_run: args.dry_run,
    }
    .to_dict()
    .map_err(taskd("cannot build the options"))?;
    task.undo(&options).await.map_err(|e| {
        CtlError::from_service(Service::Taskd, &format!("cannot undo task {id}"), e)
    })?;
    let mut state = task
        .undo_state()
        .await
        .map_err(taskd_bus("cannot read the task"))?;
    if !args.no_wait {
        if !ctx.json {
            ctx.note(&format!("Undoing task {id}...\n"))?;
        }
        while state == "in_progress" {
            tokio::time::sleep(ctx.poll_interval).await;
            state = task
                .undo_state()
                .await
                .map_err(taskd_bus("cannot read the task"))?;
        }
    }
    if ctx.json {
        ctx.print_json(
            &json!({ "id": id.as_str(), "dry_run": args.dry_run, "undo": escape::line(&state) }),
        )?;
        return Ok(Status::Success);
    }
    let text = match state.as_str() {
        "in_progress" => {
            format!("Undo of task {id} started; `atenia-ctl task show {id}` shows its progress.\n")
        }
        "done" if args.dry_run => format!(
            "Dry run of undo for task {id} done: the trace lists what would be restored (atenia-ctl task trace {id}).\n"
        ),
        "done" => format!("Task {id} is undone.\n"),
        "partial" => format!(
            "Task {id} is partly undone: some paths were skipped; the trace says which (atenia-ctl task trace {id}).\n"
        ),
        "conflict" => format!(
            "Undo of task {id} needs your decision on paths someone else also changed: atenia-ctl decision list\n"
        ),
        other => format!("Undo of task {id}: {}.\n", escape::line(other)),
    };
    ctx.print(&text)?;
    Ok(if state == "conflict" {
        Status::Failed
    } else {
        Status::Success
    })
}

async fn trace(args: &TraceArgs, ctx: &mut Ctx) -> Result<Status, CtlError> {
    let id = parse_id(&args.id)?;
    let conn = ctx.bus().await?;
    let task = proxies::task(&conn, &id).await?;
    let mut events = trace_after(&task, 0).await?;
    if !args.follow {
        if ctx.json {
            let doc = json!({ "id": id.as_str(), "trace": events.iter().map(trace_json).collect::<Vec<_>>() });
            ctx.print_json(&doc)?;
        } else {
            ctx.print(&trace_text(&events))?;
        }
        return Ok(Status::Success);
    }
    // Follow: print as events arrive, until the task has ended and its
    // trace has nothing more.
    let mut printed = 0;
    loop {
        if !ctx.json {
            let text: String = events[printed..].iter().map(trace_line).collect();
            ctx.print(&text)?;
            printed = events.len();
        }
        let state = task
            .state()
            .await
            .map_err(taskd_bus("cannot read the task"))?;
        let last = events.last().map_or(0, |e| e.0);
        let more = trace_after(&task, last).await?;
        if more.is_empty() && is_final(&state) {
            break;
        }
        if more.is_empty() {
            tokio::time::sleep(ctx.poll_interval).await;
        }
        events.extend(more);
    }
    if ctx.json {
        let doc = json!({ "id": id.as_str(), "trace": events.iter().map(trace_json).collect::<Vec<_>>() });
        ctx.print_json(&doc)?;
    }
    Ok(Status::Success)
}
