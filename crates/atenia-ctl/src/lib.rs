//! atenia-ctl, the AtenIA OS command line (T017): tasks, decisions, the
//! local model, remote providers and configuration, for people at a
//! terminal and for scripts (`--json`).
//!
//! **Pre-alpha.** atenia-ctl is a client of the session services (taskd's
//! `Tasks1` and `Decisions1`, routerd's `Router1`), of the local model's
//! library ([`atenia_models`]) and of systemd. It holds no state of its
//! own.
//!
//! * [`cli`] is the command line and its help text; the build script makes
//!   the man pages and shell completions from it.
//! * [`run`] runs one parsed command line against a [`Ctx`], which holds
//!   everything outside the process: the output streams, standard input,
//!   the session bus, systemd and the directories read. The binary builds
//!   the real one; tests build one on a private bus.
//! * [`escape`] is how untrusted text is shown (threat model C43).
//! * Provider keys are read from standard input only, never from an
//!   argument, and handed to routerd through a pipe (threat model C48).
//!
//! See `docs/reference/atenia-ctl.md`.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

pub mod cli;
mod config;
mod decision;
pub mod error;
pub mod escape;
mod model;
pub mod output;
mod provider;
mod proxies;
pub mod punycode;
pub mod system;
mod task;
pub mod term;

use cli::{Cli, Command};
use error::{CtlError, Status};

/// How long atenia-ctl waits for the reply to one D-Bus method call (a
/// property read is one too) before it reports the service as not
/// answering (exit status 3), so that a service that never replies cannot
/// make it wait for ever. The ADRs set no such bound. Three minutes leaves a
/// wide margin over the slowest calls atenia-ctl makes, which routerd bounds
/// itself: `AddProvider` gives each step of storing the key (reading it from
/// the pipe, writing it to `systemd-creds`, waiting for that) at most 30 s,
/// and `TestProvider` takes at most 30 s.
pub const METHOD_TIMEOUT: Duration = Duration::from_secs(180);

/// Connects to the bus `builder` describes as atenia-ctl does: with
/// [`METHOD_TIMEOUT`]. A caller that makes the connection of
/// [`SessionBus::Connection`] itself uses this too, or sets its own timeout.
///
/// # Errors
///
/// The error of [`zbus::connection::Builder::build`].
pub async fn connect(builder: zbus::connection::Builder<'_>) -> zbus::Result<zbus::Connection> {
    builder.method_timeout(METHOD_TIMEOUT).build().await
}

/// How atenia-ctl reaches the session bus.
#[derive(Debug)]
pub enum SessionBus {
    /// The person's session bus (`DBUS_SESSION_BUS_ADDRESS`), connected on
    /// first use with [`connect`].
    Default,
    /// A connection the caller made (tests use a private bus).
    Connection(zbus::Connection),
}

/// Where atenia-ctl reads configuration and the local model's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirs {
    /// The vendor layer, `/usr/share/atenia`.
    pub vendor: PathBuf,
    /// The administrator layer, `/etc/atenia`.
    pub admin: PathBuf,
    /// The person's layer, `$XDG_CONFIG_HOME/atenia`; `None` when the
    /// person's directories are unknown (no `HOME`).
    pub user: Option<PathBuf>,
    /// atenia-llm's state directory, `/var/lib/atenia-llm`.
    pub llm_state: PathBuf,
}

impl Dirs {
    /// The directories of the running system.
    #[must_use]
    pub fn system() -> Self {
        use atenia_common::paths::{UserDirs, system};
        Self {
            vendor: PathBuf::from(system::VENDOR_DIR),
            admin: PathBuf::from(system::ADMIN_CONFIG_DIR),
            user: UserDirs::from_env().ok().map(|d| d.config_dir()),
            llm_state: PathBuf::from(atenia_models::STATE_DIR),
        }
    }
}

/// Where `model tier` and `model status` read the hardware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hardware {
    /// The running machine ([`atenia_models::hardware::Hardware::probe`]).
    Probe,
    /// A directory laid out like `/` (`proc/meminfo`, `proc/cpuinfo`,
    /// `sys/class/drm`), for tests.
    Root(PathBuf),
}

/// Everything a command uses outside the process.
pub struct Ctx {
    /// Print JSON instead of text for people.
    pub json: bool,
    /// Standard output: results.
    pub out: Box<dyn Write + Send>,
    /// Standard error: progress, prompts and errors.
    pub err: Box<dyn Write + Send>,
    /// Standard input: requests, keys and answers.
    pub input: Box<dyn term::Input>,
    /// The session bus.
    pub session: SessionBus,
    /// systemd.
    pub system: Box<dyn system::System>,
    /// Configuration and state directories.
    pub dirs: Dirs,
    /// The hardware.
    pub hardware: Hardware,
    /// How often a followed task is polled when no signal arrives.
    pub poll_interval: Duration,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("json", &self.json)
            .field("session", &self.session)
            .field("dirs", &self.dirs)
            .field("hardware", &self.hardware)
            .finish_non_exhaustive()
    }
}

impl Ctx {
    /// The context of the binary: the process's streams, the person's
    /// session bus, systemctl and the system's directories.
    #[must_use]
    pub fn system() -> Self {
        Self {
            json: false,
            out: Box::new(io::stdout()),
            err: Box::new(io::stderr()),
            input: Box::new(term::Stdin),
            session: SessionBus::Default,
            system: Box::new(system::Systemctl),
            dirs: Dirs::system(),
            hardware: Hardware::Probe,
            poll_interval: Duration::from_secs(1),
        }
    }

    /// The session bus, connected on first use.
    async fn bus(&mut self) -> Result<zbus::Connection, CtlError> {
        match &self.session {
            SessionBus::Connection(c) => Ok(c.clone()),
            SessionBus::Default => {
                let c = connect(zbus::connection::Builder::session())
                    .await
                    .map_err(|e| CtlError::no_session_bus(&e))?;
                self.session = SessionBus::Connection(c.clone());
                Ok(c)
            }
        }
    }

    /// Writes `text` to standard output.
    fn print(&mut self, text: &str) -> Result<(), CtlError> {
        self.out.write_all(text.as_bytes())?;
        self.out.flush()?;
        Ok(())
    }

    /// Writes `text` to standard error (progress and prompts).
    fn note(&mut self, text: &str) -> Result<(), CtlError> {
        self.err.write_all(text.as_bytes())?;
        self.err.flush()?;
        Ok(())
    }

    /// Writes `value` as the JSON document of the command.
    fn print_json(&mut self, value: &Value) -> Result<(), CtlError> {
        let text = serde_json::to_string_pretty(value)
            .map_err(|e| CtlError::failed("io", format!("cannot write JSON: {e}")))?;
        self.print(&text)?;
        self.print("\n")
    }

    /// Reports `error` on standard error and, with `--json`, as a JSON
    /// document on standard output.
    fn report(&mut self, error: &CtlError) {
        // Nothing more can be done if the streams are gone.
        let mut text = format!("atenia-ctl: {}\n", error.message);
        if let Some(hint) = &error.hint {
            let _ = writeln!(text, "hint: {hint}");
        }
        let _ = self.note(&text);
        if self.json {
            let _ = self.print_json(&error_document(error));
        }
    }
}

/// The JSON document of `error` (`docs/reference/atenia-ctl.md`).
fn error_document(error: &CtlError) -> Value {
    serde_json::json!({
        "error": {
            "status": error.status.code(),
            "code": error.code,
            "message": error.message,
            "hint": error.hint,
        }
    })
}

/// Runs `cli` and returns the process's exit status.
pub async fn run(cli: Cli, ctx: &mut Ctx) -> u8 {
    ctx.json = cli.json;
    let result = match cli.command {
        Command::Task(c) => task::run(c, ctx).await,
        Command::Decision(c) => decision::run(c, ctx).await,
        Command::Model(c) => model::run(&c, ctx),
        Command::Provider(c) => provider::run(c, ctx).await,
        Command::Config(c) => config::run(&c, ctx),
    };
    match result {
        Ok(status) => status.code(),
        Err(error) => {
            ctx.report(&error);
            error.status.code()
        }
    }
}

/// Runs atenia-ctl with `args` (the first is the program name) against
/// `ctx`: parses them as the binary does, printing help, the version or a
/// usage error to `ctx`'s streams. With `--json`, a usage error is also the
/// JSON error document on standard output, as every other error is.
pub async fn run_args<I, T>(args: I, ctx: &mut Ctx) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    use clap::Parser as _;
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    match Cli::try_parse_from(&args) {
        Ok(cli) => run(cli, ctx).await,
        Err(e) => {
            let text = e.render().to_string();
            if !e.use_stderr() {
                // Help and the version: results, not errors.
                let _ = ctx.out.write_all(text.as_bytes());
                let _ = ctx.out.flush();
                return u8::try_from(e.exit_code()).unwrap_or(Status::Usage.code());
            }
            // People read clap's own text, with its tips and usage line.
            let _ = ctx.err.write_all(text.as_bytes());
            let _ = ctx.err.flush();
            if json_requested(&args) {
                let _ = ctx.print_json(&error_document(&usage_error(&text)));
            }
            Status::Usage.code()
        }
    }
}

/// Whether `args` hold `--json` as clap reads it when parsing succeeds: a
/// word of its own, anywhere after the program name (the flag is global)
/// and before a `--` that ends the options. No option of atenia-ctl takes a
/// value that starts with `--`, so such a word is always the flag.
fn json_requested(args: &[std::ffi::OsString]) -> bool {
    args.iter()
        .skip(1)
        .take_while(|a| a.as_os_str() != "--")
        .any(|a| a.as_os_str() == "--json")
}

/// The usage error of clap's rendered `text`: its first line (without
/// `error: `) is the message, the other lines (tips, the usage line and
/// where to read more) the hint, both escaped as single-line fields.
fn usage_error(text: &str) -> CtlError {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next().unwrap_or("the command line is wrong");
    let message = first.strip_prefix("error: ").unwrap_or(first);
    let rest: Vec<&str> = lines.collect();
    let error = CtlError::usage(escape::line(message).into_owned());
    if rest.is_empty() {
        error
    } else {
        error.with_hint(escape::line(&rest.join("; ")).into_owned())
    }
}
