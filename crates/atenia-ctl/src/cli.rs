//! What atenia-ctl accepts on its command line, with the help text people
//! read.
//!
//! This file is also compiled into the build script (`build.rs`), which
//! writes the man pages and shell completions from it, so it uses only
//! `clap` and `std`. The values of enumerations are spelled out here for the
//! same reason; a test checks them against `atenia-proto`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// The task states, as `Tasks1` spells them.
pub const TASK_STATES: [&str; 11] = [
    "created",
    "planning",
    "awaiting_approval",
    "running",
    "waiting_decision",
    "done",
    "failed",
    "cancelled",
    "timed_out",
    "budget_exhausted",
    "interrupted",
];

/// The task classes, as `Tasks1` spells them.
pub const TASK_CLASSES: [&str; 6] = [
    "classify",
    "extract",
    "summarise",
    "draft",
    "plan",
    "tool_use",
];

/// The privacy modes, as `Router1` spells them.
pub const PRIVACY_MODES: [&str; 3] = ["local-only", "prefer-local", "prefer-remote"];

/// The decision states, as `Decisions1` spells them.
pub const DECISION_STATES: [&str; 5] = ["pending", "approved", "denied", "expired", "withdrawn"];

const ABOUT: &str = "Run and supervise AtenIA OS tasks from a terminal (pre-alpha)";

const LONG_ABOUT: &str = "\
Run and supervise AtenIA OS tasks from a terminal (pre-alpha).

You say what you want done; agents do it under the permissions you approve.
atenia-ctl talks to the AtenIA services of your login session over D-Bus:
atenia-taskd (tasks and decisions) and atenia-routerd (model providers). The
`model` commands read the local model's catalog and hardware tier directly
and start downloads through systemd.

Text that can come from a model, a tool, a file or the web (task titles,
results, traces, decision arguments) is printed with control, bidirectional,
invisible and private-use characters shown as escapes such as \\u{202E}, so
it cannot rewrite your terminal or hide what you approve. A backslash in
such text is shown as \\\\.";

const EXIT_STATUS: &str = "\
Exit status:
  0  Success. For `task run`: the task finished as done.
  1  The operation failed, or the task ended in another state.
  2  The command line is wrong (nothing was done).
  3  A service atenia-ctl needs is not reachable.
  4  The time given with --timeout passed; the task goes on.

Examples:
  atenia-ctl task run 'Summarise ~/notes/meeting.txt in five lines'
  atenia-ctl task list --state running
  atenia-ctl decision list
  atenia-ctl decision approve 01jdq3v6m8x9k2c4t7w0yzab52
  atenia-ctl model status
  atenia-ctl provider add example --config example.toml < key.txt
  atenia-ctl --json task show 01jdq3v6m8x9k2c4t7w0yzab52

See atenia-ctl(1) and atenia-ctl-<command>(1) for each command.";

/// The whole command line.
#[derive(Debug, Parser)]
#[command(
    name = "atenia-ctl",
    version = concat!(env!("CARGO_PKG_VERSION"), " (pre-alpha)"),
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_long_help = EXIT_STATUS,
    after_help = "Run `atenia-ctl --help` for the exit status and examples.",
    propagate_version = true,
    disable_help_subcommand = true,
    max_term_width = 100
)]
pub struct Cli {
    /// Print one JSON document on standard output instead of text for people
    #[arg(long, global = true)]
    pub json: bool,

    /// What to do
    #[command(subcommand)]
    pub command: Command,
}

/// The top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run tasks, follow them, cancel or undo them
    #[command(subcommand)]
    Task(TaskCommand),
    /// See and answer the questions tasks ask you
    #[command(subcommand)]
    Decision(DecisionCommand),
    /// The local model: status, hardware tier and downloads
    #[command(subcommand)]
    Model(ModelCommand),
    /// Remote model providers and their keys
    #[command(subcommand)]
    Provider(ProviderCommand),
    /// The configuration AtenIA's components read
    #[command(subcommand)]
    Config(ConfigCommand),
}

/// `atenia-ctl task ...`.
#[derive(Debug, Subcommand)]
pub enum TaskCommand {
    /// Create a task from your request and follow it to the end
    #[command(long_about = "\
Create a task from your request and follow it to the end.

The task is planned, its plan and permissions are put to you as a decision,
and once you approve it runs. atenia-ctl prints each change of state on
standard error and, when the task ends, its result and its trace on standard
output. When the task asks you something and standard input is a terminal,
atenia-ctl shows the question and asks you; otherwise answer it with
`atenia-ctl decision`.

Interrupting atenia-ctl (Ctrl-C) does not stop the task: use
`atenia-ctl task cancel`.")]
    Run(RunArgs),
    /// List tasks, newest first
    List(TaskListArgs),
    /// Show one task: state, plan, budget, usage and result
    Show(TaskIdArg),
    /// Cancel a task that has not ended
    Cancel(TaskIdArg),
    /// Undo what a finished task changed
    #[command(long_about = "\
Undo what a finished task changed.

Only changes whose whole history is the task's own are restored; anything
someone else also changed becomes a decision for you. atenia-ctl waits until
undo ends unless you pass --no-wait.")]
    Undo(UndoArgs),
    /// Print a task's trace: every step, check and decision, in order
    Trace(TraceArgs),
}

/// `task run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// What you want done. Several words are joined with spaces; `-` reads
    /// the request from standard input
    #[arg(required = true, value_name = "REQUEST")]
    pub request: Vec<String>,

    /// A hint for the kind of task
    #[arg(long, value_name = "CLASS", value_parser = TASK_CLASSES)]
    pub class: Option<String>,

    /// A stricter privacy mode for this task only (local-only keeps every
    /// model call on this machine)
    #[arg(long, value_name = "MODE", value_parser = PRIVACY_MODES)]
    pub privacy_mode: Option<String>,

    /// Stop after planning and wait for your approval, even if a standing
    /// rule would approve the plan
    #[arg(long)]
    pub plan_only: bool,

    /// State that the request holds nothing private, so the task may use a
    /// remote model without asking you first
    #[arg(long)]
    pub public: bool,

    /// Print the task's ID and return at once instead of following it
    #[arg(long, conflicts_with = "timeout")]
    pub no_wait: bool,

    /// Stop following the task after this many seconds (exit status 4); the
    /// task goes on
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: Option<u64>,
}

/// `task list`.
#[derive(Debug, Args)]
pub struct TaskListArgs {
    /// Only tasks in this state; repeat for several states
    #[arg(long, value_name = "STATE", value_parser = TASK_STATES)]
    pub state: Vec<String>,

    /// At most this many tasks; 0 lists them all
    #[arg(long, value_name = "N", default_value_t = 50)]
    pub limit: u32,
}

/// A task ID.
#[derive(Debug, Args)]
pub struct TaskIdArg {
    /// The task's ID, as `atenia-ctl task list` shows it
    #[arg(value_name = "TASK_ID")]
    pub id: String,
}

/// `task undo`.
#[derive(Debug, Args)]
pub struct UndoArgs {
    /// The task's ID, as `atenia-ctl task list` shows it
    #[arg(value_name = "TASK_ID")]
    pub id: String,

    /// Only record in the trace what undo would restore; change nothing
    #[arg(long)]
    pub dry_run: bool,

    /// Return once undo has started instead of waiting for it to end
    #[arg(long)]
    pub no_wait: bool,
}

/// `task trace`.
#[derive(Debug, Args)]
pub struct TraceArgs {
    /// The task's ID, as `atenia-ctl task list` shows it
    #[arg(value_name = "TASK_ID")]
    pub id: String,

    /// Keep printing new events until the task ends
    #[arg(long, short)]
    pub follow: bool,
}

/// `atenia-ctl decision ...`.
#[derive(Debug, Subcommand)]
pub enum DecisionCommand {
    /// List decisions, newest first (pending ones by default)
    List(DecisionListArgs),
    /// Show a decision exactly: what it asks, why, and what approving allows
    Show(DecisionIdArg),
    /// Approve a decision after seeing exactly what it allows
    #[command(long_about = "\
Approve a decision after seeing exactly what it allows.

atenia-ctl prints the decision, checks that the digest taskd binds to it
covers the arguments printed, and asks you to confirm on the terminal. An
irreversible action needs you to type `yes`. Without a terminal, approving
needs --yes; the decision is still printed first.")]
    Approve(ApproveArgs),
    /// Deny a decision
    Deny(DenyArgs),
    /// Answer a decision with one of its options (for decisions whose
    /// options are not just approve and deny, such as undo conflicts)
    Answer(AnswerArgs),
}

/// `decision list`.
#[derive(Debug, Args)]
pub struct DecisionListArgs {
    /// Only decisions in this state; repeat for several states
    #[arg(long, value_name = "STATE", value_parser = DECISION_STATES, conflicts_with = "all")]
    pub state: Vec<String>,

    /// Decisions in every state, not only pending ones
    #[arg(long)]
    pub all: bool,

    /// At most this many decisions; 0 lists them all
    #[arg(long, value_name = "N", default_value_t = 50)]
    pub limit: u32,
}

/// A decision ID.
#[derive(Debug, Args)]
pub struct DecisionIdArg {
    /// The decision's ID, as `atenia-ctl decision list` shows it
    #[arg(value_name = "DECISION_ID")]
    pub id: String,
}

/// `decision approve`.
#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// The decision's ID, as `atenia-ctl decision list` shows it
    #[arg(value_name = "DECISION_ID")]
    pub id: String,

    /// Do not ask for confirmation (the decision is still printed)
    #[arg(long, short)]
    pub yes: bool,

    /// A short comment, stored in the task's trace
    #[arg(long, value_name = "TEXT")]
    pub note: Option<String>,
}

/// `decision deny`.
#[derive(Debug, Args)]
pub struct DenyArgs {
    /// The decision's ID, as `atenia-ctl decision list` shows it
    #[arg(value_name = "DECISION_ID")]
    pub id: String,

    /// A short comment, stored in the task's trace
    #[arg(long, value_name = "TEXT")]
    pub note: Option<String>,
}

/// `decision answer`.
#[derive(Debug, Args)]
pub struct AnswerArgs {
    /// The decision's ID, as `atenia-ctl decision list` shows it
    #[arg(value_name = "DECISION_ID")]
    pub id: String,

    /// The option's ID, as `atenia-ctl decision show` lists it
    #[arg(value_name = "OPTION")]
    pub option: String,

    /// Do not ask for confirmation (the decision is still printed)
    #[arg(long, short)]
    pub yes: bool,

    /// A short comment, stored in the task's trace
    #[arg(long, value_name = "TEXT")]
    pub note: Option<String>,
}

/// `atenia-ctl model ...`.
#[derive(Debug, Subcommand)]
pub enum ModelCommand {
    /// Show the local model: the service, the selected model and which
    /// catalog models are downloaded
    Status,
    /// Show this machine's hardware and the tier it places it in
    Tier,
    /// Download a catalog model after you accept its licence
    #[command(long_about = "\
Download a catalog model after you accept its licence.

Only models in the system's catalog can be downloaded. Name the licence you
accept with --accept-licence, exactly as the catalog spells it; without it,
atenia-ctl shows the licence and the command to accept it. The download runs
as the system service atenia-llm-pull@<model>:<licence>.service and is
verified against the catalog's size and SHA-256 before it is used. Members
of the group atenia-llm in a local session need no password; anyone else is
asked for an administrator's.")]
    Pull(PullArgs),
}

/// `model pull`.
#[derive(Debug, Args)]
pub struct PullArgs {
    /// The model's catalog ID, as `atenia-ctl model status` lists it
    #[arg(value_name = "MODEL")]
    pub model: String,

    /// The licence you accept, as the catalog names it (for example
    /// Apache-2.0)
    #[arg(long, value_name = "LICENCE")]
    pub accept_licence: Option<String>,
}

/// `atenia-ctl provider ...`.
#[derive(Debug, Subcommand)]
pub enum ProviderCommand {
    /// Add or replace a remote provider; its key is read from standard input
    #[command(long_about = "\
Add or replace a remote provider; its key is read from standard input.

The definition is an atenia.provider/1 TOML file: adapter, HTTPS base URL,
models and a dated price table. The key is never an argument, so it stays
out of your shell history and the process list: type or paste it when asked
(it is not shown), or pipe it in. atenia-routerd stores it encrypted with
systemd-creds.")]
    Add(ProviderAddArgs),
    /// List the providers and whether each has a key
    List,
    /// Remove a provider and its key
    Remove(ProviderIdArg),
    /// Check a provider's key and base URL with a minimal request
    Test(ProviderIdArg),
}

/// `provider add`.
#[derive(Debug, Args)]
pub struct ProviderAddArgs {
    /// The provider's ID (lower-case letters, digits and `-`)
    #[arg(value_name = "PROVIDER_ID")]
    pub id: String,

    /// The provider's definition (atenia.provider/1 TOML)
    #[arg(long, value_name = "FILE")]
    pub config: PathBuf,
}

/// A provider ID.
#[derive(Debug, Args)]
pub struct ProviderIdArg {
    /// The provider's ID, as `atenia-ctl provider list` shows it
    #[arg(value_name = "PROVIDER_ID")]
    pub id: String,
}

/// `atenia-ctl config ...`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Show which configuration files each component reads and what they
    /// set
    #[command(long_about = "\
Show which configuration files each component reads and what they set.

Files are layered vendor (/usr/share/atenia), admin (/etc/atenia) and, for
components that run as you, user ($XDG_CONFIG_HOME/atenia); later layers win
key by key. The merged values are what the files set: a key no file sets
takes the component's default (see /usr/share/doc/atenia/configuration.md).")]
    Show(ConfigShowArgs),
}

/// `config show`.
#[derive(Debug, Args)]
pub struct ConfigShowArgs {
    /// Only this component
    #[arg(value_name = "COMPONENT")]
    pub component: Option<Component>,
}

/// A component whose configuration `config show` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Component {
    /// atenia-taskd, the task service (taskd.toml; runs as you)
    Taskd,
    /// atenia-routerd, the model router (routerd.toml and providers/; runs
    /// as you)
    Routerd,
    /// atenia-llm, the local model (llm.toml; a system service)
    Llm,
    /// atenia-capd, the capability broker (capd.toml; a system service)
    Capd,
}

impl Component {
    /// Every component, in the order `config show` prints them.
    pub const ALL: [Self; 4] = [Self::Taskd, Self::Routerd, Self::Llm, Self::Capd];

    /// The configuration's name (`<name>.toml`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Taskd => "taskd",
            Self::Routerd => "routerd",
            Self::Llm => "llm",
            Self::Capd => "capd",
        }
    }

    /// Whether the component runs as the person, so it reads the user layer.
    #[must_use]
    pub const fn runs_as_user(self) -> bool {
        matches!(self, Self::Taskd | Self::Routerd)
    }
}
