//! `atenia-vmtest`: the QEMU test harness of AtenIA OS (ADR-0013).
//!
//! It boots an ISO or a disk image headless, with KVM when `/dev/kvm` is
//! usable and TCG otherwise, drives the guest through its serial console and
//! QEMU's QMP monitor, and runs the steps of a declarative TOML scenario
//! ([`scenario`]). For each scenario it keeps, on success and on failure, the
//! raw serial log, the QEMU log, the QMP log and the guest journal in
//! `out/vm/<scenario>/`. It stops at the first failing step and says which
//! step failed, what it expected, what came back, the last 50 console lines
//! and where the logs are.
//!
//! Modules:
//!
//! * [`scenario`]: the file format and its checks;
//! * [`ansi`]: removal of terminal control sequences before matching;
//! * [`console`]: the serial console, its log and waiting for output;
//! * [`shell`]: running commands in the guest over the console;
//! * [`qmp`]: the QMP client;
//! * [`qemu`]: the QEMU command line and process;
//! * [`serve`]: files a scenario serves to its guest over HTTP;
//! * [`runner`]: the steps.

pub mod ansi;
pub mod console;
pub mod qemu;
pub mod qmp;
pub mod runner;
pub mod scenario;
pub mod serve;
pub mod shell;

use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::console::Console;
use crate::qemu::{Accel, AccelChoice, Qemu};
use crate::runner::{Failure, Runner};
use crate::scenario::Scenario;
use crate::shell::Protocol;

/// Lines of console output a failure report shows.
pub const TAIL_LINES: usize = 50;

/// Directory of the output directory that caches served files
/// (`[[vm.serve]]`) by SHA-256. A scenario name cannot start with a dot, so
/// no results directory can have this name.
pub const SERVE_CACHE: &str = ".serve-cache";

/// How a run is set up, from the command line.
#[derive(Debug, Clone)]
pub struct Options {
    /// Accelerator choice.
    pub accel: AccelChoice,
    /// Directory that holds one results directory per scenario.
    pub out_dir: PathBuf,
    /// Image to boot instead of the scenario's `image`.
    pub image: Option<PathBuf>,
    /// The KVM device (normally `/dev/kvm`).
    pub kvm_device: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            accel: AccelChoice::Auto,
            out_dir: PathBuf::from("out/vm"),
            image: None,
            kvm_device: PathBuf::from("/dev/kvm"),
        }
    }
}

/// What went wrong in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The VM could not be set up or started.
    Setup(String),
    /// A step failed.
    Step(Failure),
}

/// The outcome of one scenario.
#[derive(Debug, Clone)]
pub struct Report {
    /// Scenario name.
    pub scenario: String,
    /// `None` if every step passed.
    pub problem: Option<Problem>,
    /// Results directory.
    pub results: PathBuf,
    /// Log files that exist, in the order they are worth reading.
    pub logs: Vec<PathBuf>,
    /// Last console lines (filtered), for failures.
    pub tail: Vec<String>,
    /// Notes about collection (a journal that could not be saved, …).
    pub notes: Vec<String>,
    /// How long it took.
    pub duration: Duration,
}

impl Report {
    /// Whether every step passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.problem.is_none()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.duration.as_secs_f64();
        match &self.problem {
            None => writeln!(f, "PASSED {} ({secs:.1} s)", self.scenario)?,
            Some(Problem::Setup(message)) => {
                writeln!(f, "FAILED {}: the VM could not be started", self.scenario)?;
                writeln!(f, "  {message}")?;
            }
            Some(Problem::Step(failure)) => {
                writeln!(
                    f,
                    "FAILED {}, step {} {:?} ({}): {}",
                    self.scenario, failure.step, failure.name, failure.kind, failure.reason
                )?;
                for (label, items) in [("expected", &failure.expected), ("actual", &failure.actual)]
                {
                    for (i, item) in items.iter().enumerate() {
                        let head = if i == 0 { label } else { "" };
                        writeln!(f, "  {head:<9}{item}")?;
                    }
                }
            }
        }
        if self.problem.is_some() && !self.tail.is_empty() {
            writeln!(f, "--- last {} lines of the console ---", self.tail.len())?;
            for line in &self.tail {
                writeln!(f, "{line}")?;
            }
            writeln!(f, "--- end of console ---")?;
        }
        for note in &self.notes {
            writeln!(f, "note: {note}")?;
        }
        if !self.logs.is_empty() {
            writeln!(f, "logs:")?;
            for log in &self.logs {
                writeln!(f, "  {}", log.display())?;
            }
        }
        Ok(())
    }
}

/// Boots the VM of `scenario`, runs its steps and collects the logs.
/// Progress lines go to standard output.
#[must_use]
pub fn run_scenario(scenario: &Scenario, options: &Options) -> Report {
    let mut progress = std::io::stdout();
    let started = Instant::now();
    let results = options.out_dir.join(&scenario.name);
    let mut report = Report {
        scenario: scenario.name.clone(),
        problem: None,
        results: results.clone(),
        logs: Vec::new(),
        tail: Vec::new(),
        notes: Vec::new(),
        duration: Duration::ZERO,
    };
    let outcome = boot_and_run(scenario, options, &results, &mut progress, &mut report);
    if let Err(problem) = outcome {
        report.problem = Some(problem);
    }
    report.duration = started.elapsed();
    report.logs = existing_logs(&results);
    if let Ok(mut summary) = File::create(results.join("result.txt")) {
        let _ = write!(summary, "{report}");
    }
    report
}

fn boot_and_run(
    scenario: &Scenario,
    options: &Options,
    results: &Path,
    progress: &mut dyn Write,
    report: &mut Report,
) -> Result<(), Problem> {
    let setup = |what: &str| {
        let what = what.to_owned();
        move |e: std::io::Error| Problem::Setup(format!("{what}: {e}"))
    };
    // The name is checked to be a plain file name, so this stays inside
    // out_dir.
    if results.exists() {
        fs::remove_dir_all(results)
            .map_err(setup(&format!("cannot clear {}", results.display())))?;
    }
    fs::create_dir_all(results).map_err(setup(&format!("cannot create {}", results.display())))?;

    let image = match &options.image {
        Some(image) if image.is_file() => image.clone(),
        Some(image) => {
            return Err(Problem::Setup(format!(
                "image {} does not exist or is not a file",
                image.display()
            )));
        }
        None => qemu::resolve_image(&scenario.vm.image).map_err(Problem::Setup)?,
    };
    let accel = Accel::detect(options.accel, &options.kvm_device).map_err(Problem::Setup)?;
    let factor = accel.timeout_factor(&scenario.vm);
    let _ = match &accel {
        Accel::Kvm => writeln!(
            progress,
            "{}: KVM, {} firmware, {}",
            scenario.name,
            scenario.vm.firmware,
            image.display()
        ),
        Accel::Tcg { reason } => writeln!(
            progress,
            "{}: TCG ({reason}), timeouts x{factor}, {} firmware, {}",
            scenario.name,
            scenario.vm.firmware,
            image.display()
        ),
    };
    if let Accel::Tcg { reason } = &accel {
        report
            .notes
            .push(format!("ran under TCG with timeouts x{factor}: {reason}"));
    }

    // Served files are downloaded and checked before anything boots.
    let forward = if scenario.vm.serve.is_empty() {
        None
    } else {
        let cache = options.out_dir.join(SERVE_CACHE);
        serve::prepare(&scenario.vm.serve, &cache, progress).map_err(Problem::Setup)?;
        let cache = cache
            .canonicalize()
            .map_err(setup(&format!("cannot resolve {}", cache.display())))?;
        let program = std::env::current_exe().map_err(setup("cannot find this program"))?;
        Some(serve::forward_command(&program, &cache, &scenario.vm.serve).map_err(Problem::Setup)?)
    };

    let (qemu, serial) = Qemu::launch(
        &scenario.name,
        &scenario.vm,
        &image,
        &accel,
        results,
        forward.as_deref(),
    )
    .map_err(|e| Problem::Setup(e.to_string()))?;
    let serial_log_path = results.join("serial.log");
    let serial_log = File::create(&serial_log_path).map_err(setup("cannot create serial.log"))?;
    let reader = serial
        .try_clone()
        .map_err(setup("cannot read the serial socket"))?;
    let console = Console::start(Box::new(reader), Box::new(serial), Box::new(serial_log))
        .map_err(setup("cannot start the console reader"))?;

    let mut runner = Runner::new(
        console,
        qemu,
        Protocol::random(),
        factor,
        results.to_owned(),
        Box::new(std::io::stdout()),
    );
    let outcome = runner.run_steps(&scenario.steps);
    // The console as it was when the step failed, before the journal goes
    // through it.
    let tail = runner.console_tail(TAIL_LINES);
    if !runner.powered_off() {
        // On success and on failure (ADR-0013).
        runner.collect_journal();
    }
    report.notes.extend(runner.notes().iter().cloned());
    let (mut console, mut qemu) = runner.into_parts();
    let how = qemu.stop();
    drop(qemu);
    console.join();
    if outcome.is_err() {
        report.notes.push(how);
    }
    report.tail = tail;
    outcome.map_err(Problem::Step)
}

fn existing_logs(results: &Path) -> Vec<PathBuf> {
    let mut logs: Vec<PathBuf> = ["result.txt", "serial.log", "qemu.log", "qmp.log"]
        .iter()
        .map(|name| results.join(name))
        .collect();
    if let Ok(entries) = fs::read_dir(results) {
        let mut journals: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("journal-"))
            })
            .collect();
        journals.sort();
        logs.extend(journals);
    }
    // result.txt is written after this list is made, so keep it.
    logs.into_iter()
        .filter(|p| p.ends_with("result.txt") || p.exists())
        .collect()
}
