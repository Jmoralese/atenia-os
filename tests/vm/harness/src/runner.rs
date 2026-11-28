//! Runs the steps of a scenario against a console and a machine.
//!
//! The runner knows nothing about QEMU: it drives a [`Console`] and asks a
//! [`Machine`] for what needs the hypervisor (screenshots, the power button,
//! waiting for the VM to end). That keeps the step logic testable with a fake
//! guest on a socket pair.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use regex::Regex;

use crate::console::{Console, WaitError};
use crate::scenario::{Expectation, Step, StepKind};
use crate::shell::{CommandOutput, Protocol, sh_quote};

/// How long the shell has to answer the setup line, before the TCG factor.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(60);
/// How long one setup attempt waits before the line is sent again. The first
/// line often arrives while `login` is still starting the shell and is lost
/// (the terminal's input is flushed), so a short retry beats a long wait.
const SETUP_ATTEMPT: Duration = Duration::from_secs(2);
/// Timeout of each journal command, before the TCG factor.
const JOURNAL_TIMEOUT: Duration = Duration::from_secs(120);
/// The commands that save the journal, and the file extension of each.
pub const JOURNAL_COMMANDS: [(&str, &str); 2] = [
    (
        "set -o pipefail; journalctl -b --no-pager -o export | gzip -1",
        "export.gz",
    ),
    ("journalctl -b --no-pager -o short-monotonic", "txt"),
];
/// Pause after each chord of a `keys` step.
const KEY_PAUSE: Duration = Duration::from_millis(150);
/// Longest output quoted in a failure message, in characters.
const QUOTE_LIMIT: usize = 2000;

/// What the runner needs from the hypervisor.
pub trait Machine {
    /// Saves a PNG of the screen to `path`.
    ///
    /// # Errors
    ///
    /// The hypervisor cannot take it.
    fn screendump(&mut self, path: &Path) -> Result<(), String>;
    /// Presses the ACPI power button.
    ///
    /// # Errors
    ///
    /// The hypervisor cannot do it.
    fn powerdown(&mut self) -> Result<(), String>;
    /// Presses the keys of one chord together on the guest's keyboard and
    /// releases them (QEMU key codes, `qcode`).
    ///
    /// # Errors
    ///
    /// The hypervisor refuses a key or cannot send it.
    fn send_keys(&mut self, chord: &[String]) -> Result<(), String>;
    /// Waits up to `timeout` for the VM to end; returns how it ended, or
    /// `None` if it is still running.
    fn wait_exit(&mut self, timeout: Duration) -> Option<String>;
}

impl Machine for crate::qemu::Qemu {
    fn screendump(&mut self, path: &Path) -> Result<(), String> {
        crate::qemu::Qemu::screendump(self, path).map_err(|e| e.to_string())
    }

    fn send_keys(&mut self, chord: &[String]) -> Result<(), String> {
        crate::qemu::Qemu::send_keys(self, chord).map_err(|e| e.to_string())
    }

    fn powerdown(&mut self) -> Result<(), String> {
        crate::qemu::Qemu::powerdown(self).map_err(|e| e.to_string())
    }

    fn wait_exit(&mut self, timeout: Duration) -> Option<String> {
        crate::qemu::Qemu::wait_exit(self, timeout).map(|s| s.to_string())
    }
}

/// Why a step failed, with what was expected and what happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// Step number, from 1.
    pub step: usize,
    /// Step name.
    pub name: String,
    /// Step kind (`run`, `wait_for`, …).
    pub kind: &'static str,
    /// One line: what went wrong.
    pub reason: String,
    /// What the step expected, one item per line.
    pub expected: Vec<String>,
    /// What happened, one item per line.
    pub actual: Vec<String>,
}

/// A step's failure before it is labelled with the step.
#[derive(Debug)]
struct StepError {
    reason: String,
    expected: Vec<String>,
    actual: Vec<String>,
}

impl StepError {
    fn new(reason: String, expected: Vec<String>, actual: Vec<String>) -> Self {
        Self {
            reason,
            expected,
            actual,
        }
    }

    /// A failure whose reason is also all there is to say about what
    /// happened.
    fn from_message(message: String, expected: &[String]) -> Self {
        Self::new(message.clone(), expected.to_vec(), vec![message])
    }
}

/// Why a command could not be run to completion.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CommandError {
    Wait(WaitError),
    Frame(String),
    Send(String),
    NoShell(String),
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wait(WaitError::Timeout(t)) => {
                write!(f, "the command did not finish within {t:.0?}")
            }
            Self::Wait(e) => write!(f, "{e}"),
            Self::Frame(e) => write!(f, "{e}"),
            Self::Send(e) => write!(f, "cannot write to the serial console: {e}"),
            Self::NoShell(e) => write!(f, "no shell on the serial console: {e}"),
        }
    }
}

/// Runs steps and collects results.
pub struct Runner<M> {
    console: Console,
    machine: M,
    protocol: Protocol,
    factor: u32,
    results: PathBuf,
    progress: Box<dyn Write>,
    next_id: u64,
    attempt: u64,
    ready: bool,
    busy: bool,
    boot: u32,
    powered_off: bool,
    notes: Vec<String>,
    setup_timeout: Duration,
}

impl<M> std::fmt::Debug for Runner<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner")
            .field("boot", &self.boot)
            .field("ready", &self.ready)
            .finish_non_exhaustive()
    }
}

impl<M: Machine> Runner<M> {
    /// A runner. `factor` multiplies every timeout (1 with KVM); results go
    /// to `results`; progress lines go to `progress`.
    pub fn new(
        console: Console,
        machine: M,
        protocol: Protocol,
        factor: u32,
        results: PathBuf,
        progress: Box<dyn Write>,
    ) -> Self {
        Self {
            console,
            machine,
            protocol,
            factor: factor.max(1),
            results,
            progress,
            next_id: 0,
            attempt: 0,
            ready: false,
            busy: false,
            boot: 1,
            powered_off: false,
            notes: Vec::new(),
            setup_timeout: SETUP_TIMEOUT,
        }
    }

    /// The console.
    #[must_use]
    pub fn console(&self) -> &Console {
        &self.console
    }

    /// The last `n` console lines, with the harness's own traffic shortened
    /// to one readable line each (see [`abbreviate`]).
    #[must_use]
    pub fn console_tail(&self, n: usize) -> Vec<String> {
        self.console
            .tail(n)
            .iter()
            .map(|line| abbreviate(line))
            .collect()
    }

    /// Mutable access to the machine.
    pub fn machine(&mut self) -> &mut M {
        &mut self.machine
    }

    /// Changes how long the shell has to answer the setup line, before the
    /// TCG factor (default [`SETUP_TIMEOUT`]).
    pub fn set_setup_timeout(&mut self, timeout: Duration) {
        self.setup_timeout = timeout;
    }

    /// Notes about collection that the report should show.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// Whether the VM was powered off by a step.
    #[must_use]
    pub fn powered_off(&self) -> bool {
        self.powered_off
    }

    /// Gives back the console and the machine.
    pub fn into_parts(self) -> (Console, M) {
        (self.console, self.machine)
    }

    fn scaled(&self, timeout: Duration) -> Duration {
        timeout * self.factor
    }

    fn say(&mut self, text: &str) {
        let _ = self.progress.write_all(text.as_bytes());
        let _ = self.progress.flush();
    }

    /// Runs the steps in order and stops at the first failure.
    ///
    /// # Errors
    ///
    /// The first step that failed.
    pub fn run_steps(&mut self, steps: &[Step]) -> Result<(), Failure> {
        let total = steps.len();
        for (index, step) in steps.iter().enumerate() {
            self.say(&format!(
                "[{}/{total}] {} ({}) ... ",
                index + 1,
                step.name,
                step.kind.keyword()
            ));
            let started = Instant::now();
            match self.run_step(index, step) {
                Ok(()) => {
                    let elapsed = started.elapsed().as_secs_f64();
                    self.say(&format!("ok ({elapsed:.1} s)\n"));
                }
                Err(failure) => {
                    self.say("FAILED\n");
                    return Err(failure);
                }
            }
        }
        Ok(())
    }

    fn run_step(&mut self, index: usize, step: &Step) -> Result<(), Failure> {
        let timeout = self.scaled(step.timeout);
        let outcome = match &step.kind {
            StepKind::WaitFor { pattern } => self.wait_for(pattern, timeout),
            StepKind::Run {
                command,
                expect_exit,
                expect_stdout,
                expect_stderr,
            } => self.run(
                index,
                command,
                *expect_exit,
                expect_stdout.as_ref(),
                expect_stderr.as_ref(),
                timeout,
            ),
            StepKind::CopyOut { path } => self.copy_out(path, timeout),
            StepKind::Screenshot { name } => self.screenshot(name),
            StepKind::Keys { chords } => self.keys(chords),
            StepKind::Reboot => self.reboot(),
            StepKind::Poweroff => self.poweroff(timeout),
        };
        outcome.map_err(|e| Failure {
            step: index + 1,
            name: step.name.clone(),
            kind: step.kind.keyword(),
            reason: e.reason,
            expected: e.expected,
            actual: e.actual,
        })
    }

    fn wait_for(&mut self, pattern: &Regex, timeout: Duration) -> Result<(), StepError> {
        let expected = vec![format!("console output matching /{}/", pattern.as_str())];
        self.console
            .wait_for(pattern, timeout)
            .map(drop)
            .map_err(|e| {
                let reason = match &e {
                    WaitError::Timeout(_) => format!(
                        "no console output matched /{}/ within {timeout:.0?}",
                        pattern.as_str()
                    ),
                    WaitError::Closed(_) => format!("{e} before /{}/ matched", pattern.as_str()),
                };
                StepError::new(reason, expected, vec![e.to_string()])
            })
    }

    fn run(
        &mut self,
        index: usize,
        command: &str,
        expect_exit: i32,
        expect_stdout: Option<&Expectation>,
        expect_stderr: Option<&Expectation>,
        timeout: Duration,
    ) -> Result<(), StepError> {
        let mut expected = vec![format!("exit status {expect_exit}")];
        if let Some(e) = expect_stdout {
            expected.push(format!("stdout matching /{}/", e.pattern()));
        }
        if let Some(e) = expect_stderr {
            expected.push(format!("stderr matching /{}/", e.pattern()));
        }
        let output = self
            .run_command(command, timeout)
            .map_err(|e| StepError::from_message(e.to_string(), &expected))?;
        self.save_output(index, &output);
        match check_output(&output, expect_exit, expect_stdout, expect_stderr) {
            None => Ok(()),
            Some(reason) => Err(StepError::new(reason, expected, describe(&output))),
        }
    }

    fn copy_out(&mut self, path: &str, timeout: Duration) -> Result<(), StepError> {
        let expected = vec![format!("{path} copied out of the guest")];
        let output = self
            .run_command(&format!("cat -- {}", sh_quote(path)), timeout)
            .map_err(|e| StepError::from_message(e.to_string(), &expected))?;
        if output.status != 0 {
            return Err(StepError::new(
                format!("cannot read {path} in the guest"),
                expected,
                describe(&output),
            ));
        }
        let target = self
            .results
            .join("files")
            .join(path.trim_start_matches('/'));
        target
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| fs::write(&target, &output.stdout))
            .map_err(|e| {
                StepError::from_message(format!("cannot save {}: {e}", target.display()), &expected)
            })
    }

    fn screenshot(&mut self, name: &str) -> Result<(), StepError> {
        let dir = self.results.join("screenshots");
        let target = dir.join(format!("{name}.png"));
        let expected = vec![format!("a PNG screenshot at {}", target.display())];
        let io = |e: std::io::Error| StepError::from_message(e.to_string(), &expected);
        fs::create_dir_all(&dir).map_err(io)?;
        // QEMU writes the file, relative to its own working directory.
        let absolute = fs::canonicalize(&dir)
            .map_err(io)?
            .join(format!("{name}.png"));
        self.machine
            .screendump(&absolute)
            .map_err(|e| StepError::from_message(format!("screendump failed: {e}"), &expected))?;
        match fs::read(&target) {
            Ok(bytes) if bytes.starts_with(b"\x89PNG\r\n\x1a\n") => Ok(()),
            Ok(_) => Err(StepError::new(
                "the screenshot is not a PNG file".to_owned(),
                expected,
                vec!["a file without the PNG signature".to_owned()],
            )),
            Err(e) => Err(StepError::new(
                "the screenshot was not written".to_owned(),
                expected,
                vec![e.to_string()],
            )),
        }
    }

    fn keys(&mut self, chords: &[Vec<String>]) -> Result<(), StepError> {
        let shown: Vec<String> = chords.iter().map(|c| c.join("-")).collect();
        let expected = vec![format!("keys pressed: {}", shown.join(" "))];
        for (i, chord) in chords.iter().enumerate() {
            self.machine.send_keys(chord).map_err(|e| {
                StepError::new(
                    format!("pressing {} failed: {e}", shown[i]),
                    expected.clone(),
                    vec![format!("pressed {} of {} chords", i, chords.len())],
                )
            })?;
            // QEMU holds each chord for its own hold time (100 ms) and sends
            // the next command at once; a pause keeps the guest from seeing
            // two chords as one.
            std::thread::sleep(KEY_PAUSE);
        }
        Ok(())
    }

    fn reboot(&mut self) -> Result<(), StepError> {
        let expected = vec!["systemctl reboot sent to the guest".to_owned()];
        // The live system's journal is in memory: save it before it is gone.
        self.collect_journal();
        self.ensure_ready()
            .map_err(|e| StepError::from_message(e.to_string(), &expected))?;
        self.console
            .send(b"systemctl reboot\n")
            .map_err(|e| StepError::from_message(e.to_string(), &expected))?;
        self.console.skip_to_end();
        self.ready = false;
        self.boot += 1;
        Ok(())
    }

    fn poweroff(&mut self, timeout: Duration) -> Result<(), StepError> {
        let expected = vec![format!(
            "the VM ends within {timeout:.0?} of the ACPI power button"
        )];
        self.collect_journal();
        self.machine
            .powerdown()
            .map_err(|e| StepError::from_message(format!("power button failed: {e}"), &expected))?;
        if self.machine.wait_exit(timeout).is_none() {
            return Err(StepError::new(
                format!("the VM was still running {timeout:.0?} after the power button"),
                expected,
                vec!["still running".to_owned()],
            ));
        }
        self.powered_off = true;
        self.ready = false;
        Ok(())
    }

    fn save_output(&mut self, index: usize, output: &CommandOutput) {
        let dir = self.results.join("steps");
        let base = dir.join(format!("{:02}", index + 1));
        let saved = fs::create_dir_all(&dir)
            .and_then(|()| fs::write(base.with_extension("stdout"), &output.stdout))
            .and_then(|()| fs::write(base.with_extension("stderr"), &output.stderr));
        if let Err(e) = saved {
            self.notes
                .push(format!("output of step {} not saved: {e}", index + 1));
        }
    }

    /// Makes the console a command channel (see [`crate::shell`]).
    fn ensure_ready(&mut self) -> Result<(), CommandError> {
        if self.ready {
            return Ok(());
        }
        let deadline = Instant::now() + self.scaled(self.setup_timeout);
        loop {
            self.attempt += 1;
            let line = self.protocol.setup_line(self.attempt);
            self.console
                .send(line.as_bytes())
                .map_err(|e| CommandError::Send(e.to_string()))?;
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = self.scaled(SETUP_ATTEMPT).min(left);
            match self
                .console
                .wait_for_literal(&self.protocol.ready_marker(self.attempt), wait)
            {
                Ok((_, end)) => {
                    self.console.set_cursor(end);
                    self.ready = true;
                    self.busy = false;
                    return Ok(());
                }
                Err(WaitError::Timeout(_)) if Instant::now() < deadline => {}
                Err(WaitError::Timeout(_)) => {
                    let tail = self.console.tail(3).join(" | ");
                    let hint = if tail.contains("Password:") || tail.ends_with("login: ") {
                        " (the console asks for a login: the image does not log root in on ttyS0; the harness needs a test image, ADR-0014)"
                    } else {
                        ""
                    };
                    return Err(CommandError::NoShell(format!(
                        "the shell did not answer within {:.0?}{hint}; last console lines: {tail}",
                        self.scaled(self.setup_timeout)
                    )));
                }
                Err(e) => return Err(CommandError::Wait(e)),
            }
        }
    }

    fn run_command(
        &mut self,
        command: &str,
        timeout: Duration,
    ) -> Result<CommandOutput, CommandError> {
        self.ensure_ready()?;
        self.next_id += 1;
        let id = self.next_id;
        let line = self.protocol.command_line(id, command);
        self.console
            .send(line.as_bytes())
            .map_err(|e| CommandError::Send(e.to_string()))?;
        self.busy = true;
        let (end_start, end) = self
            .console
            .wait_for_literal(&self.protocol.end_marker(id), timeout)
            .map_err(CommandError::Wait)?;
        self.busy = false;
        let begin = self.protocol.begin_marker(id);
        // The begin marker is after the cursor, on the same line.
        let before = self.console.slice(self.console.cursor(), end_start);
        let body = before
            .rfind(&begin)
            .map(|at| before[at + begin.len()..].to_owned())
            .ok_or_else(|| {
                CommandError::Frame("the result frame has no start marker".to_owned())
            })?;
        self.console.set_cursor(end);
        Protocol::parse_frame(&body).map_err(|e| CommandError::Frame(e.to_string()))
    }

    /// Saves the journal of the current boot: `journal-boot<n>.export.gz`
    /// (the export format, which `systemd-journal-remote` turns back into a
    /// journal file; compressed in the guest because the serial console is
    /// slow, about eight times smaller) and `journal-boot<n>.txt` (readable).
    /// Best effort: what cannot be collected is recorded in
    /// [`Runner::notes`].
    pub fn collect_journal(&mut self) {
        if self.powered_off {
            return;
        }
        if let Some(reason) = self.console.closed() {
            self.notes.push(format!(
                "journal of boot {} not collected: {reason}",
                self.boot
            ));
            return;
        }
        if self.busy {
            // A command timed out and still holds the shell: interrupt it.
            let _ = self.console.send(b"\x03");
            self.ready = false;
        }
        let timeout = self.scaled(JOURNAL_TIMEOUT);
        for (command, extension) in JOURNAL_COMMANDS {
            let target = self
                .results
                .join(format!("journal-boot{}.{extension}", self.boot));
            match self.run_command(command, timeout) {
                Ok(output) if output.status == 0 => {
                    if let Err(e) = fs::write(&target, &output.stdout) {
                        self.notes
                            .push(format!("cannot write {}: {e}", target.display()));
                    }
                }
                Ok(output) => self.notes.push(format!(
                    "{command} exited with {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                )),
                Err(e) => {
                    self.notes
                        .push(format!("journal of boot {} not collected: {e}", self.boot));
                    return;
                }
            }
        }
    }
}

/// Longest console line shown in a failure report, in characters.
const TAIL_LINE_LIMIT: usize = 300;

/// A console line as a failure report shows it: the harness's setup line and
/// result frames (base64, possibly megabytes) become a short note, and other
/// long lines are cut.
#[must_use]
pub fn abbreviate(line: &str) -> String {
    if let Some(at) = line.find("ATENIA-VMTEST-BEGIN-") {
        let status = line[at..].split(':').nth(1).unwrap_or("?");
        return format!(
            "{}[atenia-vmtest: command result, exit status {status}, {} characters of base64]",
            &line[..at],
            line.len() - at
        );
    }
    if line.contains("'TEST-READY-") {
        return "[atenia-vmtest: setup line typed]".to_owned();
    }
    if line.contains("ATENIA-VMTEST-READY-") {
        return "[atenia-vmtest: shell ready]".to_owned();
    }
    if line.chars().count() > TAIL_LINE_LIMIT {
        let cut: String = line.chars().take(TAIL_LINE_LIMIT).collect();
        return format!("{cut} [… cut]");
    }
    line.to_owned()
}

/// The first expectation `output` does not meet, as a message.
fn check_output(
    output: &CommandOutput,
    expect_exit: i32,
    expect_stdout: Option<&Expectation>,
    expect_stderr: Option<&Expectation>,
) -> Option<String> {
    if output.status != expect_exit {
        return Some(format!(
            "exit status was {}, expected {expect_exit}",
            output.status
        ));
    }
    for (stream, expectation, bytes) in [
        ("stdout", expect_stdout, &output.stdout),
        ("stderr", expect_stderr, &output.stderr),
    ] {
        if let Some(e) = expectation
            && !e.matches(&String::from_utf8_lossy(bytes))
        {
            return Some(format!("{stream} did not match /{}/", e.pattern()));
        }
    }
    None
}

fn describe(output: &CommandOutput) -> Vec<String> {
    vec![
        format!("exit status {}", output.status),
        format!("stdout {}", quote(&output.stdout)),
        format!("stderr {}", quote(&output.stderr)),
    ]
}

/// Output for a message: escaped, and cut after [`QUOTE_LIMIT`] characters.
fn quote(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let count = text.chars().count();
    if count <= QUOTE_LIMIT {
        format!("{text:?}")
    } else {
        let cut: String = text.chars().take(QUOTE_LIMIT).collect();
        format!(
            "{cut:?} … ({} more characters, see steps/)",
            count - QUOTE_LIMIT
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{check_output, quote};
    use crate::scenario::Expectation;
    use crate::shell::CommandOutput;

    fn output(status: i32, stdout: &str, stderr: &str) -> CommandOutput {
        CommandOutput {
            status,
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn exit_status_is_checked_first() {
        let e = Expectation::new("^x$").unwrap();
        assert_eq!(
            check_output(&output(1, "y", ""), 0, Some(&e), None).unwrap(),
            "exit status was 1, expected 0"
        );
        assert_eq!(check_output(&output(3, "", ""), 3, None, None), None);
    }

    #[test]
    fn streams_are_checked_separately() {
        let out = Expectation::new("^out$").unwrap();
        let err = Expectation::new("^err$").unwrap();
        assert_eq!(
            check_output(&output(0, "out\n", "err\n"), 0, Some(&out), Some(&err)),
            None
        );
        assert_eq!(
            check_output(&output(0, "err\n", "out\n"), 0, Some(&out), Some(&err)).unwrap(),
            "stdout did not match /^out$/"
        );
        assert_eq!(
            check_output(&output(0, "out\n", "out\n"), 0, Some(&out), Some(&err)).unwrap(),
            "stderr did not match /^err$/"
        );
    }

    #[test]
    fn harness_traffic_is_abbreviated_in_the_console_tail() {
        use super::abbreviate;
        let frame = format!(
            "ATENIA-VMTEST-BEGIN-ab-1:3:{}::ATENIA-VMTEST-END-ab-1",
            "A".repeat(100_000)
        );
        let short = abbreviate(&frame);
        assert!(
            short.starts_with("[atenia-vmtest: command result, exit status 3, "),
            "{short}"
        );
        assert!(short.len() < 120, "{short}");
        assert_eq!(
            abbreviate("[root@atenia ~]# stty -echo; printf '%s%s' 'ATENIA-VM' 'TEST-READY-ab-1'"),
            "[atenia-vmtest: setup line typed]"
        );
        assert_eq!(
            abbreviate("ATENIA-VMTEST-READY-ab-2"),
            "[atenia-vmtest: shell ready]"
        );
        assert_eq!(abbreviate("atenia login: root"), "atenia login: root");
        let long = "x".repeat(1000);
        assert!(abbreviate(&long).ends_with(" [… cut]"));
    }

    #[test]
    fn long_output_is_cut_in_messages() {
        let long = "a".repeat(super::QUOTE_LIMIT + 5);
        let q = quote(long.as_bytes());
        assert!(q.ends_with("… (5 more characters, see steps/)"), "{q}");
        assert_eq!(quote(b"x\n"), "\"x\\n\"");
    }
}
