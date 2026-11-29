//! The runner against a fake guest on a socket pair: the guest side speaks
//! the shell protocol of `atenia_vmtest::shell` (it decodes the typed
//! command, looks up a canned reply and prints the result frame, with the
//! OSC 3008 and CRLF noise of a real console), so every step kind and every
//! failure path is tested without QEMU.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atenia_vmtest::console::Console;
use atenia_vmtest::runner::{Failure, Machine, Runner};
use atenia_vmtest::scenario::{Scenario, Step, StepKind};
use atenia_vmtest::shell::Protocol;
use atenia_vmtest::{Problem, Report};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use regex::Regex;

const BOOT: &[u8] = b"\x1b]3008;start=1;type=service\x1b\\\r\nAtenIA OS (pre-alpha) (ttyS0)\r\n\r\natenia login: root (automatic login)\r\n\r\n";

/// What the fake guest does with a command.
#[derive(Clone)]
enum Reply {
    Output(i32, &'static str, &'static str),
    /// Never finishes, until interrupted with Ctrl-C (then status 130).
    Hang,
}

#[derive(Default)]
struct GuestLog {
    commands: Vec<String>,
    setups: usize,
    interrupts: usize,
    raw: Vec<String>,
}

struct GuestConfig {
    replies: HashMap<&'static str, Reply>,
    /// Setup lines to ignore, as login does when it flushes the input.
    ignore_setups: usize,
    /// Close the console after this many commands.
    close_after: Option<usize>,
    /// Behave like an image without autologin: every line typed is taken as
    /// a user name and answered with a password prompt.
    login_prompt: bool,
}

impl Default for GuestConfig {
    fn default() -> Self {
        let mut replies = HashMap::new();
        replies.insert(
            ". /etc/os-release; echo \"$NAME\"",
            Reply::Output(0, "AtenIA OS\n", ""),
        );
        replies.insert("false", Reply::Output(1, "", "oops\n"));
        replies.insert("sleep 1000", Reply::Hang);
        replies.insert(
            "cat -- '/etc/os-release'",
            Reply::Output(0, "NAME=\"AtenIA OS\"\n", ""),
        );
        replies.insert(
            "cat -- '/missing'",
            Reply::Output(1, "", "cat: /missing: No such file or directory\n"),
        );
        replies.insert(
            "set -o pipefail; journalctl -b --no-pager -o export | gzip -1",
            Reply::Output(0, "__CURSOR=s=1\nMESSAGE=hello\n\n", ""),
        );
        replies.insert(
            "journalctl -b --no-pager -o short-monotonic",
            Reply::Output(0, "[    1.000000] atenia systemd[1]: hello\n", ""),
        );
        Self {
            replies,
            ignore_setups: 0,
            close_after: None,
            login_prompt: false,
        }
    }
}

/// The text after `prefix` up to the next single quote, in a typed line.
fn token_after<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let start = line.find(prefix)? + prefix.len();
    let end = start + line[start..].find('\'')?;
    Some(&line[start..end])
}

fn frame(begin: &str, status: i32, out: &str, err: &str) -> String {
    let end = begin.replace("BEGIN", "END");
    format!(
        "\x1b]3008;start=2;type=command\x1b\\ATENIA-VM{begin}:{status}:{}:{}:ATENIA-VM{end}\r\n",
        STANDARD.encode(out),
        STANDARD.encode(err)
    )
}

fn run_guest(mut stream: UnixStream, config: &GuestConfig, log: &Mutex<GuestLog>) {
    stream.write_all(BOOT).unwrap();
    let mut ignore_setups = config.ignore_setups;
    let mut pending_hang: Option<String> = None;
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut commands = 0;
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        for &byte in &chunk[..n] {
            if byte == 0x03 {
                log.lock().unwrap().interrupts += 1;
                if let Some(begin) = pending_hang.take() {
                    stream
                        .write_all(frame(&begin, 130, "", "").as_bytes())
                        .unwrap();
                }
                continue;
            }
            buffer.push(byte);
        }
        while let Some(at) = buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=at).collect();
            let line = String::from_utf8(line).unwrap();
            log.lock().unwrap().raw.push(line.clone());
            if config.login_prompt {
                stream.write_all(b"\r\nPassword: ").unwrap();
            } else if let Some(token) = token_after(&line, "'TEST-READY-") {
                log.lock().unwrap().setups += 1;
                if ignore_setups > 0 {
                    ignore_setups -= 1;
                    continue;
                }
                let reply = format!("\r\n\x1b[?2004lATENIA-VMTEST-READY-{token}\r\n");
                stream.write_all(reply.as_bytes()).unwrap();
            } else if let Some(encoded) = token_after(&line, "printf %s '") {
                let command = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
                let begin = format!("TEST-BEGIN-{}", token_after(&line, "'TEST-BEGIN-").unwrap());
                log.lock().unwrap().commands.push(command.clone());
                commands += 1;
                if config.close_after.is_some_and(|limit| commands > limit) {
                    return;
                }
                match config.replies.get(command.as_str()) {
                    Some(Reply::Output(status, out, err)) => {
                        stream
                            .write_all(frame(&begin, *status, out, err).as_bytes())
                            .unwrap();
                    }
                    Some(Reply::Hang) => pending_hang = Some(begin),
                    None => {
                        let err = "bash: unknown command in the fake guest\n";
                        stream
                            .write_all(frame(&begin, 127, "", err).as_bytes())
                            .unwrap();
                    }
                }
            } else if line.trim() == "systemctl reboot" {
                stream
                    .write_all(b"\r\n[  OK  ] Reached target Reboot.\r\n")
                    .unwrap();
                stream.write_all(BOOT).unwrap();
            }
        }
    }
}

#[derive(Clone, Default)]
struct FakeMachine {
    state: Arc<Mutex<(bool, Vec<PathBuf>)>>,
    /// Chords pressed, as `ctrl-alt-t`; a chord with the key `bad` is
    /// refused, as QEMU refuses an unknown key code.
    keys: Arc<Mutex<Vec<String>>>,
}

impl Machine for FakeMachine {
    fn screendump(&mut self, path: &Path) -> Result<(), String> {
        std::fs::write(path, b"\x89PNG\r\n\x1a\nfake").map_err(|e| e.to_string())?;
        self.state.lock().unwrap().1.push(path.to_owned());
        Ok(())
    }

    fn send_keys(&mut self, chord: &[String]) -> Result<(), String> {
        if chord.iter().any(|k| k == "bad") {
            return Err("Parameter 'data' does not accept value 'bad'".to_owned());
        }
        self.keys.lock().unwrap().push(chord.join("-"));
        Ok(())
    }

    fn powerdown(&mut self) -> Result<(), String> {
        self.state.lock().unwrap().0 = true;
        Ok(())
    }

    fn wait_exit(&mut self, _timeout: Duration) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .0
            .then(|| "exit status: 0".to_owned())
    }
}

struct Harness {
    runner: Runner<FakeMachine>,
    machine: FakeMachine,
    guest: Arc<Mutex<GuestLog>>,
    results: tempfile::TempDir,
}

fn harness(config: GuestConfig) -> Harness {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let guest = Arc::new(Mutex::new(GuestLog::default()));
    let guest_log = Arc::clone(&guest);
    std::thread::spawn(move || run_guest(theirs, &config, &guest_log));
    let console = Console::start(
        Box::new(ours.try_clone().unwrap()),
        Box::new(ours),
        Box::new(std::io::sink()),
    )
    .unwrap();
    let results = tempfile::tempdir().unwrap();
    let machine = FakeMachine::default();
    let runner = Runner::new(
        console,
        machine.clone(),
        Protocol::with_nonce("0123abcd"),
        1,
        results.path().to_owned(),
        Box::new(std::io::sink()),
    );
    Harness {
        runner,
        machine,
        guest,
        results,
    }
}

fn steps(toml_steps: &str) -> Vec<Step> {
    let text = format!(
        "schema = 1\nname = \"t\"\n[vm]\nimage = \"x.iso\"\nfirmware = \"uefi\"\n{toml_steps}"
    );
    Scenario::parse(Path::new("t.toml"), &text).unwrap().steps
}

const LOGIN: &str = "[[step]]\nname = \"reach login\"\nwait_for = \"login:\"\n";
const OS_RELEASE: &str =
    "[[step]]\nname = \"os-release\"\nrun = \". /etc/os-release; echo \\\"$NAME\\\"\"\n";

#[test]
fn a_passing_scenario_runs_every_step_kind() {
    let mut h = harness(GuestConfig::default());
    let steps = steps(&format!(
        "{LOGIN}{OS_RELEASE}expect_stdout = \"^AtenIA OS$\"\n\
         [[step]]\nname = \"fails on purpose\"\nrun = \"false\"\nexpect_exit = 1\nexpect_stderr = \"^oops$\"\n\
         [[step]]\nname = \"copy\"\ncopy_out = \"/etc/os-release\"\n\
         [[step]]\nname = \"shot\"\nscreenshot = \"screen-1\"\n\
         [[step]]\nname = \"reboot\"\nreboot = true\n\
         [[step]]\nname = \"login again\"\nwait_for = \"^atenia login: root\"\n\
         [[step]]\nname = \"again\"\nrun = \". /etc/os-release; echo \\\"$NAME\\\"\"\n\
         [[step]]\nname = \"off\"\npoweroff = true\n"
    ));
    h.runner.run_steps(&steps).unwrap();
    let results = h.results.path();
    assert_eq!(
        std::fs::read_to_string(results.join("files/etc/os-release")).unwrap(),
        "NAME=\"AtenIA OS\"\n"
    );
    assert!(results.join("screenshots/screen-1.png").is_file());
    assert_eq!(
        std::fs::read(results.join("steps/02.stdout")).unwrap(),
        b"AtenIA OS\n"
    );
    assert_eq!(
        std::fs::read(results.join("steps/03.stderr")).unwrap(),
        b"oops\n"
    );
    // The journal was saved before the reboot (boot 1) and before the
    // power-off (boot 2).
    for boot in [1, 2] {
        assert!(
            results
                .join(format!("journal-boot{boot}.export.gz"))
                .is_file(),
            "boot {boot}"
        );
        assert!(
            results.join(format!("journal-boot{boot}.txt")).is_file(),
            "boot {boot}"
        );
    }
    assert!(h.machine.state.lock().unwrap().0, "power button pressed");
    assert!(h.runner.powered_off());
    let guest = h.guest.lock().unwrap();
    // One setup per boot.
    assert_eq!(guest.setups, 2);
    // The typed lines never contain a complete marker, so nothing typed can
    // be read back as a result.
    assert!(guest.raw.iter().all(|l| !l.contains("ATENIA-VMTEST")));
}

#[test]
fn a_broken_expectation_fails_with_a_clear_message() {
    let mut h = harness(GuestConfig::default());
    let steps = steps(&format!(
        "{LOGIN}{OS_RELEASE}expect_stdout = \"^Arch Linux$\"\n[[step]]\nname = \"never\"\nrun = \"false\"\n"
    ));
    let failure = h.runner.run_steps(&steps).unwrap_err();
    assert_eq!(
        failure,
        Failure {
            step: 2,
            name: "os-release".to_owned(),
            kind: "run",
            reason: "stdout did not match /^Arch Linux$/".to_owned(),
            expected: vec![
                "exit status 0".to_owned(),
                "stdout matching /^Arch Linux$/".to_owned()
            ],
            actual: vec![
                "exit status 0".to_owned(),
                "stdout \"AtenIA OS\\n\"".to_owned(),
                "stderr \"\"".to_owned()
            ],
        }
    );
    // The third step never ran.
    assert_eq!(h.guest.lock().unwrap().commands.len(), 1);

    let report = Report {
        scenario: "t".to_owned(),
        problem: Some(Problem::Step(failure)),
        results: h.results.path().to_owned(),
        logs: vec![PathBuf::from("out/vm/t/serial.log")],
        tail: h.runner.console_tail(50),
        notes: Vec::new(),
        duration: Duration::from_secs(1),
    };
    let text = report.to_string();
    assert!(!report.passed());
    for expected in [
        "FAILED t, step 2 \"os-release\" (run): stdout did not match /^Arch Linux$/\n",
        "  expected exit status 0\n",
        "           stdout matching /^Arch Linux$/\n",
        "  actual   exit status 0\n",
        "           stdout \"AtenIA OS\\n\"\n",
        "--- last ",
        "atenia login: root (automatic login)\n",
        "[atenia-vmtest: shell ready]\n",
        "[atenia-vmtest: command result, exit status 0, ",
        "logs:\n  out/vm/t/serial.log\n",
    ] {
        assert!(text.contains(expected), "{expected:?} not in:\n{text}");
    }
    // The base64 of the frame is not in the report.
    assert!(!text.contains("QXRlbklBIE9TCg=="), "{text}");
}

#[test]
fn a_wrong_exit_status_fails() {
    let mut h = harness(GuestConfig::default());
    let failure = h
        .runner
        .run_steps(&steps("[[step]]\nname = \"f\"\nrun = \"false\"\n"))
        .unwrap_err();
    assert_eq!(failure.reason, "exit status was 1, expected 0");
    assert!(failure.actual.contains(&"stderr \"oops\\n\"".to_owned()));
}

#[test]
fn keys_are_pressed_chord_by_chord_in_order() {
    let mut h = harness(GuestConfig::default());
    h.runner
        .run_steps(&steps(
            "[[step]]\nname = \"k\"\nkeys = [\"ctrl-alt-t\", \"shift-a\", \"ret\"]\n",
        ))
        .unwrap();
    assert_eq!(
        *h.machine.keys.lock().unwrap(),
        ["ctrl-alt-t", "shift-a", "ret"]
    );
}

#[test]
fn a_key_the_hypervisor_refuses_fails_the_step_and_stops_there() {
    let mut h = harness(GuestConfig::default());
    let failure = h
        .runner
        .run_steps(&steps(
            "[[step]]\nname = \"k\"\nkeys = [\"a\", \"ctrl-bad\", \"b\"]\n",
        ))
        .unwrap_err();
    assert_eq!(failure.kind, "keys");
    assert_eq!(
        failure.reason,
        "pressing ctrl-bad failed: Parameter 'data' does not accept value 'bad'"
    );
    assert_eq!(failure.actual, ["pressed 1 of 3 chords"]);
    assert_eq!(*h.machine.keys.lock().unwrap(), ["a"]);
}

#[test]
fn copy_out_of_a_missing_file_fails() {
    let mut h = harness(GuestConfig::default());
    let failure = h
        .runner
        .run_steps(&steps("[[step]]\nname = \"c\"\ncopy_out = \"/missing\"\n"))
        .unwrap_err();
    assert_eq!(failure.reason, "cannot read /missing in the guest");
    assert!(!h.results.path().join("files/missing").exists());
}

#[test]
fn wait_for_times_out_on_text_that_never_comes() {
    let mut h = harness(GuestConfig::default());
    let step = Step {
        name: "never".to_owned(),
        timeout: Duration::from_millis(300),
        kind: StepKind::WaitFor {
            pattern: Regex::new("Welcome to Arch Linux").unwrap(),
        },
    };
    let failure = h.runner.run_steps(&[step]).unwrap_err();
    assert_eq!(failure.kind, "wait_for");
    assert!(
        failure
            .reason
            .starts_with("no console output matched /Welcome to Arch Linux/ within"),
        "{}",
        failure.reason
    );
}

#[test]
fn a_hung_command_times_out_and_the_journal_is_still_collected() {
    let mut h = harness(GuestConfig::default());
    let step = Step {
        name: "hang".to_owned(),
        timeout: Duration::from_millis(300),
        kind: StepKind::Run {
            command: "sleep 1000".to_owned(),
            expect_exit: 0,
            expect_stdout: None,
            expect_stderr: None,
        },
    };
    let failure = h.runner.run_steps(&[step]).unwrap_err();
    assert!(
        failure
            .reason
            .starts_with("the command did not finish within"),
        "{}",
        failure.reason
    );
    h.runner.collect_journal();
    assert_eq!(h.runner.notes(), [] as [String; 0]);
    let export = std::fs::read(h.results.path().join("journal-boot1.export.gz")).unwrap();
    assert_eq!(export, b"__CURSOR=s=1\nMESSAGE=hello\n\n");
    let guest = h.guest.lock().unwrap();
    assert_eq!(guest.interrupts, 1, "the hung command was interrupted");
    assert_eq!(
        guest.setups, 2,
        "the shell was set up again after the interrupt"
    );
}

#[test]
fn setup_lines_lost_at_login_are_sent_again() {
    let mut h = harness(GuestConfig {
        ignore_setups: 1,
        ..GuestConfig::default()
    });
    h.runner
        .run_steps(&steps(&format!(
            "{OS_RELEASE}expect_stdout = \"^AtenIA OS$\"\n"
        )))
        .unwrap();
    assert_eq!(h.guest.lock().unwrap().setups, 2);
}

#[test]
fn a_console_that_closes_fails_the_step_and_skips_the_journal() {
    let mut h = harness(GuestConfig {
        close_after: Some(0),
        ..GuestConfig::default()
    });
    let failure = h
        .runner
        .run_steps(&steps(&format!(
            "{OS_RELEASE}expect_stdout = \"^AtenIA OS$\"\n"
        )))
        .unwrap_err();
    assert!(
        failure.reason.contains("the serial console closed"),
        "{}",
        failure.reason
    );
    h.runner.collect_journal();
    assert_eq!(h.runner.notes().len(), 1);
    assert!(
        h.runner.notes()[0].starts_with("journal of boot 1 not collected"),
        "{:?}",
        h.runner.notes()
    );
}

#[test]
fn an_image_without_autologin_is_reported_as_not_a_test_image() {
    let mut h = harness(GuestConfig {
        login_prompt: true,
        ..GuestConfig::default()
    });
    h.runner.set_setup_timeout(Duration::from_secs(1));
    let failure = h
        .runner
        .run_steps(&steps(&format!(
            "{OS_RELEASE}expect_stdout = \"^AtenIA OS$\"\n"
        )))
        .unwrap_err();
    assert!(
        failure.reason.starts_with("no shell on the serial console"),
        "{}",
        failure.reason
    );
    assert!(
        failure.reason.contains("the harness needs a test image"),
        "{}",
        failure.reason
    );
    assert_eq!(h.guest.lock().unwrap().commands.len(), 0);
}

#[test]
fn unknown_commands_report_their_stderr() {
    let mut h = harness(GuestConfig::default());
    let failure = h
        .runner
        .run_steps(&steps("[[step]]\nname = \"u\"\nrun = \"frobnicate\"\n"))
        .unwrap_err();
    assert_eq!(failure.reason, "exit status was 127, expected 0");
    assert!(
        failure.actual[2].contains("unknown command"),
        "{:?}",
        failure.actual
    );
}
