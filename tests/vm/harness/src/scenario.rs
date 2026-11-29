//! Scenario files: what a VM test does, as TOML data (ADR-0013).
//!
//! ```toml
//! schema = 1
//! name = "boot-smoke"
//! description = "The ISO boots to multi-user and reports AtenIA OS."
//!
//! [vm]
//! image = "out/atenia-*.iso"
//! firmware = "uefi"
//!
//! [[step]]
//! name = "reach login"
//! wait_for = "login:"
//! timeout_s = 120
//!
//! [[step]]
//! name = "os-release"
//! run = ". /etc/os-release; echo $NAME"
//! expect_stdout = "^AtenIA OS$"
//! ```
//!
//! Everything is checked when the file is loaded, before any VM starts:
//! unknown keys, a step with no kind or two kinds, keys that do not belong to
//! the step's kind, regular expressions that do not compile, and values out
//! of range are all errors, so a typo cannot silently weaken a test.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use regex::{Regex, RegexBuilder};
use serde::Deserialize;

/// The only scenario schema version this harness reads.
pub const SCHEMA_VERSION: u32 = 1;

/// Timeout of a step that does not set `timeout_s`, before the TCG factor.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest command a `run` step may have, in bytes. Commands travel to the
/// guest base64-encoded on one line of the serial console, and a terminal in
/// canonical mode holds at most 4095 bytes in a line (`N_TTY_BUF_SIZE` in
/// Linux); 2048 bytes encode to 2732 and leave room for the framing.
pub const MAX_COMMAND_BYTES: usize = 2048;

const MAX_TIMEOUT_S: u64 = 3600;
const MAX_EXTRA_DISKS: usize = 8;

/// Errors loading a scenario file.
#[derive(Debug, thiserror::Error)]
pub enum ScenarioError {
    /// The file could not be read.
    #[error("{}: cannot read: {source}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML for the schema (syntax, unknown key, wrong
    /// type, missing key).
    #[error("{}: {message}", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The parser's message, with line and column.
        message: String,
    },
    /// The file parses but a value is not acceptable.
    #[error("{}: {message}", path.display())]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong, naming the step when it is in one.
        message: String,
    },
}

/// Firmware the VM boots with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Firmware {
    /// UEFI through OVMF (`edk2-ovmf`).
    Uefi,
    /// Legacy BIOS through `SeaBIOS`, QEMU's default.
    Bios,
}

impl fmt::Display for Firmware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Uefi => "uefi",
            Self::Bios => "bios",
        })
    }
}

/// Network the VM gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// One virtio NIC on QEMU user networking with `restrict=on`: the guest
    /// gets an address by DHCP but cannot reach the host or the Internet, so
    /// tests stay deterministic.
    Isolated,
    /// No network device at all.
    None,
}

/// The `[vm]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmConfig {
    /// Image to boot: a path, or a glob in its last component (`*`, `?`)
    /// that must match exactly one file. Relative to the working directory.
    /// A `.iso` file boots as a CD-ROM, anything else as a virtio disk with
    /// a snapshot overlay.
    pub image: String,
    /// Firmware.
    pub firmware: Firmware,
    /// Guest memory in MiB.
    pub memory_mib: u32,
    /// Virtual CPUs.
    pub cpus: u32,
    /// Factor every timeout is multiplied by when KVM is not usable.
    pub timeout_factor_tcg: u32,
    /// Sizes of extra blank disks in GiB (sparse files, for installer tests).
    pub extra_disks_gib: Vec<u32>,
    /// Network.
    pub network: Network,
    /// Files the guest can fetch over HTTP from [`crate::serve::GUEST_URL`]
    /// (`[[vm.serve]]`), downloaded on the host before boot and checked
    /// against their SHA-256. They need `network = "isolated"`.
    pub serve: Vec<ServedFile>,
}

/// One `[[vm.serve]]` entry: a file the harness downloads on the host, by
/// HTTPS, checks, and serves to the guest at
/// `http://10.0.2.100/<name>`. Large test inputs (a model file, for
/// example) reach the guest this way instead of living in the repository or
/// the image.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedFile {
    /// The name the guest asks for: letters, digits, `.`, `_` and `-`, not
    /// starting with a dot.
    pub name: String,
    /// Where the host downloads it from (`https://` only).
    pub url: String,
    /// Its SHA-256, 64 lower-case hexadecimal digits; a download with
    /// another digest fails the scenario before boot.
    pub sha256: String,
}

/// Most `[[vm.serve]]` entries of one scenario.
pub const MAX_SERVED_FILES: usize = 8;

/// One step of a scenario.
#[derive(Debug, Clone)]
pub struct Step {
    /// Name shown in progress and failure messages.
    pub name: String,
    /// Timeout before the TCG factor.
    pub timeout: Duration,
    /// What the step does.
    pub kind: StepKind,
}

/// What a step does.
#[derive(Debug, Clone)]
pub enum StepKind {
    /// Waits until a regular expression matches console text that arrived
    /// after the previous step (`^` and `$` match at line boundaries).
    WaitFor {
        /// The pattern.
        pattern: Regex,
    },
    /// Runs a shell command as root in the guest and checks its exit status
    /// and output.
    Run {
        /// The command, run by `bash`.
        command: String,
        /// Expected exit status.
        expect_exit: i32,
        /// Pattern the standard output must match (see [`Expectation`]).
        expect_stdout: Option<Expectation>,
        /// Pattern the standard error must match.
        expect_stderr: Option<Expectation>,
    },
    /// Saves a PNG of the screen as `screenshots/<name>.png`.
    Screenshot {
        /// File name without extension.
        name: String,
    },
    /// Copies a guest file into `files/` of the results.
    CopyOut {
        /// Absolute path in the guest.
        path: String,
    },
    /// Presses keys on the guest's keyboard, one chord after the other.
    Keys {
        /// Each chord is the QEMU key codes (`qcode`) pressed together, for
        /// example `["ctrl", "alt", "t"]`.
        chords: Vec<Vec<String>>,
    },
    /// Reboots the guest with `systemctl reboot`.
    Reboot,
    /// Powers the guest off through ACPI and waits until QEMU exits.
    Poweroff,
}

impl StepKind {
    /// Short name of the kind, as written in scenario files.
    #[must_use]
    pub fn keyword(&self) -> &'static str {
        match self {
            Self::WaitFor { .. } => "wait_for",
            Self::Run { .. } => "run",
            Self::Screenshot { .. } => "screenshot",
            Self::CopyOut { .. } => "copy_out",
            Self::Keys { .. } => "keys",
            Self::Reboot => "reboot",
            Self::Poweroff => "poweroff",
        }
    }
}

/// A regular expression an output must match.
///
/// The output is matched as a whole, after removing one trailing newline:
/// `^0$` matches `"0\n"` but not `"10\n"` or `"0\n0\n"`. A pattern that
/// should look at single lines can turn on multi-line mode with `(?m)`.
#[derive(Debug, Clone)]
pub struct Expectation {
    regex: Regex,
}

impl Expectation {
    /// Compiles a pattern.
    ///
    /// # Errors
    ///
    /// The pattern is not a valid regular expression.
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            regex: Regex::new(pattern)?,
        })
    }

    /// The pattern as written.
    #[must_use]
    pub fn pattern(&self) -> &str {
        self.regex.as_str()
    }

    /// Whether `output` matches.
    #[must_use]
    pub fn matches(&self, output: &str) -> bool {
        let trimmed = output.strip_suffix('\n').unwrap_or(output);
        self.regex.is_match(trimmed)
    }
}

/// A loaded, valid scenario.
#[derive(Debug, Clone)]
pub struct Scenario {
    /// File it was loaded from.
    pub path: PathBuf,
    /// Name, equal to the file name without `.toml`; also the name of its
    /// results directory.
    pub name: String,
    /// One line on what it checks.
    pub description: String,
    /// The VM.
    pub vm: VmConfig,
    /// The steps, in order.
    pub steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScenario {
    schema: u32,
    name: String,
    #[serde(default)]
    description: String,
    vm: RawVm,
    #[serde(default)]
    step: Vec<RawStep>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVm {
    image: String,
    firmware: Firmware,
    #[serde(default = "default_memory")]
    memory_mib: u32,
    #[serde(default = "default_cpus")]
    cpus: u32,
    #[serde(default = "default_tcg_factor")]
    timeout_factor_tcg: u32,
    #[serde(default)]
    extra_disks_gib: Vec<u32>,
    #[serde(default = "default_network")]
    network: Network,
    #[serde(default)]
    serve: Vec<ServedFile>,
}

fn default_memory() -> u32 {
    2048
}

fn default_cpus() -> u32 {
    2
}

fn default_tcg_factor() -> u32 {
    5
}

fn default_network() -> Network {
    Network::Isolated
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    name: String,
    timeout_s: Option<u64>,
    wait_for: Option<String>,
    run: Option<String>,
    expect_exit: Option<i32>,
    expect_stdout: Option<String>,
    expect_stderr: Option<String>,
    screenshot: Option<String>,
    compare: Option<String>,
    tolerance: Option<f64>,
    copy_out: Option<String>,
    keys: Option<Vec<String>>,
    reboot: Option<bool>,
    poweroff: Option<bool>,
}

impl Scenario {
    /// Reads and checks a scenario file.
    ///
    /// # Errors
    ///
    /// The file cannot be read, is not valid TOML for the schema, or has a
    /// value that is not acceptable; the message names the step.
    pub fn load(path: &Path) -> Result<Self, ScenarioError> {
        let text = std::fs::read_to_string(path).map_err(|source| ScenarioError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(path, &text)
    }

    /// Parses and checks scenario text; `path` is used for the name check and
    /// in messages.
    ///
    /// # Errors
    ///
    /// As [`Scenario::load`], without the read error.
    pub fn parse(path: &Path, text: &str) -> Result<Self, ScenarioError> {
        let raw: RawScenario = toml::from_str(text).map_err(|error| ScenarioError::Parse {
            path: path.to_owned(),
            message: error.to_string().trim_end().to_owned(),
        })?;
        let invalid = |message: String| ScenarioError::Invalid {
            path: path.to_owned(),
            message,
        };

        if raw.schema != SCHEMA_VERSION {
            return Err(invalid(format!(
                "schema {} is not supported; this harness reads schema {SCHEMA_VERSION}",
                raw.schema
            )));
        }
        check_name(&raw.name).map_err(|m| invalid(format!("name: {m}")))?;
        let file_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if path.extension().and_then(|e| e.to_str()) != Some("toml") || file_stem != raw.name {
            return Err(invalid(format!(
                "name {:?} must equal the file name without .toml (the results go to out/vm/<name>/)",
                raw.name
            )));
        }
        let vm = check_vm(raw.vm).map_err(|m| invalid(format!("[vm] {m}")))?;
        if raw.step.is_empty() {
            return Err(invalid("a scenario needs at least one [[step]]".to_owned()));
        }

        let mut steps = Vec::with_capacity(raw.step.len());
        let mut names = HashSet::new();
        let mut screenshots = HashSet::new();
        let count = raw.step.len();
        for (index, raw_step) in raw.step.into_iter().enumerate() {
            let label = format!("step {} ({:?})", index + 1, raw_step.name);
            let step = check_step(raw_step).map_err(|m| invalid(format!("{label}: {m}")))?;
            if !names.insert(step.name.clone()) {
                return Err(invalid(format!("{label}: another step has the same name")));
            }
            if let StepKind::Screenshot { name } = &step.kind
                && !screenshots.insert(name.clone())
            {
                return Err(invalid(format!(
                    "{label}: another step already saves screenshot {name:?}"
                )));
            }
            if matches!(step.kind, StepKind::Poweroff) && index + 1 != count {
                return Err(invalid(format!(
                    "{label}: poweroff must be the last step (nothing can run after it)"
                )));
            }
            steps.push(step);
        }

        Ok(Self {
            path: path.to_owned(),
            name: raw.name,
            description: raw.description,
            vm,
            steps,
        })
    }
}

/// A scenario or screenshot name: lower-case letters, digits and `-` (and
/// `_` for screenshots), starting with a letter or digit, so it is always a
/// safe file name.
fn check_name(name: &str) -> Result<(), String> {
    check_file_name(name, false)
}

fn check_file_name(name: &str, underscore: bool) -> Result<(), String> {
    let first_ok = name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = name.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || (underscore && b == b'_')
    });
    if first_ok && rest_ok && name.len() <= 64 {
        Ok(())
    } else {
        Err(format!(
            "{name:?} must be 1 to 64 lower-case letters, digits or '-'{}, starting with a letter or digit",
            if underscore { " or '_'" } else { "" }
        ))
    }
}

fn check_vm(raw: RawVm) -> Result<VmConfig, String> {
    if raw.image.trim().is_empty() {
        return Err("image must not be empty".to_owned());
    }
    if !(256..=65536).contains(&raw.memory_mib) {
        return Err(format!(
            "memory_mib must be 256 to 65536, found {}",
            raw.memory_mib
        ));
    }
    if !(1..=64).contains(&raw.cpus) {
        return Err(format!("cpus must be 1 to 64, found {}", raw.cpus));
    }
    if !(1..=100).contains(&raw.timeout_factor_tcg) {
        return Err(format!(
            "timeout_factor_tcg must be 1 to 100, found {}",
            raw.timeout_factor_tcg
        ));
    }
    if raw.extra_disks_gib.len() > MAX_EXTRA_DISKS {
        return Err(format!("at most {MAX_EXTRA_DISKS} extra_disks_gib"));
    }
    if let Some(size) = raw
        .extra_disks_gib
        .iter()
        .find(|s| !(1..=1024).contains(*s))
    {
        return Err(format!(
            "every extra_disks_gib must be 1 to 1024, found {size}"
        ));
    }
    check_serve(&raw.serve, raw.network)?;
    Ok(VmConfig {
        image: raw.image,
        firmware: raw.firmware,
        memory_mib: raw.memory_mib,
        cpus: raw.cpus,
        timeout_factor_tcg: raw.timeout_factor_tcg,
        extra_disks_gib: raw.extra_disks_gib,
        network: raw.network,
        serve: raw.serve,
    })
}

fn check_serve(serve: &[ServedFile], network: Network) -> Result<(), String> {
    if serve.is_empty() {
        return Ok(());
    }
    if network != Network::Isolated {
        return Err(
            "serve needs network = \"isolated\" (the guest fetches the files over it)".to_owned(),
        );
    }
    if serve.len() > MAX_SERVED_FILES {
        return Err(format!("at most {MAX_SERVED_FILES} serve entries"));
    }
    let mut names = HashSet::new();
    for file in serve {
        if !crate::serve::is_served_name(&file.name) {
            return Err(format!(
                "serve name {:?} must be 1 to 128 letters, digits, '.', '_' or '-', not starting with '.'",
                file.name
            ));
        }
        if !names.insert(file.name.as_str()) {
            return Err(format!("serve name {:?} appears twice", file.name));
        }
        if !file.url.starts_with("https://")
            || file
                .url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\'')
        {
            return Err(format!(
                "serve {:?}: url must be an https:// URL without spaces or quotes",
                file.name
            ));
        }
        if file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "serve {:?}: sha256 must be 64 lower-case hexadecimal digits",
                file.name
            ));
        }
    }
    Ok(())
}

fn check_step(mut raw: RawStep) -> Result<Step, String> {
    if raw.name.trim().is_empty() || raw.name.contains(['\n', '\r']) {
        return Err("name must be one non-empty line".to_owned());
    }
    let timeout = match raw.timeout_s {
        None => DEFAULT_TIMEOUT,
        Some(s) if (1..=MAX_TIMEOUT_S).contains(&s) => Duration::from_secs(s),
        Some(s) => return Err(format!("timeout_s must be 1 to {MAX_TIMEOUT_S}, found {s}")),
    };

    let kinds: Vec<&str> = [
        ("wait_for", raw.wait_for.is_some()),
        ("run", raw.run.is_some()),
        ("screenshot", raw.screenshot.is_some()),
        ("copy_out", raw.copy_out.is_some()),
        ("keys", raw.keys.is_some()),
        ("reboot", raw.reboot.is_some()),
        ("poweroff", raw.poweroff.is_some()),
    ]
    .into_iter()
    .filter_map(|(k, set)| set.then_some(k))
    .collect();
    let kind = match kinds.as_slice() {
        [kind] => *kind,
        [] => {
            return Err(
                "no step kind: set one of wait_for, run, screenshot, copy_out, keys, reboot, poweroff"
                    .to_owned(),
            );
        }
        _ => return Err(format!("more than one step kind: {}", kinds.join(", "))),
    };

    // Keys that only belong to one kind.
    let run_only = [
        ("expect_exit", raw.expect_exit.is_some()),
        ("expect_stdout", raw.expect_stdout.is_some()),
        ("expect_stderr", raw.expect_stderr.is_some()),
    ];
    let screenshot_only = [
        ("compare", raw.compare.is_some()),
        ("tolerance", raw.tolerance.is_some()),
    ];
    for (key, set) in run_only {
        if set && kind != "run" {
            return Err(format!("{key} belongs to a run step, not to {kind}"));
        }
    }
    for (key, set) in screenshot_only {
        if set && kind != "screenshot" {
            return Err(format!("{key} belongs to a screenshot step, not to {kind}"));
        }
    }

    let name = std::mem::take(&mut raw.name);
    Ok(Step {
        name,
        timeout,
        kind: build_kind(kind, raw)?,
    })
}

/// Most chords one `keys` step may press.
pub const MAX_CHORDS: usize = 256;
/// Most keys pressed together in one chord.
pub const MAX_CHORD_KEYS: usize = 4;

/// The chords of a `keys` step: each entry is QEMU key codes (`qcode`, as
/// QMP `send-key` takes them: lower-case letters, digits and `_`) joined by
/// `-`, for example `"a"`, `"shift-a"`, `"ret"` or `"ctrl-alt-t"`, the way
/// QEMU's own `sendkey` monitor command writes them. Whether a code exists is
/// QEMU's to say; the step fails when QEMU refuses one.
fn parse_chords(entries: &[String]) -> Result<Vec<Vec<String>>, String> {
    if entries.is_empty() || entries.len() > MAX_CHORDS {
        return Err(format!(
            "keys must list 1 to {MAX_CHORDS} chords, found {}",
            entries.len()
        ));
    }
    entries
        .iter()
        .map(|entry| {
            let keys: Vec<String> = entry.split('-').map(str::to_owned).collect();
            let valid = |k: &String| {
                !k.is_empty()
                    && k
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            };
            if keys.len() > MAX_CHORD_KEYS || !keys.iter().all(valid) {
                return Err(format!(
                    "keys: {entry:?} is not a chord of 1 to {MAX_CHORD_KEYS} QEMU key codes (lower-case letters, digits and _) joined by -"
                ));
            }
            Ok(keys)
        })
        .collect()
}

/// The step kind `kind` (one of the keywords) from the keys of `raw`.
fn build_kind(kind: &str, raw: RawStep) -> Result<StepKind, String> {
    Ok(match kind {
        "wait_for" => {
            let pattern = raw.wait_for.unwrap_or_default();
            if pattern.is_empty() {
                return Err("wait_for must not be empty".to_owned());
            }
            let pattern = RegexBuilder::new(&pattern)
                .multi_line(true)
                .build()
                .map_err(|e| format!("wait_for is not a valid regular expression: {e}"))?;
            StepKind::WaitFor { pattern }
        }
        "run" => build_run(raw)?,
        "screenshot" => {
            if raw.compare.is_some() || raw.tolerance.is_some() {
                return Err(
                    "compare and tolerance are not implemented yet (they come with the desktop tests, T035); a screenshot step can only save the image for now"
                        .to_owned(),
                );
            }
            let name = raw.screenshot.unwrap_or_default();
            check_file_name(&name, true).map_err(|m| format!("screenshot: {m}"))?;
            StepKind::Screenshot { name }
        }
        "copy_out" => {
            let path = raw.copy_out.unwrap_or_default();
            // The file is saved under files/ by the same relative path, so
            // "." and ".." components could point outside the results.
            if !path.starts_with('/')
                || path.contains(['\0', '\n'])
                || path.split('/').any(|c| c == "." || c == "..")
                || path.ends_with('/')
            {
                return Err(format!(
                    "copy_out must be an absolute guest file path on one line, without . or .. components, found {path:?}"
                ));
            }
            StepKind::CopyOut { path }
        }
        "keys" => StepKind::Keys {
            chords: parse_chords(&raw.keys.unwrap_or_default())?,
        },
        "reboot" => {
            if raw.reboot != Some(true) {
                return Err("reboot must be true (leave the step out otherwise)".to_owned());
            }
            StepKind::Reboot
        }
        _ => {
            if raw.poweroff != Some(true) {
                return Err("poweroff must be true (leave the step out otherwise)".to_owned());
            }
            StepKind::Poweroff
        }
    })
}

fn build_run(raw: RawStep) -> Result<StepKind, String> {
    let command = raw.run.unwrap_or_default();
    if command.trim().is_empty() {
        return Err("run must not be empty".to_owned());
    }
    if command.len() > MAX_COMMAND_BYTES {
        return Err(format!(
            "run is {} bytes; at most {MAX_COMMAND_BYTES} fit on one serial console line (put longer logic in a script in the image)",
            command.len()
        ));
    }
    if command.contains('\0') {
        return Err("run must not contain a NUL byte".to_owned());
    }
    let expectation = |key: &str, pattern: Option<String>| {
        pattern
            .map(|p| {
                Expectation::new(&p)
                    .map_err(|e| format!("{key} is not a valid regular expression: {e}"))
            })
            .transpose()
    };
    Ok(StepKind::Run {
        command,
        expect_exit: raw.expect_exit.unwrap_or(0),
        expect_stdout: expectation("expect_stdout", raw.expect_stdout)?,
        expect_stderr: expectation("expect_stderr", raw.expect_stderr)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_TIMEOUT, Expectation, Firmware, Network, Scenario, StepKind};
    use std::path::Path;
    use std::time::Duration;

    const VM: &str = "schema = 1\nname = \"t\"\n[vm]\nimage = \"out/x.iso\"\nfirmware = \"uefi\"\n";

    fn parse(text: &str) -> Result<Scenario, String> {
        Scenario::parse(Path::new("dir/t.toml"), text).map_err(|e| e.to_string())
    }

    fn with_steps(steps: &str) -> Result<Scenario, String> {
        parse(&format!("{VM}{steps}"))
    }

    fn err(steps: &str) -> String {
        with_steps(steps).expect_err("must fail")
    }

    #[test]
    fn the_adr_example_parses_with_defaults() {
        let s = with_steps(
            r#"
[[step]]
name = "reach login"
wait_for = "login:"
timeout_s = 120

[[step]]
name = "os-release"
run = ". /etc/os-release; echo $NAME"
expect_stdout = "^AtenIA OS$"
"#,
        )
        .unwrap();
        assert_eq!(s.name, "t");
        assert_eq!(s.vm.firmware, Firmware::Uefi);
        assert_eq!(s.vm.memory_mib, 2048);
        assert_eq!(s.vm.cpus, 2);
        assert_eq!(s.vm.timeout_factor_tcg, 5);
        assert_eq!(s.vm.network, Network::Isolated);
        assert_eq!(s.vm.extra_disks_gib, [] as [u32; 0]);
        assert_eq!(s.steps.len(), 2);
        assert_eq!(s.steps[0].timeout, Duration::from_secs(120));
        assert_eq!(s.steps[1].timeout, DEFAULT_TIMEOUT);
        match &s.steps[1].kind {
            StepKind::Run {
                expect_exit,
                expect_stdout,
                expect_stderr,
                ..
            } => {
                assert_eq!(*expect_exit, 0);
                assert_eq!(expect_stdout.as_ref().unwrap().pattern(), "^AtenIA OS$");
                assert!(expect_stderr.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unknown_keys_are_errors_everywhere() {
        let top = parse(&format!(
            "{VM}colour = 1\n[[step]]\nname=\"a\"\nreboot=true\n"
        ));
        assert!(top.unwrap_err().contains("colour"));
        let vm = parse(
            "schema = 1\nname = \"t\"\n[vm]\nimage = \"x\"\nfirmware = \"uefi\"\nmemory = 1\n[[step]]\nname=\"a\"\nreboot=true\n",
        );
        assert!(vm.unwrap_err().contains("memory"));
        let step = err("[[step]]\nname = \"a\"\nrun = \"true\"\nexpect_stdou = \"x\"\n");
        assert!(step.contains("expect_stdou"), "{step}");
    }

    #[test]
    fn a_step_needs_exactly_one_kind() {
        assert!(err("[[step]]\nname = \"a\"\n").contains("no step kind"));
        let two = err("[[step]]\nname = \"a\"\nrun = \"true\"\nwait_for = \"x\"\n");
        assert!(
            two.contains("more than one step kind: wait_for, run"),
            "{two}"
        );
    }

    #[test]
    fn keys_of_another_kind_are_errors() {
        let e = err("[[step]]\nname = \"a\"\nwait_for = \"x\"\nexpect_stdout = \"y\"\n");
        assert!(e.contains("expect_stdout belongs to a run step"), "{e}");
        let e = err("[[step]]\nname = \"a\"\nrun = \"x\"\ntolerance = 0.1\n");
        assert!(e.contains("tolerance belongs to a screenshot step"), "{e}");
    }

    #[test]
    fn bad_regular_expressions_name_the_step() {
        let e = err("[[step]]\nname = \"first\"\nwait_for = \"(\"\n");
        assert!(e.contains("step 1 (\"first\")"), "{e}");
        assert!(
            e.contains("wait_for is not a valid regular expression"),
            "{e}"
        );
        let e = err(
            "[[step]]\nname = \"a\"\nreboot = true\n[[step]]\nname = \"b\"\nrun = \"x\"\nexpect_stderr = \"[\"\n",
        );
        assert!(e.contains("step 2 (\"b\"): expect_stderr"), "{e}");
    }

    #[test]
    fn schema_and_name_are_checked() {
        let e = parse("schema = 2\nname = \"t\"\n[vm]\nimage = \"x\"\nfirmware = \"bios\"\n[[step]]\nname=\"a\"\nreboot=true\n")
            .unwrap_err();
        assert!(e.contains("schema 2 is not supported"), "{e}");
        let e = parse("schema = 1\nname = \"other\"\n[vm]\nimage = \"x\"\nfirmware = \"bios\"\n[[step]]\nname=\"a\"\nreboot=true\n")
            .unwrap_err();
        assert!(e.contains("must equal the file name"), "{e}");
        let e = Scenario::parse(
            Path::new("../Bad.toml"),
            "schema = 1\nname = \"../Bad\"\n[vm]\nimage = \"x\"\nfirmware = \"bios\"\n[[step]]\nname=\"a\"\nreboot=true\n",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("lower-case letters"), "{e}");
    }

    #[test]
    fn firmware_is_required_and_must_be_known() {
        let e = parse(
            "schema = 1\nname = \"t\"\n[vm]\nimage = \"x\"\n[[step]]\nname=\"a\"\nreboot=true\n",
        )
        .unwrap_err();
        assert!(e.contains("firmware"), "{e}");
        let e = parse("schema = 1\nname = \"t\"\n[vm]\nimage = \"x\"\nfirmware = \"coreboot\"\n[[step]]\nname=\"a\"\nreboot=true\n")
            .unwrap_err();
        assert!(e.contains("coreboot"), "{e}");
    }

    #[test]
    fn vm_ranges_are_checked() {
        for (key, value, message) in [
            ("memory_mib", "128", "memory_mib must be"),
            ("cpus", "0", "cpus must be"),
            ("timeout_factor_tcg", "0", "timeout_factor_tcg must be"),
            ("extra_disks_gib", "[0]", "extra_disks_gib must be"),
            ("network", "\"bridge\"", "bridge"),
        ] {
            let e = parse(&format!(
                "{VM}{key} = {value}\n[[step]]\nname=\"a\"\nreboot=true\n"
            ))
            .unwrap_err();
            assert!(e.contains(message), "{key}: {e}");
        }
    }

    #[test]
    fn steps_are_checked() {
        assert!(parse(VM).unwrap_err().contains("at least one [[step]]"));
        assert!(
            err("[[step]]\nname = \"a\"\nreboot = true\n[[step]]\nname = \"a\"\nreboot = true\n")
                .contains("same name")
        );
        assert!(
            err("[[step]]\nname = \"a\"\npoweroff = true\n[[step]]\nname = \"b\"\nreboot = true\n")
                .contains("poweroff must be the last step")
        );
        assert!(err("[[step]]\nname = \"a\"\nreboot = false\n").contains("reboot must be true"));
        assert!(err("[[step]]\nname = \"a\"\nrun = \"x\"\ntimeout_s = 0\n").contains("timeout_s"));
        assert!(err("[[step]]\nname = \"a\"\nrun = \"  \"\n").contains("run must not be empty"));
        assert!(err("[[step]]\nname = \"a\"\nwait_for = \"\"\n").contains("must not be empty"));
        assert!(err("[[step]]\nname = \"a\"\ncopy_out = \"etc/x\"\n").contains("absolute"));
        assert!(err("[[step]]\nname = \"a\"\ncopy_out = \"/etc/../x\"\n").contains(".."));
        assert!(err("[[step]]\nname = \"a\"\ncopy_out = \"/etc/\"\n").contains("file path"));
        assert!(err("[[step]]\nname = \"a\"\nscreenshot = \"A b\"\n").contains("screenshot"));
        assert!(err("[[step]]\nname = \"a\"\nscreenshot = \"x\"\n[[step]]\nname = \"b\"\nscreenshot = \"x\"\n")
            .contains("already saves screenshot"));
    }

    #[test]
    fn keys_are_chords_of_qemu_key_codes() {
        let s = with_steps(
            "[[step]]\nname = \"a\"\nkeys = [\"t\", \"shift-a\", \"ctrl-alt-f2\", \"kp_enter\"]\n",
        )
        .unwrap();
        let StepKind::Keys { chords } = &s.steps[0].kind else {
            panic!("not keys");
        };
        assert_eq!(
            chords,
            &[
                vec!["t"],
                vec!["shift", "a"],
                vec!["ctrl", "alt", "f2"],
                vec!["kp_enter"]
            ]
        );
        assert_eq!(s.steps[0].kind.keyword(), "keys");
    }

    #[test]
    fn keys_that_are_not_key_codes_are_refused() {
        for bad in [
            "\"\"",
            "\"A\"",
            "\"ctrl--t\"",
            "\"ctrl-\"",
            "\"a b\"",
            "\"é\"",
        ] {
            let e = err(&format!("[[step]]\nname = \"a\"\nkeys = [{bad}]\n"));
            assert!(e.contains("is not a chord"), "{bad}: {e}");
        }
        let e = err("[[step]]\nname = \"a\"\nkeys = [\"a-b-c-d-e\"]\n");
        assert!(e.contains("is not a chord of 1 to 4"), "{e}");
        assert!(err("[[step]]\nname = \"a\"\nkeys = []\n").contains("1 to 256 chords"));
        let many = vec!["\"a\""; super::MAX_CHORDS + 1].join(", ");
        assert!(
            err(&format!("[[step]]\nname = \"a\"\nkeys = [{many}]\n")).contains("1 to 256 chords")
        );
        assert!(
            err("[[step]]\nname = \"a\"\nkeys = [\"a\"]\nexpect_exit = 0\n")
                .contains("expect_exit belongs to a run step, not to keys")
        );
    }

    #[test]
    fn served_files_are_checked() {
        const SHA: &str = "48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201";
        let entry = |name: &str, url: &str, sha: &str| {
            format!("[[vm.serve]]\nname = \"{name}\"\nurl = \"{url}\"\nsha256 = \"{sha}\"\n")
        };
        let ok = parse(&format!(
            "{VM}{}[[step]]\nname=\"a\"\nreboot=true\n",
            entry("m.gguf", "https://example.org/m.gguf", SHA)
        ))
        .unwrap();
        assert_eq!(ok.vm.serve.len(), 1);
        assert_eq!(ok.vm.serve[0].name, "m.gguf");
        for (serve, message) in [
            (entry(".hidden", "https://e.org/x", SHA), "serve name"),
            (entry("a/b", "https://e.org/x", SHA), "serve name"),
            (entry("m", "http://e.org/x", SHA), "https://"),
            (entry("m", "https://e.org/x'y", SHA), "https://"),
            (entry("m", "https://e.org/x", &SHA.to_uppercase()), "sha256"),
            (entry("m", "https://e.org/x", "00"), "sha256"),
            (
                format!(
                    "{}{}",
                    entry("m", "https://e.org/x", SHA),
                    entry("m", "https://e.org/y", SHA)
                ),
                "twice",
            ),
            (
                format!("network = \"none\"\n{}", entry("m", "https://e.org/x", SHA)),
                "isolated",
            ),
            ("[[vm.serve]]\nname = \"m\"\n".to_owned(), "url"),
        ] {
            let e = parse(&format!("{VM}{serve}[[step]]\nname=\"a\"\nreboot=true\n")).unwrap_err();
            assert!(e.contains(message), "{serve}: {e}");
        }
    }

    #[test]
    fn screenshot_comparison_is_refused_until_it_exists() {
        let e = err("[[step]]\nname = \"a\"\nscreenshot = \"x\"\ncompare = \"ref.png\"\n");
        assert!(e.contains("not implemented yet"), "{e}");
    }

    #[test]
    fn commands_longer_than_a_console_line_are_refused() {
        let long = "x".repeat(super::MAX_COMMAND_BYTES + 1);
        let e = err(&format!("[[step]]\nname = \"a\"\nrun = \"{long}\"\n"));
        assert!(e.contains("fit on one serial console line"), "{e}");
        let fits = "x".repeat(super::MAX_COMMAND_BYTES);
        assert!(with_steps(&format!("[[step]]\nname = \"a\"\nrun = \"{fits}\"\n")).is_ok());
    }

    #[test]
    fn expectations_match_the_whole_output_without_one_trailing_newline() {
        let e = Expectation::new("^0$").unwrap();
        assert!(e.matches("0\n"));
        assert!(e.matches("0"));
        assert!(!e.matches("10\n"));
        assert!(!e.matches("0\n0\n"));
        assert!(!e.matches("0\n\n"));
        let lines = Expectation::new("(?m)^b$").unwrap();
        assert!(lines.matches("a\nb\nc\n"));
    }

    #[test]
    fn wait_for_is_multi_line() {
        let s = with_steps("[[step]]\nname = \"a\"\nwait_for = \"^login:$\"\n").unwrap();
        let StepKind::WaitFor { pattern } = &s.steps[0].kind else {
            panic!("not wait_for");
        };
        assert!(pattern.is_match("boot\nlogin:\nmore"));
    }
}
