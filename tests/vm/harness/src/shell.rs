//! Running commands in the guest over the serial console.
//!
//! The console gives the harness a root shell (the test image logs root in on
//! `ttyS0`, ADR-0013). Before the first command the harness sends one setup
//! line that turns that interactive shell into a quiet command channel:
//!
//! * `stty -echo` and `set +o emacs +o vi`: no line editing and no echo, so
//!   what the harness types does not come back;
//! * empty `PS0`, `PS1`, `PS2` and no `PROMPT_COMMAND`: no prompt, and none of
//!   the OSC 3008 sequences systemd's shell integration adds around prompts
//!   and commands (the console filter removes them anyway, issue #19);
//! * `dmesg -n 1`: kernel messages stop going to the console, so they cannot
//!   land in the middle of a command's result;
//! * a private directory `/run/atenia-vmtest` for the command and its output.
//!
//! Each command then travels base64-encoded on one line, runs under `bash`
//! with its standard output and error in files, and the shell prints one
//! result frame:
//!
//! ```text
//! ATENIA-VMTEST-BEGIN-<nonce>-<n>:<status>:<base64 stdout>:<base64 stderr>:ATENIA-VMTEST-END-<nonce>-<n>
//! ```
//!
//! Base64 on the way in means no quoting problems and no terminal control
//! characters in the typed line; base64 on the way out keeps the exact bytes
//! of each stream and the exit status apart, whatever the command prints.
//! The markers are never typed literally (the line splits them in two
//! `printf` arguments), so even an echo of the line cannot be mistaken for a
//! result, and the nonce, random for each harness run, keeps a command's
//! output from forging the frame of another run.

use std::hash::{BuildHasher, Hasher};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// First half of every marker, as typed.
const MARK_A: &str = "ATENIA-VM";
/// Second half of the marker prefix.
const MARK_B: &str = "TEST-";
/// Directory in the guest for commands and their output.
pub const GUEST_DIR: &str = "/run/atenia-vmtest";

/// What a command did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit status (128 + signal number when a signal ended it, as `bash`
    /// reports it).
    pub status: i32,
    /// Standard output, exactly.
    pub stdout: Vec<u8>,
    /// Standard error, exactly.
    pub stderr: Vec<u8>,
}

/// A result frame that cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unreadable result frame ({reason}): {excerpt:?}")]
pub struct FrameError {
    /// What is wrong.
    pub reason: &'static str,
    /// The start of the frame, for the failure message.
    pub excerpt: String,
}

/// Builds the lines the harness types and the markers it waits for.
#[derive(Debug, Clone)]
pub struct Protocol {
    nonce: String,
}

impl Protocol {
    /// A protocol with a random nonce.
    #[must_use]
    pub fn random() -> Self {
        // RandomState is seeded from the operating system's random source;
        // the nonce only has to differ between runs, not be secret.
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(u64::from(std::process::id()));
        Self::with_nonce(&format!("{:016x}", hasher.finish()))
    }

    /// A protocol with a given nonce (letters and digits), for tests.
    #[must_use]
    pub fn with_nonce(nonce: &str) -> Self {
        Self {
            nonce: nonce.to_owned(),
        }
    }

    /// The nonce.
    #[must_use]
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// The marker the shell prints when setup attempt `attempt` is done.
    #[must_use]
    pub fn ready_marker(&self, attempt: u64) -> String {
        format!("{MARK_A}{MARK_B}READY-{}-{attempt}", self.nonce)
    }

    /// The marker that starts the result of command `id`.
    #[must_use]
    pub fn begin_marker(&self, id: u64) -> String {
        format!("{MARK_A}{MARK_B}BEGIN-{}-{id}", self.nonce)
    }

    /// The marker that ends the result of command `id`.
    #[must_use]
    pub fn end_marker(&self, id: u64) -> String {
        format!("{MARK_A}{MARK_B}END-{}-{id}", self.nonce)
    }

    /// The setup line for attempt `attempt` (it is safe to send it again).
    #[must_use]
    pub fn setup_line(&self, attempt: u64) -> String {
        format!(
            "stty -echo 2>/dev/null; dmesg -n 1 2>/dev/null; set +o emacs +o vi 2>/dev/null; \
             unset PROMPT_COMMAND; PS0=''; PS1=''; PS2=''; \
             mkdir -p -m 0700 {GUEST_DIR} && printf '\\n%s%s\\n' '{MARK_A}' '{MARK_B}READY-{}-{attempt}'\n",
            self.nonce
        )
    }

    /// The line that runs `command` as command `id`.
    #[must_use]
    pub fn command_line(&self, id: u64, command: &str) -> String {
        let encoded = STANDARD.encode(command.as_bytes());
        let d = GUEST_DIR;
        let n = &self.nonce;
        format!(
            "printf %s '{encoded}' | base64 -d >{d}/cmd; \
             bash {d}/cmd </dev/null >{d}/out 2>{d}/err; __atenia_s=$?; \
             printf '%s%s:%s:' '{MARK_A}' '{MARK_B}BEGIN-{n}-{id}' \"$__atenia_s\"; \
             base64 -w0 <{d}/out; printf ':'; base64 -w0 <{d}/err; \
             printf ':%s%s\\n' '{MARK_A}' '{MARK_B}END-{n}-{id}'\n"
        )
    }

    /// Parses the text between the end of the begin marker and the start of
    /// the end marker: `:<status>:<stdout>:<stderr>:`.
    ///
    /// # Errors
    ///
    /// The frame does not have that shape or its base64 does not decode
    /// (something else wrote to the console in the middle of it).
    pub fn parse_frame(body: &str) -> Result<CommandOutput, FrameError> {
        let fail = |reason| FrameError {
            reason,
            excerpt: body.chars().take(200).collect(),
        };
        let inner = body
            .strip_prefix(':')
            .and_then(|b| b.strip_suffix(':'))
            .ok_or_else(|| fail("missing separators"))?;
        let mut parts = inner.split(':');
        let (Some(status), Some(out), Some(err), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(fail("expected status, stdout and stderr"));
        };
        let status = status
            .trim()
            .parse::<i32>()
            .map_err(|_| fail("status is not a number"))?;
        let decode = |field: &str| {
            let clean: String = field.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            STANDARD
                .decode(clean.as_bytes())
                .map_err(|_| fail("output is not valid base64"))
        };
        Ok(CommandOutput {
            status,
            stdout: decode(out)?,
            stderr: decode(err)?,
        })
    }
}

/// Quotes a string for `sh` with single quotes.
#[must_use]
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::{CommandOutput, Protocol, sh_quote};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn typed_lines_never_contain_a_marker() {
        let p = Protocol::with_nonce("abc");
        let lines = [
            p.setup_line(1),
            p.command_line(7, "echo 'ATENIA' \"x\"\nexit 3"),
        ];
        for line in &lines {
            for marker in [p.ready_marker(1), p.begin_marker(7), p.end_marker(7)] {
                assert!(!line.contains(&marker), "{line} contains {marker}");
            }
            assert!(!line.contains("ATENIA-VMTEST"), "{line}");
            assert_eq!(line.matches('\n').count(), 1, "one line: {line:?}");
            assert!(line.ends_with('\n'));
            assert!(line.len() < 4095);
        }
    }

    #[test]
    fn the_command_travels_base64_encoded() {
        let p = Protocol::with_nonce("n");
        let command = "printf '%s\\n' \"$HOME\" | tr a-z A-Z; echo done\n";
        let line = p.command_line(1, command);
        let encoded = STANDARD.encode(command);
        assert!(line.starts_with(&format!("printf %s '{encoded}' | base64 -d >")));
    }

    #[test]
    fn the_longest_allowed_command_fits_a_console_line() {
        let p = Protocol::with_nonce("0123456789abcdef");
        let command = "x".repeat(crate::scenario::MAX_COMMAND_BYTES);
        assert!(p.command_line(u64::MAX, &command).len() < 4095);
    }

    #[test]
    fn frames_parse_exactly() {
        let out = STANDARD.encode(b"AtenIA OS\n");
        let err = STANDARD.encode(b"warn: \x1b[31mx\n");
        let body = format!(":3:{out}:{err}:");
        assert_eq!(
            Protocol::parse_frame(&body).unwrap(),
            CommandOutput {
                status: 3,
                stdout: b"AtenIA OS\n".to_vec(),
                stderr: b"warn: \x1b[31mx\n".to_vec(),
            }
        );
        assert_eq!(
            Protocol::parse_frame(":0:::").unwrap(),
            CommandOutput {
                status: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
            }
        );
    }

    #[test]
    fn corrupted_frames_are_errors() {
        let parts = "expected status, stdout and stderr";
        for (body, reason) in [
            ("0:::", "missing separators"),
            (":0::", parts),
            (":0:a:b:c:", parts),
            (":x:::", "status is not a number"),
            (":0:[kernel] oops:::", parts),
            (":0:not base64!::", "output is not valid base64"),
        ] {
            let e = Protocol::parse_frame(body).unwrap_err();
            assert_eq!(e.reason, reason, "{body}: {e}");
        }
    }

    #[test]
    fn shell_quoting() {
        assert_eq!(sh_quote("/etc/os-release"), "'/etc/os-release'");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
    }
}
