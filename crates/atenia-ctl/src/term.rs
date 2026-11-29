//! Standard input: requests, answers to prompts, and provider keys.
//!
//! A key typed at a terminal is read with echo off, byte by byte, so it
//! never appears on the screen; Ctrl-C while typing it stops reading and
//! restores the terminal. Buffers that hold a key are zeroized when
//! dropped (threat model C48), and are allocated once at their full size
//! so that growing them never leaves a copy behind.

use std::io::{self, IsTerminal as _, Read as _};

use zeroize::Zeroizing;

/// Standard input as atenia-ctl uses it.
pub trait Input: Send {
    /// Whether standard input is a terminal (a person can answer prompts).
    fn is_terminal(&self) -> bool;

    /// One line, without its line end; `None` at end of input.
    ///
    /// # Errors
    ///
    /// When standard input cannot be read.
    fn read_line(&mut self) -> io::Result<Option<String>>;

    /// A secret typed at the terminal, without echo, of at most `max`
    /// bytes (more is refused); `None` if the person pressed Ctrl-C.
    ///
    /// # Errors
    ///
    /// When the terminal cannot be read or set up, or the input is longer
    /// than `max`.
    fn read_secret(&mut self, max: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>>;

    /// Everything on standard input, up to `max + 1` bytes (so the caller
    /// can tell that it was longer than `max`).
    ///
    /// # Errors
    ///
    /// When standard input cannot be read.
    fn read_all(&mut self, max: usize) -> io::Result<Zeroizing<Vec<u8>>>;
}

/// The process's standard input.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stdin;

impl Input for Stdin {
    fn is_terminal(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(trimmed);
        Ok(Some(line))
    }

    fn read_secret(&mut self, max: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let stdin = io::stdin();
        let _mode = NoEcho::set(&stdin)?;
        let mut secret = Zeroizing::new(Vec::with_capacity(max));
        let mut lock = stdin.lock();
        let mut byte = [0_u8; 1];
        loop {
            if lock.read(&mut byte)? == 0 {
                break;
            }
            match byte[0] {
                // Ctrl-C, or Ctrl-D on an empty line: no key.
                0x03 => return Ok(None),
                0x04 if secret.is_empty() => return Ok(None),
                // Enter, or Ctrl-D after some input.
                b'\r' | b'\n' | 0x04 => break,
                // Backspace and DEL.
                0x08 | 0x7f => {
                    secret.pop();
                }
                // Ctrl-U: start again.
                0x15 => secret.clear(),
                b => {
                    if secret.len() == max {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("the input is longer than {max} bytes"),
                        ));
                    }
                    secret.push(b);
                }
            }
        }
        Ok(Some(secret))
    }

    fn read_all(&mut self, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut buffer = Zeroizing::new(vec![0_u8; max + 1]);
        let mut filled = 0;
        let mut stdin = io::stdin().lock();
        while filled < buffer.len() {
            match stdin.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        buffer.truncate(filled);
        Ok(buffer)
    }
}

/// The terminal with echo, line editing and signal keys off, restored when
/// dropped.
struct NoEcho<'a> {
    stdin: &'a io::Stdin,
    saved: rustix::termios::Termios,
}

impl<'a> NoEcho<'a> {
    fn set(stdin: &'a io::Stdin) -> io::Result<Self> {
        use rustix::termios::{
            LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr,
        };
        let saved = tcgetattr(stdin)?;
        let mut raw = saved.clone();
        raw.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(stdin, OptionalActions::Flush, &raw)?;
        Ok(Self { stdin, saved })
    }
}

impl Drop for NoEcho<'_> {
    fn drop(&mut self) {
        // Nothing else can be done if the terminal is gone.
        let _ = rustix::termios::tcsetattr(
            self.stdin,
            rustix::termios::OptionalActions::Now,
            &self.saved,
        );
    }
}
