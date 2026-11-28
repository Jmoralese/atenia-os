//! The guest's serial console: raw log, filtered text and waiting for output.
//!
//! A reader thread copies every byte from the console into the serial log
//! unchanged, and appends the bytes that remain after
//! [`ControlFilter`](crate::ansi::ControlFilter) to an in-memory text. Steps
//! wait on that text. A cursor marks where the next wait starts, so a step
//! only sees output that arrived after the previous step's match.

use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use regex::Regex;

use crate::ansi::ControlFilter;

/// Why a wait ended without a match.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WaitError {
    /// The deadline passed.
    #[error("timed out after {0:.1?}")]
    Timeout(Duration),
    /// The console closed (QEMU exited) or could not be read.
    #[error("the serial console closed: {0}")]
    Closed(String),
}

#[derive(Debug, Default)]
struct Shared {
    text: String,
    closed: Option<String>,
}

#[derive(Debug, Default)]
struct Inner {
    state: Mutex<Shared>,
    more: Condvar,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        // A panic in the reader thread must not hide the text it collected.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The serial console of a running guest.
pub struct Console {
    inner: Arc<Inner>,
    writer: Box<dyn Write + Send>,
    cursor: usize,
    reader: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Console {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Console")
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

impl Console {
    /// Starts reading `reader` in a thread, copying it raw to `log`; `writer`
    /// is where [`Console::send`] writes (the same socket).
    ///
    /// # Errors
    ///
    /// The reader thread cannot be started.
    pub fn start(
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        log: Box<dyn Write + Send>,
    ) -> io::Result<Self> {
        let inner = Arc::new(Inner::default());
        let thread_inner = Arc::clone(&inner);
        let handle = std::thread::Builder::new()
            .name("serial-reader".to_owned())
            .spawn(move || read_loop(reader, log, &thread_inner))?;
        Ok(Self {
            inner,
            writer,
            cursor: 0,
            reader: Some(handle),
        })
    }

    /// Writes bytes to the guest.
    ///
    /// # Errors
    ///
    /// The console cannot be written (QEMU exited).
    pub fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.write_all(bytes)?;
        self.writer.flush()
    }

    /// Waits until `pattern` matches text after the cursor, and moves the
    /// cursor past the match. Returns the matched text.
    ///
    /// # Errors
    ///
    /// The timeout passed or the console closed first.
    pub fn wait_for(&mut self, pattern: &Regex, timeout: Duration) -> Result<String, WaitError> {
        let deadline = Instant::now() + timeout;
        let cursor = self.cursor;
        let found = self.wait_until(deadline, timeout, |text| {
            pattern
                .find(&text[cursor..])
                .map(|m| (cursor + m.end(), m.as_str().to_owned()))
        })?;
        self.cursor = found.0;
        Ok(found.1)
    }

    /// Waits until `needle` appears after the cursor and returns its start
    /// and end offsets in the text, without moving the cursor. Only new text
    /// is searched on each wake-up, so this stays linear in the output size.
    ///
    /// # Errors
    ///
    /// The timeout passed or the console closed first.
    pub fn wait_for_literal(
        &mut self,
        needle: &str,
        timeout: Duration,
    ) -> Result<(usize, usize), WaitError> {
        let deadline = Instant::now() + timeout;
        let mut scan = self.cursor;
        self.wait_until(deadline, timeout, |text| {
            if let Some(at) = text[scan..].find(needle) {
                return Some((scan + at, scan + at + needle.len()));
            }
            // Keep the last needle.len() - 1 bytes, which may be the start
            // of a match that the next read completes.
            let mut next = text.len().saturating_sub(needle.len()).max(scan);
            while !text.is_char_boundary(next) {
                next -= 1;
            }
            scan = next.max(scan);
            None
        })
    }

    fn wait_until<T>(
        &self,
        deadline: Instant,
        timeout: Duration,
        mut check: impl FnMut(&str) -> Option<T>,
    ) -> Result<T, WaitError> {
        let mut state = self.inner.lock();
        loop {
            if let Some(found) = check(&state.text) {
                return Ok(found);
            }
            if let Some(reason) = &state.closed {
                return Err(WaitError::Closed(reason.clone()));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(WaitError::Timeout(timeout));
            }
            state = self
                .inner
                .more
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The filtered text between two offsets.
    #[must_use]
    pub fn slice(&self, start: usize, end: usize) -> String {
        let state = self.inner.lock();
        state.text.get(start..end).unwrap_or_default().to_owned()
    }

    /// Where the next wait starts, as an offset in the text.
    #[must_use]
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Moves the cursor to `offset`.
    pub fn set_cursor(&mut self, offset: usize) {
        self.cursor = offset;
    }

    /// Moves the cursor to the end of the text received so far, so later
    /// waits only see new output.
    pub fn skip_to_end(&mut self) {
        self.cursor = self.inner.lock().text.len();
    }

    /// Whether the console has closed, and why.
    #[must_use]
    pub fn closed(&self) -> Option<String> {
        self.inner.lock().closed.clone()
    }

    /// The last `n` lines of the filtered text.
    #[must_use]
    pub fn tail(&self, n: usize) -> Vec<String> {
        let state = self.inner.lock();
        let text = state.text.strip_suffix('\n').unwrap_or(&state.text);
        let mut lines: Vec<String> = text.rsplit('\n').take(n).map(str::to_owned).collect();
        lines.reverse();
        lines
    }

    /// Everything received so far, filtered.
    #[must_use]
    pub fn text(&self) -> String {
        self.inner.lock().text.clone()
    }

    /// Waits for the reader thread to finish, which happens when the console
    /// closes. Only call this after QEMU has exited.
    pub fn join(&mut self) {
        if let Some(handle) = self.reader.take() {
            // A panic in the reader has already been recorded as closed.
            let _ = handle.join();
        }
    }
}

fn read_loop(mut reader: Box<dyn Read + Send>, mut log: Box<dyn Write + Send>, inner: &Inner) {
    let mut filter = ControlFilter::new();
    let mut buf = vec![0_u8; 16 * 1024];
    let mut filtered = Vec::new();
    let mut pending = Vec::new();
    let reason = loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break "end of stream".to_owned(),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break format!("read error: {e}"),
        };
        // The log is for people; losing it must not stop the test.
        let _ = log.write_all(&buf[..n]).and_then(|()| log.flush());
        filtered.clear();
        filter.push(&buf[..n], &mut filtered);
        pending.extend_from_slice(&filtered);
        let mut state = inner.lock();
        decode_utf8(&mut pending, &mut state.text);
        drop(state);
        inner.more.notify_all();
    };
    let mut state = inner.lock();
    if !pending.is_empty() {
        state.text.push_str(&String::from_utf8_lossy(&pending));
    }
    state.closed = Some(reason);
    drop(state);
    inner.more.notify_all();
}

/// Moves the valid UTF-8 at the start of `pending` into `out`, replacing
/// invalid bytes with U+FFFD, and keeps an incomplete character at the end
/// for the next read.
fn decode_utf8(pending: &mut Vec<u8>, out: &mut String) {
    let mut start = 0;
    loop {
        match std::str::from_utf8(&pending[start..]) {
            Ok(valid) => {
                out.push_str(valid);
                pending.clear();
                return;
            }
            Err(error) => {
                let valid_end = start + error.valid_up_to();
                // The prefix is valid by construction.
                out.push_str(&String::from_utf8_lossy(&pending[start..valid_end]));
                let Some(len) = error.error_len() else {
                    // An incomplete character at the end: wait for the rest.
                    pending.drain(..valid_end);
                    return;
                };
                out.push(char::REPLACEMENT_CHARACTER);
                start = valid_end + len;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Console, WaitError, decode_utf8};
    use regex::Regex;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// A log that tests can read back.
    #[derive(Clone, Default)]
    struct SharedLog(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn console() -> (Console, UnixStream, SharedLog) {
        let (ours, guest) = UnixStream::pair().unwrap();
        let log = SharedLog::default();
        let console = Console::start(
            Box::new(ours.try_clone().unwrap()),
            Box::new(ours),
            Box::new(log.clone()),
        )
        .unwrap();
        (console, guest, log)
    }

    const LONG: Duration = Duration::from_secs(10);

    #[test]
    fn waits_match_new_text_only_and_the_log_is_raw() {
        let (mut console, mut guest, log) = console();
        guest.write_all(b"\x1b[1mlogin:\x1b[0m one\r\n").unwrap();
        let login = Regex::new("login:").unwrap();
        assert_eq!(console.wait_for(&login, LONG).unwrap(), "login:");
        // The same text does not match twice.
        let short = Duration::from_millis(50);
        assert_eq!(
            console.wait_for(&login, short),
            Err(WaitError::Timeout(short))
        );
        guest.write_all(b"login: two\n").unwrap();
        assert_eq!(console.wait_for(&login, LONG).unwrap(), "login:");
        drop(guest);
        assert!(matches!(
            console.wait_for(&login, LONG),
            Err(WaitError::Closed(_))
        ));
        console.join();
        assert_eq!(
            log.0.lock().unwrap().as_slice(),
            b"\x1b[1mlogin:\x1b[0m one\r\nlogin: two\n"
        );
        assert_eq!(console.text(), "login: one\nlogin: two\n");
    }

    #[test]
    fn literal_waits_find_needles_split_across_reads() {
        let (mut console, mut guest, _log) = console();
        let writer = std::thread::spawn(move || {
            for piece in [&b"xxATENIA-"[..], b"VM", b"TEST-END", b"-1\nrest"] {
                guest.write_all(piece).unwrap();
                std::thread::sleep(Duration::from_millis(20));
            }
            guest
        });
        let (start, end) = console
            .wait_for_literal("ATENIA-VMTEST-END-1", LONG)
            .unwrap();
        assert_eq!(console.slice(start, end), "ATENIA-VMTEST-END-1");
        assert_eq!(start, 2);
        drop(writer.join().unwrap());
    }

    #[test]
    fn tail_returns_the_last_lines() {
        let (mut console, mut guest, _log) = console();
        guest.write_all(b"a\nb\nc\nd\n").unwrap();
        console.wait_for(&Regex::new("d\n").unwrap(), LONG).unwrap();
        assert_eq!(console.tail(2), ["c", "d"]);
        assert_eq!(console.tail(10), ["a", "b", "c", "d"]);
    }

    #[test]
    fn send_reaches_the_guest() {
        let (mut console, mut guest, _log) = console();
        console.send(b"hello\n").unwrap();
        let mut buf = [0_u8; 6];
        guest.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello\n");
    }

    #[test]
    fn utf8_split_across_reads_is_kept_whole() {
        let mut pending = Vec::new();
        let mut out = String::new();
        let bytes = "a✓b".as_bytes();
        pending.extend_from_slice(&bytes[..2]);
        decode_utf8(&mut pending, &mut out);
        assert_eq!(out, "a");
        pending.extend_from_slice(&bytes[2..]);
        decode_utf8(&mut pending, &mut out);
        assert_eq!(out, "a✓b");
        assert_eq!(pending, [] as [u8; 0]);
        pending.extend_from_slice(b"x\xffy");
        decode_utf8(&mut pending, &mut out);
        assert_eq!(out, "a✓bx\u{fffd}y");
    }
}
