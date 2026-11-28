//! Server-sent events, as both provider APIs stream them (the WHATWG HTML
//! "Server-sent events" event-stream format: `event:` and `data:` fields,
//! events ended by a blank line, lines ended by LF, CRLF or CR).
//!
//! The decoder is fed raw chunks as they arrive, so a chunk may end anywhere,
//! even inside a UTF-8 character. A line or an event longer than
//! [`MAX_EVENT_BYTES`] is an error, so a server cannot make routerd buffer
//! without bound.

/// Largest event (all its lines) the decoder buffers: 1 MiB.
pub const MAX_EVENT_BYTES: usize = 1024 * 1024;

/// One event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// The `event:` field, if any.
    pub event: Option<String>,
    /// The `data:` lines joined with `\n`.
    pub data: String,
}

/// Why a stream is not a valid event stream.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SseError {
    /// An event is larger than [`MAX_EVENT_BYTES`].
    #[error("event larger than {MAX_EVENT_BYTES} bytes")]
    TooLarge,
    /// A line is not UTF-8.
    #[error("event stream is not UTF-8")]
    NotUtf8,
}

/// An incremental decoder. An event not ended by a blank line when the
/// stream ends is never returned, as the format says.
#[derive(Debug, Default)]
pub struct SseDecoder {
    line: Vec<u8>,
    after_cr: bool,
    event: Option<String>,
    data: Option<String>,
    size: usize,
}

impl SseDecoder {
    /// A new decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds `chunk`; returns the events it completes.
    ///
    /// # Errors
    ///
    /// [`SseError`]; the decoder must not be used after an error.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, SseError> {
        let mut out = Vec::new();
        for &b in chunk {
            if self.after_cr {
                self.after_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            match b {
                b'\n' | b'\r' => {
                    self.after_cr = b == b'\r';
                    let line = std::mem::take(&mut self.line);
                    if let Some(event) = self.line_done(&line)? {
                        out.push(event);
                    }
                }
                _ => {
                    self.line.push(b);
                    self.size += 1;
                    if self.size > MAX_EVENT_BYTES {
                        return Err(SseError::TooLarge);
                    }
                }
            }
        }
        Ok(out)
    }

    fn line_done(&mut self, line: &[u8]) -> Result<Option<SseEvent>, SseError> {
        if line.is_empty() {
            self.size = 0;
            let event = self.event.take();
            return Ok(self.data.take().map(|data| SseEvent { event, data }));
        }
        let line = std::str::from_utf8(line).map_err(|_| SseError::NotUtf8)?;
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event = Some(value.to_owned()),
            "data" => match &mut self.data {
                Some(data) => {
                    data.push('\n');
                    data.push_str(value);
                }
                None => self.data = Some(value.to_owned()),
            },
            // `id`, `retry` and unknown fields mean nothing to routerd.
            _ => {}
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_EVENT_BYTES, SseDecoder, SseError, SseEvent};

    fn all(input: &[u8], chunk: usize) -> Vec<SseEvent> {
        let mut d = SseDecoder::new();
        let mut out = Vec::new();
        for c in input.chunks(chunk) {
            out.extend(d.feed(c).unwrap());
        }
        out
    }

    #[test]
    fn events_survive_any_chunking_and_line_ending() {
        let text = "event: message_start\ndata: {\"a\":1}\n\n: comment\r\ndata: x\r\ndata:y\r\n\r\ndata: ñ\r\rid: 3\nevent: e\n\nevent: only\n\n";
        let expected = vec![
            SseEvent {
                event: Some("message_start".into()),
                data: "{\"a\":1}".into(),
            },
            SseEvent {
                event: None,
                data: "x\ny".into(),
            },
            SseEvent {
                event: None,
                data: "ñ".into(),
            },
        ];
        for size in 1..=text.len() {
            // An event without data (the last two) is not dispatched.
            assert_eq!(all(text.as_bytes(), size), expected, "chunk size {size}");
        }
    }

    #[test]
    fn oversized_and_invalid_events_are_errors() {
        let mut d = SseDecoder::new();
        let big = vec![b'a'; MAX_EVENT_BYTES + 1];
        assert_eq!(d.feed(&big), Err(SseError::TooLarge));
        let mut d = SseDecoder::new();
        assert_eq!(d.feed(b"data: \xff\n"), Err(SseError::NotUtf8));
    }
}
