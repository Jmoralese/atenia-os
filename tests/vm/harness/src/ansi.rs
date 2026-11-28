//! Removes terminal control sequences from the serial stream before matching.
//!
//! What a guest writes to its serial console is meant for a terminal: colours
//! and cursor movement (CSI, `ESC [ … final`), window titles and, since
//! systemd 257, OSC 3008 context sequences (`ESC ] 3008 ; start=… ESC \`)
//! that systemd wraps around the login, the prompt and every command
//! (issue #19). A pattern such as `^AtenIA` or `login:` must not depend on
//! them, so the harness matches on the text that remains after this filter,
//! while the serial log keeps the raw bytes.
//!
//! The filter follows the structure of ECMA-48 sequences without
//! interpreting them:
//!
//! * `ESC [` starts a control sequence (CSI), which ends at its final byte
//!   (`0x40..=0x7E`);
//! * `ESC ]` (OSC), `ESC P` (DCS), `ESC X` (SOS), `ESC ^` (PM) and `ESC _`
//!   (APC) start a control string, which ends at the string terminator
//!   `ESC \`; an OSC also ends at BEL, as xterm accepts;
//! * any other `ESC` sequence is `ESC`, intermediate bytes (`0x20..=0x2F`),
//!   one final byte;
//! * carriage returns are dropped, so lines end in `\n` only, and so are the
//!   other C0 control characters except tab and newline.
//!
//! It works on a byte stream that arrives in arbitrary pieces: a sequence may
//! be split between two reads. Bytes of multi-byte UTF-8 characters pass
//! through untouched (they are all `0x80` or above).

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;
/// CAN and SUB abort a sequence (ECMA-48 §5.4).
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Plain text.
    Ground,
    /// After `ESC`.
    Escape,
    /// After `ESC` and one or more intermediate bytes.
    EscapeIntermediate,
    /// Inside `ESC [ …`.
    Csi,
    /// Inside a control string (`ESC ]`, `ESC P`, …); `osc` is true for OSC,
    /// which BEL may also end.
    String { osc: bool },
    /// Inside a control string, after an `ESC` that may start `ESC \`.
    StringEscape { osc: bool },
}

/// Streaming filter that removes terminal control sequences.
#[derive(Debug, Clone)]
pub struct ControlFilter {
    state: State,
}

impl Default for ControlFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlFilter {
    /// A filter at the start of a stream.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: State::Ground,
        }
    }

    /// Filters the next piece of the stream, appending the plain text to
    /// `out`. Invalid UTF-8 becomes U+FFFD in the caller's conversion; this
    /// function only removes bytes.
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &byte in input {
            self.state = match self.state {
                State::Ground => match byte {
                    ESC => State::Escape,
                    b'\n' | b'\t' => {
                        out.push(byte);
                        State::Ground
                    }
                    // Other C0 controls (CR, BEL, BS, …) and DEL.
                    0x00..=0x1f | 0x7f => State::Ground,
                    _ => {
                        out.push(byte);
                        State::Ground
                    }
                },
                State::Escape => match byte {
                    b'[' => State::Csi,
                    b']' => State::String { osc: true },
                    b'P' | b'X' | b'^' | b'_' => State::String { osc: false },
                    ESC => State::Escape,
                    CAN | SUB => State::Ground,
                    0x20..=0x2f => State::EscapeIntermediate,
                    // A final byte ends the sequence; a stray control byte
                    // after ESC ends it too.
                    _ => State::Ground,
                },
                State::EscapeIntermediate => match byte {
                    0x20..=0x2f => State::EscapeIntermediate,
                    ESC => State::Escape,
                    _ => State::Ground,
                },
                State::Csi => match byte {
                    // Parameter and intermediate bytes.
                    0x20..=0x3f => State::Csi,
                    ESC => State::Escape,
                    // The final byte, an abort, or a byte that cannot be in
                    // a CSI: the sequence is over either way.
                    _ => State::Ground,
                },
                State::String { osc } => match byte {
                    ESC => State::StringEscape { osc },
                    BEL if osc => State::Ground,
                    CAN | SUB => State::Ground,
                    _ => State::String { osc },
                },
                State::StringEscape { osc } => match byte {
                    b'\\' => State::Ground,
                    ESC => State::StringEscape { osc },
                    // ESC followed by anything else ends the string and
                    // starts a new sequence with that byte.
                    b'[' => State::Csi,
                    b']' => State::String { osc: true },
                    b'P' | b'X' | b'^' | b'_' => State::String { osc: false },
                    _ => State::Ground,
                },
            };
        }
    }
}

/// Filters a complete byte string (a convenience for tests and logs).
#[must_use]
pub fn strip(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len());
    ControlFilter::new().push(input, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{ControlFilter, strip};

    #[test]
    fn plain_text_passes_and_cr_is_dropped() {
        assert_eq!(strip(b"hello\r\nworld\tx\n"), "hello\nworld\tx\n");
    }

    #[test]
    fn csi_sequences_are_removed() {
        assert_eq!(
            strip(b"\x1b[0;1;31mred\x1b[0m \x1b[?25l\x1b[2Jok"),
            "red ok"
        );
    }

    #[test]
    fn osc_3008_ended_by_st_is_removed() {
        let input = b"\x1b]3008;start=2c3c1a4e;user=root;hostname=atenia;machineid=0;bootid=1;pid=1;type=shell;cwd=/root\x1b\\[root@atenia ~]# ";
        assert_eq!(strip(input), "[root@atenia ~]# ");
    }

    #[test]
    fn osc_ended_by_bel_is_removed() {
        assert_eq!(strip(b"a\x1b]0;title\x07b"), "ab");
    }

    #[test]
    fn dcs_and_apc_strings_are_removed() {
        assert_eq!(strip(b"a\x1bPq#0;1\x1b\\b\x1b_x\x1b\\c"), "abc");
    }

    #[test]
    fn bel_does_not_end_a_dcs() {
        assert_eq!(strip(b"a\x1bPx\x07y\x1b\\b"), "ab");
    }

    #[test]
    fn two_byte_and_intermediate_escapes_are_removed() {
        assert_eq!(strip(b"a\x1b7b\x1b(Bc\x1b=d"), "abcd");
    }

    #[test]
    fn utf8_passes_untouched() {
        assert_eq!(strip("Größe ✓\n".as_bytes()), "Größe ✓\n");
    }

    #[test]
    fn can_aborts_a_sequence() {
        assert_eq!(strip(b"a\x1b[12\x18b"), "ab");
        assert_eq!(strip(b"a\x1b]3008;x\x18b"), "ab");
    }

    #[test]
    fn esc_inside_a_string_that_is_not_st_starts_a_new_sequence() {
        assert_eq!(strip(b"a\x1b]0;t\x1b[1mb"), "ab");
    }

    #[test]
    fn sequences_split_across_pieces_are_removed() {
        let input: &[u8] =
            b"x\x1b]3008;start=1;type=command;cwd=/root\x1b\\y\x1b[1;32mz\x1b[0m\r\n";
        // Every split point, so a sequence is cut at every byte.
        for split in 0..=input.len() {
            let mut filter = ControlFilter::new();
            let mut out = Vec::new();
            filter.push(&input[..split], &mut out);
            filter.push(&input[split..], &mut out);
            assert_eq!(out, b"xyz\n", "split at {split}");
        }
        // One byte at a time.
        let mut filter = ControlFilter::new();
        let mut out = Vec::new();
        for byte in input {
            filter.push(std::slice::from_ref(byte), &mut out);
        }
        assert_eq!(out, b"xyz\n");
    }

    #[test]
    fn unterminated_string_swallows_the_rest_until_terminated() {
        let mut filter = ControlFilter::new();
        let mut out = Vec::new();
        filter.push(b"a\x1b]3008;start=1", &mut out);
        filter.push(b";more", &mut out);
        assert_eq!(out, b"a");
        filter.push(b"\x1b\\b", &mut out);
        assert_eq!(out, b"ab");
    }
}
