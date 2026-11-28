//! Issue #19: on the serial console, systemd 262 wraps the login, the prompt
//! and commands in OSC 3008 context sequences, on the same line as the text
//! a test wants to match. `fixtures/serial-osc3008.log` is a cut of a real
//! serial log of the T006 ISO booted by this harness (login, the harness's
//! setup line typed twice because login flushed the first, and the result
//! of the first command), byte for byte. The console must match on it as if
//! the sequences were not there.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atenia_vmtest::console::Console;
use atenia_vmtest::shell::Protocol;
use regex::{Regex, RegexBuilder};

const FIXTURE: &[u8] = include_bytes!("fixtures/serial-osc3008.log");
const NONCE: &str = "be6ec944561aced6";
const LONG: Duration = Duration::from_secs(10);

fn lines(pattern: &str) -> Regex {
    RegexBuilder::new(pattern).multi_line(true).build().unwrap()
}

/// Feeds the fixture to a console in small pieces, so sequences are split
/// between reads as they are on a real socket.
fn console_with_fixture() -> Console {
    let (ours, mut guest) = UnixStream::pair().unwrap();
    let console = Console::start(
        Box::new(ours.try_clone().unwrap()),
        Box::new(ours),
        Box::new(std::io::sink()),
    )
    .unwrap();
    std::thread::spawn(move || {
        for chunk in FIXTURE.chunks(7) {
            guest.write_all(chunk).unwrap();
        }
        // Keep the socket open until the test is done with it.
        std::thread::sleep(Duration::from_secs(30));
    });
    console
}

#[test]
fn the_fixture_has_the_sequences_that_broke_naive_matching() {
    let raw = String::from_utf8_lossy(FIXTURE);
    assert!(
        raw.contains("\x1b]3008;start="),
        "no OSC 3008 in the fixture"
    );
    assert!(raw.contains("type=shell"));
    assert!(raw.contains("type=command"));
    // Matched on the raw text, the prompt is not at the start of a line:
    // an OSC 3008 sequence and a CSI sit in front of it.
    assert!(!lines(r"^\[root@atenia ~\]# ").is_match(&raw));
    assert!(!lines(r"^\[root@atenia ~\]# ").is_match(&raw.replace('\r', "")));
}

#[test]
fn the_console_matches_the_fixture_as_plain_text() {
    let mut console = console_with_fixture();
    console
        .wait_for(&lines(r"^atenia login: root \(automatic login\)$"), LONG)
        .unwrap();
    console
        .wait_for(&lines(r"^AtenIA OS live medium \(pre-alpha\)\.$"), LONG)
        .unwrap();
    // The prompt is at the start of its line once the sequences are gone.
    console
        .wait_for(&lines(r"^\[root@atenia ~\]# stty -echo"), LONG)
        .unwrap();
    let protocol = Protocol::with_nonce(NONCE);
    let (_, ready_end) = console
        .wait_for_literal(&protocol.ready_marker(2), LONG)
        .unwrap();
    console.set_cursor(ready_end);
    let (end_start, _) = console
        .wait_for_literal(&protocol.end_marker(1), LONG)
        .unwrap();
    let before = console.slice(console.cursor(), end_start);
    let begin = protocol.begin_marker(1);
    let at = before.rfind(&begin).expect("begin marker");
    let output = Protocol::parse_frame(&before[at + begin.len()..]).unwrap();
    assert_eq!(output.status, 0);
    assert_eq!(output.stdout, b"running\n");
    assert_eq!(output.stderr, [] as [u8; 0]);

    let text = console.text();
    assert!(!text.contains('\x1b'), "escape left in {text:?}");
    assert!(!text.contains('\r'));
    // The DCS query agetty sends (XTGETTCAP) is gone too.
    assert!(!text.contains("+q6E616D65"));
}
