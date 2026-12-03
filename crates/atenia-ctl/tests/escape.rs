//! Threat model C43: how untrusted text is shown (ADR-0015 section 5).

#![allow(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atenia_ctl::escape::{self, Field};

#[test]
fn terminal_control_sequences_are_shown_not_sent() {
    // ESC [ 2 J would clear the screen; U+009B is the one-byte CSI.
    assert_eq!(escape::line("a\u{1B}[2Jb"), "a\\u{001B}[2Jb");
    assert_eq!(escape::text("x\u{9B}31m"), "x\\u{009B}31m");
    assert_eq!(escape::line("bell\u{7}"), "bell\\u{0007}");
    assert_eq!(escape::text("cr\rover"), "cr\\u{000D}over");
}

#[test]
fn bidi_and_invisible_characters_are_escaped_everywhere() {
    for field in [Field::Line, Field::Text, Field::Name, Field::Json] {
        // RIGHT-TO-LEFT OVERRIDE makes "a<RLO>txt.exe" look like "aexe.txt".
        assert_eq!(
            escape::escape("a\u{202E}txt.exe", field),
            "a\\u{202E}txt.exe"
        );
        assert_eq!(
            escape::escape("zero\u{200B}width", field),
            "zero\\u{200B}width"
        );
        assert_eq!(
            escape::escape("l\u{2028}p\u{2029}", field),
            "l\\u{2028}p\\u{2029}"
        );
        assert_eq!(
            escape::escape("x\u{2066}y\u{2069}", field),
            "x\\u{2066}y\\u{2069}"
        );
        // Variation selectors, including the supplementary ones.
        assert_eq!(escape::escape("file\u{FE00}", field), "file\\u{FE00}");
        assert_eq!(escape::escape("pdf\u{FE0F}", field), "pdf\\u{FE0F}");
        assert_eq!(escape::escape("v\u{E0100}", field), "v\\u{E0100}");
        // COMBINING GRAPHEME JOINER and HANGUL FILLER: default ignorable.
        assert_eq!(escape::escape("c\u{34F}g", field), "c\\u{034F}g");
        assert_eq!(escape::escape("h\u{3164}f", field), "h\\u{3164}f");
        // Private use and unassigned.
        assert_eq!(escape::escape("p\u{E000}", field), "p\\u{E000}");
        assert_eq!(escape::escape("u\u{50000}", field), "u\\u{50000}");
        // Tags (an invisible copy of ASCII).
        assert_eq!(escape::escape("t\u{E0041}", field), "t\\u{E0041}");
    }
}

#[test]
fn default_ignorable_table_is_the_unicode_one() {
    // The table follows DerivedCoreProperties of the same version as the
    // general categories.
    assert_eq!(escape::UNICODE_VERSION, (18, 0, 0));
    for &(start, end) in escape::DEFAULT_IGNORABLE {
        assert!(start <= end);
        for cp in [start, end] {
            if let Some(c) = char::from_u32(cp) {
                assert!(escape::always_escaped(c), "U+{cp:04X}");
            }
        }
    }
    // Plain letters, digits, punctuation and emoji are left alone.
    for c in ['a', 'Z', '9', '.', 'é', 'ж', '中', '😀', ' '] {
        assert!(!escape::always_escaped(c), "{c}");
    }
}

#[test]
fn single_line_fields_show_tabs_newlines_and_edge_spaces() {
    assert_eq!(escape::line("a\tb\nc"), "a\\u{0009}b\\u{000A}c");
    assert_eq!(
        escape::line("  padded "),
        "\\u{0020}\\u{0020}padded\\u{0020}"
    );
    assert_eq!(escape::line("inner space"), "inner space");
    // Multi-line text keeps its layout.
    assert_eq!(escape::text("a\tb\nc "), "a\tb\nc ");
}

#[test]
fn backslashes_are_doubled_so_escapes_cannot_be_forged() {
    assert_eq!(escape::line("C:\\u{202E}"), "C:\\\\u{202E}");
    assert_eq!(escape::text("\\"), "\\\\");
    // JSON text printed verbatim keeps its own escapes.
    assert_eq!(escape::escape("\"a\\nb\"", Field::Json), "\"a\\nb\"");
}

#[test]
fn names_escape_look_alike_spaces() {
    assert_eq!(
        escape::escape("my\u{A0}file", Field::Name),
        "my\\u{00A0}file"
    );
    assert_eq!(escape::escape("a\u{2800}b", Field::Name), "a\\u{2800}b");
    assert_eq!(escape::escape("a\u{3000}b", Field::Name), "a\\u{3000}b");
    // Look-alike spaces after a file name (issue #35).
    for (blank, shown) in [
        ('\u{2000}', "\\u{2000}"),
        ('\u{200A}', "\\u{200A}"),
        ('\u{202F}', "\\u{202F}"),
        ('\u{205F}', "\\u{205F}"),
    ] {
        assert_eq!(
            escape::escape(&format!("report.pdf{blank}"), Field::Name),
            format!("report.pdf{shown}")
        );
    }
    assert_eq!(escape::escape("a b", Field::Name), "a b");
    // Elsewhere a no-break space is ordinary text.
    assert_eq!(escape::text("10\u{A0}km"), "10\u{A0}km");
}

#[test]
fn paths_show_bytes_that_are_not_utf8_and_trailing_spaces() {
    let p = Path::new(OsStr::from_bytes(b"/home/p/r\xE9sum\xE9.txt"));
    assert_eq!(escape::escape_path(p), "/home/p/r\\xE9sum\\xE9.txt");
    assert_eq!(
        escape::escape_path(Path::new("/tmp/notes.txt  ")),
        "/tmp/notes.txt\\u{0020}\\u{0020}"
    );
    assert_eq!(
        escape::escape_path(Path::new("/tmp/report\u{202E}fdp.exe")),
        "/tmp/report\\u{202E}fdp.exe"
    );
    assert_eq!(
        escape::escape_path(Path::new("/tmp/a\u{A0}b")),
        "/tmp/a\\u{00A0}b"
    );
    assert_eq!(escape::escape_path(Path::new("/tmp/ok.txt")), "/tmp/ok.txt");
}

#[test]
fn hosts_outside_ascii_show_their_a_label() {
    assert_eq!(
        escape::host("bücher.example"),
        "bücher.example (xn--bcher-kva.example)"
    );
    // Cyrillic letters that look like "apple".
    assert_eq!(
        escape::host("\u{0430}\u{0440}\u{0440}\u{04CF}\u{0435}.com"),
        "\u{0430}\u{0440}\u{0440}\u{04CF}\u{0435}.com (xn--80ak6aa92e.com)"
    );
    // The ideographic full stop separates labels, as IDNA reads it.
    assert_eq!(
        escape::a_label("münchen\u{3002}de").as_deref(),
        Some("xn--mnchen-3ya.de")
    );
    assert_eq!(escape::host("example.org"), "example.org");
    assert_eq!(
        escape::url_host("https://bücher.example:8443/x"),
        Some("bücher.example")
    );
}

#[test]
fn json_output_carries_the_escaped_form() {
    let value = serde_json::json!({
        "title\u{202E}": "a\u{1B}[31m",
        "list": ["\u{200B}", 1, null],
    });
    let shown = escape::json_value(&value, Field::Line);
    let text = serde_json::to_string(&shown).unwrap();
    let back: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(back["title\\u{202E}"], "a\\u{001B}[31m");
    assert_eq!(back["list"][0], "\\u{200B}");
    assert!(!text.contains('\u{202E}'));
    assert!(!text.contains('\u{1B}'));
}

#[test]
fn hosts_are_found_in_tool_arguments() {
    let args = serde_json::json!({
        "url": "https://bücher.example/a",
        "nested": { "host": "exämple.org" },
        "plain": "https://example.com",
        "to": ["ana@correo.españa.es", "not an address @ x.y"],
    });
    let mut hosts = escape::non_ascii_hosts(&args);
    hosts.sort();
    assert_eq!(hosts, ["bücher.example", "correo.españa.es", "exämple.org"]);
}

/// ADR-0015 section 5: origins named in a note or an explanation are
/// untrusted text too, and a URL is usually inside a sentence there.
#[test]
fn hosts_are_found_inside_sentences() {
    assert_eq!(
        escape::hosts_in_text(
            "Read 1 file from a\u{202E}txt.exe link at https://bücher.example/notes"
        ),
        ["bücher.example"]
    );
    // Sentence punctuation and brackets end the word, not the host; a port
    // stays out of it.
    assert_eq!(
        escape::hosts_in_text(
            "Found on https://bücher.example. (see http://münchen.example:8080), \
             \u{201C}https://exämple.org\u{201D} and <ftp://ä.example>."
        ),
        [
            "bücher.example",
            "münchen.example",
            "exämple.org",
            "ä.example"
        ]
    );
    // E-mail addresses in a sentence, and a URL inside a query string.
    assert_eq!(
        escape::hosts_in_text(
            "Write to ana@correo.españa.es; next=https://a.example/?u=https://bücher.example"
        ),
        ["correo.españa.es", "a.example", "bücher.example"]
    );
    // No scheme, no host; a bare "://" or an "@" alone are not addresses.
    assert_eq!(
        escape::hosts_in_text("bücher.example is a shop :// @ x@y"),
        Vec::<&str>::new()
    );
    let note = serde_json::json!({ "text": "Offer at https://bücher.example/offer." });
    assert_eq!(escape::non_ascii_hosts(&note), ["bücher.example"]);
}
