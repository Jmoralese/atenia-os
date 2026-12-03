//! Showing untrusted text so it cannot deceive (ADR-0015 section 5, threat
//! model C43, issues #34 and #35).
//!
//! Text that may come from a model, a tool, a file or the web is printed
//! with these characters as visible escapes `\u{XXXX}` (at least four
//! upper-case hexadecimal digits):
//!
//! * every `Cc` character (C0 controls, DEL, C1 controls), except tab and
//!   newline in multi-line text;
//! * every `Cf` character, and the bidirectional controls U+061C, U+200E,
//!   U+200F, U+202A to U+202E and U+2066 to U+2069 by code point as well;
//! * every `Zl` (U+2028) and `Zp` (U+2029) character, in every field;
//! * every `Default_Ignorable_Code_Point` ([`DEFAULT_IGNORABLE`]);
//! * every `Co` (private use) and `Cn` (unassigned, including the
//!   noncharacters) code point.
//!
//! In a single-line field ([`Field::Line`], [`Field::Name`]) tab and newline
//! are escaped too, and so is white space at the start or the end, which
//! would otherwise be invisible (`report.pdf` followed by a space). In a
//! path or a host name ([`Field::Name`]) every space separator (`Zs`) other
//! than U+0020, and U+2800 BRAILLE PATTERN BLANK, is escaped wherever it is,
//! because it looks like an ordinary space or like nothing.
//!
//! A backslash is shown as `\\`, so text that spells an escape cannot pass
//! for one. JSON text shown verbatim ([`Field::Json`], a decision's canonical
//! arguments) keeps its backslashes: in JSON a literal backslash is already
//! written `\\`, and `\uXXXX` without braces is JSON's own escape.
//!
//! With `--json` the same escaped text is what each string holds, so the
//! document carries the visible six or more characters (`"\\u{202E}"` in the
//! JSON source), never a JSON escape that decodes back to the real
//! character (issue #34).
//!
//! The character tables are Unicode [`UNICODE_VERSION`]: general categories
//! from the `unicode-properties` crate, `Default_Ignorable_Code_Point` from
//! `DerivedCoreProperties-18.0.0.txt`. `Cn` is judged with these tables, so a
//! character assigned after 18.0 is escaped.
//!
//! Paths of local files that are not valid UTF-8 are shown with each
//! invalid byte as `\xNN` ([`escape_path`]), never as U+FFFD, so two
//! different paths never look the same. Strings that arrive over D-Bus are
//! valid UTF-8 by the protocol's rules.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::Path;

use serde_json::Value;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory as _};

/// The Unicode version of the character tables.
pub const UNICODE_VERSION: (u64, u64, u64) = unicode_properties::UNICODE_VERSION;

/// `Default_Ignorable_Code_Point`, from `DerivedCoreProperties-18.0.0.txt`
/// (the same 27 ranges since Unicode 14.0).
pub const DEFAULT_IGNORABLE: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180D),
    (0x180E, 0x180E),
    (0x180F, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2065, 0x2065),
    (0x2066, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0000),
    (0xE0001, 0xE0001),
    (0xE0002, 0xE001F),
    (0xE0020, 0xE007F),
    (0xE0080, 0xE00FF),
    (0xE0100, 0xE01EF),
    (0xE01F0, 0xE0FFF),
];

/// The bidirectional controls (UAX #9), listed by code point so they are
/// escaped even if a table were older.
const BIDI_CONTROLS: &[(u32, u32)] = &[
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
];

/// U+2800 BRAILLE PATTERN BLANK: a symbol (`So`) that renders as nothing.
const BRAILLE_BLANK: char = '\u{2800}';

/// What kind of field a text is shown in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// A single-line field: a title, an ID, a state, an option label. Tab,
    /// newline and white space at either end are escaped.
    Line,
    /// Multi-line text: a request, an explanation, a note. Tab and newline
    /// are shown as they are.
    Text,
    /// A path or a host name: as [`Field::Line`], and every space
    /// separator other than U+0020, and U+2800, is escaped.
    Name,
    /// JSON text shown verbatim, such as canonical arguments: as
    /// [`Field::Text`], but backslashes are kept as they are.
    Json,
}

impl Field {
    const fn single_line(self) -> bool {
        matches!(self, Self::Line | Self::Name)
    }
}

fn in_ranges(c: char, ranges: &[(u32, u32)]) -> bool {
    let cp = u32::from(c);
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

/// Whether `c` is escaped wherever it appears, in any field: the rule of
/// ADR-0015 section 5.
#[must_use]
pub fn always_escaped(c: char) -> bool {
    use GeneralCategory as G;
    if c == '\t' || c == '\n' {
        return false;
    }
    matches!(
        c.general_category(),
        G::Control
            | G::Format
            | G::LineSeparator
            | G::ParagraphSeparator
            | G::PrivateUse
            | G::Unassigned
            | G::Surrogate
    ) || in_ranges(c, DEFAULT_IGNORABLE)
        || in_ranges(c, BIDI_CONTROLS)
}

fn escaped_in(c: char, field: Field) -> bool {
    if always_escaped(c) {
        return true;
    }
    match field {
        Field::Line => c == '\t' || c == '\n',
        Field::Name => {
            c == '\t'
                || c == '\n'
                || c == BRAILLE_BLANK
                || (c != ' ' && c.general_category() == GeneralCategory::SpaceSeparator)
        }
        Field::Text | Field::Json => false,
    }
}

fn push_escape(out: &mut String, c: char) {
    // Writing to a String cannot fail.
    let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
}

/// `text` as it is shown in a field of kind `field`.
#[must_use]
pub fn escape(text: &str, field: Field) -> Cow<'_, str> {
    let single = field.single_line();
    let first_visible = if single {
        text.find(|c: char| !c.is_whitespace())
            .unwrap_or(text.len())
    } else {
        0
    };
    let after_last_visible = if single {
        text.rfind(|c: char| !c.is_whitespace())
            .map_or(first_visible, |i| {
                i + text[i..].chars().next().map_or(0, char::len_utf8)
            })
    } else {
        text.len()
    };
    let needs = |(i, c): (usize, char)| {
        (c == '\\' && field != Field::Json)
            || i < first_visible
            || i >= after_last_visible
            || escaped_in(c, field)
    };
    if !text.char_indices().any(needs) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for (i, c) in text.char_indices() {
        if c == '\\' && field != Field::Json {
            out.push_str("\\\\");
        } else if i < first_visible || i >= after_last_visible || escaped_in(c, field) {
            push_escape(&mut out, c);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// A single-line field.
#[must_use]
pub fn line(text: &str) -> Cow<'_, str> {
    escape(text, Field::Line)
}

/// Multi-line text.
#[must_use]
pub fn text(text: &str) -> Cow<'_, str> {
    escape(text, Field::Text)
}

/// A local path, as [`Field::Name`], with each byte that is not valid UTF-8
/// shown as `\xNN`.
#[must_use]
pub fn escape_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt as _;
    enum Unit {
        Char(char),
        Byte(u8),
    }
    let bytes = path.as_os_str().as_bytes();
    let units: Vec<Unit> = bytes
        .utf8_chunks()
        .flat_map(|chunk| {
            chunk
                .valid()
                .chars()
                .map(Unit::Char)
                .chain(chunk.invalid().iter().map(|b| Unit::Byte(*b)))
        })
        .collect();
    // An invalid byte is visible: it is shown as an escape.
    let visible = |u: &Unit| !matches!(u, Unit::Char(c) if c.is_whitespace());
    let first = units.iter().position(visible).unwrap_or(units.len());
    let last = units.iter().rposition(visible).map_or(first, |i| i + 1);
    let mut shown = String::with_capacity(bytes.len());
    for (i, unit) in units.iter().enumerate() {
        match *unit {
            Unit::Byte(b) => {
                // Writing to a String cannot fail.
                let _ = write!(shown, "\\x{b:02X}");
            }
            Unit::Char('\\') => shown.push_str("\\\\"),
            Unit::Char(c) if i < first || i >= last || escaped_in(c, Field::Name) => {
                push_escape(&mut shown, c);
            }
            Unit::Char(c) => shown.push(c),
        }
    }
    shown
}

/// A host name: as [`Field::Name`], followed by its A-label form in
/// parentheses when it is not plain ASCII (`bücher.example
/// (xn--bcher-kva.example)`).
#[must_use]
pub fn host(name: &str) -> String {
    let shown = escape(name, Field::Name).into_owned();
    match a_label(name) {
        Some(ascii) => format!("{shown} ({ascii})"),
        None => shown,
    }
}

/// The A-label form of a host name that is not plain ASCII: each label
/// with a character outside ASCII becomes `xn--` and its Punycode (RFC
/// 3492). The labels are encoded as written, without the mapping of UTS 46
/// (case folding, normalization), so the form shows exactly the characters
/// that were sent; the full stops U+3002, U+FF0E and U+FF61 separate labels,
/// as IDNA reads them. `None` for plain ASCII or a label too long to encode.
#[must_use]
pub fn a_label(name: &str) -> Option<String> {
    if name.is_ascii() {
        return None;
    }
    let labels: Vec<&str> = name
        .split(['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'])
        .collect();
    let mut out = Vec::with_capacity(labels.len());
    for label in labels {
        if label.is_ascii() {
            out.push(label.to_owned());
        } else {
            out.push(format!("xn--{}", crate::punycode::encode(label)?));
        }
    }
    Some(out.join("."))
}

/// A JSON value with every string and every object key shown as `field`
/// text, for `--json` output and for JSON printed for people.
#[must_use]
pub fn json_value(value: &Value, field: Field) -> Value {
    match value {
        Value::String(s) => Value::String(escape(s, field).into_owned()),
        Value::Array(items) => Value::Array(items.iter().map(|v| json_value(v, field)).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (escape(k, Field::Line).into_owned(), json_value(v, field)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The host names in a JSON value that are not plain ASCII: every string
/// under a key named `host`, `hostname` or `domain`, and in every other
/// string the hosts that [`hosts_in_text`] finds (URLs and e-mail
/// addresses, also inside a sentence). Each appears once, in the order
/// found.
#[must_use]
pub fn non_ascii_hosts(value: &Value) -> Vec<String> {
    let mut found = Vec::new();
    collect_hosts(value, None, &mut found);
    found
}

/// Adds the hosts that are not plain ASCII and that [`hosts_in_text`] finds
/// in `text` to `found`, each once, in the order found.
pub fn push_non_ascii_hosts(text: &str, found: &mut Vec<String>) {
    for h in hosts_in_text(text) {
        push_host(h, found);
    }
}

fn push_host(h: &str, found: &mut Vec<String>) {
    if !h.is_empty() && !h.is_ascii() && !found.iter().any(|f| f == h) {
        found.push(h.to_owned());
    }
}

fn collect_hosts(value: &Value, key: Option<&str>, found: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if matches!(key, Some("host" | "hostname" | "domain")) {
                push_host(s, found);
            } else {
                push_non_ascii_hosts(s, found);
            }
        }
        Value::Array(items) => {
            for v in items {
                collect_hosts(v, None, found);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                collect_hosts(v, Some(k), found);
            }
        }
        _ => {}
    }
}

/// The hosts named in `text`, in order, ASCII or not: the host of every URL
/// (`scheme://host...`) and the domain of every e-mail address
/// (`name@domain`), whether `text` is only that or a sentence that holds
/// it. Words are separated by white space and by `<`, `>`, `"`, `'` and
/// `` ` ``; punctuation at the end of a word (`.`, `,`, `)`, a closing
/// quote: Unicode categories `Po`, `Pe` and `Pf`) ends a sentence, not the
/// host, so `see https://bücher.example/offer.` names `bücher.example`. A
/// host name written without a scheme or an `@` is not recognised.
#[must_use]
pub fn hosts_in_text(text: &str) -> Vec<&str> {
    let mut hosts = Vec::new();
    let words = text
        .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`'))
        .map(trim_trailing_punctuation)
        .filter(|w| !w.is_empty());
    for word in words {
        if word.contains("://") {
            for (at, _) in word.match_indices("://") {
                if let Some(h) = url_host(&word[scheme_start(&word[..at])..]) {
                    hosts.push(h);
                }
            }
        } else if let Some(d) = mail_domain(word) {
            hosts.push(d);
        }
    }
    hosts
}

fn trim_trailing_punctuation(word: &str) -> &str {
    use GeneralCategory as G;
    word.trim_end_matches(|c: char| {
        matches!(
            c.general_category(),
            G::OtherPunctuation | G::ClosePunctuation | G::FinalPunctuation
        )
    })
}

/// Where the scheme that ends `before` (the text before a `://`) starts:
/// the longest run of scheme characters (RFC 3986: a letter, then letters,
/// digits, `+`, `-` and `.`) at its end. `before.len()` when there is none,
/// which [`url_host`] then rejects.
fn scheme_start(before: &str) -> usize {
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    let run = before.rfind(|c: char| !is_scheme(c)).map_or(0, |i| {
        i + before[i..].chars().next().map_or(0, char::len_utf8)
    });
    before[run..]
        .find(|c: char| c.is_ascii_alphabetic())
        .map_or(before.len(), |i| run + i)
}

/// The domain of an e-mail address: the text after the last `@` of a
/// string without spaces, when it holds a full stop.
fn mail_domain(s: &str) -> Option<&str> {
    if s.chars().any(char::is_whitespace) {
        return None;
    }
    let (local, domain) = s.rsplit_once('@')?;
    let dots = ['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'];
    (!local.is_empty() && domain.contains(dots)).then_some(domain)
}

/// The host of a URL `scheme://[userinfo@]host[:port][/...]`.
#[must_use]
pub fn url_host(s: &str) -> Option<&str> {
    let (scheme, rest) = s.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.starts_with('[') {
        return host_port.split_once(']').map(|(h, _)| &h[1..]);
    }
    let host = match host_port.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host_port,
    };
    (!host.is_empty()).then_some(host)
}
