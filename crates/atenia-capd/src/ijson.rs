//! Strict I-JSON parsing (RFC 7493) and the JSON Canonicalization Scheme
//! (RFC 8785), as ADR-0005 requires for every argument capd checks.
//!
//! [`parse`] refuses, as ADR-0005 lists them:
//!
//! * a document larger than [`MAX_DOCUMENT_BYTES`] (1 MiB);
//! * invalid UTF-8 ([`parse_bytes`]);
//! * anything that is not JSON (RFC 8259): trailing text, a byte-order mark,
//!   unescaped control characters in strings, leading zeros, ...;
//! * a member name that appears twice in one object, compared after
//!   unescaping;
//! * an escaped lone surrogate, and any noncharacter (U+FDD0 to U+FDEF and
//!   the last two code points of every plane), escaped or not;
//! * a number outside the range of an IEEE 754 double: one that overflows to
//!   infinity, or a non-zero number that underflows to zero;
//! * an integer outside ±(2⁵³−1) (see below);
//! * nesting deeper than [`MAX_DEPTH`] (32) arrays and objects.
//!
//! [`Value::canonical`] then writes the RFC 8785 form: no whitespace, object
//! members sorted by the UTF-16 code units of their names, strings with only
//! the escapes RFC 8785 prescribes, and numbers as ECMAScript's
//! `Number.prototype.toString` writes them. That text is what capd digests
//! and returns, and what the tool receives.
//!
//! **Integers.** I-JSON numbers are doubles (RFC 7493 section 2.2), so the
//! integer rule of ADR-0005 reads a number by its value as a double, not by
//! its spelling: `9007199254740992`, `9007199254740993`, `1e16`, `1E30` and
//! `9007199254740991.9` (which is the double 2⁵³) are all integers beyond
//! ±(2⁵³−1) and are refused. Every double of magnitude 2⁵³ or more is an
//! integer, so no accepted number lies outside ±[`MAX_SAFE_INTEGER`]. Two
//! things follow:
//!
//! * Every integer capd accepts is exact, so a tool that reads it as a
//!   64-bit integer and one that reads it as a double agree on its value.
//! * The canonical text is itself accepted, and canonicalizes to itself
//!   (threat model C17): taskd forwards it and may check it again, after an
//!   approval or on a retry, and a preapproved call stores it. ECMA-262
//!   writes a double of magnitude from 2⁵³ to 10²¹ as an integer (`1e16`
//!   becomes `10000000000000000`), but no such double is accepted: the text
//!   RFC 8785 writes for an accepted number reads back as the same double,
//!   which is within the range.
//!
//! Errors never quote the document: it may hold the person's data.

use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The largest document capd parses: 1 MiB.
pub const MAX_DOCUMENT_BYTES: usize = 1 << 20;

/// The deepest nesting of arrays and objects capd parses.
pub const MAX_DEPTH: usize = 32;

/// The largest integer magnitude I-JSON allows, 2⁵³−1, as the double it is
/// exactly (ECMAScript's `Number.MAX_SAFE_INTEGER`). capd accepts no number
/// beyond it (module documentation).
pub const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A finite number.
    Number(f64),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, with its members in the order they were written. Names
    /// are distinct.
    Object(Vec<(String, Value)>),
}

/// Why a document was refused, with the byte offset where it was noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("arguments are not strict I-JSON at byte {offset}: {kind}")]
pub struct JsonError {
    /// What is wrong.
    pub kind: JsonErrorKind,
    /// Byte offset in the document.
    pub offset: usize,
}

/// The rule a document breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JsonErrorKind {
    /// More than [`MAX_DOCUMENT_BYTES`].
    #[error("the document is larger than 1 MiB")]
    TooLarge,
    /// Not UTF-8.
    #[error("invalid UTF-8")]
    InvalidUtf8,
    /// Not JSON.
    #[error("syntax error")]
    Syntax,
    /// More text after the value.
    #[error("text after the value")]
    TrailingText,
    /// A member name repeated in one object.
    #[error("a member name is repeated")]
    DuplicateName,
    /// An escaped surrogate that is not part of a pair.
    #[error("a lone surrogate")]
    LoneSurrogate,
    /// A noncharacter code point.
    #[error("a noncharacter")]
    Noncharacter,
    /// A number beyond the range of an IEEE 754 double.
    #[error("a number outside the range of a double")]
    NumberOutOfRange,
    /// A number whose value, as a double, is an integer beyond ±(2⁵³−1),
    /// whatever its spelling (`1e16` as much as `10000000000000000`).
    #[error("an integer outside ±(2^53-1)")]
    IntegerOutOfRange,
    /// Nesting deeper than [`MAX_DEPTH`].
    #[error("nesting deeper than 32 levels")]
    TooDeep,
}

/// Parses `bytes`, which must be UTF-8, as strict I-JSON.
///
/// # Errors
///
/// [`JsonError`] naming the first rule the document breaks.
pub fn parse_bytes(bytes: &[u8]) -> Result<Value, JsonError> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(JsonError {
            kind: JsonErrorKind::TooLarge,
            offset: MAX_DOCUMENT_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| JsonError {
        kind: JsonErrorKind::InvalidUtf8,
        offset: e.valid_up_to(),
    })?;
    parse(text)
}

/// Parses `text` as strict I-JSON.
///
/// # Errors
///
/// [`JsonError`] naming the first rule the document breaks.
pub fn parse(text: &str) -> Result<Value, JsonError> {
    if text.len() > MAX_DOCUMENT_BYTES {
        return Err(JsonError {
            kind: JsonErrorKind::TooLarge,
            offset: MAX_DOCUMENT_BYTES,
        });
    }
    let mut p = Parser {
        bytes: text.as_bytes(),
        text,
        pos: 0,
    };
    p.skip_ws();
    let value = p.value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(p.err(JsonErrorKind::TrailingText));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    const fn err(&self, kind: JsonErrorKind) -> JsonError {
        JsonError {
            kind,
            offset: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, b: u8) -> Result<(), JsonError> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(JsonErrorKind::Syntax))
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, JsonError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.err(JsonErrorKind::Syntax))
        }
    }

    /// One value; `depth` is the number of containers around it.
    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => self.string().map(Value::String),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.err(JsonErrorKind::Syntax)),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err(JsonErrorKind::TooDeep));
        }
        self.expect(b'{')?;
        let mut members = Vec::new();
        let mut names = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_ws();
            let at = self.pos;
            if self.peek() != Some(b'"') {
                return Err(self.err(JsonErrorKind::Syntax));
            }
            let name = self.string()?;
            if !names.insert(name.clone()) {
                return Err(JsonError {
                    kind: JsonErrorKind::DuplicateName,
                    offset: at,
                });
            }
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            let value = self.value(depth)?;
            members.push((name, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.err(JsonErrorKind::Syntax)),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err(JsonErrorKind::TooDeep));
        }
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err(JsonErrorKind::Syntax)),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err(JsonErrorKind::Syntax))?;
        let mut v = 0;
        for &d in digits {
            let n = char::from(d)
                .to_digit(16)
                .ok_or_else(|| self.err(JsonErrorKind::Syntax))?;
            v = v * 16 + n;
        }
        self.pos += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.pos;
            // Copy the run of plain characters at once.
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            let run = &self.text[start..self.pos];
            if let Some(off) = run.chars().position(is_noncharacter) {
                let offset = start + run.chars().take(off).map(char::len_utf8).sum::<usize>();
                return Err(JsonError {
                    kind: JsonErrorKind::Noncharacter,
                    offset,
                });
            }
            out.push_str(run);
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    let at = self.pos;
                    self.pos += 1;
                    let c = match self.peek() {
                        Some(b'"') => '"',
                        Some(b'\\') => '\\',
                        Some(b'/') => '/',
                        Some(b'b') => '\u{8}',
                        Some(b'f') => '\u{c}',
                        Some(b'n') => '\n',
                        Some(b'r') => '\r',
                        Some(b't') => '\t',
                        Some(b'u') => {
                            self.pos += 1;
                            let c = self.unicode_escape(at)?;
                            out.push(c);
                            continue;
                        }
                        _ => return Err(self.err(JsonErrorKind::Syntax)),
                    };
                    self.pos += 1;
                    out.push(c);
                }
                // An unescaped control character, or the end of the text.
                _ => return Err(self.err(JsonErrorKind::Syntax)),
            }
        }
    }

    /// The code point of `\uXXXX` (and of a following low surrogate), with
    /// `self.pos` after the `u`; `at` is where the backslash was.
    fn unicode_escape(&mut self, at: usize) -> Result<char, JsonError> {
        let lone = JsonError {
            kind: JsonErrorKind::LoneSurrogate,
            offset: at,
        };
        let first = self.hex4()?;
        let code = match first {
            0xD800..=0xDBFF => {
                if !self.bytes[self.pos..].starts_with(b"\\u") {
                    return Err(lone);
                }
                self.pos += 2;
                let second = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(lone);
                }
                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
            }
            0xDC00..=0xDFFF => return Err(lone),
            c => c,
        };
        let c = char::from_u32(code).ok_or(lone)?;
        if is_noncharacter(c) {
            return Err(JsonError {
                kind: JsonErrorKind::Noncharacter,
                offset: at,
            });
        }
        Ok(c)
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err(JsonErrorKind::Syntax));
                }
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.err(JsonErrorKind::Syntax)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(self.err(JsonErrorKind::Syntax));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(self.err(JsonErrorKind::Syntax));
            }
        }
        let token = &self.text[start..self.pos];
        let out_of_range = |kind| JsonError {
            kind,
            offset: start,
        };
        let value: f64 = token
            .parse()
            .map_err(|_| out_of_range(JsonErrorKind::NumberOutOfRange))?;
        if !value.is_finite() {
            return Err(out_of_range(JsonErrorKind::NumberOutOfRange));
        }
        // The integer rule reads the number's value as a double, whatever
        // its spelling (module documentation). Every double of magnitude
        // 2^53 or more is an integer, so this bounds every number.
        // An integer literal beyond ±(2^53-1) needs no check of its own: it
        // rounds to a double of magnitude 2^53 or more, which is exact.
        if value.abs() > MAX_SAFE_INTEGER {
            return Err(out_of_range(JsonErrorKind::IntegerOutOfRange));
        }
        if value == 0.0 && mantissa_is_nonzero(token) {
            return Err(out_of_range(JsonErrorKind::NumberOutOfRange));
        }
        Ok(Value::Number(value))
    }
}

/// Whether a number token has a non-zero digit before its exponent.
fn mantissa_is_nonzero(token: &str) -> bool {
    token
        .bytes()
        .take_while(|&b| b != b'e' && b != b'E')
        .any(|b| (b'1'..=b'9').contains(&b))
}

/// Whether `c` is a noncharacter (Unicode, chapter 23.7): U+FDD0 to U+FDEF,
/// and U+xFFFE and U+xFFFF of every plane.
#[must_use]
pub const fn is_noncharacter(c: char) -> bool {
    let u = c as u32;
    (u >= 0xFDD0 && u <= 0xFDEF) || (u & 0xFFFE) == 0xFFFE
}

impl Value {
    /// The RFC 8785 canonical form.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => out.push_str(&format_number(*n)),
            Self::String(s) => write_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Self::Object(members) => {
                let mut sorted: Vec<&(String, Value)> = members.iter().collect();
                sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                out.push('{');
                for (i, (name, value)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(name, out);
                    out.push(':');
                    value.write_canonical(out);
                }
                out.push('}');
            }
        }
    }

    /// The value an RFC 6901 JSON pointer names, if any.
    #[must_use]
    pub fn pointer(&self, pointer: &JsonPointer) -> Option<&Self> {
        let mut at = self;
        for token in &pointer.0 {
            at = match at {
                Self::Object(members) => {
                    members.iter().find(|(n, _)| n == token).map(|(_, v)| v)?
                }
                Self::Array(items) => items.get(array_index(token)?)?,
                _ => return None,
            };
        }
        Some(at)
    }

    /// Whether the value is an object.
    #[must_use]
    pub const fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }

    /// The member `name` of an object.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// An array index token of RFC 6901: `0`, or digits without a leading zero.
fn array_index(token: &str) -> Option<usize> {
    if token.is_empty()
        || !token.bytes().all(|b| b.is_ascii_digit())
        || (token.len() > 1 && token.starts_with('0'))
    {
        return None;
    }
    token.parse().ok()
}

/// A JSON pointer (RFC 6901), such as `/path` or `/files/0`, held as its
/// unescaped reference tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPointer(Vec<String>);

/// A string that is not an RFC 6901 pointer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid JSON pointer {0:?}: {1}")]
pub struct PointerError(pub String, pub &'static str);

impl JsonPointer {
    /// Parses an RFC 6901 pointer. The empty pointer, which names the whole
    /// document, is refused: arguments are an object, never a path.
    ///
    /// # Errors
    ///
    /// [`PointerError`] for an empty pointer, one that does not start with
    /// `/`, or a `~` not followed by `0` or `1`.
    pub fn parse(s: &str) -> Result<Self, PointerError> {
        let Some(rest) = s.strip_prefix('/') else {
            return Err(PointerError(s.to_owned(), "must start with '/'"));
        };
        let mut tokens = Vec::new();
        for raw in rest.split('/') {
            let mut token = String::new();
            let mut chars = raw.chars();
            while let Some(c) = chars.next() {
                if c == '~' {
                    match chars.next() {
                        Some('0') => token.push('~'),
                        Some('1') => token.push('/'),
                        _ => {
                            return Err(PointerError(
                                s.to_owned(),
                                "'~' must be followed by 0 or 1",
                            ));
                        }
                    }
                } else {
                    token.push(c);
                }
            }
            tokens.push(token);
        }
        Ok(Self(tokens))
    }
}

/// Writes `s` as an RFC 8785 string: `"` and `\` escaped, the control
/// characters U+0000 to U+001F as `\b`, `\t`, `\n`, `\f`, `\r` or `\u00xx`,
/// and everything else as itself.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                // Writing to a String cannot fail.
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The shortest closest decimal digits of a positive finite `x`, without
/// leading or trailing zeros, and `n` such that `x = 0.digits × 10^n`.
fn shortest_digits(x: f64) -> (String, i32) {
    // serde_json writes a finite double as `I[.F][e[+|-]E]`; it fails only
    // for non-finite values, which callers exclude.
    let text = serde_json::to_string(&x).unwrap_or_default();
    let (mantissa, exponent) = text
        .split_once(['e', 'E'])
        .map_or((text.as_str(), 0), |(m, e)| {
            (m, e.trim_start_matches('+').parse::<i32>().unwrap_or(0))
        });
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{int}{frac}");
    let mut n = i32::try_from(int.len())
        .unwrap_or(0)
        .saturating_add(exponent);
    let trimmed = all.trim_start_matches('0');
    n -= i32::try_from(all.len() - trimmed.len()).unwrap_or(0);
    (trimmed.trim_end_matches('0').to_owned(), n)
}

/// Writes a finite double as ECMAScript's `Number.prototype.toString` does
/// (ECMA-262, `Number::toString`), which RFC 8785 section 3.2.2.3 requires.
///
/// ECMA-262 asks for the shortest digits that read back as the same double
/// and, when several are as short, the ones closest to the double's exact
/// value. Rust's `{:e}` does not always make that second choice (RFC 8785
/// appendix B has a case, `0x43143ff3c1cb0959`), so the digits come from
/// `serde_json`, whose float formatter does; this function only places the
/// decimal point and the exponent the way ECMA-262 does. The RFC's vectors
/// are the test.
#[must_use]
pub fn format_number(x: f64) -> String {
    if x == 0.0 || !x.is_finite() {
        return "0".to_owned();
    }
    if x.is_sign_negative() {
        return format!("-{}", format_number(-x));
    }
    let (digits, n) = shortest_digits(x);
    // x = 0.digits × 10^n, with k digits.
    let k = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    let zeros = |count: i32| "0".repeat(usize::try_from(count).unwrap_or(0));
    if k <= n && n <= 21 {
        format!("{digits}{}", zeros(n - k))
    } else if 0 < n && n <= 21 {
        let split = usize::try_from(n).unwrap_or(0);
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", zeros(-n))
    } else {
        let e = n - 1;
        let sign = if e < 0 { '-' } else { '+' };
        if k == 1 {
            format!("{digits}e{sign}{}", e.abs())
        } else {
            format!("{}.{}e{sign}{}", &digits[..1], &digits[1..], e.abs())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        JsonErrorKind, JsonPointer, MAX_DOCUMENT_BYTES, Value, format_number, parse, parse_bytes,
    };

    fn kind(text: &str) -> JsonErrorKind {
        parse(text).unwrap_err().kind
    }

    /// RFC 8785 appendix B: IEEE 754 bit patterns and their serialization.
    #[test]
    fn numbers_are_written_as_ecmascript_writes_them() {
        let vectors: &[(u64, &str)] = &[
            (0x0000_0000_0000_0000, "0"),
            (0x8000_0000_0000_0000, "0"),
            (0x0000_0000_0000_0001, "5e-324"),
            (0x8000_0000_0000_0001, "-5e-324"),
            (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
            (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
            (0x4340_0000_0000_0000, "9007199254740992"),
            (0xc340_0000_0000_0000, "-9007199254740992"),
            (0x4430_0000_0000_0000, "295147905179352830000"),
            (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
            (0x44b5_2d02_c7e1_4af6, "1e+23"),
            (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
            (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
            (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
            (0x444b_1ae4_d6e2_ef50, "1e+21"),
            (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
            (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
            (0x41b3_de43_5555_5553, "333333333.3333332"),
            (0x41b3_de43_5555_5554, "333333333.33333325"),
            (0x41b3_de43_5555_5555, "333333333.3333333"),
            (0x41b3_de43_5555_5556, "333333333.3333334"),
            (0x41b3_de43_5555_5557, "333333333.33333343"),
            (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
            (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
        ];
        for &(bits, want) in vectors {
            assert_eq!(format_number(f64::from_bits(bits)), want, "{bits:#018x}");
        }
        for (x, want) in [
            (1.0, "1"),
            (-1.5, "-1.5"),
            (100.0, "100"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (0.1, "0.1"),
            (1e-7, "1e-7"),
            (123e-9, "1.23e-7"),
        ] {
            assert_eq!(format_number(x), want, "{x}");
        }
    }

    /// RFC 8785 section 3.2.2 (the sample) and 3.2.3 (sorting). The sample's
    /// `1E30` is an integer beyond ±(2^53-1), which I-JSON and capd refuse,
    /// so it is checked apart: refused by the parser, and written `1e+30`
    /// by the number formatter.
    #[test]
    fn canonical_form_matches_the_rfc_examples() {
        let input = r#"{
          "numbers": [333333333.33333329, 4.50, 2e-3, 0.000000000000000000000000001],
          "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
          "literals": [null, true, false]
        }"#;
        let want = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,4.5,0.002,1e-27],\"string\":\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}";
        assert_eq!(parse(input).unwrap().canonical(), want);
        assert_eq!(kind(r#"{"n":1E30}"#), JsonErrorKind::IntegerOutOfRange);
        assert_eq!(format_number(1e30), "1e+30");

        let input = r#"{
          "\u20ac": "Euro Sign",
          "\r": "Carriage Return",
          "\ufb33": "Hebrew Letter Dalet With Dagesh",
          "1": "One",
          "\ud83d\ude00": "Emoji: Grinning Face",
          "\u0080": "Control",
          "\u00f6": "Latin Small Letter O With Diaeresis"
        }"#;
        let canonical = parse(input).unwrap().canonical();
        let order: Vec<&str> = canonical
            .split("\":\"")
            .skip(1)
            .map(|s| s.split('"').next().unwrap())
            .collect();
        assert_eq!(
            order,
            [
                "Carriage Return",
                "One",
                "Control",
                "Latin Small Letter O With Diaeresis",
                "Euro Sign",
                "Emoji: Grinning Face",
                "Hebrew Letter Dalet With Dagesh"
            ]
        );
    }

    #[test]
    fn strings_keep_everything_but_the_escapes_rfc_8785_prescribes() {
        let v = parse(r#"{"a":"\u001f\u007f\u2028\u202e/\b\f\t"}"#).unwrap();
        assert_eq!(
            v.canonical(),
            "{\"a\":\"\\u001f\u{7f}\u{2028}\u{202e}/\\b\\f\\t\"}"
        );
    }

    #[test]
    fn duplicate_names_are_refused_also_when_escaped_differently() {
        assert_eq!(kind(r#"{"a":1,"a":2}"#), JsonErrorKind::DuplicateName);
        assert_eq!(kind(r#"{"a":1,"\u0061":2}"#), JsonErrorKind::DuplicateName);
        assert_eq!(kind(r#"{"x":{"p":1,"p":1}}"#), JsonErrorKind::DuplicateName);
        assert!(
            parse(r#"{"a":{"a":1}}"#).is_ok(),
            "names in different objects"
        );
    }

    #[test]
    fn surrogates_and_noncharacters_are_refused() {
        assert_eq!(kind(r#"{"a":"\ud800"}"#), JsonErrorKind::LoneSurrogate);
        assert_eq!(kind(r#"{"a":"\udc00"}"#), JsonErrorKind::LoneSurrogate);
        assert_eq!(
            kind(r#"{"a":"\ud800\u0041"}"#),
            JsonErrorKind::LoneSurrogate
        );
        assert_eq!(kind(r#"{"a":"\ud800x"}"#), JsonErrorKind::LoneSurrogate);
        assert_eq!(kind(r#"{"a":"\ufdd0"}"#), JsonErrorKind::Noncharacter);
        assert_eq!(kind(r#"{"a":"\uffff"}"#), JsonErrorKind::Noncharacter);
        assert_eq!(kind(r#"{"a":"\ud83f\udffe"}"#), JsonErrorKind::Noncharacter);
        assert_eq!(kind("{\"a\":\"x\u{fffe}\"}"), JsonErrorKind::Noncharacter);
        assert_eq!(kind("{\"\u{10ffff}\":1}"), JsonErrorKind::Noncharacter);
        assert_eq!(
            parse(r#"{"a":"\ud83d\ude00"}"#).unwrap().canonical(),
            "{\"a\":\"\u{1f600}\"}"
        );
    }

    #[test]
    fn invalid_utf8_is_refused() {
        assert_eq!(
            parse_bytes(b"{\"a\":\"\xff\"}").unwrap_err().kind,
            JsonErrorKind::InvalidUtf8
        );
        assert_eq!(
            parse_bytes(b"{\"a\":\"\xed\xa0\x80\"}").unwrap_err().kind,
            JsonErrorKind::InvalidUtf8,
            "a surrogate encoded in UTF-8"
        );
    }

    #[test]
    fn numbers_outside_a_double_or_the_safe_integers_are_refused() {
        for bad in ["1e309", "-1e400", "1e-400", "0.1e-400"] {
            assert_eq!(
                kind(&format!("{{\"n\":{bad}}}")),
                JsonErrorKind::NumberOutOfRange,
                "{bad}"
            );
        }
        // Integers beyond ±(2^53-1), read by their value as a double whatever
        // the spelling, including the RFC 8785 form of such a double
        // (`9007199254740992`, `10000000000000000`, `2090024450918505000`).
        for bad in [
            "9007199254740992",
            "-9007199254740992",
            "9007199254740993",
            "-9007199254740993",
            "9007199254740995",
            "10000000000000000",
            "10000000000000001",
            "2090024450918504960",
            "2090024450918505000",
            "-2090024450918505000",
            "12345678901234567890",
            "123456789012345678901234567890",
            "1000000000000000000000",
            "1e16",
            "1E30",
            "1e300",
            "-2.090024450918505e18",
            "9007199254740992.0",
            "9.007199254740992e15",
            // Rounds to the double 2^53 (ties to even).
            "9007199254740991.5",
            "1.7976931348623157e308",
        ] {
            assert_eq!(
                kind(&format!("{{\"n\":{bad}}}")),
                JsonErrorKind::IntegerOutOfRange,
                "{bad}"
            );
        }
        for ok in [
            "9007199254740991",
            "-9007199254740991",
            "9007199254740991.0",
            "9.007199254740991e15",
            "9007199254740990.5",
            "0",
            "-0",
            "0e0",
            "0.0",
            "1e15",
            "-4503599627370495.5",
            "5e-324",
        ] {
            assert!(parse(&format!("{{\"n\":{ok}}}")).is_ok(), "{ok}");
        }
        // Accepted numbers near the bounds are fixed points of
        // canonicalization (threat model C17).
        for (input, want) in [
            (r#"{"n":9.007199254740991e15}"#, r#"{"n":9007199254740991}"#),
            (r#"{"n":-9007199254740991}"#, r#"{"n":-9007199254740991}"#),
            (r#"{"n":9007199254740990.5}"#, r#"{"n":9007199254740990}"#),
            (r#"{"n":1e15}"#, r#"{"n":1000000000000000}"#),
            (r#"{"n":5e-324}"#, r#"{"n":5e-324}"#),
        ] {
            let canonical = parse(input).unwrap().canonical();
            assert_eq!(canonical, want, "{input}");
            assert_eq!(parse(&canonical).unwrap().canonical(), want, "{input}");
        }
        assert_eq!(parse(r#"{"n":-0}"#).unwrap().canonical(), r#"{"n":0}"#);
    }

    #[test]
    fn nesting_is_limited_to_32_levels() {
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        // The arguments object is the first level.
        assert!(parse(&format!("{{\"a\":{}}}", deep(31))).is_ok());
        assert_eq!(
            kind(&format!("{{\"a\":{}}}", deep(32))),
            JsonErrorKind::TooDeep
        );
        assert_eq!(kind(&deep(33)), JsonErrorKind::TooDeep);
    }

    #[test]
    fn documents_above_1_mib_are_refused() {
        let pad = |n: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(n - 8));
        assert_eq!(pad(MAX_DOCUMENT_BYTES).len(), MAX_DOCUMENT_BYTES);
        assert!(parse(&pad(MAX_DOCUMENT_BYTES)).is_ok());
        assert_eq!(
            parse(&pad(MAX_DOCUMENT_BYTES + 1)).unwrap_err().kind,
            JsonErrorKind::TooLarge
        );
    }

    #[test]
    fn everything_that_is_not_json_is_refused() {
        for bad in [
            "",
            "{",
            "{}x",
            "\u{feff}{}",
            "{\"a\":01}",
            "{\"a\":1.}",
            "{\"a\":.5}",
            "{\"a\":+1}",
            "{\"a\":1e}",
            "{\"a\":NaN}",
            "{\"a\":Infinity}",
            "{\"a\":\"\t\"}",
            "{\"a\":\"\\x\"}",
            "{\"a\":\"\\u12\"}",
            "{'a':1}",
            "{\"a\":1,}",
            "[1,]",
            "{\"a\" 1}",
            "{a:1}",
            "{\"a\":tru}",
            "{\"a\":1}\u{a0}",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn pointers_follow_rfc_6901() {
        let v = parse(r#"{"a/b":{"m~n":["x","y"]},"p":"/home"}"#).unwrap();
        let get = |p: &str| v.pointer(&JsonPointer::parse(p).unwrap()).cloned();
        assert_eq!(get("/p"), Some(Value::String("/home".into())));
        assert_eq!(get("/a~1b/m~0n/1"), Some(Value::String("y".into())));
        assert_eq!(get("/a~1b/m~0n/01"), None);
        assert_eq!(get("/a~1b/m~0n/2"), None);
        assert_eq!(get("/missing"), None);
        assert!(JsonPointer::parse("").is_err());
        assert!(JsonPointer::parse("p").is_err());
        assert!(JsonPointer::parse("/a~2").is_err());
    }
}
