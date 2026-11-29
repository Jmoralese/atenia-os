//! Punycode encoding (RFC 3492, section 6.3), for showing host names that
//! are not plain ASCII in their A-label form (threat model C43).
//!
//! Only encoding is needed: atenia-ctl shows the form, it never resolves it.

const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 0x80;

/// The Punycode of `input`, without the `xn--` prefix; `None` on overflow,
/// which only an input far longer than any DNS label can cause.
#[must_use]
pub fn encode(input: &str) -> Option<String> {
    let code_points: Vec<u32> = input.chars().map(u32::from).collect();
    let mut output: String = input.chars().filter(char::is_ascii).collect();
    let basic = u32::try_from(output.len()).ok()?;
    let mut handled = basic;
    if basic > 0 {
        output.push('-');
    }
    let total = u32::try_from(code_points.len()).ok()?;
    let mut code = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    while handled < total {
        // The smallest code point not yet handled.
        let smallest = code_points.iter().copied().filter(|&c| c >= code).min()?;
        delta = delta.checked_add((smallest - code).checked_mul(handled + 1)?)?;
        code = smallest;
        for &c in &code_points {
            if c < code {
                delta = delta.checked_add(1)?;
            }
            if c == code {
                let mut rest = delta;
                let mut position = BASE;
                loop {
                    let threshold = if position <= bias {
                        T_MIN
                    } else if position >= bias + T_MAX {
                        T_MAX
                    } else {
                        position - bias
                    };
                    if rest < threshold {
                        break;
                    }
                    output.push(digit(threshold + (rest - threshold) % (BASE - threshold)));
                    rest = (rest - threshold) / (BASE - threshold);
                    position += BASE;
                }
                output.push(digit(rest));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        code = code.checked_add(1)?;
    }
    Some(output)
}

fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + ((BASE - T_MIN + 1) * delta) / (delta + SKEW)
}

/// The basic code point of digit `d` (0 to 35): `a` to `z`, then `0` to `9`.
fn digit(d: u32) -> char {
    let byte = match u8::try_from(d) {
        Ok(d @ 0..=25) => b'a' + d,
        Ok(d @ 26..=35) => b'0' + (d - 26),
        // Every caller passes a value below BASE.
        _ => b'?',
    };
    char::from(byte)
}

#[cfg(test)]
mod tests {
    use super::encode;

    // RFC 3492 section 7.1 and well-known labels.
    #[test]
    fn rfc_3492_samples() {
        assert_eq!(encode("bücher").unwrap(), "bcher-kva");
        assert_eq!(encode("münchen").unwrap(), "mnchen-3ya");
        // (A) Arabic (Egyptian).
        assert_eq!(
            encode("\u{0644}\u{064A}\u{0647}\u{0645}\u{0627}\u{0628}\u{062A}\u{0643}\u{0644}\u{0645}\u{0648}\u{0634}\u{0639}\u{0631}\u{0628}\u{064A}\u{061F}").unwrap(),
            "egbpdaj6bu4bxfgehfvwxn"
        );
        // (B) Chinese (simplified).
        assert_eq!(
            encode("\u{4ED6}\u{4EEC}\u{4E3A}\u{4EC0}\u{4E48}\u{4E0D}\u{8BF4}\u{4E2D}\u{6587}")
                .unwrap(),
            "ihqwcrb4cv8a8dqg056pqjye"
        );
        // (L) 3<nen>B<gumi><kinpachi><sensei>: mixed basic and non-basic.
        assert_eq!(
            encode("3\u{5E74}B\u{7D44}\u{91D1}\u{516B}\u{5148}\u{751F}").unwrap(),
            "3B-ww4c5e180e575a65lsy2b"
        );
        // A Cyrillic look-alike of "apple".
        assert_eq!(
            encode("\u{0430}\u{0440}\u{0440}\u{04CF}\u{0435}").unwrap(),
            "80ak6aa92e"
        );
    }

    #[test]
    fn ascii_only_gets_a_trailing_delimiter() {
        assert_eq!(encode("abc").unwrap(), "abc-");
    }
}
