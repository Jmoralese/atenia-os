//! Formatting shared by the commands: times, sizes, money and tables.

use std::fmt::Write as _;

/// A wire timestamp (microseconds since the Unix epoch, UTC) as
/// `2026-11-29 12:00:00 UTC`; `0` (no time) as `-`.
#[must_use]
pub fn utc(micros: u64) -> String {
    if micros == 0 {
        return "-".to_owned();
    }
    let (date, secs_of_day) = date_and_seconds(micros);
    format!(
        "{date} {:02}:{:02}:{:02} UTC",
        secs_of_day / 3600,
        secs_of_day / 60 % 60,
        secs_of_day % 60
    )
}

/// A wire timestamp with milliseconds and without the zone, for traces:
/// `2026-11-29 12:00:00.123`.
#[must_use]
pub fn utc_millis(micros: u64) -> String {
    if micros == 0 {
        return "-".to_owned();
    }
    let (date, secs_of_day) = date_and_seconds(micros);
    format!(
        "{date} {:02}:{:02}:{:02}.{:03}",
        secs_of_day / 3600,
        secs_of_day / 60 % 60,
        secs_of_day % 60,
        micros / 1000 % 1000
    )
}

fn date_and_seconds(micros: u64) -> (String, u64) {
    let secs = micros / 1_000_000;
    let days = secs / 86_400;
    let (y, m, d) = civil_from_days(days);
    (format!("{y:04}-{m:02}-{d:02}"), secs % 86_400)
}

/// The proleptic Gregorian date `days` after 1970-01-01 (Howard Hinnant's
/// `civil_from_days`, for non-negative days).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

/// A size in bytes as MiB or GiB with one decimal (`1.7 GiB`).
#[must_use]
pub fn size(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        tenths(bytes, GIB, "GiB")
    } else {
        tenths(bytes, MIB, "MiB")
    }
}

fn tenths(bytes: u64, unit: u64, name: &str) -> String {
    let t = (u128::from(bytes) * 10 + u128::from(unit) / 2) / u128::from(unit);
    format!("{}.{} {name}", t / 10, t % 10)
}

/// An amount in millionths of a currency unit, as `0.012345 USD`.
#[must_use]
pub fn money(micros: u64, currency: &str) -> String {
    let mut s = format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000);
    if !currency.is_empty() {
        s.push(' ');
        s.push_str(currency);
    }
    s
}

/// A table: columns padded to their widest cell, two spaces apart; the last
/// column is not padded. Cells must already be escaped single-line text.
#[must_use]
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let columns = header.len();
    let mut widths: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(columns) {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let mut line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut l = String::new();
        for (i, cell) in cells.enumerate() {
            if i + 1 == columns {
                l.push_str(cell);
            } else {
                let _ = write!(l, "{cell:<w$}  ", w = widths[i]);
            }
        }
        out.push_str(l.trim_end());
        out.push('\n');
    };
    line(&mut header.iter().copied());
    for row in rows {
        line(&mut row.iter().map(String::as_str));
    }
    out
}

/// `text` with every line indented by `prefix`.
#[must_use]
pub fn indent(text: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for l in text.lines() {
        out.push_str(prefix);
        out.push_str(l);
        out.push('\n');
    }
    if text.is_empty() {
        out.push_str(prefix.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{money, size, utc, utc_millis};

    #[test]
    fn times_are_utc() {
        assert_eq!(utc(0), "-");
        assert_eq!(utc(1_000_000), "1970-01-01 00:00:01 UTC");
        // 2026-11-29 12:34:56 UTC.
        assert_eq!(utc(1_795_955_696_000_000), "2026-11-29 12:34:56 UTC");
        assert_eq!(utc(951_782_400_000_000), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc_millis(1_795_955_696_123_456), "2026-11-29 12:34:56.123");
    }

    #[test]
    fn sizes_and_money() {
        assert_eq!(size(386_404_992), "368.5 MiB");
        assert_eq!(size(1_834_426_016), "1.7 GiB");
        assert_eq!(money(1_500_000, "USD"), "1.500000 USD");
        assert_eq!(money(42, ""), "0.000042");
    }
}
