//! New grant and check IDs: lower-case ULIDs (`atenia_proto::id`).
//!
//! A ULID is 48 bits of milliseconds since the Unix epoch followed by 80
//! random bits from the kernel (`getrandom(2)`), written as 26 characters of
//! Crockford's base 32. capd never accepts an ID it did not make, and the
//! random part makes grant IDs impossible to guess.

use std::time::{SystemTime, UNIX_EPOCH};

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// A random source failed.
#[derive(Debug, thiserror::Error)]
#[error("the kernel's random source failed: {0}")]
pub struct RandomError(String);

/// A new ULID in lower case.
///
/// # Errors
///
/// [`RandomError`] if `getrandom(2)` fails.
pub fn new_ulid() -> Result<String, RandomError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut random = [0u8; 10];
    getrandom::fill(&mut random).map_err(|e| RandomError(e.to_string()))?;
    let mut value: u128 = (millis & ((1 << 48) - 1)) << 80;
    for (i, b) in random.iter().enumerate() {
        value |= u128::from(*b) << (8 * (9 - i));
    }
    Ok(encode(value))
}

/// The 26-character Crockford base-32 form of a 128-bit value.
fn encode(mut value: u128) -> String {
    let mut out = [0u8; 26];
    for slot in out.iter_mut().rev() {
        // The mask keeps the index below 32.
        *slot = ALPHABET[usize::try_from(value & 31).unwrap_or(0)];
        value >>= 5;
    }
    out.iter().map(|&b| char::from(b)).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use atenia_proto::id::GrantId;

    use super::{encode, new_ulid};

    #[test]
    fn ulids_are_valid_ids_and_distinct() {
        let mut seen = HashSet::new();
        for _ in 0..1000 {
            let id = new_ulid().unwrap();
            assert!(GrantId::parse(&id).is_ok(), "{id}");
            assert!(seen.insert(id));
        }
        assert_eq!(encode(0), "0".repeat(26));
        assert_eq!(encode(u128::MAX), format!("7{}", "z".repeat(25)));
    }
}
