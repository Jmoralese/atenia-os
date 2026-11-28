//! New call IDs: ULIDs in lower case (`docs/architecture/dbus/README.md`).

use std::time::{SystemTime, UNIX_EPOCH};

use atenia_proto::id::CallId;

/// Crockford's base 32 in lower case, the alphabet of every AtenIA ID.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Errors of [`new_call_id`].
#[derive(Debug, thiserror::Error)]
pub enum IdError {
    /// The kernel's random number generator failed.
    #[error("cannot read random bytes: {0}")]
    Random(#[from] std::io::Error),
}

/// A new call ID: 48 bits of milliseconds since the Unix epoch and 80 random
/// bits from the kernel (`getrandom(2)`).
///
/// # Errors
///
/// [`IdError::Random`] when the kernel gives no random bytes.
pub fn new_call_id() -> Result<CallId, IdError> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let mut random = [0_u8; 10];
    let mut filled = 0;
    while filled < random.len() {
        filled +=
            rustix::rand::getrandom(&mut random[filled..], rustix::rand::GetRandomFlags::empty())
                .map_err(std::io::Error::from)?;
    }
    let mut value = (millis & ((1 << 48) - 1)) << 80;
    for (i, byte) in random.iter().enumerate() {
        value |= u128::from(*byte) << (8 * (9 - i));
    }
    let text = encode(value);
    // A 128-bit value always encodes to a valid ID; a failure would be a bug
    // here, reported rather than panicking.
    CallId::parse(&text).map_err(|e| IdError::Random(std::io::Error::other(e.to_string())))
}

/// 26 characters of base 32, most significant first (130 bits, the top two
/// always zero).
fn encode(mut value: u128) -> String {
    let mut out = [0_u8; 26];
    for slot in out.iter_mut().rev() {
        *slot = ALPHABET[usize::try_from(value & 31).unwrap_or(0)];
        value >>= 5;
    }
    out.iter().map(|&b| char::from(b)).collect()
}

#[cfg(test)]
mod tests {
    use super::{encode, new_call_id};

    #[test]
    fn ids_are_valid_and_distinct() {
        let a = new_call_id().unwrap();
        let b = new_call_id().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.as_str().len(), 26);
    }

    #[test]
    fn encoding_is_crockford_base32() {
        assert_eq!(encode(0), "00000000000000000000000000");
        assert_eq!(encode(u128::MAX), "7zzzzzzzzzzzzzzzzzzzzzzzzz");
        assert_eq!(encode(32), "00000000000000000000000010");
    }
}
