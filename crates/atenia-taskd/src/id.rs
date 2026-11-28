//! New identifiers: lower-case ULIDs (`atenia_proto::id`).
//!
//! A ULID is 48 bits of milliseconds since the Unix epoch followed by 80
//! random bits, written as 26 characters of Crockford's base 32. The
//! generator is **monotonic** within the process: an identifier made in the
//! same millisecond as the previous one, or after the clock went back, takes
//! the previous one's time and its random part plus one. Identifiers made by
//! one taskd therefore sort in the order they were made, which the listings
//! use for "newest first" and for their cursors.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use atenia_proto::id::{DecisionId, IdError, TaskId};

/// Crockford's base 32 in lower case, as `atenia_proto::id` requires.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// The largest time a ULID holds: 48 bits of milliseconds.
const MAX_MILLIS: u64 = (1 << 48) - 1;

/// The largest random part: 80 bits.
const MAX_RANDOM: u128 = (1 << 80) - 1;

/// Why no identifier could be made.
#[derive(Debug, thiserror::Error)]
pub enum IdGenError {
    /// The system's random source failed.
    #[error("the random source failed: {0}")]
    Random(getrandom::Error),
    /// The clock is before 1970 or beyond what 48 bits of milliseconds hold,
    /// or a millisecond's 2^80 identifiers are used up.
    #[error("no identifier can be made at this time")]
    Exhausted,
    /// The text made is not a valid identifier (a bug).
    #[error("made an invalid identifier: {0}")]
    Invalid(#[from] IdError),
}

/// Makes task and decision identifiers.
#[derive(Debug, Default)]
pub struct IdGenerator {
    last: Mutex<Option<(u64, u128)>>,
}

impl IdGenerator {
    /// A generator with no history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A new task identifier.
    ///
    /// # Errors
    ///
    /// Returns [`IdGenError`] if the random source or the clock fails.
    pub fn task_id(&self) -> Result<TaskId, IdGenError> {
        Ok(TaskId::parse(&self.next(now_millis()?)?)?)
    }

    /// A new decision identifier.
    ///
    /// # Errors
    ///
    /// Returns [`IdGenError`] if the random source or the clock fails.
    pub fn decision_id(&self) -> Result<DecisionId, IdGenError> {
        Ok(DecisionId::parse(&self.next(now_millis()?)?)?)
    }

    /// The next identifier at `millis`, as text.
    fn next(&self, millis: u64) -> Result<String, IdGenError> {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (millis, random) = match *last {
            Some((last_millis, last_random)) if millis <= last_millis => {
                if last_random < MAX_RANDOM {
                    (last_millis, last_random + 1)
                } else if last_millis < MAX_MILLIS {
                    (last_millis + 1, random_bits()?)
                } else {
                    return Err(IdGenError::Exhausted);
                }
            }
            _ => (millis, random_bits()?),
        };
        *last = Some((millis, random));
        Ok(encode(millis, random))
    }
}

/// Milliseconds since the epoch, if a ULID can hold them.
fn now_millis() -> Result<u64, IdGenError> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| IdGenError::Exhausted)?;
    u64::try_from(since.as_millis())
        .ok()
        .filter(|m| *m <= MAX_MILLIS)
        .ok_or(IdGenError::Exhausted)
}

/// 80 random bits.
fn random_bits() -> Result<u128, IdGenError> {
    let mut bytes = [0_u8; 10];
    getrandom::fill(&mut bytes).map_err(IdGenError::Random)?;
    Ok(bytes
        .iter()
        .fold(0_u128, |acc, b| (acc << 8) | u128::from(*b)))
}

/// The 26 characters of the ULID with this time and random part.
fn encode(millis: u64, random: u128) -> String {
    let value = (u128::from(millis) << 80) | (random & MAX_RANDOM);
    (0..26)
        .rev()
        .map(|i| {
            // Five bits, so always below 32.
            let digit = usize::try_from((value >> (i * 5)) & 0x1f).unwrap_or_default();
            char::from(ALPHABET[digit])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{IdGenerator, MAX_RANDOM, encode};
    use atenia_proto::id::validate;

    #[test]
    fn encodes_the_ulid_layout() {
        assert_eq!(encode(0, 0), "00000000000000000000000000");
        assert_eq!(encode(0, 1), "00000000000000000000000001");
        // The 48-bit time occupies the first ten characters.
        assert_eq!(&encode(1, 0)[..10], "0000000001");
        let max = encode((1 << 48) - 1, MAX_RANDOM);
        assert_eq!(max, "7zzzzzzzzzzzzzzzzzzzzzzzzz");
        assert_eq!(validate(&max), Ok(()));
    }

    #[test]
    fn identifiers_are_valid_and_strictly_increasing() {
        let ids = IdGenerator::new();
        let mut previous = ids.task_id().unwrap().to_string();
        for _ in 0..1000 {
            let next = ids.task_id().unwrap().to_string();
            assert!(next > previous, "{next} after {previous}");
            previous = next;
        }
    }

    #[test]
    fn a_clock_that_goes_back_keeps_the_order() {
        let ids = IdGenerator::new();
        let a = ids.next(1_000_000).unwrap();
        let b = ids.next(999_000).unwrap();
        let c = ids.next(1_000_000).unwrap();
        assert!(a < b && b < c, "{a} {b} {c}");
        assert_eq!(&a[..10], &b[..10], "the earlier time is not used");
    }
}
