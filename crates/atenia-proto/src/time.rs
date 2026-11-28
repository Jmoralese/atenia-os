//! Timestamps and durations as the interfaces carry them.
//!
//! On D-Bus a timestamp is a `t`: microseconds since the Unix epoch, UTC, where
//! `0` means "none"; a duration is a `t` in microseconds
//! (`docs/architecture/dbus/README.md`). In JSON documents a timestamp is the
//! same number, and an absent one is left out rather than written as `0`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A point in time: microseconds since the Unix epoch, UTC.
///
/// Zero is not a valid timestamp, because the wire uses it for "none"; see
/// [`Timestamp::from_wire`] and [`Timestamp::to_wire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Timestamp(u64);

/// A timestamp of `0`, which the wire reserves for "none".
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("timestamp 0 means \"none\" and is not a point in time")]
pub struct ZeroTimestamp;

impl Timestamp {
    /// A timestamp from microseconds since the epoch.
    ///
    /// # Errors
    ///
    /// Returns [`ZeroTimestamp`] for `0`.
    pub const fn from_micros(micros: u64) -> Result<Self, ZeroTimestamp> {
        if micros == 0 {
            Err(ZeroTimestamp)
        } else {
            Ok(Self(micros))
        }
    }

    /// Microseconds since the epoch.
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// The current time of the system clock, or `None` if the clock is set
    /// before 1970 or beyond what 64 bits of microseconds hold.
    #[must_use]
    pub fn now() -> Option<Self> {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        u64::try_from(since.as_micros())
            .ok()
            .and_then(|m| Self::from_micros(m).ok())
    }

    /// Reads a D-Bus timestamp, where `0` means "none".
    #[must_use]
    pub const fn from_wire(micros: u64) -> Option<Self> {
        if micros == 0 {
            None
        } else {
            Some(Self(micros))
        }
    }

    /// Writes an optional timestamp for D-Bus, `None` as `0`.
    #[must_use]
    pub const fn to_wire(t: Option<Self>) -> u64 {
        match t {
            Some(t) => t.0,
            None => 0,
        }
    }

    /// This timestamp moved forward by `d`, or `None` on overflow.
    #[must_use]
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        let micros = u64::try_from(d.as_micros()).ok()?;
        self.0.checked_add(micros).map(Self)
    }
}

impl TryFrom<u64> for Timestamp {
    type Error = ZeroTimestamp;

    fn try_from(micros: u64) -> Result<Self, ZeroTimestamp> {
        Self::from_micros(micros)
    }
}

impl From<Timestamp> for u64 {
    fn from(t: Timestamp) -> u64 {
        t.0
    }
}

/// A duration as D-Bus carries it: whole microseconds, saturating at
/// `u64::MAX`.
#[must_use]
pub fn duration_to_wire(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// A D-Bus duration in microseconds.
#[must_use]
pub const fn duration_from_wire(micros: u64) -> Duration {
    Duration::from_micros(micros)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Timestamp, duration_from_wire, duration_to_wire};

    #[test]
    fn zero_is_none_on_the_wire() {
        assert_eq!(Timestamp::from_wire(0), None);
        assert_eq!(Timestamp::to_wire(None), 0);
        let t = Timestamp::from_micros(1_764_000_000_000_000).unwrap();
        assert_eq!(Timestamp::from_wire(t.as_micros()), Some(t));
        assert!(Timestamp::from_micros(0).is_err());
        assert!(serde_json::from_str::<Timestamp>("0").is_err());
    }

    #[test]
    fn durations_are_microseconds() {
        assert_eq!(duration_to_wire(Duration::from_secs(2)), 2_000_000);
        assert_eq!(duration_from_wire(1_500), Duration::from_micros(1_500));
        assert_eq!(duration_to_wire(Duration::MAX), u64::MAX);
    }

    #[test]
    fn checked_add_detects_overflow() {
        let t = Timestamp::from_micros(u64::MAX - 1).unwrap();
        assert_eq!(t.checked_add(Duration::from_micros(2)), None);
        assert!(Timestamp::now().is_some());
    }
}
