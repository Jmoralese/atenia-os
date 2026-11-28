//! The per-uid call rate (ADR-0015 section 7): at most
//! `max_calls_per_second` calls from one uid in any one second. Other uids
//! are unaffected.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(1);

/// A sliding one-second window per uid.
#[derive(Debug)]
pub struct RateLimiter {
    per_second: usize,
    calls: Mutex<HashMap<u32, VecDeque<Instant>>>,
}

impl RateLimiter {
    /// At most `per_second` calls per uid in any one second.
    #[must_use]
    pub fn new(per_second: u32) -> Self {
        Self {
            per_second: usize::try_from(per_second).unwrap_or(usize::MAX),
            calls: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a call from `uid` at `now` is admitted. A refused call is not
    /// counted.
    pub fn admit(&self, uid: u32, now: Instant) -> bool {
        // A poisoned lock only means another call panicked while counting;
        // the counts are still usable.
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        calls.retain(|_, q| q.back().is_some_and(|&t| now.duration_since(t) < WINDOW));
        let q = calls.entry(uid).or_default();
        while q.front().is_some_and(|&t| now.duration_since(t) >= WINDOW) {
            q.pop_front();
        }
        if q.len() >= self.per_second {
            return false;
        }
        q.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::RateLimiter;

    #[test]
    fn the_51st_call_in_a_second_is_refused_and_other_uids_are_unaffected() {
        let l = RateLimiter::new(50);
        let t0 = Instant::now();
        for i in 0..50 {
            assert!(
                l.admit(1000, t0 + Duration::from_millis(i * 10)),
                "call {i}"
            );
        }
        assert!(!l.admit(1000, t0 + Duration::from_millis(600)));
        assert!(
            l.admit(1001, t0 + Duration::from_millis(600)),
            "another uid"
        );
        // A second after the first call, one slot is free again.
        assert!(l.admit(1000, t0 + Duration::from_millis(1000)));
        assert!(!l.admit(1000, t0 + Duration::from_millis(1001)));
        assert!(l.admit(1000, t0 + Duration::from_millis(1010)));
    }
}
