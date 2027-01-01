//! Time for reports and waiting. A trait so the VirusTotal queue (one minute
//! between retries, 4 requests per minute) can be tested without waiting.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::Interrupt;

pub trait Clock {
    fn now(&self) -> Instant;
    /// Seconds since the Unix epoch, for report timestamps.
    fn unix_now(&self) -> i64;
    /// Waits, returning early with [`Interrupt::Cancelled`] if `cancel` is set.
    fn sleep(&self, d: Duration, cancel: &AtomicBool) -> Result<(), Interrupt>;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn unix_now(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    fn sleep(&self, d: Duration, cancel: &AtomicBool) -> Result<(), Interrupt> {
        let end = Instant::now() + d;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Interrupt::Cancelled);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            std::thread::sleep(left.min(Duration::from_millis(100)));
        }
    }
}

/// `2026-12-21T00:16:55Z` from Unix seconds (proleptic Gregorian, UTC).
pub fn rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// Virtual time: `sleep` advances it instantly and is recorded.
    pub struct FakeClock {
        start: Instant,
        elapsed: Cell<Duration>,
        pub sleeps: RefCell<Vec<Duration>>,
        pub unix_start: i64,
    }

    impl FakeClock {
        pub fn new() -> Self {
            Self {
                start: Instant::now(),
                elapsed: Cell::new(Duration::ZERO),
                sleeps: RefCell::new(Vec::new()),
                unix_start: 1_797_811_200,
            }
        }

        pub fn total_slept(&self) -> Duration {
            self.sleeps.borrow().iter().sum()
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.start + self.elapsed.get()
        }

        fn unix_now(&self) -> i64 {
            self.unix_start + i64::try_from(self.elapsed.get().as_secs()).unwrap_or(0)
        }

        fn sleep(&self, d: Duration, cancel: &AtomicBool) -> Result<(), Interrupt> {
            if cancel.load(Ordering::Relaxed) {
                return Err(Interrupt::Cancelled);
            }
            self.sleeps.borrow_mut().push(d);
            self.elapsed.set(self.elapsed.get() + d);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_797_812_215), "2026-12-21T00:16:55Z");
        assert_eq!(rfc3339(4_102_444_799), "2099-12-31T23:59:59Z");
    }

    #[test]
    fn system_sleep_can_be_cancelled() {
        let r = SystemClock.sleep(Duration::from_secs(60), &AtomicBool::new(true));
        assert_eq!(r, Err(Interrupt::Cancelled));
    }
}
