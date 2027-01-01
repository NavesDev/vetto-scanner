//! D6: VirusTotal by hash only. A queue that keeps to the public API limit
//! (4 requests per minute), reads the daily quota before spending lookups, and
//! retries exactly as `docs/error-policy.md` says. Every attempt is recorded.

pub mod cache;
pub mod client;
pub mod model;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cache::VtCache;
use client::{Answer, Response, VtApi};
use model::FileReport;

use crate::clock::{Clock, rfc3339};
use crate::error::{EngineId, Interrupt, SystemError, SystemErrorCode};
use crate::report::{AttemptOutcome, VtAttempt, VtQuota};

pub const PER_MINUTE: usize = 4;
const WINDOW: Duration = Duration::from_secs(60);
/// Waits after a `429`: 3 retries one minute apart.
const RATE_RETRIES: [Duration; 3] = [WINDOW, WINDOW, WINDOW];
/// Waits after a server or network failure.
const BACKOFF: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(8),
    Duration::from_secs(30),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Found(Box<FileReport>),
    /// `404`: the hash was never seen. Gap `vt_unknown`.
    Unknown,
    /// Not looked up because the daily or monthly quota ran out. Gap `vt_quota_exhausted`.
    QuotaExhausted,
}

#[derive(Debug, Default)]
pub struct VtRun {
    /// By lowercase SHA-256.
    pub results: BTreeMap<String, Lookup>,
    pub attempts: Vec<VtAttempt>,
    /// File lookups sent (retries included).
    pub lookups: u32,
    pub quota: Option<VtQuota>,
    pub quota_exhausted: bool,
    /// Reports reused from the 24-hour cache (no request sent).
    pub cached: u32,
    /// Cache problems: shown to the user, never fatal.
    pub warnings: Vec<String>,
}

/// Keeps at most [`PER_MINUTE`] requests in any 60-second window.
struct Limiter {
    sent: VecDeque<Instant>,
}

impl Limiter {
    fn wait(&mut self, clock: &dyn Clock, cancel: &AtomicBool) -> Result<(), Interrupt> {
        while self
            .sent
            .front()
            .is_some_and(|t| clock.now().duration_since(*t) >= WINDOW)
        {
            self.sent.pop_front();
        }
        if self.sent.len() >= PER_MINUTE {
            if let Some(oldest) = self.sent.front() {
                let left = WINDOW.saturating_sub(clock.now().duration_since(*oldest));
                clock.sleep(left, cancel)?;
            }
            self.sent.pop_front();
        }
        self.sent.push_back(clock.now());
        Ok(())
    }
}

fn vt_err(code: SystemErrorCode, msg: impl Into<String>) -> SystemError {
    SystemError::new(code, msg).with_engine(EngineId::Virustotal)
}

enum Final<T> {
    Ok(T),
    NotFound,
    RateLimited,
}

/// Sends one request with the policy's retries. `record` gets every attempt.
fn with_retries<T>(
    clock: &dyn Clock,
    cancel: &AtomicBool,
    mut send: impl FnMut() -> Result<Response<T>, Interrupt>,
    mut record: impl FnMut(u8, &Response<T>, AttemptOutcome),
) -> Result<Final<T>, Interrupt> {
    let (mut rate_tries, mut fail_tries) = (0usize, 0usize);
    for attempt in 1u8.. {
        if cancel.load(Ordering::Relaxed) {
            return Err(Interrupt::Cancelled);
        }
        let resp = send()?;
        let wait = match &resp.answer {
            Answer::RateLimited => RATE_RETRIES
                .get(rate_tries)
                .copied()
                .inspect(|_| rate_tries += 1),
            Answer::Server | Answer::Network(_) => BACKOFF
                .get(fail_tries)
                .copied()
                .inspect(|_| fail_tries += 1),
            _ => None,
        };
        if let Some(d) = wait {
            record(attempt, &resp, AttemptOutcome::Retry);
            clock.sleep(d, cancel)?;
            continue;
        }
        let outcome = match &resp.answer {
            Answer::Ok(_) => AttemptOutcome::Ok,
            Answer::NotFound => AttemptOutcome::NotFound,
            Answer::RateLimited => AttemptOutcome::QuotaExhausted,
            _ => AttemptOutcome::Failed,
        };
        record(attempt, &resp, outcome);
        return match resp.answer {
            Answer::Ok(v) => Ok(Final::Ok(v)),
            Answer::NotFound => Ok(Final::NotFound),
            Answer::RateLimited => Ok(Final::RateLimited),
            Answer::Server => Err(vt_err(
                SystemErrorCode::VtServer,
                format!(
                    "VirusTotal server error (HTTP {}) after {} retries",
                    resp.http_status.unwrap_or(0),
                    BACKOFF.len()
                ),
            )
            .into()),
            Answer::Network(kind) => Err(vt_err(
                SystemErrorCode::VtNetwork,
                format!(
                    "cannot reach VirusTotal ({kind}) after {} retries",
                    BACKOFF.len()
                ),
            )
            .into()),
            Answer::Auth => {
                Err(vt_err(SystemErrorCode::VtAuth, "VirusTotal rejected the API key").into())
            }
            Answer::Client => Err(vt_err(
                SystemErrorCode::VtClient,
                format!(
                    "VirusTotal refused the request: {}",
                    resp.error_code.as_deref().unwrap_or("no code")
                ),
            )
            .into()),
            Answer::Invalid(why) => Err(vt_err(SystemErrorCode::VtInvalidResponse, why).into()),
        };
    }
    Err(SystemError::new(SystemErrorCode::Internal, "retry loop ended").into())
}

/// Looks up each hash once. On a system error or cancel, returns what was
/// gathered so far with the interrupt, so the report keeps the attempts.
pub fn lookup_all(
    api: &dyn VtApi,
    clock: &dyn Clock,
    cache: Option<&VtCache>,
    hashes: &[String],
    cancel: &AtomicBool,
) -> (VtRun, Result<(), Interrupt>) {
    let mut run = VtRun::default();
    let r = lookup_into(api, clock, cache, hashes, cancel, &mut run);
    (run, r)
}

fn lookup_into(
    api: &dyn VtApi,
    clock: &dyn Clock,
    cache: Option<&VtCache>,
    hashes: &[String],
    cancel: &AtomicBool,
    run: &mut VtRun,
) -> Result<(), Interrupt> {
    let mut queue: Vec<String> = hashes.iter().map(|h| h.to_lowercase()).collect();
    queue.sort();
    queue.dedup();

    if let Some(c) = cache {
        let now = clock.unix_now();
        queue.retain(|sha| match c.get(sha, now, &mut run.warnings) {
            Some(report) => {
                run.results
                    .insert(sha.clone(), Lookup::Found(Box::new(report)));
                run.cached += 1;
                false
            }
            None => true,
        });
    }
    if queue.is_empty() {
        return Ok(());
    }

    // The quota call does not spend a lookup; it confirms there is room.
    let quota = with_retries(clock, cancel, || Ok(api.daily_quota()), |_, _, _| {})?;
    let mut remaining = match quota {
        Final::Ok((used, allowed)) => {
            run.quota = Some(VtQuota {
                daily_used: used,
                daily_allowed: allowed,
            });
            allowed.saturating_sub(used)
        }
        Final::NotFound => {
            return Err(vt_err(
                SystemErrorCode::VtInvalidResponse,
                "quota endpoint returned not found",
            )
            .into());
        }
        Final::RateLimited => 0,
    };

    let mut limiter = Limiter {
        sent: VecDeque::new(),
    };
    for sha in &queue {
        if remaining == 0 {
            run.quota_exhausted = true;
            run.results.insert(sha.clone(), Lookup::QuotaExhausted);
            continue;
        }
        let attempts = &mut run.attempts;
        let lookups = &mut run.lookups;
        let fin = with_retries(
            clock,
            cancel,
            || {
                limiter.wait(clock, cancel)?;
                *lookups += 1;
                Ok(api.file(sha))
            },
            |attempt, resp, outcome| {
                attempts.push(VtAttempt {
                    sha256: sha.clone(),
                    attempt,
                    at: rfc3339(clock.unix_now()),
                    http_status: resp.http_status,
                    error_code: resp.error_code.clone(),
                    outcome,
                });
            },
        )?;
        remaining -= 1;
        let lookup = match fin {
            Final::Ok(report) => {
                if let Some(c) = cache {
                    c.put(&report, clock.unix_now(), &mut run.warnings);
                }
                Lookup::Found(Box::new(report))
            }
            Final::NotFound => Lookup::Unknown,
            Final::RateLimited => {
                remaining = 0;
                run.quota_exhausted = true;
                Lookup::QuotaExhausted
            }
        };
        run.results.insert(sha.clone(), lookup);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::fake::FakeClock;
    use crate::engines::virustotal::model::parse_file_report;
    use std::cell::RefCell;

    const FIXTURE: &str = include_str!("../../../../../tests/fixtures/virustotal/onlinefix64.json");
    const KNOWN: &str = "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f";

    fn resp<T>(status: Option<u16>, code: Option<&str>, answer: Answer<T>) -> Response<T> {
        Response {
            http_status: status,
            error_code: code.map(str::to_owned),
            answer,
        }
    }

    fn hash(n: u8) -> String {
        format!("{n:064x}")
    }

    /// Scripted answers per hash; unscripted hashes are not found.
    struct FakeVt {
        quota: RefCell<Vec<Response<(u32, u32)>>>,
        files: RefCell<BTreeMap<String, Vec<Response<FileReport>>>>,
        calls: RefCell<Vec<String>>,
    }

    impl FakeVt {
        fn new(used: u32, allowed: u32) -> Self {
            Self {
                quota: RefCell::new(vec![resp(Some(200), None, Answer::Ok((used, allowed)))]),
                files: RefCell::new(BTreeMap::new()),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn script(self, sha: &str, answers: Vec<Response<FileReport>>) -> Self {
            self.files.borrow_mut().insert(sha.to_owned(), answers);
            self
        }
    }

    impl VtApi for FakeVt {
        fn file(&self, sha256: &str) -> Response<FileReport> {
            self.calls.borrow_mut().push(sha256.to_owned());
            let mut files = self.files.borrow_mut();
            match files.get_mut(sha256) {
                Some(list) if !list.is_empty() => list.remove(0),
                _ => resp(Some(404), Some("NotFoundError"), Answer::NotFound),
            }
        }

        fn daily_quota(&self) -> Response<(u32, u32)> {
            let mut q = self.quota.borrow_mut();
            if q.len() > 1 {
                q.remove(0)
            } else {
                q[0].clone()
            }
        }
    }

    fn found() -> Response<FileReport> {
        resp(
            Some(200),
            None,
            Answer::Ok(parse_file_report(FIXTURE, KNOWN).unwrap()),
        )
    }

    fn rate() -> Response<FileReport> {
        resp(Some(429), Some("QuotaExceededError"), Answer::RateLimited)
    }

    fn run(api: &FakeVt, clock: &FakeClock, hashes: &[String]) -> (VtRun, Result<(), Interrupt>) {
        lookup_all(api, clock, None, hashes, &AtomicBool::new(false))
    }

    fn code(r: &Result<(), Interrupt>) -> SystemErrorCode {
        match r {
            Err(Interrupt::Failed(e)) => e.code,
            other => panic!("expected a system error, got {other:?}"),
        }
    }

    #[test]
    fn found_and_unknown() {
        let api = FakeVt::new(10, 500).script(KNOWN, vec![found()]);
        let clock = FakeClock::new();
        let (r, res) = run(&api, &clock, &[KNOWN.to_uppercase(), hash(1)]);
        res.unwrap();
        assert!(matches!(&r.results[KNOWN], Lookup::Found(rep) if rep.stats.malicious == 39));
        assert_eq!(r.results[&hash(1)], Lookup::Unknown);
        assert_eq!(
            r.quota,
            Some(VtQuota {
                daily_used: 10,
                daily_allowed: 500
            })
        );
        assert_eq!(r.attempts.len(), 2);
        assert_eq!(r.attempts[0].at, "2026-12-21T00:00:00Z");
    }

    #[test]
    fn cached_reports_spend_no_lookup_and_new_ones_are_saved() {
        let dir = tempfile::tempdir().unwrap();
        let cache = VtCache::new(dir.path());
        let clock = FakeClock::new();

        let api = FakeVt::new(0, 500).script(KNOWN, vec![found()]);
        let (r, res) = lookup_all(
            &api,
            &clock,
            Some(&cache),
            &[KNOWN.into(), hash(1)],
            &AtomicBool::new(false),
        );
        res.unwrap();
        assert_eq!((r.cached, r.lookups), (0, 2));
        assert!(r.warnings.is_empty());

        // Second scan: the found report comes from the cache; the unknown hash is asked again.
        let api = FakeVt::new(0, 500);
        let (r, res) = lookup_all(
            &api,
            &clock,
            Some(&cache),
            &[KNOWN.into(), hash(1)],
            &AtomicBool::new(false),
        );
        res.unwrap();
        assert_eq!((r.cached, r.lookups), (1, 1));
        assert!(matches!(r.results[KNOWN], Lookup::Found(_)));
        assert_eq!(*api.calls.borrow(), [hash(1)]);

        // Everything cached: not even the quota call.
        let api = FakeVt::new(0, 500);
        *api.quota.borrow_mut() =
            vec![resp(Some(401), Some("WrongCredentialsError"), Answer::Auth)];
        let (r, res) = lookup_all(
            &api,
            &clock,
            Some(&cache),
            &[KNOWN.into()],
            &AtomicBool::new(false),
        );
        res.unwrap();
        assert_eq!(r.cached, 1);
        assert_eq!(r.quota, None);
    }

    #[test]
    fn duplicates_are_looked_up_once() {
        let api = FakeVt::new(0, 500);
        let clock = FakeClock::new();
        let (r, _) = run(&api, &clock, &[hash(1), hash(1), hash(1).to_uppercase()]);
        assert_eq!(api.calls.borrow().len(), 1);
        assert_eq!(r.lookups, 1);
    }

    #[test]
    fn never_more_than_four_per_minute() {
        let api = FakeVt::new(0, 500);
        let clock = FakeClock::new();
        let hashes: Vec<String> = (0..9).map(hash).collect();
        let (r, res) = run(&api, &clock, &hashes);
        res.unwrap();
        assert_eq!(r.lookups, 9);
        // 9 requests: 4 now, 4 after one minute, 1 after two.
        assert_eq!(clock.total_slept(), Duration::from_secs(120));
    }

    #[test]
    fn rate_limit_then_success() {
        let api = FakeVt::new(0, 500).script(KNOWN, vec![rate(), rate(), found()]);
        let clock = FakeClock::new();
        let (r, res) = run(&api, &clock, &[KNOWN.into()]);
        res.unwrap();
        assert!(matches!(r.results[KNOWN], Lookup::Found(_)));
        let outcomes: Vec<_> = r.attempts.iter().map(|a| a.outcome).collect();
        assert_eq!(
            outcomes,
            [
                AttemptOutcome::Retry,
                AttemptOutcome::Retry,
                AttemptOutcome::Ok
            ]
        );
        assert_eq!(r.attempts[1].http_status, Some(429));
        assert_eq!(
            r.attempts[1].error_code.as_deref(),
            Some("QuotaExceededError")
        );
        assert_eq!(clock.total_slept(), Duration::from_secs(120));
    }

    #[test]
    fn persistent_429_is_quota_exhausted_not_a_stop() {
        let api = FakeVt::new(0, 500).script(&hash(1), vec![rate(), rate(), rate(), rate()]);
        let clock = FakeClock::new();
        let (r, res) = run(&api, &clock, &[hash(1), hash(2), hash(3)]);
        res.unwrap();
        assert!(r.quota_exhausted);
        assert_eq!(r.results[&hash(1)], Lookup::QuotaExhausted);
        assert_eq!(r.results[&hash(2)], Lookup::QuotaExhausted);
        assert_eq!(r.results[&hash(3)], Lookup::QuotaExhausted);
        assert_eq!(
            api.calls.borrow().len(),
            4,
            "no lookups after the quota ran out"
        );
        assert_eq!(
            r.attempts.last().map(|a| a.outcome),
            Some(AttemptOutcome::QuotaExhausted)
        );
    }

    #[test]
    fn daily_quota_limits_lookups() {
        let api = FakeVt::new(498, 500);
        let clock = FakeClock::new();
        let (r, res) = run(&api, &clock, &[hash(1), hash(2), hash(3)]);
        res.unwrap();
        assert_eq!(api.calls.borrow().len(), 2);
        assert_eq!(r.results[&hash(3)], Lookup::QuotaExhausted);
        assert!(r.quota_exhausted);
    }

    #[test]
    fn quota_already_used_up_sends_nothing() {
        let api = FakeVt::new(500, 500);
        let clock = FakeClock::new();
        let (r, res) = run(&api, &clock, &[hash(1)]);
        res.unwrap();
        assert!(api.calls.borrow().is_empty());
        assert_eq!(r.results[&hash(1)], Lookup::QuotaExhausted);
    }

    #[test]
    fn server_errors_back_off_then_stop() {
        let srv = || resp(Some(503), Some("TransientError"), Answer::Server);
        let api = FakeVt::new(0, 500).script(&hash(1), vec![srv(), srv(), srv(), srv()]);
        let clock = FakeClock::new();
        let (r, res) = run(&api, &clock, &[hash(1), hash(2)]);
        assert_eq!(code(&res), SystemErrorCode::VtServer);
        assert_eq!(
            *clock.sleeps.borrow(),
            [
                Duration::from_secs(2),
                Duration::from_secs(8),
                Duration::from_secs(30)
            ]
        );
        assert_eq!(r.attempts.len(), 4);
        assert!(
            !r.results.contains_key(&hash(2)),
            "stops at the first system error"
        );
    }

    #[test]
    fn network_recovers_within_retries() {
        let net = || resp(None, None, Answer::Network("timed out".into()));
        let api = FakeVt::new(0, 500).script(KNOWN, vec![net(), found()]);
        let clock = FakeClock::new();
        let (r, res) = run(&api, &clock, &[KNOWN.into()]);
        res.unwrap();
        assert!(matches!(r.results[KNOWN], Lookup::Found(_)));
    }

    #[test]
    fn network_failure_stops() {
        let net = || resp(None, None, Answer::Network("dns".into()));
        let api = FakeVt::new(0, 500).script(&hash(1), vec![net(), net(), net(), net()]);
        let (_, res) = run(&api, &FakeClock::new(), &[hash(1)]);
        assert_eq!(code(&res), SystemErrorCode::VtNetwork);
    }

    #[test]
    fn no_retry_for_auth_client_or_invalid() {
        let cases: Vec<(Response<FileReport>, SystemErrorCode)> = vec![
            (
                resp(Some(401), Some("WrongCredentialsError"), Answer::Auth),
                SystemErrorCode::VtAuth,
            ),
            (
                resp(Some(403), Some("ForbiddenError"), Answer::Client),
                SystemErrorCode::VtClient,
            ),
            (
                resp(Some(200), None, Answer::Invalid("bad json".into())),
                SystemErrorCode::VtInvalidResponse,
            ),
        ];
        for (answer, want) in cases {
            let api = FakeVt::new(0, 500).script(&hash(1), vec![answer]);
            let clock = FakeClock::new();
            let (r, res) = run(&api, &clock, &[hash(1)]);
            assert_eq!(code(&res), want);
            assert_eq!(r.attempts.len(), 1);
            assert!(clock.sleeps.borrow().is_empty());
        }
    }

    #[test]
    fn bad_key_is_caught_by_the_quota_call() {
        let api = FakeVt::new(0, 500);
        *api.quota.borrow_mut() =
            vec![resp(Some(401), Some("WrongCredentialsError"), Answer::Auth)];
        let (r, res) = run(&api, &FakeClock::new(), &[hash(1)]);
        assert_eq!(code(&res), SystemErrorCode::VtAuth);
        assert_eq!(r.lookups, 0);
    }

    #[test]
    fn cancel_during_wait() {
        let api = FakeVt::new(0, 500).script(&hash(1), vec![rate(), rate()]);
        let cancel = AtomicBool::new(false);
        struct CancelOnSleep<'a>(FakeClock, &'a AtomicBool);
        impl Clock for CancelOnSleep<'_> {
            fn now(&self) -> Instant {
                self.0.now()
            }
            fn unix_now(&self) -> i64 {
                self.0.unix_now()
            }
            fn sleep(&self, _: Duration, _: &AtomicBool) -> Result<(), Interrupt> {
                self.1.store(true, Ordering::Relaxed);
                Err(Interrupt::Cancelled)
            }
        }
        let clock = CancelOnSleep(FakeClock::new(), &cancel);
        let (r, res) = lookup_all(&api, &clock, None, &[hash(1)], &cancel);
        assert_eq!(res, Err(Interrupt::Cancelled));
        assert_eq!(r.attempts.len(), 1);
    }
}
