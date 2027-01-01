//! D1/D7: one scan from start to report. Inventory, then ClamAV and Defender
//! on the local files while the VirusTotal queue runs on its own thread, then
//! one verdict per file and the report. The first system error stops every
//! stage (through the shared stop flag) and the report says `error`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use crate::clock::{Clock, rfc3339};
use crate::engines::clamav::{self, ClamavConfig};
use crate::engines::defender::{self, DefenderConfig};
use crate::engines::virustotal::client::VtApi;
use crate::engines::virustotal::{self, Lookup};
use crate::engines::{EngineOutput, FileOutcome};
use crate::error::{EngineId, Interrupt, SystemError, SystemErrorCode};
use crate::inventory::{self, InventoryConfig, UniqueFile};
use crate::platform::signature::{self, SignatureConfig};
use crate::report::{
    Check, Checks, ClamavScope, EngineReport, EngineStatus, Engines, Finding, Gap, Mode, Outcome,
    ReportParts, ResumedFrom, ScanReport, Signature, Summary, VirusTotalReport,
};
use crate::resume::{self, Journal};
use crate::verdict::evaluate::{Evidence, VtEvidence, evaluate};
use crate::verdict::{Verdict, combine};

/// Why VirusTotal is not used in a scan without a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtUnused {
    NotConfigured,
    Offline,
}

pub struct ScanConfig {
    pub clamav: ClamavConfig,
    pub defender: DefenderConfig,
    pub inventory: InventoryConfig,
    pub signature: SignatureConfig,
    /// `None` = auto: one folder → composite, files → simple.
    pub mode: Option<Mode>,
    pub vt_unused: VtUnused,
    /// 24-hour VirusTotal cache folder; `None` disables it.
    pub vt_cache: Option<PathBuf>,
    pub performance: Performance,
    pub clamav_scope: ClamavScope,
    /// Folder for the scan log (`<timestamp>-<id>.log`); `None` writes none.
    pub log_dir: Option<PathBuf>,
    /// D13: the resume journal; `None` keeps none.
    pub resume: Option<Resume>,
}

/// D13: where the journal goes, and the unfinished scan to go on from.
pub struct Resume {
    pub journal: PathBuf,
    /// Saved in a new journal, so the scan can be run again the same way.
    pub settings: resume::Settings,
    /// `Some`: go on from this scan and append to its journal.
    pub from: Option<resume::Saved>,
}

/// How much of the computer a scan may use. More ClamAV processes finish big
/// folders sooner but take more CPU and about 1 GB of RAM each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Performance {
    /// One ClamAV process, engines one after the other: the old pace.
    Light,
    /// Up to 3 ClamAV processes (a quarter of the threads), Defender alongside.
    #[default]
    Balanced,
    /// Up to 6 ClamAV processes (half the threads), Defender alongside.
    Fast,
}

impl Performance {
    /// ClamAV processes for a machine with `threads` logical processors.
    pub fn clamav_workers(self, threads: usize) -> usize {
        match self {
            Self::Light => 1,
            Self::Balanced => (threads / 4).clamp(1, 3),
            Self::Fast => (threads / 2).clamp(1, 6),
        }
    }

    /// Whether Defender runs at the same time as ClamAV.
    pub fn parallel_engines(self) -> bool {
        self != Self::Light
    }
}

fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// How many log files are kept (newest first).
const KEEP_LOGS: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(
    tag = "stage",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Stage {
    Inventory,
    Signatures {
        files: usize,
    },
    Clamav {
        files: usize,
    },
    Defender {
        files: usize,
    },
    /// Files an engine has finished, out of `total`.
    Progress {
        engine: EngineId,
        done: usize,
        total: usize,
    },
    VirusTotal {
        hashes: usize,
    },
    /// Something the user should know that does not change the result.
    Warning {
        message: String,
    },
    Verdict,
}

pub struct Services<'a> {
    pub virustotal: Option<&'a (dyn VtApi + Sync)>,
    pub clock: &'a (dyn Clock + Sync),
    pub progress: &'a (dyn Fn(Stage) + Sync),
}

fn auto_mode(inputs: &[PathBuf]) -> Mode {
    if inputs.len() == 1 && inputs[0].is_dir() {
        Mode::Composite
    } else {
        Mode::Simple
    }
}

fn scan_id(started: i64, inputs: &[PathBuf]) -> String {
    let mut h = Sha256::new();
    h.update(started.to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    h.update(nanos.to_le_bytes());
    for p in inputs {
        h.update(p.as_os_str().as_encoded_bytes());
    }
    h.finalize()
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn engine(status: EngineStatus) -> EngineReport {
    EngineReport {
        status,
        scope: None,
        version: None,
        database_date: None,
        duration_ms: None,
    }
}

fn status_of(out: &EngineOutput) -> EngineStatus {
    if out
        .results
        .values()
        .any(|o| matches!(o, FileOutcome::Gap { .. }))
    {
        EngineStatus::Partial
    } else {
        EngineStatus::Completed
    }
}

/// Which files VirusTotal looks up: all of them in simple mode, executables and
/// scripts in composite mode (specification §2).
/// Files whose signature means something: executables and scripts.
fn wants_signature(f: &UniqueFile) -> bool {
    f.kind.is_executable() || matches!(f.kind, inventory::file_type::FileKind::Script(_))
}

/// Which files ClamAV checks under the user's setting.
fn wants_clamav(scope: ClamavScope, kind: inventory::file_type::FileKind) -> bool {
    use inventory::file_type::FileKind;
    match scope {
        ClamavScope::All => true,
        ClamavScope::Executables => matches!(
            kind,
            FileKind::Executable { .. } | FileKind::Script(_) | FileKind::Archive(_)
        ),
        ClamavScope::Off => false,
    }
}

fn wants_vt(mode: Mode, f: &UniqueFile) -> bool {
    match mode {
        Mode::Simple => true,
        Mode::Composite => {
            f.kind.is_executable() || matches!(f.kind, inventory::file_type::FileKind::Script(_))
        }
    }
}

struct Failure(Mutex<Option<SystemError>>);

impl Failure {
    /// Keeps the first system error and stops every stage.
    fn record(&self, i: Interrupt, stop: &AtomicBool) {
        if let Interrupt::Failed(e) = i
            && let Ok(mut slot) = self.0.lock()
        {
            slot.get_or_insert(e);
        }
        stop.store(true, Ordering::Relaxed);
    }

    fn take(&self) -> Option<SystemError> {
        self.0.lock().ok().and_then(|mut s| s.take())
    }
}

/// Runs a scan. `stop` is the cancel flag (Ctrl+C, the UI's Cancel); the scan
/// also sets it on a system error so other stages stop.
pub fn run(
    inputs: &[PathBuf],
    cfg: &ScanConfig,
    svc: &Services<'_>,
    stop: &AtomicBool,
) -> ScanReport {
    let started = svc.clock.unix_now();
    let mode = cfg.mode.unwrap_or_else(|| auto_mode(inputs));
    let mut parts = ReportParts {
        id: scan_id(started, inputs),
        started_at: rfc3339(started),
        finished_at: String::new(),
        mode,
        input: inputs
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        engines: Engines {
            clamav: engine(EngineStatus::Cancelled),
            defender: engine(EngineStatus::Cancelled),
            virustotal: VirusTotalReport {
                status: match (svc.virustotal, cfg.vt_unused) {
                    (Some(_), _) => EngineStatus::Cancelled,
                    (None, VtUnused::NotConfigured) => EngineStatus::NotConfigured,
                    (None, VtUnused::Offline) => EngineStatus::Offline,
                },
                lookups: 0,
                quota: None,
                attempts: Vec::new(),
                duration_ms: None,
            },
        },
        summary: Summary::default(),
        findings: Vec::new(),
        gaps: Vec::new(),
        resumed_from: None,
    };
    let log_problem = cfg.log_dir.as_ref().and_then(|dir| {
        let mut problems = crate::obs::prune(dir, KEEP_LOGS.saturating_sub(1));
        let stamp: String = parts
            .started_at
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        if let Err(e) = crate::obs::start(&dir.join(format!("{stamp}-{}.log", parts.id))) {
            problems.push(format!("cannot write the scan log: {e}"));
        }
        (!problems.is_empty()).then(|| problems.join("; "))
    });
    if let Some(p) = &log_problem {
        (svc.progress)(Stage::Warning { message: p.clone() });
    }
    crate::obs::event(
        "scan_start",
        serde_json::json!({
            "id": parts.id,
            "vetto": crate::update::VERSION,
            "mode": mode,
            "inputs": parts.input,
            "performance": cfg.performance,
            "threads": threads(),
            "clamavWorkers": cfg.performance.clamav_workers(threads()),
            "clamavScope": cfg.clamav_scope,
            "virustotal": svc.virustotal.is_some(),
        }),
    );
    let journal = cfg.resume.as_ref().and_then(|r| {
        let j = match &r.from {
            Some(_) => Journal::resume(&r.journal),
            None => Journal::start(
                &r.journal,
                &parts.id,
                &parts.started_at,
                started,
                &r.settings,
            ),
        };
        j.map_err(|e| {
            (svc.progress)(Stage::Warning {
                message: format!("cannot save progress, so this scan cannot be resumed: {e}"),
            });
        })
        .ok()
    });
    let clock = std::time::Instant::now();
    let outcome = scan_into(inputs, cfg, svc, stop, mode, journal.as_ref(), &mut parts);
    parts.finished_at = rfc3339(svc.clock.unix_now());
    if let (Some(j), Some(r)) = (&journal, &cfg.resume) {
        if let Some(p) = j.problem() {
            (svc.progress)(Stage::Warning {
                message: format!("{p}; this scan cannot be resumed"),
            });
        }
        // Finished: nothing to resume. Stopped for any reason: keep it.
        if matches!(outcome, Outcome::Completed(_)) {
            if let Err(e) = resume::clear(&r.journal) {
                (svc.progress)(Stage::Warning {
                    message: format!("cannot delete the resume journal: {e}"),
                });
            }
        } else {
            j.sync();
        }
    }
    let report = ScanReport::build(parts, outcome);
    crate::obs::event(
        "scan_end",
        serde_json::json!({
            "status": report.status,
            "verdict": report.verdict,
            "durationMs": clock.elapsed().as_millis() as u64,
            "files": report.summary.files,
            "notScanned": report.summary.not_scanned,
            "error": report.error,
        }),
    );
    if let Some(e) = crate::obs::finish() {
        (svc.progress)(Stage::Warning {
            message: format!("the scan log stopped early: {e}"),
        });
    }
    report
}

fn scan_into(
    inputs: &[PathBuf],
    cfg: &ScanConfig,
    svc: &Services<'_>,
    stop: &AtomicBool,
    mode: Mode,
    journal: Option<&Journal>,
    parts: &mut ReportParts,
) -> Outcome {
    (svc.progress)(Stage::Inventory);
    let t = std::time::Instant::now();
    let inv = inventory::build(inputs, &cfg.inventory, stop);
    crate::obs::event(
        "inventory",
        serde_json::json!({
            "durationMs": t.elapsed().as_millis() as u64,
            "files": inv.as_ref().map_or(0, |i| i.total_files),
            "unique": inv.as_ref().map_or(0, |i| i.files.len()),
            "bytes": inv.as_ref().map_or(0, |i| i.files.iter().map(|f| f.size).sum::<u64>()),
            "gaps": inv.as_ref().map_or(0, |i| i.gaps.len()),
        }),
    );
    let inv = match inv {
        Ok(inv) => inv,
        Err(Interrupt::Cancelled) => return Outcome::Cancelled,
        Err(Interrupt::Failed(e)) => return Outcome::Error(e),
    };
    parts.summary.files = inv.total_files;
    parts.summary.unique_files = inv.files.len() as u64;
    parts.gaps.clone_from(&inv.gaps);

    let sig_paths: Vec<PathBuf> = inv
        .files
        .iter()
        .filter(|f| wants_signature(f))
        .map(|f| f.paths[0].clone())
        .collect();
    (svc.progress)(Stage::Signatures {
        files: sig_paths.len(),
    });
    let t = std::time::Instant::now();
    let sigs = signature::check(&cfg.signature, &sig_paths, stop);
    crate::obs::event(
        "signatures",
        serde_json::json!({ "durationMs": t.elapsed().as_millis() as u64, "files": sig_paths.len() }),
    );
    let sigs = match sigs {
        Ok(s) => s,
        Err(Interrupt::Cancelled) => return Outcome::Cancelled,
        Err(Interrupt::Failed(e)) => return Outcome::Error(e),
    };

    // D13: every file was read and hashed again above; an answer saved for the
    // same SHA-256 is reused, ClamAV's only with the same database.
    let sha_of: HashMap<PathBuf, String> = inv
        .files
        .iter()
        .map(|f| (f.paths[0].clone(), f.sha256.clone()))
        .collect();
    if let Some(j) = journal {
        j.files(inv.files.len() as u64);
    }
    let saved = cfg.resume.as_ref().and_then(|r| r.from.as_ref());
    let database = clamav::database_info(&cfg.clamav.database).map(|d| d.built_at);
    let mut reused_clam = EngineOutput::default();
    let mut reused_def = EngineOutput::default();
    let mut main_paths: Vec<PathBuf> = Vec::new();
    let mut clam_paths: Vec<PathBuf> = Vec::new();
    for f in &inv.files {
        let main = &f.paths[0];
        match saved.and_then(|s| s.defender(&f.sha256)) {
            Some(o) => {
                reused_def.results.insert(main.clone(), o.clone());
            }
            None => main_paths.push(main.clone()),
        }
        if wants_clamav(cfg.clamav_scope, f.kind) {
            match saved.and_then(|s| s.clamav(&f.sha256, database.as_deref())) {
                Some(o) => {
                    reused_clam.results.insert(main.clone(), o.clone());
                }
                None => clam_paths.push(main.clone()),
            }
        }
    }
    if let Some(s) = saved {
        let reused = (reused_clam.results.len() + reused_def.results.len()) as u64;
        crate::obs::event(
            "resume",
            serde_json::json!({
                "from": s.id,
                "reusedClamav": reused_clam.results.len(),
                "reusedDefender": reused_def.results.len(),
                "clamavLeft": clam_paths.len(),
                "defenderLeft": main_paths.len(),
            }),
        );
        parts.resumed_from = Some(ResumedFrom {
            id: s.id.clone(),
            started_at: s.started_at.clone(),
            reused_results: reused,
        });
    }
    let vt_hashes: Vec<String> = inv
        .files
        .iter()
        .filter(|f| wants_vt(mode, f))
        .map(|f| f.sha256.clone())
        .collect();
    let failure = Failure(Mutex::new(None));

    let mut clam_cfg = cfg.clamav.clone();
    clam_cfg.workers = cfg.performance.clamav_workers(threads());
    let total = inv.files.len();
    let clam_total = clam_paths.len() + reused_clam.results.len();
    let (clam_reused, def_reused) = (reused_clam.results.len(), reused_def.results.len());
    let clam_progress = |new: &EngineOutput, done: usize| {
        if let Some(j) = journal {
            j.results(EngineId::Clamav, new, &sha_of);
        }
        (svc.progress)(Stage::Progress {
            engine: EngineId::Clamav,
            done: done + clam_reused,
            total: clam_total,
        });
    };
    let def_progress = |new: &EngineOutput, done: usize| {
        if let Some(j) = journal {
            j.results(EngineId::Defender, new, &sha_of);
        }
        (svc.progress)(Stage::Progress {
            engine: EngineId::Defender,
            done: done + def_reused,
            total,
        });
    };
    let timed = |engine: EngineId, f: &dyn Fn() -> Option<EngineOutput>| {
        let t = std::time::Instant::now();
        let r = f();
        let ms = t.elapsed().as_millis() as u64;
        crate::obs::event(
            "engine_done",
            serde_json::json!({ "engine": engine, "durationMs": ms, "ok": r.is_some() }),
        );
        (r, ms)
    };
    let run_defender = || {
        (svc.progress)(Stage::Defender { files: total });
        timed(EngineId::Defender, &|| {
            // Resumed with every Defender answer saved: nothing left to run.
            if main_paths.is_empty() && def_reused > 0 {
                return Some(reused_def.clone());
            }
            defender::scan(&cfg.defender, &main_paths, stop, &def_progress)
                .map_err(|i| failure.record(i, stop))
                .ok()
                .map(|mut o| {
                    o.results.extend(reused_def.results.clone());
                    o
                })
        })
    };
    let mut durations = [0u64; 3];
    let (clam, def, vt) = std::thread::scope(|s| {
        let vt_thread = svc.virustotal.map(|api| {
            let failure = &failure;
            let hashes = &vt_hashes;
            s.spawn(move || {
                (svc.progress)(Stage::VirusTotal {
                    hashes: hashes.len(),
                });
                let t = std::time::Instant::now();
                let cache = cfg.vt_cache.as_ref().map(virustotal::cache::VtCache::new);
                let (run, r) = virustotal::lookup_all(api, svc.clock, cache.as_ref(), hashes, stop);
                for w in &run.warnings {
                    (svc.progress)(Stage::Warning { message: w.clone() });
                }
                let ok = r.is_ok();
                if let Err(i) = r {
                    failure.record(i, stop);
                }
                let ms = t.elapsed().as_millis() as u64;
                crate::obs::event(
                    "engine_done",
                    serde_json::json!({
                        "engine": EngineId::Virustotal,
                        "durationMs": ms,
                        "ok": ok,
                        "lookups": run.lookups,
                        "cached": run.cached,
                        "warnings": run.warnings,
                    }),
                );
                (run, ok, ms)
            })
        });

        // Balanced and Fast run Defender next to ClamAV; Light one after the other.
        let def_thread = cfg
            .performance
            .parallel_engines()
            .then(|| s.spawn(run_defender));

        // Nothing for ClamAV (turned off, or no executables): it does not start.
        let (clam, clam_ms) = if clam_paths.is_empty() {
            // Resumed with every ClamAV answer saved: the version they were made with.
            let version = saved
                .filter(|_| clam_reused > 0)
                .and_then(|s| s.clamav_version(database.as_deref()))
                .cloned();
            (Some((reused_clam.clone(), version)), 0)
        } else {
            (svc.progress)(Stage::Clamav { files: clam_total });
            let version = clamav::version(&clam_cfg, stop)
                .map_err(|i| failure.record(i, stop))
                .ok();
            if let (Some(j), Some(v)) = (journal, &version) {
                j.clamav(v, database.as_deref());
            }
            let (clam_out, clam_ms) = timed(EngineId::Clamav, &|| {
                version.as_ref()?;
                clamav::scan(&clam_cfg, &clam_paths, stop, &clam_progress)
                    .map_err(|i| failure.record(i, stop))
                    .ok()
            });
            let clam_out = clam_out.map(|mut o| {
                o.results.extend(reused_clam.results.clone());
                o
            });
            (clam_out.zip(version).map(|(o, v)| (o, Some(v))), clam_ms)
        };
        let (def, def_ms) = match def_thread {
            Some(t) => t.join().unwrap_or_else(|_| {
                failure.record(
                    SystemError::new(SystemErrorCode::Internal, "defender thread panicked").into(),
                    stop,
                );
                (None, 0)
            }),
            None if clam.is_some() => run_defender(),
            None => (None, 0),
        };
        let vt = vt_thread.and_then(|t| t.join().ok()).map(|(run, ok, ms)| {
            durations[2] = ms;
            (run, ok)
        });
        durations[0] = clam_ms;
        durations[1] = def_ms;
        (clam, def, vt)
    });

    // Engine statuses, also when the scan stops.
    let err_engine = failure
        .0
        .lock()
        .ok()
        .and_then(|s| s.as_ref().and_then(|e| e.engine));
    let failed_or_cancelled = |id: EngineId| {
        if err_engine == Some(id) {
            EngineStatus::Failed
        } else {
            EngineStatus::Cancelled
        }
    };
    parts.engines.clamav = match &clam {
        Some((out, version)) => EngineReport {
            status: if cfg.clamav_scope == ClamavScope::Off {
                EngineStatus::Off
            } else {
                status_of(out)
            },
            scope: None,
            version: version.clone(),
            database_date: version
                .as_ref()
                .and_then(|_| clamav::database_info(&cfg.clamav.database))
                .map(|d| d.built_at),
            duration_ms: version.as_ref().map(|_| durations[0]),
        },
        None => engine(failed_or_cancelled(EngineId::Clamav)),
    };
    parts.engines.clamav.scope = Some(cfg.clamav_scope);
    let clam = clam.map(|(out, _)| out);
    parts.engines.defender = engine(
        def.as_ref()
            .map_or_else(|| failed_or_cancelled(EngineId::Defender), status_of),
    );
    if def.is_some() {
        parts.engines.defender.duration_ms = Some(durations[1]);
    }
    let vt_results = vt.map(|(run, ok)| {
        let r = &mut parts.engines.virustotal;
        r.lookups = run.lookups;
        r.quota = run.quota;
        r.attempts.clone_from(&run.attempts);
        r.duration_ms = Some(durations[2]);
        r.status = match (ok, run.quota_exhausted) {
            (true, true) => EngineStatus::QuotaExhausted,
            (true, false) => EngineStatus::Completed,
            (false, _) => failed_or_cancelled(EngineId::Virustotal),
        };
        run.results
    });

    // A system error still ends the scan without a verdict (D3), but the
    // report lists what the engines that ran had already found, file by file.
    let error = failure.take();
    let partial = error.is_some();
    if !partial && (clam.is_none() || def.is_none() || stop.load(Ordering::Relaxed)) {
        return Outcome::Cancelled;
    }
    let no_result = |what: &str, main: &Path| {
        Outcome::Error(
            SystemError::new(SystemErrorCode::Internal, what).with_path(main.to_string_lossy()),
        )
    };

    (svc.progress)(Stage::Verdict);
    let scanned_at = rfc3339(svc.clock.unix_now());
    let mut verdicts = Vec::new();
    for f in &inv.files {
        let main = &f.paths[0];
        let wants_c = wants_clamav(cfg.clamav_scope, f.kind);
        let c = if wants_c {
            clam.as_ref().and_then(|o| o.results.get(main))
        } else {
            None
        };
        let d = def.as_ref().and_then(|o| o.results.get(main));
        if !partial && ((wants_c && c.is_none()) || d.is_none()) {
            return no_result("an engine returned no result for a file", main);
        }
        let vt_lookup: Option<&Lookup> = vt_results.as_ref().and_then(|r| r.get(&f.sha256));
        let mut vt_missing = false;
        let vt_ev = match (svc.virustotal, wants_vt(mode, f), vt_lookup) {
            (None, _, _) | (Some(_), false, _) => VtEvidence::NotUsed,
            (Some(_), true, Some(l)) => VtEvidence::Lookup(l),
            (Some(_), true, None) if partial => {
                vt_missing = true;
                VtEvidence::NotUsed
            }
            (Some(_), true, None) => {
                return no_result("VirusTotal returned no result for a file", main);
            }
        };
        let checks = checks_of(c, d, &vt_ev);
        // An engine that should have answered and did not (only after an error).
        let missing = (wants_c && c.is_none()) || d.is_none() || vt_missing;
        let info = sigs.get(main);
        let sig = info.map_or(Signature::Unknown, |i| i.status);
        let signer = info.and_then(|i| i.signer.clone());
        // A Steam DLL validly signed by Valve is the real one, not an emulator.
        let valve =
            sig == Signature::Valid && signer.as_deref().is_some_and(|s| s.starts_with("Valve"));
        let signals: Vec<_> = f
            .signals
            .iter()
            .copied()
            .filter(|s| !(valve && *s == crate::report::ReasonCategory::SteamEmulator))
            .collect();
        let mut fv = evaluate(&Evidence {
            clamav: c,
            defender: d,
            virustotal: vt_ev,
            static_signals: &signals,
            signature: sig,
            scanned_at: &scanned_at,
        });
        if missing {
            fv.verdict = fv.verdict.max(Verdict::Inconclusive);
        }
        let path = display(main);
        for g in &fv.gaps {
            let mut gap = Gap::new(path.clone(), g.reason);
            gap.engine = Some(g.engine);
            gap.detail = Some(g.detail.clone());
            parts.gaps.push(gap);
        }
        if !missing
            && !fv
                .gaps
                .iter()
                .any(|g| crate::verdict::evaluate::counts(g.reason))
        {
            parts.summary.scanned += 1;
        } else {
            parts.summary.not_scanned += 1;
        }
        verdicts.push(fv.verdict);
        parts.findings.push(Finding {
            path,
            other_paths: f.paths[1..].iter().map(|p| display(p)).collect(),
            sha256: f.sha256.clone(),
            size: Some(f.size),
            real_type: Some(f.kind.tag().to_owned()),
            verdict: fv.verdict,
            signature: sig,
            signer,
            observations: fv.observations,
            reasons: fv.reasons,
            checks: Some(checks),
        });
    }
    // Most serious first, then by path.
    parts
        .findings
        .sort_by(|a, b| b.verdict.cmp(&a.verdict).then_with(|| a.path.cmp(&b.path)));
    let verdict: Verdict = combine(
        verdicts,
        parts
            .gaps
            .iter()
            .any(|g| crate::verdict::evaluate::counts(g.reason)),
    );
    match error {
        Some(e) => Outcome::Error(e),
        None => Outcome::Completed(verdict),
    }
}

fn check_of(o: Option<&FileOutcome>) -> Check {
    match o {
        None => Check::NotChecked,
        Some(FileOutcome::Clean) => Check::Clean,
        Some(FileOutcome::Detected { .. }) => Check::Detected,
        Some(FileOutcome::Gap { .. }) => Check::Gap,
    }
}

/// What each engine said about one file, for the report's per-file list.
fn checks_of(c: Option<&FileOutcome>, d: Option<&FileOutcome>, vt: &VtEvidence<'_>) -> Checks {
    let (virustotal, vt_detected, vt_total) = match vt {
        VtEvidence::NotUsed => (Check::NotChecked, None, None),
        VtEvidence::Lookup(Lookup::Found(r)) => (
            if r.stats.malicious > 0 {
                Check::Detected
            } else {
                Check::Clean
            },
            Some(r.stats.malicious),
            Some(r.stats.total()),
        ),
        VtEvidence::Lookup(Lookup::Unknown) => (Check::Unknown, None, None),
        VtEvidence::Lookup(Lookup::QuotaExhausted) => (Check::Gap, None, None),
    };
    Checks {
        clamav: check_of(c),
        defender: check_of(d),
        virustotal,
        vt_detected,
        vt_total,
    }
}

/// Paths in the report: without the `\\?\` prefix.
fn display(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\UNC\")
        .map(|r| format!(r"\\{r}"))
        .or_else(|| s.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or_else(|| s.into_owned())
}

/// Writes the report atomically to `<dir>\<timestamp>-<id>.json` (D9).
pub fn write_report(report: &ScanReport, dir: &Path) -> Result<PathBuf, SystemError> {
    let fail = |what: &str, e: std::io::Error| {
        SystemError::new(
            SystemErrorCode::ReportWriteFailed,
            format!("{what}: {}", e.kind()),
        )
        .with_path(dir.to_string_lossy())
    };
    std::fs::create_dir_all(dir).map_err(|e| fail("cannot create the reports folder", e))?;
    let stamp: String = report
        .started_at
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let path = dir.join(format!("{stamp}-{}.json", report.id));
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(report).map_err(|e| {
        SystemError::new(
            SystemErrorCode::ReportWriteFailed,
            format!("cannot serialize the report: {e}"),
        )
    })?;
    std::fs::write(&tmp, json).map_err(|e| fail("cannot write the report", e))?;
    std::fs::rename(&tmp, &path).map_err(|e| fail("cannot finish writing the report", e))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;
    use crate::report::ScanStatus;
    use std::time::Duration;

    fn cfg(clamscan: PathBuf, db: PathBuf, mpcmdrun: PathBuf) -> ScanConfig {
        ScanConfig {
            clamav: ClamavConfig::new(clamscan, db),
            defender: DefenderConfig {
                mpcmdrun,
                timeout: Duration::from_secs(5),
            },
            inventory: InventoryConfig::default(),
            signature: SignatureConfig::default(),
            mode: None,
            vt_unused: VtUnused::Offline,
            vt_cache: None,
            performance: Performance::Light,
            log_dir: None,
            resume: None,
            clamav_scope: ClamavScope::All,
        }
    }

    fn svc() -> Services<'static> {
        Services {
            virustotal: None,
            clock: &SystemClock,
            progress: &|_| {},
        }
    }

    #[test]
    fn performance_presets_scale_with_the_machine() {
        assert_eq!(Performance::Light.clamav_workers(12), 1);
        assert_eq!(Performance::Balanced.clamav_workers(12), 3);
        assert_eq!(Performance::Fast.clamav_workers(12), 6);
        assert_eq!(Performance::Balanced.clamav_workers(2), 1);
        assert_eq!(Performance::Fast.clamav_workers(64), 6);
        assert!(!Performance::Light.parallel_engines());
        assert!(Performance::Balanced.parallel_engines());
        assert_eq!(Performance::default(), Performance::Balanced);
        assert_eq!(
            serde_json::to_string(&Performance::Fast).unwrap(),
            "\"fast\""
        );
    }

    #[test]
    fn clamav_scope_picks_the_files() {
        use crate::inventory::file_type::{ArchiveKind, ExeFormat, FileKind, ScriptKind};
        let exe = FileKind::Executable {
            format: ExeFormat::Pe32Plus,
            dll: true,
        };
        let kinds = [
            exe,
            FileKind::Script(ScriptKind::PowerShell),
            FileKind::Archive(ArchiveKind::Zip),
        ];
        for k in kinds {
            assert!(wants_clamav(ClamavScope::All, k));
            assert!(wants_clamav(ClamavScope::Executables, k));
            assert!(!wants_clamav(ClamavScope::Off, k));
        }
        assert!(wants_clamav(ClamavScope::All, FileKind::Data));
        assert!(!wants_clamav(ClamavScope::Executables, FileKind::Data));
        assert_eq!(ClamavScope::default(), ClamavScope::All);
    }

    /// With nothing for ClamAV to check it never starts: a missing clamscan
    /// does not fail the scan, and the report says which setting was used.
    #[test]
    fn clamav_left_out_does_not_start() {
        for (scope, status) in [
            (ClamavScope::Off, EngineStatus::Off),
            (ClamavScope::Executables, EngineStatus::Completed),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
            let mut c = cfg(
                dir.path().join("no-clamscan.exe"),
                dir.path().to_path_buf(),
                dir.path().join("no-mp.exe"),
            );
            c.clamav_scope = scope;
            let r = run(
                &[dir.path().to_path_buf()],
                &c,
                &svc(),
                &AtomicBool::new(false),
            );
            assert_eq!(r.engines.clamav.status, status, "{scope:?}");
            assert_eq!(r.engines.clamav.scope, Some(scope));
            assert_eq!(r.engines.clamav.version, None);
            // Defender is missing here: it still checks every file and fails.
            assert_eq!(r.engines.defender.status, EngineStatus::Failed);
            assert_eq!(r.status, ScanStatus::Error);
            assert_eq!(r.verdict, None);
            // The error report still lists the file, never as "nothing found".
            assert_eq!(r.findings.len(), 1);
            let f = &r.findings[0];
            assert_eq!(f.verdict, Verdict::Inconclusive);
            let checks = f.checks.unwrap();
            assert_eq!(checks.clamav, Check::NotChecked);
            assert_eq!(checks.defender, Check::NotChecked);
            assert_eq!(checks.virustotal, Check::NotChecked);
            assert_eq!(r.summary.scanned, 0);
            crate::schema_tests::assert_valid(&r);
        }
    }

    /// D13: a scan stopped part way goes on from its journal. Only files whose
    /// SHA-256 is unchanged keep their answers; a finished scan deletes it.
    #[test]
    fn a_resumed_scan_reuses_answers_only_for_unchanged_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("game");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("a.txt"), b"a").unwrap();
        let journal = dir.path().join("resume.jsonl");
        let settings = resume::Settings {
            inputs: vec![target.clone()],
            mode: None,
            offline: true,
            performance: Performance::Light,
            clamav_scope: ClamavScope::Off,
        };
        let mut c = cfg(
            dir.path().join("no-clamscan.exe"),
            dir.path().to_path_buf(),
            dir.path().join("no-mp.exe"),
        );
        c.clamav_scope = ClamavScope::Off;
        c.resume = Some(Resume {
            journal: journal.clone(),
            settings: settings.clone(),
            from: None,
        });
        // First run: Defender is missing, so it stops; the journal stays.
        let r = run(
            std::slice::from_ref(&target),
            &c,
            &svc(),
            &AtomicBool::new(false),
        );
        assert_eq!(r.status, ScanStatus::Error);
        let saved = resume::load(&journal).unwrap().unwrap();
        assert_eq!(saved.settings, settings);
        assert_eq!(saved.done(), 0);

        // As if Defender had answered for a.txt before the power cut.
        let a = target.join("a.txt");
        let sha = format!("{:x}", Sha256::digest(b"a"));
        let j = Journal::resume(&journal).unwrap();
        j.results(
            EngineId::Defender,
            &EngineOutput {
                results: [(a.clone(), FileOutcome::Clean)].into(),
            },
            &[(a.clone(), sha)].into(),
        );
        drop(j);

        // Changed since: checked again (and Defender is still missing).
        std::fs::write(&a, b"changed").unwrap();
        c.resume.as_mut().unwrap().from = resume::load(&journal).unwrap();
        let r = run(
            std::slice::from_ref(&target),
            &c,
            &svc(),
            &AtomicBool::new(false),
        );
        assert_eq!(r.status, ScanStatus::Error);
        assert_eq!(r.resumed_from.as_ref().unwrap().reused_results, 0);
        assert!(journal.exists());

        // Same content again: Defender's answer is reused and the scan finishes.
        std::fs::write(&a, b"a").unwrap();
        let from = resume::load(&journal).unwrap().unwrap();
        let first_id = from.id.clone();
        c.resume.as_mut().unwrap().from = Some(from);
        let r = run(
            std::slice::from_ref(&target),
            &c,
            &svc(),
            &AtomicBool::new(false),
        );
        assert_eq!(r.status, ScanStatus::Completed, "{:?}", r.error);
        let rf = r.resumed_from.as_ref().unwrap();
        assert_eq!((rf.id.as_str(), rf.reused_results), (first_id.as_str(), 1));
        assert_eq!(r.findings[0].checks.unwrap().defender, Check::Clean);
        assert_eq!(r.engines.defender.status, EngineStatus::Completed);
        assert!(!journal.exists(), "a finished scan deletes its journal");
        crate::schema_tests::assert_valid(&r);
    }

    #[test]
    fn checks_say_what_each_engine_answered() {
        let gap = FileOutcome::Gap {
            reason: crate::error::GapReason::TooLarge,
            detail: "x".into(),
        };
        let c = checks_of(Some(&gap), Some(&FileOutcome::Clean), &VtEvidence::NotUsed);
        assert_eq!(
            (c.clamav, c.defender, c.virustotal),
            (Check::Gap, Check::Clean, Check::NotChecked)
        );
        let unknown = Lookup::Unknown;
        let c = checks_of(
            None,
            Some(&FileOutcome::Detected { label: "x".into() }),
            &VtEvidence::Lookup(&unknown),
        );
        assert_eq!(
            (c.clamav, c.defender, c.virustotal),
            (Check::NotChecked, Check::Detected, Check::Unknown)
        );
        assert_eq!(c.vt_total, None);
        let quota = Lookup::QuotaExhausted;
        assert_eq!(
            checks_of(None, None, &VtEvidence::Lookup(&quota)).virustotal,
            Check::Gap
        );
    }

    #[test]
    fn missing_engine_stops_with_an_error_report() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        let db = dir.path().join("db");
        std::fs::create_dir_all(&db).unwrap();
        let c = cfg(
            dir.path().join("no-clamscan.exe"),
            db,
            dir.path().join("no-mp.exe"),
        );
        let r = run(
            &[dir.path().to_path_buf()],
            &c,
            &svc(),
            &AtomicBool::new(false),
        );
        assert_eq!(r.status, ScanStatus::Error);
        assert_eq!(r.verdict, None);
        assert_eq!(r.engines.clamav.status, EngineStatus::Failed);
        assert_eq!(r.engines.virustotal.status, EngineStatus::Offline);
        assert_eq!(r.exit_code(), 2);
        assert_eq!(r.mode, Mode::Composite);
    }

    #[test]
    fn cancelled_before_start() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        let c = cfg(
            dir.path().join("x.exe"),
            dir.path().to_path_buf(),
            dir.path().join("y.exe"),
        );
        let r = run(
            &[dir.path().join("a.txt")],
            &c,
            &svc(),
            &AtomicBool::new(true),
        );
        assert_eq!(r.status, ScanStatus::Cancelled);
        assert_eq!(r.exit_code(), 130);
        assert_eq!(r.mode, Mode::Simple);
    }

    #[test]
    fn report_is_written_atomically_and_valid() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        let c = cfg(
            dir.path().join("x.exe"),
            dir.path().to_path_buf(),
            dir.path().join("y.exe"),
        );
        let r = run(
            &[dir.path().join("a.txt")],
            &c,
            &svc(),
            &AtomicBool::new(false),
        );
        let out = dir.path().join("reports");
        let p = write_report(&r, &out).unwrap();
        assert!(
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with(&format!("-{}.json", r.id))
        );
        let names: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "no temp file left: {names:?}");
        let back: ScanReport = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(back, r);
        crate::schema_tests::assert_valid(&r);
    }

    #[test]
    fn display_drops_verbatim_prefix() {
        assert_eq!(display(Path::new(r"\\?\C:\a\b")), r"C:\a\b");
        assert_eq!(display(Path::new(r"\\?\UNC\srv\share\x")), r"\\srv\share\x");
        assert_eq!(display(Path::new(r"C:\a")), r"C:\a");
    }

    #[test]
    fn ids_match_the_schema_pattern() {
        let id = scan_id(1, &[PathBuf::from("x")]);
        assert_eq!(id.len(), 12);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }
}
