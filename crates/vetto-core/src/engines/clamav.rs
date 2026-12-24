//! D4: ClamAV adapter. Runs the bundled `clamscan.exe` on batches of files and
//! reads its answer line by line. ClamAV's exit codes (0 clean, 1 found,
//! 2 error) are checked against the lines, never passed through.
//!
//! Behaviour verified against ClamAV 1.5.5 on 2026-12-21 (architecture.md,
//! "Spike results"): output is UTF-8 with CRLF, paths are echoed exactly as
//! passed, a file over the limit prints `Heuristics.Limits.Exceeded.* FOUND`
//! plus `Virus(es) detected ERROR` and exit 2, and loading the official
//! database takes about 20 s, so files go in batches.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::process::{self, ProcessOutput};
use super::{EngineOutput, FileOutcome};
use crate::error::{EngineId, GapReason, Interrupt, SystemError, SystemErrorCode};

/// Keeps each command line well under Windows' 32 767-character limit.
const MAX_ARGS_CHARS: usize = 24_000;
/// Paths at least this long are passed with the `\\?\` prefix.
const VERBATIM_FROM: usize = 240;

#[derive(Debug, Clone)]
pub struct ClamavConfig {
    pub clamscan: PathBuf,
    pub database: PathBuf,
    /// Passed as `--max-filesize` and `--max-scansize`, in MiB.
    pub max_size_mib: u32,
    /// Per batch, for the database load; each batch adds time for its bytes.
    pub timeout: Duration,
    /// clamscan processes run at once (each loads the database: ~1 GB of RAM).
    pub workers: usize,
}

impl ClamavConfig {
    pub fn new(clamscan: PathBuf, database: PathBuf) -> Self {
        Self {
            clamscan,
            database,
            // ClamAV 1.5 cannot scan files of 2 GiB or more, whatever the
            // option says (it warns and reads only that much): 2047 MiB is the real ceiling.
            max_size_mib: 2047,
            timeout: Duration::from_secs(10 * 60),
            workers: 1,
        }
    }
}

fn unexpected(msg: impl Into<String>) -> SystemError {
    SystemError::new(SystemErrorCode::EngineUnexpectedOutput, msg).with_engine(EngineId::Clamav)
}

/// The string handed to `clamscan` for a path: verbatim (`\\?\`) when long.
pub fn arg_path(path: &Path) -> String {
    let s = path.to_string_lossy().into_owned();
    if s.len() < VERBATIM_FROM || s.starts_with(r"\\?\") {
        return s;
    }
    match s.strip_prefix(r"\\") {
        Some(unc) => format!(r"\\?\UNC\{unc}"),
        None if s.as_bytes().get(1) == Some(&b':') => format!(r"\\?\{s}"),
        None => s,
    }
}

fn base_args(cfg: &ClamavConfig) -> Vec<OsString> {
    vec![
        format!("--database={}", cfg.database.display()).into(),
        "--no-summary".into(),
        "--alert-exceeds-max=yes".into(),
        "--alert-encrypted=yes".into(),
        format!("--max-filesize={}M", cfg.max_size_mib).into(),
        format!("--max-scansize={}M", cfg.max_size_mib).into(),
    ]
}

/// Bytes per batch: keeps one clamscan run (and its time limit) bounded.
const BATCH_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Slowest read rate allowed before a batch counts as hung (bytes per second).
const MIN_RATE: u64 = 4 * 1024 * 1024;

/// Splits files into batches whose command line stays under the limit and
/// whose total size stays under `limit`. `size` gives each file's size.
fn batches<'a>(
    files: &'a [PathBuf],
    size: &dyn Fn(&Path) -> u64,
    limit: u64,
) -> Vec<(&'a [PathBuf], u64)> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut len = 0;
    let mut bytes = 0u64;
    for (i, f) in files.iter().enumerate() {
        let n = arg_path(f).len() + 3;
        let b = size(f);
        if i > start && (len + n > MAX_ARGS_CHARS || bytes.saturating_add(b) > limit) {
            out.push((&files[start..i], bytes));
            start = i;
            len = 0;
            bytes = 0;
        }
        len += n;
        bytes = bytes.saturating_add(b);
    }
    if start < files.len() {
        out.push((&files[start..], bytes));
    }
    out
}

/// Bytes per batch for `workers` processes: at most [`BATCH_BYTES`], and small
/// enough that every process gets work (a 700 MB set of executables would
/// otherwise be one batch on one process). Never below [`MIN_BATCH`], so tiny
/// folders do not pay the ~20 s database load many times.
fn batch_limit(total: u64, workers: usize) -> u64 {
    (total / workers.max(1) as u64).clamp(MIN_BATCH, BATCH_BYTES)
}

const MIN_BATCH: u64 = 64 * 1024 * 1024;

/// The base time (database load) plus the batch's bytes at [`MIN_RATE`].
fn batch_timeout(base: Duration, bytes: u64) -> Duration {
    base + Duration::from_secs(bytes / MIN_RATE)
}

fn file_size(f: &Path) -> u64 {
    std::fs::metadata(f).map_or(0, |m| m.len())
}

fn rank(o: &FileOutcome) -> u8 {
    match o {
        FileOutcome::Clean => 1,
        FileOutcome::Gap { .. } => 2,
        FileOutcome::Detected { .. } => 3,
    }
}

fn set(results: &mut BTreeMap<PathBuf, FileOutcome>, path: &Path, o: FileOutcome) {
    match results.get(path) {
        Some(old) if rank(old) >= rank(&o) => {}
        _ => {
            results.insert(path.to_path_buf(), o);
        }
    }
}

fn gap(reason: GapReason, detail: &str) -> FileOutcome {
    FileOutcome::Gap {
        reason,
        detail: format!("clamav: {detail}"),
    }
}

/// Classifies a `FOUND` label.
fn found(label: &str) -> Result<FileOutcome, SystemError> {
    if let Some(kind) = label.strip_prefix("Heuristics.Limits.Exceeded.") {
        return match kind {
            "MaxFileSize" | "MaxScanSize" | "MaxScanTime" => Ok(gap(GapReason::TooLarge, label)),
            "MaxFiles" | "MaxRecursion" | "MaxEmbeddedPE" | "MaxHTMLNormalize"
            | "MaxHTMLNoTags" | "MaxScriptNormalize" | "MaxZipTypeRcg" | "MaxPartitions"
            | "MaxIconsPE" | "MaxRecHWP3" | "PCREMatchLimit" | "PCRERecMatchLimit"
            | "MaxRegexTimeout" => Ok(gap(GapReason::ArchiveLimits, label)),
            _ => Err(unexpected(format!("unknown limit label: {label}"))),
        };
    }
    if label.starts_with("Heuristics.Encrypted.") {
        return Ok(gap(GapReason::PasswordProtected, label));
    }
    if label.is_empty() || label.contains(char::is_control) {
        return Err(unexpected("empty or malformed detection label"));
    }
    Ok(FileOutcome::Detected {
        label: label.to_owned(),
    })
}

/// Reads one batch's output. `files` are the paths given on the command line.
pub fn parse(files: &[PathBuf], out: &ProcessOutput) -> Result<EngineOutput, SystemError> {
    let shown: Vec<(String, &PathBuf)> = files.iter().map(|f| (arg_path(f), f)).collect();
    // Longest first, so `C:\a.dll` does not match a line about `C:\a.dll.bak`.
    let mut by_len = shown.clone();
    by_len.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
    let lookup = |line: &str| -> Option<(&PathBuf, String)> {
        by_len.iter().find_map(|(s, p)| {
            line.strip_prefix(s.as_str())?
                .strip_prefix(": ")
                .map(|rest| (*p, rest.to_owned()))
        })
    };

    let mut results = BTreeMap::new();
    let mut database_error: Option<String> = None;
    let mut general_error: Option<String> = None;
    // Any `FOUND` line, including heuristic alerts that become gaps.
    let mut found_line = false;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for raw in stdout.lines().chain(stderr.lines()) {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if let Some(msg) = line.strip_prefix("LibClamAV Error: ") {
            if msg.starts_with("cl_load") || msg.contains("database") || msg.contains("Database") {
                database_error.get_or_insert_with(|| msg.to_owned());
            }
            // Other library errors are about a file's content; that file's own
            // line (or its absence) decides.
            continue;
        }
        if line.starts_with("LibClamAV Warning: ") {
            continue;
        }
        if let Some(msg) = line.strip_prefix("WARNING: ") {
            if let Some(rest) = msg.strip_prefix("Can't open file ") {
                match lookup(rest) {
                    Some((p, why)) if why.contains("Permission denied") => {
                        set(&mut results, p, gap(GapReason::AccessDenied, &why))
                    }
                    Some((p, _)) => set(&mut results, p, gap(GapReason::RemovedDuringScan, msg)),
                    None => {
                        general_error.get_or_insert_with(|| msg.to_owned());
                    }
                }
                continue;
            }
            match lookup(msg) {
                Some((p, why)) if why == "Can't access file" => {
                    set(&mut results, p, gap(GapReason::RemovedDuringScan, &why))
                }
                Some((_, why)) => return Err(unexpected(format!("unknown warning: {why}"))),
                None => {
                    general_error.get_or_insert_with(|| msg.to_owned());
                }
            }
            continue;
        }
        if let Some(msg) = line.strip_prefix("ERROR: ") {
            general_error.get_or_insert_with(|| msg.to_owned());
            continue;
        }
        let Some((path, rest)) = lookup(line) else {
            return Err(unexpected(format!("unrecognised line: {line}")));
        };
        if rest == "OK" {
            set(&mut results, path, FileOutcome::Clean);
        } else if let Some(label) = rest.strip_suffix(" FOUND") {
            found_line = true;
            let o = found(label)?;
            set(&mut results, path, o);
        } else if rest == "Virus(es) detected ERROR" {
            if !results.contains_key(path) {
                return Err(unexpected("error line without a detection"));
            }
        } else if rest == "No such file or directory" {
            set(&mut results, path, gap(GapReason::RemovedDuringScan, &rest));
        } else if rest.ends_with(" ERROR")
            && (rest.contains("Access denied") || rest.contains("Permission denied"))
        {
            set(&mut results, path, gap(GapReason::AccessDenied, &rest));
        } else {
            return Err(unexpected(format!("unknown result: {rest}")));
        }
    }

    if let Some(msg) = database_error {
        return Err(
            SystemError::new(SystemErrorCode::ClamavDatabaseInvalid, msg)
                .with_engine(EngineId::Clamav),
        );
    }
    if let Some(msg) = general_error {
        return Err(unexpected(format!("clamscan error: {msg}")));
    }

    let gaps = results
        .values()
        .any(|o| matches!(o, FileOutcome::Gap { .. }));
    match out.code {
        Some(0) if found_line || gaps => return Err(unexpected("exit 0 with findings")),
        Some(1) if !found_line => return Err(unexpected("exit 1 without a FOUND line")),
        Some(2) if !gaps => return Err(unexpected("exit 2 without a reported problem")),
        Some(0..=2) => {}
        other => {
            return Err(SystemError::new(
                SystemErrorCode::EngineCrashed,
                format!("clamscan exit code {other:?}"),
            )
            .with_engine(EngineId::Clamav));
        }
    }

    if let Some(missing) = files.iter().find(|f| !results.contains_key(*f)) {
        return Err(unexpected(format!("no result for {}", missing.display())));
    }
    Ok(EngineOutput { results })
}

/// Splits off files whose size is above the limit. A file whose size cannot be
/// read stays with the small ones: clamscan reports on it.
fn split_by_size(files: &[PathBuf], max_mib: u32) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let limit = u64::from(max_mib) * 1024 * 1024;
    files
        .iter()
        .cloned()
        .partition(|f| std::fs::metadata(f).map_or(true, |m| m.len() <= limit))
}

/// Scans `files` (absolute paths of regular files) in batches, with up to
/// `cfg.workers` clamscan processes at once. `progress` gets each batch's
/// results and the number of files done.
pub fn scan(
    cfg: &ClamavConfig,
    files: &[PathBuf],
    cancel: &AtomicBool,
    progress: super::Progress<'_>,
) -> Result<EngineOutput, Interrupt> {
    if !cfg.database.is_dir() {
        return Err(SystemError::new(
            SystemErrorCode::ClamavDatabaseInvalid,
            "database folder missing",
        )
        .with_engine(EngineId::Clamav)
        .with_path(cfg.database.to_string_lossy())
        .into());
    }
    let mut all = EngineOutput::default();
    // Files over the limit are never handed to clamscan: it would only report
    // them as too large, and on Windows it cannot even read the size of a file
    // above 4 GiB ("Can't get file status"), which would stop the scan.
    let (small, large) = split_by_size(files, cfg.max_size_mib);
    for f in large {
        all.results.insert(
            f.clone(),
            FileOutcome::Gap {
                reason: GapReason::TooLarge,
                detail: format!(
                    "above ClamAV's {} MiB limit, not scanned by ClamAV",
                    cfg.max_size_mib
                ),
            },
        );
    }
    if small.iter().any(|f| !f.is_absolute()) {
        return Err(
            SystemError::new(SystemErrorCode::Internal, "relative path given to clamav").into(),
        );
    }
    progress(&all, all.results.len());
    // Largest files first, so the slow ones start early and workers finish together.
    let mut small = small;
    small.sort_by_cached_key(|f| std::cmp::Reverse(file_size(f)));
    let workers = cfg.workers.max(1);
    let total: u64 = small.iter().map(|f| file_size(f)).sum();
    let limit = batch_limit(total, workers);
    let queue = Mutex::new(batches(&small, &file_size, limit).into_iter().enumerate());
    let results = Mutex::new((all, None::<Interrupt>));
    // A worker that fails sets this so the others stop taking batches.
    let failed = AtomicBool::new(false);
    std::thread::scope(|s| {
        for worker in 0..workers {
            let (queue, results, failed) = (&queue, &results, &failed);
            s.spawn(move || {
                loop {
                    if failed.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let next = queue.lock().ok().and_then(|mut q| q.next());
                    let Some((n, (batch, bytes))) = next else {
                        return;
                    };
                    let r = scan_batch(cfg, batch, bytes, worker, n, cancel);
                    let Ok(mut guard) = results.lock() else {
                        return;
                    };
                    match r {
                        Ok(out) => {
                            let done = guard.0.results.len() + out.results.len();
                            progress(&out, done);
                            guard.0.results.extend(out.results);
                        }
                        Err(i) => {
                            failed.store(true, Ordering::Relaxed);
                            if guard.1.is_none() {
                                guard.1 = Some(i);
                            }
                            return;
                        }
                    }
                }
            });
        }
    });
    let (all, err) = results
        .into_inner()
        .map_err(|_| SystemError::new(SystemErrorCode::Internal, "clamav worker panicked"))?;
    if let Some(i) = err {
        return Err(i);
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(Interrupt::Cancelled);
    }
    Ok(all)
}

/// One clamscan run over `batch`, logged with its size and duration.
fn scan_batch(
    cfg: &ClamavConfig,
    batch: &[PathBuf],
    bytes: u64,
    worker: usize,
    n: usize,
    cancel: &AtomicBool,
) -> Result<EngineOutput, Interrupt> {
    let mut args = base_args(cfg);
    args.extend(batch.iter().map(|f| OsString::from(arg_path(f))));
    let timeout = batch_timeout(cfg.timeout, bytes);
    let started = std::time::Instant::now();
    let r = process::run(EngineId::Clamav, &cfg.clamscan, &args, timeout, cancel)
        .and_then(|out| parse(batch, &out).map_err(Interrupt::from));
    crate::obs::event(
        "clamav_batch",
        serde_json::json!({
            "batch": n,
            "worker": worker,
            "files": batch.len(),
            "bytes": bytes,
            "durationMs": started.elapsed().as_millis() as u64,
            "ok": r.is_ok(),
            "gaps": r.as_ref().map_or(0, |o| o.results.values().filter(|x| matches!(x, FileOutcome::Gap { .. })).count()),
        }),
    );
    r
}

/// What the `daily` database says about itself (its 512-byte CVD header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseInfo {
    pub daily_version: u32,
    /// RFC 3339, UTC: when ClamAV built this `daily` database.
    pub built_at: String,
}

/// `ClamAV-VDB:<time>:<version>:<sigs>:<flevel>:<md5>:<dsig>:<builder>:<unix time>`.
pub fn parse_cvd_header(head: &[u8]) -> Option<DatabaseInfo> {
    let text = std::str::from_utf8(head).ok()?;
    let fields: Vec<&str> = text.trim_end_matches(['\0', ' ']).split(':').collect();
    if fields.first() != Some(&"ClamAV-VDB") || fields.len() < 9 {
        return None;
    }
    let daily_version = fields[2].parse().ok()?;
    let stime: i64 = fields[8].trim().parse().ok()?;
    Some(DatabaseInfo {
        daily_version,
        built_at: crate::clock::rfc3339(stime),
    })
}

/// Reads `daily.cvd` or `daily.cld` in the database folder. `None` when neither
/// exists or the header is not a CVD header (a test database, for example).
pub fn database_info(database: &Path) -> Option<DatabaseInfo> {
    use std::io::Read;
    for name in ["daily.cld", "daily.cvd"] {
        let mut head = [0u8; 512];
        if let Ok(mut f) = std::fs::File::open(database.join(name))
            && f.read_exact(&mut head).is_ok()
        {
            return parse_cvd_header(&head);
        }
    }
    None
}

/// `clamscan --version` → `1.5.5`.
pub fn version(cfg: &ClamavConfig, cancel: &AtomicBool) -> Result<String, Interrupt> {
    let out = process::run(
        EngineId::Clamav,
        &cfg.clamscan,
        &["--version".into()],
        Duration::from_secs(60),
        cancel,
    )?;
    let text = String::from_utf8_lossy(&out.stdout);
    let v = text
        .trim()
        .strip_prefix("ClamAV ")
        .map(|r| r.split('/').next().unwrap_or(r).trim().to_owned());
    match (out.code, v) {
        (Some(0), Some(v)) if !v.is_empty() => Ok(v),
        _ => Err(unexpected("clamscan --version gave no version").into()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn files_over_the_limit_are_split_off() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("small.bin");
        let big = dir.path().join("big.bin");
        std::fs::write(&small, b"x").unwrap();
        std::fs::File::create(&big)
            .unwrap()
            .set_len(1024 * 1024 + 1)
            .unwrap();
        let missing = dir.path().join("missing.bin");
        let (s, l) = super::split_by_size(&[small.clone(), big.clone(), missing.clone()], 1);
        assert_eq!(s, vec![small, missing]);
        assert_eq!(l, vec![big]);
    }

    #[test]
    fn reads_the_cvd_header() {
        // Real header of daily.cvd downloaded on 2026-12-21 (signature shortened).
        let mut head = b"ClamAV-VDB:21 Dec 2026 06-25 +0000:28218:355843:90:0fb1ae5b5f63bb8c771a4bf2fcced5de:7YMeHiJ9GYrX:svc.clamav-publisher:1797834347".to_vec();
        head.resize(512, b' ');
        let info = parse_cvd_header(&head).unwrap();
        assert_eq!(info.daily_version, 28218);
        assert_eq!(info.built_at, "2026-12-21T06:25:47Z");
        assert_eq!(
            parse_cvd_header(b"00000000000000000000000000000000:1:N"),
            None
        );
    }

    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    fn out(code: i32, stdout: &str, stderr: &str) -> ProcessOutput {
        ProcessOutput {
            code: Some(code),
            stdout: stdout.replace('\n', "\r\n").into_bytes(),
            stderr: stderr.replace('\n', "\r\n").into_bytes(),
        }
    }

    fn outcome(r: &EngineOutput, path: &str) -> FileOutcome {
        r.results[&p(path)].clone()
    }

    #[test]
    fn clean_and_detected() {
        let files = [p(r"C:\t\a.bin"), p(r"C:\t\b.txt")];
        let r = parse(
            &files,
            &out(
                1,
                "C:\\t\\a.bin: Win.Trojan.Agent-1 FOUND\nC:\\t\\b.txt: OK\n",
                "",
            ),
        )
        .unwrap();
        assert_eq!(
            outcome(&r, r"C:\t\a.bin"),
            FileOutcome::Detected {
                label: "Win.Trojan.Agent-1".into()
            }
        );
        assert_eq!(outcome(&r, r"C:\t\b.txt"), FileOutcome::Clean);
    }

    #[test]
    fn over_the_limit_is_a_gap_not_a_detection() {
        // Real ClamAV 1.5.5 output for a 3 MB file with a 1 MB limit.
        let files = [p(r"C:\t\benign.txt"), p(r"C:\t\big.bin")];
        let r = parse(
            &files,
            &out(2, "C:\\t\\benign.txt: OK\nC:\\t\\big.bin: Heuristics.Limits.Exceeded.MaxFileSize FOUND\nC:\\t\\big.bin: Virus(es) detected ERROR\n", ""),
        )
        .unwrap();
        assert!(matches!(
            outcome(&r, r"C:\t\big.bin"),
            FileOutcome::Gap {
                reason: GapReason::TooLarge,
                ..
            }
        ));
    }

    #[test]
    fn encrypted_archive_is_password_protected() {
        // Heuristic alerts may come with exit 1 or, like limits, with exit 2.
        let files = [p(r"C:\t\x.zip")];
        for o in [
            out(1, "C:\\t\\x.zip: Heuristics.Encrypted.Zip FOUND\n", ""),
            out(
                2,
                "C:\\t\\x.zip: Heuristics.Encrypted.Zip FOUND\nC:\\t\\x.zip: Virus(es) detected ERROR\n",
                "",
            ),
        ] {
            let r = parse(&files, &o).unwrap();
            assert!(matches!(
                outcome(&r, r"C:\t\x.zip"),
                FileOutcome::Gap {
                    reason: GapReason::PasswordProtected,
                    ..
                }
            ));
        }
    }

    #[test]
    fn permission_denied_is_a_gap() {
        // Real output for a file with a deny-read ACL.
        let files = [p(r"C:\t\locked.txt")];
        let r = parse(
            &files,
            &out(2, "", "LibClamAV Warning: Can't open file C:\\t\\locked.txt: 5\nWARNING: Can't open file C:\\t\\locked.txt: Permission denied\n"),
        )
        .unwrap();
        assert!(matches!(
            outcome(&r, r"C:\t\locked.txt"),
            FileOutcome::Gap {
                reason: GapReason::AccessDenied,
                ..
            }
        ));
    }

    #[test]
    fn vanished_file_is_a_gap() {
        // Real output for a file removed before clamscan opened it.
        let files = [p(r"C:\t\nope.bin")];
        let r = parse(&files, &out(2, "", "C:\\t\\nope.bin: No such file or directory\nWARNING: C:\\t\\nope.bin: Can't access file\n")).unwrap();
        assert!(matches!(
            outcome(&r, r"C:\t\nope.bin"),
            FileOutcome::Gap {
                reason: GapReason::RemovedDuringScan,
                ..
            }
        ));
    }

    #[test]
    fn broken_database_stops_the_scan() {
        // Real output with a missing database folder.
        let files = [p(r"C:\t\benign.txt")];
        let e = parse(&files, &out(2, "", "LibClamAV Error: cl_load: No such file or directory: C:\\t\\nodb\nERROR: Can't get file status\n")).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::ClamavDatabaseInvalid);
    }

    #[test]
    fn a_file_without_a_result_stops_the_scan() {
        let files = [p(r"C:\t\a"), p(r"C:\t\b")];
        let e = parse(&files, &out(0, "C:\\t\\a: OK\n", "")).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::EngineUnexpectedOutput);
    }

    #[test]
    fn unknown_lines_stop_the_scan() {
        let files = [p(r"C:\t\a")];
        let e = parse(&files, &out(0, "C:\\t\\a: OK\nsomething new\n", "")).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::EngineUnexpectedOutput);
        let e = parse(&files, &out(2, "C:\\t\\a: Weird thing ERROR\n", "")).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::EngineUnexpectedOutput);
        let e = parse(
            &files,
            &out(
                2,
                "C:\\t\\a: Heuristics.Limits.Exceeded.SomethingNew FOUND\n",
                "",
            ),
        )
        .unwrap_err();
        assert_eq!(e.code, SystemErrorCode::EngineUnexpectedOutput);
    }

    #[test]
    fn exit_code_must_agree_with_the_lines() {
        let files = [p(r"C:\t\a")];
        assert!(
            parse(&files, &out(1, "C:\\t\\a: OK\n", "")).is_err(),
            "exit 1 but clean"
        );
        assert!(
            parse(&files, &out(0, "C:\\t\\a: X FOUND\n", "")).is_err(),
            "exit 0 but found"
        );
        assert!(
            parse(&files, &out(2, "C:\\t\\a: OK\n", "")).is_err(),
            "exit 2 but nothing wrong"
        );
    }

    #[test]
    fn crash_exit_code_is_engine_crashed() {
        let files = [p(r"C:\t\a")];
        let e = parse(&files, &out(-1073741819, "", "")).unwrap_err();
        assert_eq!(e.code, SystemErrorCode::EngineCrashed);
        let none = ProcessOutput {
            code: None,
            stdout: vec![],
            stderr: vec![],
        };
        assert_eq!(
            parse(&files, &none).unwrap_err().code,
            SystemErrorCode::EngineCrashed
        );
    }

    #[test]
    fn similar_paths_are_not_confused() {
        let files = [p(r"C:\t\a.dll"), p(r"C:\t\a.dll.bak")];
        let r = parse(
            &files,
            &out(1, "C:\\t\\a.dll.bak: X FOUND\nC:\\t\\a.dll: OK\n", ""),
        )
        .unwrap();
        assert_eq!(outcome(&r, r"C:\t\a.dll"), FileOutcome::Clean);
        assert!(matches!(
            outcome(&r, r"C:\t\a.dll.bak"),
            FileOutcome::Detected { .. }
        ));
    }

    #[test]
    fn hostile_name_with_separator_is_matched_exactly() {
        let name = r"C:\t\evil.txt: X FOUND";
        let files = [p(name)];
        let r = parse(&files, &out(0, &format!("{name}: OK\n"), "")).unwrap();
        assert_eq!(outcome(&r, name), FileOutcome::Clean);
    }

    #[test]
    fn long_paths_go_verbatim_and_are_mapped_back() {
        let long = format!(r"C:\{}\x.exe", "d".repeat(260));
        assert!(arg_path(Path::new(&long)).starts_with(r"\\?\C:\"));
        assert_eq!(arg_path(Path::new(r"\\srv\share\a")), r"\\srv\share\a");
        let unc = format!(r"\\srv\share\{}", "d".repeat(260));
        assert!(arg_path(Path::new(&unc)).starts_with(r"\\?\UNC\srv\share\"));
        let files = [p(&long)];
        let line = format!(r"\\?\{long}: OK");
        let r = parse(&files, &out(0, &line, "")).unwrap();
        assert_eq!(outcome(&r, &long), FileOutcome::Clean);
    }

    #[test]
    fn batches_respect_the_command_line_limit() {
        let files: Vec<PathBuf> = (0..500)
            .map(|i| p(&format!(r"C:\{}\{i}.dll", "x".repeat(200))))
            .collect();
        let b = batches(&files, &|_| 0, BATCH_BYTES);
        assert!(b.len() > 1);
        assert_eq!(b.iter().map(|x| x.0.len()).sum::<usize>(), 500);
        for (batch, _) in b {
            assert!(batch.iter().map(|f| arg_path(f).len() + 3).sum::<usize>() <= MAX_ARGS_CHARS);
        }
    }

    #[test]
    fn batches_respect_the_byte_limit_and_time_grows_with_size() {
        let files: Vec<PathBuf> = (0..5).map(|i| p(&format!(r"C:\t\{i}.pak"))).collect();
        let gib = 1024 * 1024 * 1024;
        let b = batches(&files, &|_| 2 * gib, BATCH_BYTES);
        assert_eq!(
            b.iter().map(|x| x.0.len()).collect::<Vec<_>>(),
            vec![2, 2, 1]
        );
        assert_eq!(b[0].1, 4 * gib);
        // One file over the limit still gets its own batch.
        assert_eq!(batches(&files[..1], &|_| 5 * gib, BATCH_BYTES).len(), 1);
        // Every process gets work: 700 MB over 3 processes, not one batch.
        let mib = 1024 * 1024;
        assert_eq!(batch_limit(700 * mib, 3), 700 * mib / 3);
        let many: Vec<PathBuf> = (0..41).map(|i| p(&format!(r"C:\t\{i}.dll"))).collect();
        assert!(batches(&many, &|_| 17 * mib, batch_limit(41 * 17 * mib, 3)).len() >= 3);
        assert_eq!(batch_limit(10 * mib, 3), MIN_BATCH);
        assert_eq!(batch_limit(100 * gib, 3), BATCH_BYTES);
        assert_eq!(batch_limit(gib, 0), gib);
        let base = Duration::from_secs(600);
        assert_eq!(batch_timeout(base, 0), base);
        assert_eq!(
            batch_timeout(base, 4 * gib),
            base + Duration::from_secs(1024)
        );
    }

    #[test]
    fn missing_database_folder_stops_before_running() {
        let cfg = ClamavConfig::new(p(r"C:\nope\clamscan.exe"), p(r"C:\nope\db"));
        let r = scan(&cfg, &[p(r"C:\t\a")], &AtomicBool::new(false), &|_, _| {});
        assert!(
            matches!(r, Err(Interrupt::Failed(e)) if e.code == SystemErrorCode::ClamavDatabaseInvalid)
        );
    }
}
